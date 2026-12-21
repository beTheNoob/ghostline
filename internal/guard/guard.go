// Package guard watches Ghostline itself. Nothing on a server can stop root
// from switching a monitor off, so the goal is that it never goes quiet
// unnoticed: changes to Ghostline's own files, the agent being stopped or
// killed, and gaps in coverage all become alerts that are pushed off the box.
package guard

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/DhruvP2205/ghostline/internal/timefmt"

	"github.com/DhruvP2205/ghostline/internal/model"
	"github.com/DhruvP2205/ghostline/internal/store"
)

// Rule is the alert rule used for everything this package raises.
const Rule = "tamper"

// Item is a file Ghostline depends on.
type Item struct {
	Path   string
	Marker string // for shell rc files: only the presence of our block matters
	Why    string // what breaks if it changes
}

// State maps a path to "sha256:<hex>", "missing", "hooked" or "unhooked".
type State map[string]string

// Snapshot records the state of every item.
func Snapshot(items []Item) State {
	s := State{}
	for _, it := range items {
		if it.Marker == "" {
			s[it.Path] = HashFile(it.Path)
			continue
		}
		b, err := os.ReadFile(it.Path)
		switch {
		case err != nil:
			s[it.Path] = "missing"
		case strings.Contains(string(b), it.Marker):
			s[it.Path] = "hooked"
		default:
			s[it.Path] = "unhooked"
		}
	}
	return s
}

// HashFile hashes a (possibly large) file without reading it into memory.
func HashFile(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return "missing"
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "missing"
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// Change is one item whose state moved.
type Change struct {
	Item          Item
	Before, After string
}

// Diff lists the items whose state differs, in path order.
func Diff(items []Item, old, cur State) []Change {
	var out []Change
	for _, it := range items {
		if o, ok := old[it.Path]; ok && o != cur[it.Path] {
			out = append(out, Change{it, o, cur[it.Path]})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Item.Path < out[j].Item.Path })
	return out
}

// Finding turns a change into an alert finding.
func (c Change) Finding() model.Finding {
	var title string
	sev := model.SevCritical
	switch {
	case c.After == "unhooked":
		title = "Ghostline's command capture hook was removed from " + c.Item.Path
	case c.After == "missing":
		title = "Ghostline file deleted: " + c.Item.Path
	case c.Before == "missing" || c.Before == "unhooked":
		title = "Ghostline file restored: " + c.Item.Path
		sev = model.SevWarning
	default:
		title = "Ghostline file changed: " + c.Item.Path
	}
	detail := c.Item.Why + " If nobody on your team changed it, someone may be switching Ghostline off to hide what they do next."
	return model.Finding{
		Key:      fmt.Sprintf("%s:file:%s:%s", Rule, c.Item.Path, short(c.After)),
		Rule:     Rule,
		Severity: sev,
		Title:    title,
		Detail:   detail,
		Entity:   model.Entity{Key: "file:" + c.Item.Path, Kind: model.KindFile, Label: c.Item.Path, Attrs: map[string]string{"file": c.Item.Path}},
	}
}

func short(s string) string {
	if len(s) > 19 {
		return s[:19]
	}
	return s
}

// Meta keys for liveness.
const (
	metaAlive   = "agent:alive"   // last time the agent was known to be running
	metaStopped = "agent:stopped" // set on a clean shutdown
)

// Alive records that the agent is running now.
func Alive(st *store.Store, now time.Time) {
	_ = st.SetMeta(metaAlive, strconv.FormatInt(now.UnixMilli(), 10))
}

// Stopped records a clean shutdown.
func Stopped(st *store.Store, now time.Time) {
	Alive(st, now)
	_ = st.SetMeta(metaStopped, strconv.FormatInt(now.UnixMilli(), 10))
}

func metaTime(st *store.Store, k string) time.Time {
	n, err := strconv.ParseInt(st.Meta(k), 10, 64)
	if err != nil || n == 0 {
		return time.Time{}
	}
	return time.UnixMilli(n)
}

// Gap checks, when the agent starts, whether it was missing for a while and
// why. boot is when the machine booted. It returns nil when there is nothing
// to report (first start, or a short restart).
func Gap(st *store.Store, now, boot time.Time, allowed time.Duration) *model.Finding {
	alive, stopped := metaTime(st, metaAlive), metaTime(st, metaStopped)
	_ = st.SetMeta(metaStopped, "0")
	if alive.IsZero() {
		return nil
	}
	gap := now.Sub(alive)
	if gap < allowed {
		return nil
	}
	clean := !stopped.IsZero() && !stopped.Before(alive.Add(-time.Second))
	rebooted := !boot.IsZero() && boot.After(alive)
	span := fmt.Sprintf("from %s to %s (%s)", timefmt.ShortSec(alive.Local()), timefmt.ShortSec(now.Local()), round(gap))
	f := &model.Finding{Rule: Rule, Key: fmt.Sprintf("%s:gap:%d", Rule, alive.Unix()),
		Entity: model.Entity{Key: "agent:ghostline", Kind: model.KindService, Label: "ghostline agent"}}
	missed := " Changes made in that window were still caught by the next scan, but they could not be traced to the commands that made them."
	switch {
	case clean && rebooted:
		f.Severity, f.Title = model.SevInfo, "The server rebooted; Ghostline was off "+span
		f.Detail = "A normal shutdown and restart." + missed
	case clean:
		f.Severity, f.Title = model.SevWarning, "Ghostline was stopped "+span
		f.Detail = "Someone stopped the agent cleanly (for example `systemctl stop ghostline`) and it was off for " + round(gap) + "." + missed + " If nobody on your team stopped it, treat this as an attempt to work unseen."
	case rebooted:
		f.Severity, f.Title = model.SevWarning, "The server restarted unexpectedly; Ghostline was off "+span
		f.Detail = "The agent did not shut down cleanly before the machine booted again: a crash, a power loss or a forced reset." + missed
	default:
		f.Severity, f.Title = model.SevCritical, "Ghostline was killed and was not running "+span
		f.Detail = "The agent stopped without shutting down (kill -9, a crash, or being killed on purpose) while the machine kept running." + missed + " If this was not a known crash, someone may have switched Ghostline off to hide what they did."
	}
	return f
}

func round(d time.Duration) string {
	switch {
	case d < time.Minute:
		return d.Round(time.Second).String()
	case d < time.Hour:
		return d.Round(time.Minute).String()
	default:
		return d.Round(time.Hour).String()
	}
}

// StoppingFinding is pushed when the agent receives a stop signal.
func StoppingFinding(sig string, now time.Time) model.Finding {
	return model.Finding{
		Key: fmt.Sprintf("%s:stop:%d", Rule, now.Unix()), Rule: Rule, Severity: model.SevWarning,
		Title:  "Ghostline agent is stopping (" + sig + ")",
		Detail: "The agent received a stop signal at " + timefmt.ShortSec(now.Local()) + ". Until it starts again, changes are not traced to the commands that made them. If nobody on your team stopped it, someone may be about to work unseen.",
		Entity: model.Entity{Key: "agent:ghostline", Kind: model.KindService, Label: "ghostline agent"},
	}
}

// Items lists Ghostline's own files. exe is the running binary, cfg the
// config path, hooks the hook files, rcFiles the shell startup files.
func Items(exe, cfg, unit string, hooks, rcFiles []string, marker string) []Item {
	var out []Item
	add := func(p, why, mark string) {
		if p != "" {
			out = append(out, Item{Path: filepath.Clean(p), Why: why, Marker: mark})
		}
	}
	add(exe, "This is the Ghostline program itself; a replaced binary could report anything.", "")
	add(cfg, "The config decides where alerts go and what is ignored; an attacker could silence alerts or ignore their own program here.", "")
	add(unit, "The service file starts Ghostline at boot; changing it can stop Ghostline from running.", "")
	for _, h := range hooks {
		add(h, "Shell sessions load this file to record commands; without it, commands are no longer traced.", "")
	}
	for _, rc := range rcFiles {
		add(rc, "This shell startup file loads Ghostline's command hook; without it, new shells are not recorded.", marker)
	}
	return out
}
