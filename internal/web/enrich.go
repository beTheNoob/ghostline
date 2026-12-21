package web

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/DhruvP2205/ghostline/internal/explain"
	"github.com/DhruvP2205/ghostline/internal/model"
	"github.com/DhruvP2205/ghostline/internal/store"
)

// Enricher adds what only this server knows to an explanation: what your
// team wrote about the program, who brought its file here, and its hash.
type Enricher struct {
	Store        *store.Store          // may be nil (CLI without root)
	Descriptions map[string]string     // from config: app name or file path -> text
	Packages     *explain.PackageIndex // may be nil
	Root         string                // filesystem root, for tests

	mu     sync.Mutex
	hashes map[string]hashEntry
}

type hashEntry struct {
	mod  time.Time
	size int64
	sum  string
}

var interpreterRe = regexp.MustCompile(`^(python[0-9.]*|node|nodejs|ruby|perl|php[0-9.]*|bash|sh|dash|zsh|java|deno|bun)$`)

// Target is the file that really holds the program: the script for an
// interpreter (python3 /opt/sync.py), else the executable.
func Target(in explain.Input) string {
	base := filepath.Base(in.Exe)
	if interpreterRe.MatchString(strings.TrimRight(base, "0123456789.")) || interpreterRe.MatchString(base) {
		f := strings.Fields(in.Cmdline)
		for i := 1; i < len(f); i++ {
			a := f[i]
			if a == "-m" || a == "-c" || a == "-e" {
				return "" // module or inline code: no file of its own
			}
			if a == "-jar" && i+1 < len(f) {
				return f[i+1]
			}
			if strings.HasPrefix(a, "-") {
				continue
			}
			return a
		}
		return ""
	}
	return in.Exe
}

// Enrich fills Note, Origin and SHA256.
func (e *Enricher) Enrich(in *explain.Input) { e.enrich(in, true) }

// EnrichNote fills only Note; cheap enough to run for every app on the map.
func (e *Enricher) EnrichNote(in *explain.Input) { e.enrich(in, false) }

func (e *Enricher) enrich(in *explain.Input, full bool) {
	if e == nil {
		return
	}
	target := Target(*in)
	abs := filepath.IsAbs(target)

	// 1. What the team wrote: per file first, then per app name.
	appKey := in.AppKey
	if appKey == "" && in.Name != "" {
		appKey = "app:" + in.Name
	}
	if e.Store != nil {
		keys := []string{}
		if abs {
			keys = append(keys, "path:"+target)
		}
		keys = append(keys, appKey)
		if d, ok := e.Store.FindDescription(keys...); ok {
			in.Note = &explain.Note{Text: d.Text, By: d.By, At: d.At}
		}
	}
	if in.Note == nil && e.Descriptions != nil {
		for _, k := range []string{target, in.Exe, in.Name, strings.TrimPrefix(in.Name, "docker/")} {
			if t, ok := e.Descriptions[k]; ok && k != "" {
				in.Note = &explain.Note{Text: t, By: "config"}
				break
			}
		}
	}
	if !full || in.Container != "" || target == "" || strings.HasPrefix(target, "/memfd:") {
		return
	}

	// 2. Fingerprint, so it can be compared with the release it should be.
	if abs {
		in.SHA256 = e.hash(target)
	}

	// 3. Who brought the file here. Packages explain themselves.
	if abs && e.Packages != nil && e.Packages.Owner(target) != "" {
		return
	}
	if e.Store != nil {
		var mod time.Time
		if abs {
			mod = changeTime(filepath.Join(e.Root, target))
		}
		in.Origin = FindOrigin(e.Store, target, mod, in.Start)
	}
}

// creators are commands that put a file on disk.
var creators = regexp.MustCompile(`(^|[\s;&|(])(curl|wget|scp|rsync|sftp|git\s+clone|git\s+pull|cp|mv|install|tar|unzip|7z|gunzip|docker\s+cp|aws\s+s3\s+cp|gsutil\s+cp|go\s+build|go\s+install|gcc|cc|make|pip3?\s+install|npm\s+install|base64|xxd|dd|tee)(\s|$)`)

// urlRe: a command that names the file and a URL is a download, whatever
// tool it uses (python -c urlretrieve, a custom fetch script...).
var urlRe = regexp.MustCompile(`\b(https?|ftp|s3|gs)://`)

// FindOrigin finds the captured command that most likely created path:
// it must mention the file and be a command that writes files, and it must
// have run before the file was last written (if known) and before the
// process started (if known). The latest such command wins.
func FindOrigin(st *store.Store, path string, modified, started time.Time) *explain.Origin {
	base := filepath.Base(path)
	if base == "" || base == "." || base == "/" || len(base) < 2 {
		return nil
	}
	until := time.Now()
	if !started.IsZero() {
		until = started.Add(2 * time.Second)
	}
	if !modified.IsZero() && modified.Add(5*time.Second).Before(until) {
		until = modified.Add(5 * time.Second)
	}
	cmds, err := st.Commands(store.CommandFilter{Search: base, Until: until, IncludeNoise: true, Limit: 200})
	if err != nil {
		return nil
	}
	var best *model.Command
	bestScore := 0
	for _, c := range cmds {
		score := 0
		switch {
		case mentionsWord(c.Cmd, path):
			score += 10
		case mentionsWord(c.Cmd, base):
			score += 4
		default:
			continue
		}
		if !creators.MatchString(c.Cmd) && !redirectsTo(c.Cmd, base) && !(score >= 10 && urlRe.MatchString(c.Cmd)) {
			continue
		}
		if score > bestScore || (score == bestScore && best != nil && c.Start.After(best.Start)) {
			best, bestScore = c, score
		}
	}
	if best == nil {
		return nil
	}
	user := best.User
	if best.LoginUser != "" && best.LoginUser != best.User {
		user = best.LoginUser + " (as " + best.User + ")"
	}
	return &explain.Origin{CommandID: best.ID, Cmd: best.Cmd, User: user, SSHFrom: best.SSHFrom, At: best.Start}
}

// redirectsTo reports whether the command writes name with > or >>.
func redirectsTo(cmd, name string) bool {
	re, err := regexp.Compile(`>{1,2}\s*['"]?[^\s;&|'"]*` + regexp.QuoteMeta(name))
	return err == nil && re.MatchString(cmd)
}

// mentionsWord reports whether s contains name as a whole path component or
// word (so "kworker" does not match "kworkers").
func mentionsWord(s, name string) bool {
	for i := 0; ; {
		j := strings.Index(s[i:], name)
		if j < 0 {
			return false
		}
		j += i
		before := j == 0 || strings.ContainsRune("/ \t'\"=:", rune(s[j-1]))
		end := j + len(name)
		after := end == len(s) || strings.ContainsRune("/ \t'\";&|)>", rune(s[end]))
		if before && after {
			return true
		}
		i = j + 1
	}
}

// changeTime is the file's ctime: when it was created, moved or modified
// here. Unlike mtime, `cp -p`, tar and curl -R cannot set it to the past.
func changeTime(path string) time.Time {
	var st syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil {
		return time.Time{}
	}
	return time.Unix(int64(st.Ctim.Sec), int64(st.Ctim.Nsec))
}

func (e *Enricher) hash(path string) string {
	full := filepath.Join(e.Root, path)
	st, err := os.Stat(full)
	if err != nil || !st.Mode().IsRegular() || st.Size() > 512<<20 {
		return ""
	}
	e.mu.Lock()
	if e.hashes == nil {
		e.hashes = map[string]hashEntry{}
	}
	if h, ok := e.hashes[path]; ok && h.mod.Equal(st.ModTime()) && h.size == st.Size() {
		e.mu.Unlock()
		return h.sum
	}
	e.mu.Unlock()
	f, err := os.Open(full)
	if err != nil {
		return ""
	}
	defer f.Close()
	sum := sha256.New()
	if _, err := io.Copy(sum, f); err != nil {
		return ""
	}
	out := hex.EncodeToString(sum.Sum(nil))
	e.mu.Lock()
	e.hashes[path] = hashEntry{st.ModTime(), st.Size(), out}
	e.mu.Unlock()
	return out
}
