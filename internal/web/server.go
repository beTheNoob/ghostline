// Package web serves the dashboard and its JSON API from inside the binary.
package web

import (
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/DhruvP2205/ghostline/internal/timefmt"

	"github.com/DhruvP2205/ghostline/internal/engine"
	"github.com/DhruvP2205/ghostline/internal/explain"
	"github.com/DhruvP2205/ghostline/internal/graph"
	"github.com/DhruvP2205/ghostline/internal/model"
	"github.com/DhruvP2205/ghostline/internal/notify"
	"github.com/DhruvP2205/ghostline/internal/runbook"
	"github.com/DhruvP2205/ghostline/internal/store"
)

//go:embed static
var static embed.FS

// Server is the dashboard.
type Server struct {
	Engine   *engine.Engine
	Store    *store.Store
	Notifier *notify.Dispatcher
	Token    string
	Host     string
	Doctor   func() any
	Features func() map[string]any
	Packages *explain.PackageIndex // which package owns a program; may be nil
	Enricher *Enricher             // team notes, file origin, hashes; may be nil
}

var errNotRunning = errors.New("not running now")

// Handler returns the HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	sub, _ := fs.Sub(static, "static")
	files := http.FileServer(http.FS(sub))
	mux.Handle("/", files)

	api := http.NewServeMux()
	api.HandleFunc("GET /api/status", s.status)
	api.HandleFunc("GET /api/map", s.getMap)
	api.HandleFunc("GET /api/snapshots", s.snapshots)
	api.HandleFunc("GET /api/alerts", s.alerts)
	api.HandleFunc("GET /api/alerts/{id}", s.alert)
	api.HandleFunc("POST /api/alerts/{id}/{action}", s.decide)
	api.HandleFunc("GET /api/node", s.node)
	api.HandleFunc("GET /api/explain", s.explainHandler)
	api.HandleFunc("POST /api/describe", s.describe)
	api.HandleFunc("GET /api/timeline", s.timeline)
	api.HandleFunc("GET /api/commands", s.commands)
	api.HandleFunc("GET /api/diffs", s.diffs)
	api.HandleFunc("GET /api/diffs/{id}", s.diff)
	api.HandleFunc("GET /api/runbooks", s.runbooks)
	api.HandleFunc("POST /api/runbooks", s.saveRunbook)
	api.HandleFunc("GET /api/runbooks/{id}", s.runbook)
	api.HandleFunc("PUT /api/runbooks/{id}", s.saveRunbook)
	api.HandleFunc("DELETE /api/runbooks/{id}", s.deleteRunbook)
	api.HandleFunc("GET /api/runbooks/{id}/export", s.exportRunbook)
	api.HandleFunc("GET /api/rules", s.rules)
	api.HandleFunc("GET /api/baseline", s.baseline)
	api.HandleFunc("GET /api/doctor", s.doctor)
	api.HandleFunc("POST /api/alert-test", s.alertTest)
	mux.Handle("/api/", s.auth(api))
	return securityHeaders(mux)
}

func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:")
		h.ServeHTTP(w, r)
	})
}

// auth checks the token from the Authorization header or cookie.
func (s *Server) auth(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.Token != "" {
			got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if got == "" {
				if c, err := r.Cookie("gl_token"); err == nil {
					got = c.Value
				}
			}
			if subtle.ConstantTimeCompare([]byte(got), []byte(s.Token)) != 1 {
				writeErr(w, http.StatusUnauthorized, errors.New("missing or wrong token: open the link printed by 'ghostline web'"))
				return
			}
			// State-changing calls must come from our own page.
			if r.Method != http.MethodGet && r.Header.Get("X-Ghostline") != "1" {
				writeErr(w, http.StatusForbidden, errors.New("missing X-Ghostline header"))
				return
			}
		}
		h.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
}

func qTime(r *http.Request, name string, def time.Time) (time.Time, error) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return def, nil
	}
	if n, err := strconv.ParseInt(v, 10, 64); err == nil {
		return time.UnixMilli(n), nil
	}
	if d, err := time.ParseDuration(v); err == nil && d >= 0 {
		return time.Now().Add(-d), nil
	}
	if t, err := time.Parse(time.RFC3339, v); err == nil {
		return t, nil
	}
	return def, fmt.Errorf("bad %s %q (use unix milliseconds, a duration like 2h, or RFC 3339)", name, v)
}

// qTimes reads several time parameters and writes a 400 for the first bad one.
func qTimes(w http.ResponseWriter, r *http.Request, names []string, defs []time.Time) ([]time.Time, bool) {
	out := make([]time.Time, len(names))
	for i, n := range names {
		t, err := qTime(r, n, defs[i])
		if err != nil {
			writeErr(w, 400, err)
			return nil, false
		}
		out[i] = t
	}
	return out, true
}

func pathID(r *http.Request) (int64, error) {
	return strconv.ParseInt(r.PathValue("id"), 10, 64)
}

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{"engine": s.Engine.Status(), "host": s.Host, "now": time.Now()}
	if s.Features != nil {
		out["features"] = s.Features()
	}
	writeJSON(w, out)
}

func (s *Server) getMap(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("at") == "" {
		m := s.Engine.Map()
		if m == nil {
			m = &graph.Map{Time: time.Now()}
		}
		writeJSON(w, map[string]any{"map": m, "live": true, "hints": s.mapHints(m)})
		return
	}
	ts0, ok := qTimes(w, r, []string{"at"}, []time.Time{time.Now()})
	if !ok {
		return
	}
	at := ts0[0]
	var m graph.Map
	ts, ok, err := s.Store.SnapshotAt(at, &m)
	if err != nil {
		writeErr(w, 500, err)
		return
	}
	if !ok {
		writeJSON(w, map[string]any{"map": graph.Map{Time: at}, "live": false})
		return
	}
	writeJSON(w, map[string]any{"map": m, "live": false, "snapshot": ts, "hints": s.mapHints(&m)})
}

func (s *Server) snapshots(w http.ResponseWriter, r *http.Request) {
	ts, err := s.Store.SnapshotTimes()
	if err != nil {
		writeErr(w, 500, err)
		return
	}
	ms := make([]int64, len(ts))
	for i, t := range ts {
		ms[i] = t.UnixMilli()
	}
	// Change markers for the slider: when events happened.
	evs, _ := s.Store.Events(time.Time{}, time.Time{}, "", 2000)
	marks := []map[string]any{}
	for _, e := range evs {
		if e.Type == "added" || e.Type == "changed" {
			marks = append(marks, map[string]any{"t": e.Time.UnixMilli(), "label": e.Label, "type": e.Type, "kind": e.Kind})
		}
	}
	writeJSON(w, map[string]any{"times": ms, "marks": marks})
}

func (s *Server) alerts(w http.ResponseWriter, r *http.Request) {
	as, err := s.Store.Alerts(r.URL.Query().Get("status"), 500)
	if err != nil {
		writeErr(w, 500, err)
		return
	}
	if as == nil {
		as = []*model.Alert{}
	}
	sort.SliceStable(as, func(i, j int) bool {
		if as[i].Status == model.StatusOpen && as[j].Status == model.StatusOpen && as[i].Severity != as[j].Severity {
			return as[i].Severity > as[j].Severity
		}
		return false
	})
	writeJSON(w, as)
}

func (s *Server) alert(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	a, err := s.Store.Alert(id)
	if err != nil {
		writeErr(w, 404, err)
		return
	}
	out := map[string]any{"alert": a}
	if a.Attr != nil && a.Attr.CommandID != 0 {
		if c, err := s.Store.Command(a.Attr.CommandID); err == nil {
			out["command"] = c
			// The rest of that session, for context and runbooks.
			if c.SessionID > 0 {
				cmds, _ := s.Store.Commands(store.CommandFilter{SessionID: c.SessionID, Since: c.Start.Add(-30 * time.Minute), Until: c.Start.Add(30 * time.Minute), Asc: true, Limit: 200})
				out["session"] = cmds
			} else {
				cmds, _ := s.Store.Commands(store.CommandFilter{ShellPID: c.ShellPID, Since: c.Start.Add(-30 * time.Minute), Until: c.Start.Add(30 * time.Minute), Asc: true, Limit: 200})
				out["session"] = cmds
			}
		}
	}
	if k := a.Entity.Kind; k == model.KindApp || k == model.KindContainer {
		key := a.Entity.Key
		if a.Entity.App != "" {
			key = a.Entity.App
		}
		if info := s.explainKey(key, &a.Entity); info != nil {
			out["explain"] = info
		}
	}
	if path := a.Entity.Attrs["file"]; path != "" {
		ds, _ := s.Store.FileDiffs(a.FirstSeen.Add(-time.Minute), path, 5)
		out["diffs"] = ds
	}
	writeJSON(w, out)
}

type decideBody struct {
	Scope string `json:"scope"`
	Note  string `json:"note"`
	For   string `json:"for"`
}

// ParseFor parses "7d", "12h", "30m".
func ParseFor(s string) (time.Duration, error) {
	if s == "" {
		return 0, nil
	}
	var d time.Duration
	if strings.HasSuffix(s, "d") {
		n, err := strconv.Atoi(strings.TrimSuffix(s, "d"))
		if err != nil {
			return 0, fmt.Errorf("bad duration %q (use 30m, 4h, 7d)", s)
		}
		if n > maxForDays {
			return 0, fmt.Errorf("duration %q is longer than %d days", s, maxForDays)
		}
		d = time.Duration(n) * 24 * time.Hour
	} else {
		var err error
		if d, err = time.ParseDuration(s); err != nil {
			return 0, fmt.Errorf("bad duration %q (use 30m, 4h, 7d)", s)
		}
		if d > maxForDays*24*time.Hour {
			return 0, fmt.Errorf("duration %q is longer than %d days", s, maxForDays)
		}
	}
	if d <= 0 {
		return 0, fmt.Errorf("duration %q must be positive", s)
	}
	return d, nil
}

// maxForDays caps approvals, snoozes and relearning. Ten years is "forever"
// for a server, and the cap keeps the arithmetic far from overflow.
const maxForDays = 3650

func (s *Server) decide(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	// An empty body means "no options"; anything else must be valid JSON,
	// so a mangled request is refused instead of approving with defaults.
	var b decideBody
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&b); err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, 400, fmt.Errorf("bad request body: %v", err))
		return
	}
	dur, err := ParseFor(b.For)
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	if _, err := s.Store.Alert(id); err != nil {
		writeErr(w, 404, fmt.Errorf("alert %d not found", id))
		return
	}
	// Who decided is set here, never by the client, so it cannot be forged
	// through the API.
	by := "dashboard (" + clientIP(r) + ")"
	a, err := engine.Decide(s.Store, id, engine.Decision{Action: r.PathValue("action"), Scope: b.Scope, Note: b.Note, For: dur, By: by})
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	if s.Notifier != nil {
		// Decisions leave the server too, so a quiet approval by an
		// intruder is seen by the rest of the team.
		s.Notifier.Notify(notify.DecisionEvent(strings.TrimSuffix(r.PathValue("action"), "-only")), a)
	}
	go s.Engine.Scan() // refresh the map colors right away
	writeJSON(w, a)
}

func (s *Server) node(w http.ResponseWriter, r *http.Request) {
	key := r.URL.Query().Get("key")
	if key == "" {
		writeErr(w, 400, errors.New("key required"))
		return
	}
	evs, _ := s.Store.Events(time.Time{}, time.Time{}, key, 200)
	base, _ := s.Store.Baseline()
	related := map[string]store.BaselineEntry{}
	app := strings.TrimPrefix(key, "app:")
	for k, b := range base {
		if k == key || strings.HasPrefix(k, "listen:"+app+":") || strings.HasPrefix(k, "out:"+app+"->") || strings.HasPrefix(k, "edge:"+app+"->") {
			related[k] = b
		}
	}
	all, _ := s.Store.Alerts("", 500)
	var alerts []*model.Alert
	for _, a := range all {
		if a.Entity.Key == key || a.Entity.App == key {
			alerts = append(alerts, a)
		}
	}
	writeJSON(w, map[string]any{"key": key, "events": evs, "baseline": related, "alerts": alerts})
}

// TimelineItem merges events, commands and diffs.
type TimelineItem struct {
	Time    time.Time       `json:"time"`
	Type    string          `json:"type"` // event, command, diff
	Event   *model.Event    `json:"event,omitempty"`
	Command *model.Command  `json:"command,omitempty"`
	Diff    *model.FileDiff `json:"diff,omitempty"`
}

func (s *Server) timeline(w http.ResponseWriter, r *http.Request) {
	tt, ok := qTimes(w, r, []string{"since", "until"}, []time.Time{time.Now().Add(-24 * time.Hour), time.Now().Add(time.Minute)})
	if !ok {
		return
	}
	since, until := tt[0], tt[1]
	noise := r.URL.Query().Get("noise") == "1"
	var items []TimelineItem
	evs, _ := s.Store.Events(since, until, "", 1000)
	for i := range evs {
		items = append(items, TimelineItem{Time: evs[i].Time, Type: "event", Event: &evs[i]})
	}
	cmds, _ := s.Store.Commands(store.CommandFilter{Since: since, Until: until, IncludeNoise: noise, Limit: 2000, User: r.URL.Query().Get("user"), Search: r.URL.Query().Get("q")})
	for _, c := range cmds {
		items = append(items, TimelineItem{Time: c.Start, Type: "command", Command: c})
	}
	ds, _ := s.Store.FileDiffs(since, "", 200)
	for _, d := range ds {
		if d.Time.Before(until) {
			d.Before, d.After = "", "" // the list only needs the diff
			items = append(items, TimelineItem{Time: d.Time, Type: "diff", Diff: d})
		}
	}
	sort.SliceStable(items, func(i, j int) bool { return items[i].Time.After(items[j].Time) })
	if items == nil {
		items = []TimelineItem{}
	}
	writeJSON(w, items)
}

func (s *Server) commands(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	tt, ok := qTimes(w, r, []string{"since", "until"}, []time.Time{{}, {}})
	if !ok {
		return
	}
	f := store.CommandFilter{Since: tt[0], Until: tt[1], User: q.Get("user"),
		IncludeNoise: q.Get("noise") == "1", Search: q.Get("q"), Limit: 1000}
	if v := q.Get("session"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			writeErr(w, 400, fmt.Errorf("bad session %q", v))
			return
		}
		f.SessionID = n
	}
	cmds, err := s.Store.Commands(f)
	if err != nil {
		writeErr(w, 500, err)
		return
	}
	if cmds == nil {
		cmds = []*model.Command{}
	}
	writeJSON(w, cmds)
}

func (s *Server) diffs(w http.ResponseWriter, r *http.Request) {
	tt, ok := qTimes(w, r, []string{"since"}, []time.Time{{}})
	if !ok {
		return
	}
	ds, err := s.Store.FileDiffs(tt[0], r.URL.Query().Get("path"), 200)
	if err != nil {
		writeErr(w, 500, err)
		return
	}
	if ds == nil {
		ds = []*model.FileDiff{}
	}
	writeJSON(w, ds)
}

func (s *Server) diff(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	d, err := s.Store.FileDiff(id)
	if err != nil {
		writeErr(w, 404, err)
		return
	}
	writeJSON(w, d)
}

func (s *Server) runbooks(w http.ResponseWriter, r *http.Request) {
	rbs, err := s.Store.Runbooks()
	if err != nil {
		writeErr(w, 500, err)
		return
	}
	if rbs == nil {
		rbs = []*model.Runbook{}
	}
	writeJSON(w, rbs)
}

type runbookBody struct {
	Title      string              `json:"title"`
	Summary    string              `json:"summary"`
	CommandIDs []int64             `json:"command_ids"`
	Steps      []model.RunbookStep `json:"steps"`
}

func (s *Server) saveRunbook(w http.ResponseWriter, r *http.Request) {
	var b runbookBody
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&b); err != nil {
		writeErr(w, 400, err)
		return
	}
	rb := &model.Runbook{Title: strings.TrimSpace(b.Title), Summary: b.Summary, Steps: b.Steps}
	if rb.Title == "" {
		rb.Title = "Runbook " + timefmt.Minute(time.Now())
	}
	if len(b.CommandIDs) > 0 && len(rb.Steps) == 0 {
		cmds, err := s.Store.Commands(store.CommandFilter{IDs: b.CommandIDs, IncludeNoise: true, Asc: true, Limit: len(b.CommandIDs)})
		if err != nil {
			writeErr(w, 500, err)
			return
		}
		rb.Steps = runbook.FromCommands(rb.Title, cmds).Steps
	}
	if id := r.PathValue("id"); id != "" {
		n, err := strconv.ParseInt(id, 10, 64)
		if err != nil {
			writeErr(w, 400, fmt.Errorf("bad id %q", id))
			return
		}
		old, err := s.Store.Runbook(n)
		if err != nil {
			writeErr(w, 404, fmt.Errorf("runbook %d not found", n))
			return
		}
		rb.ID, rb.Created = n, old.Created
	} else if len(rb.Steps) == 0 {
		writeErr(w, 400, errors.New("a new runbook needs steps or command_ids of captured commands"))
		return
	}
	if err := s.Store.SaveRunbook(rb); err != nil {
		writeErr(w, 500, err)
		return
	}
	writeJSON(w, rb)
}

func (s *Server) runbook(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	rb, err := s.Store.Runbook(id)
	if err != nil {
		writeErr(w, 404, err)
		return
	}
	writeJSON(w, rb)
}

func (s *Server) deleteRunbook(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	if _, err := s.Store.Runbook(id); err != nil {
		writeErr(w, 404, fmt.Errorf("runbook %d not found", id))
		return
	}
	if err := s.Store.DeleteRunbook(id); err != nil {
		writeErr(w, 500, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) exportRunbook(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	rb, err := s.Store.Runbook(id)
	if err != nil {
		writeErr(w, 404, err)
		return
	}
	name := slug(rb.Title)
	format := r.URL.Query().Get("format")
	if format != "" && format != "md" && format != "sh" {
		writeErr(w, 400, fmt.Errorf("unknown format %q (use md or sh)", format))
		return
	}
	if format == "sh" {
		w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.sh"`, name))
		_, _ = w.Write([]byte(runbook.Script(rb)))
		return
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.md"`, name))
	_, _ = w.Write([]byte(runbook.Markdown(rb)))
}

func slug(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
			b.WriteRune(r)
		case b.Len() > 0 && !strings.HasSuffix(b.String(), "-"):
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "runbook"
	}
	return out
}

func (s *Server) rules(w http.ResponseWriter, r *http.Request) { writeJSON(w, engine.RiskRules) }

func (s *Server) baseline(w http.ResponseWriter, r *http.Request) {
	b, err := s.Store.Baseline()
	if err != nil {
		writeErr(w, 500, err)
		return
	}
	list := make([]store.BaselineEntry, 0, len(b))
	for _, e := range b {
		list = append(list, e)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Key < list[j].Key })
	writeJSON(w, list)
}

func (s *Server) doctor(w http.ResponseWriter, r *http.Request) {
	if s.Doctor == nil {
		writeJSON(w, []any{})
		return
	}
	writeJSON(w, s.Doctor())
}

func (s *Server) alertTest(w http.ResponseWriter, r *http.Request) {
	if s.Notifier == nil || len(s.Notifier.Channels) == 0 {
		writeErr(w, 400, errors.New("no alert channels configured: add smtp or webhooks to /etc/ghostline/config.json"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	res := map[string]string{}
	for name, err := range s.Notifier.Test(ctx) {
		if err != nil {
			res[name] = err.Error()
		} else {
			res[name] = "ok"
		}
	}
	writeJSON(w, res)
}

// clientIP is the address the request came from. The dashboard listens on
// localhost, so through an SSH tunnel this is 127.0.0.1; it still tells the
// team the decision came from the dashboard, not the CLI.
func clientIP(r *http.Request) string {
	host := r.RemoteAddr
	if i := strings.LastIndexByte(host, ':'); i > 0 {
		host = host[:i]
	}
	return strings.Trim(host, "[]")
}
