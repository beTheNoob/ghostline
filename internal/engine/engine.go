// Package engine runs the watch loop: scan, group, compare with the
// baseline, evaluate risk rules, attribute changes, and raise alerts.
package engine

import (
	"crypto/sha1"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/DhruvP2205/ghostline/internal/collect"
	"github.com/DhruvP2205/ghostline/internal/fix"
	"github.com/DhruvP2205/ghostline/internal/graph"
	"github.com/DhruvP2205/ghostline/internal/model"
	"github.com/DhruvP2205/ghostline/internal/notify"
	"github.com/DhruvP2205/ghostline/internal/store"
)

// Collector is anything that produces a raw scan.
type Collector interface {
	Collect() *model.Raw
}

// Engine holds the watch loop state.
type Engine struct {
	Store     *store.Store
	Collector Collector
	Cache     *ProcCache
	Attr      *Attributor
	Notifier  *notify.Dispatcher
	Graph     graph.Options
	BadIPs    map[string]bool
	BadNets   []*net.IPNet
	Logf      func(string, ...any)
	// SnapshotEvery forces a snapshot even when nothing changed.
	SnapshotEvery time.Duration
	// BeforeScan runs first in every scan (the agent drains the command
	// spool here so a change is never attributed before its command is stored).
	BeforeScan func()

	mu         sync.RWMutex
	prev       map[string]model.Entity
	active     map[string]bool // findings present in the last scan
	current    *graph.Map
	lastScan   time.Time
	scanDur    time.Duration
	lastHash   string
	lastSnap   time.Time
	users      map[int]string
	scans      int
	lastErrors []string
	scanMu     sync.Mutex
}

// New wires an engine.
func New(st *store.Store, col Collector, n *notify.Dispatcher) *Engine {
	cache := NewProcCache(10 * time.Minute)
	e := &Engine{Store: st, Collector: col, Cache: cache, Notifier: n, Logf: log.Printf,
		SnapshotEvery: 5 * time.Minute, active: map[string]bool{}, users: map[int]string{},
		BadIPs: map[string]bool{}}
	e.Attr = &Attributor{Store: st, Cache: cache, Writers: NewWriters(), UserName: e.UserName}
	e.Graph.SelfPID = os.Getpid()
	e.Graph.MinAge = 10 * time.Second
	return e
}

// SetBadIPs loads IPs and CIDRs for the known-bad-ip rule.
func (e *Engine) SetBadIPs(list []string) {
	for _, s := range list {
		s = strings.TrimSpace(s)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		if _, n, err := net.ParseCIDR(s); err == nil {
			e.BadNets = append(e.BadNets, n)
		} else if ip := net.ParseIP(s); ip != nil {
			e.BadIPs[ip.String()] = true
		}
	}
}

// UserName maps a uid to a name using the last scan.
func (e *Engine) UserName(uid int) string {
	e.mu.RLock()
	n, ok := e.users[uid]
	e.mu.RUnlock()
	if ok {
		return n
	}
	return fmt.Sprintf("uid%d", uid)
}

// RefreshUsers reloads the uid -> name table.
func (e *Engine) RefreshUsers(us []model.User) {
	m := make(map[int]string, len(us))
	for _, u := range us {
		if _, dup := m[u.UID]; !dup {
			m[u.UID] = u.Name
		}
	}
	e.mu.Lock()
	e.users = m
	e.mu.Unlock()
}

// Map returns the latest map.
func (e *Engine) Map() *graph.Map {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.current
}

// Status summarizes the engine for the dashboard and CLI.
type Status struct {
	LastScan   time.Time      `json:"last_scan"`
	ScanMillis int64          `json:"scan_ms"`
	Scans      int            `json:"scans"`
	Learning   bool           `json:"learning"`
	LearnUntil time.Time      `json:"learn_until"`
	Baseline   int            `json:"baseline"`
	Alerts     map[string]int `json:"alerts"`
	Apps       int            `json:"apps"`
	Processes  int            `json:"processes"`
	Errors     []string       `json:"errors,omitempty"`
}

// Status returns a summary.
func (e *Engine) Status() Status {
	e.mu.RLock()
	s := Status{LastScan: e.lastScan, ScanMillis: e.scanDur.Milliseconds(), Scans: e.scans, Errors: e.lastErrors}
	if e.current != nil {
		for _, n := range e.current.Nodes {
			if n.Kind == model.KindApp || n.Kind == model.KindContainer {
				s.Apps++
			}
		}
	}
	e.mu.RUnlock()
	s.LearnUntil = e.Store.LearnUntil()
	s.Learning = time.Now().Before(s.LearnUntil)
	s.Baseline = e.Store.BaselineCount()
	s.Alerts = e.Store.AlertCounts()
	s.Processes = e.Cache.Len()
	return s
}

// Scan runs one full cycle. It is safe to call from several goroutines.
func (e *Engine) Scan() error {
	e.scanMu.Lock()
	defer e.scanMu.Unlock()
	start := time.Now()
	if e.BeforeScan != nil {
		e.BeforeScan()
	}
	raw := e.Collector.Collect()
	now := raw.Time
	e.RefreshUsers(raw.Users)
	execs, conns := e.Cache.Drain()
	e.Cache.Update(raw.Processes, now)
	injectEBPF(raw, execs, conns, e.Cache)

	res := graph.Build(raw, e.Graph)
	base, err := e.Store.Baseline()
	if err != nil {
		return err
	}
	learnUntil := e.Store.LearnUntil()
	if learnUntil.IsZero() {
		learnUntil = now
	}
	learning := now.Before(learnUntil)

	e.mu.RLock()
	prev := e.prev
	e.mu.RUnlock()

	// 1. What changed since the last scan.
	var changes []model.Change
	if prev != nil {
		changes = Diff(prev, res.Entities, now)
		for i := range changes {
			changes[i].Attr = e.attribute(changes[i], now)
		}
	}
	attrByKey := map[string]*model.Attribution{}
	for _, c := range changes {
		if c.Type != "removed" {
			attrByKey[c.Entity.Key] = c.Attr
		}
	}

	// 2. Compare with the baseline.
	status := map[string]string{}
	var findings []model.Finding
	var learned []store.BaselineEntry
	for key, ent := range res.Entities {
		b, ok := Match(base, key)
		switch {
		case !ok && learning:
			learned = append(learned, store.BaselineEntry{Key: key, Kind: ent.Kind, Label: ent.Label, Status: store.BaseLearned, FP: ent.Fingerprint})
			status[key] = "learning"
		case !ok:
			status[key] = "ghost"
			at := attrByKey[key]
			if at == nil {
				at = e.attribute(model.Change{Type: "added", Entity: ent, Time: now}, now)
			}
			findings = append(findings, NewFinding(ent, at))
		case b.Status == store.BaseRejected:
			status[key] = "rejected"
			findings = append(findings, model.Finding{Key: "new:" + key, Rule: "new", Severity: newSeverity(ent, nil),
				Title: "Rejected item is present: " + ent.Label, Entity: ent, Attr: attrByKey[key]})
		case !b.Pattern && b.FP != "" && b.FP != ent.Fingerprint:
			status[key] = "changed"
			at := attrByKey[key]
			if at == nil {
				at = e.attribute(model.Change{Type: "changed", Entity: ent, Time: now}, now)
			}
			findings = append(findings, ChangedFinding(ent, b, at))
		default:
			status[key] = "known"
		}
	}
	if len(learned) > 0 {
		if err := e.Store.PutBaselineBatch(learned); err != nil {
			e.Logf("baseline: %v", err)
		}
	}

	// 3. Built-in risk rules (work from day one, even while learning).
	for _, f := range Risks(RiskInput{Raw: raw, Result: res, Exec: execs, Cache: e.Cache, BadIPs: e.BadIPs, BadNets: e.BadNets, Previous: prev}) {
		if b, ok := base[f.Key]; ok && b.Status == store.BaseApproved {
			continue
		}
		if f.Attr == nil {
			if a := attrByKey[f.Entity.Key]; a != nil {
				f.Attr = a
			} else if len(f.Entity.PIDs) > 0 {
				f.Attr = e.Attr.ForProcess(f.Entity.PIDs, now)
			} else {
				f.Attr = e.attribute(model.Change{Type: "added", Entity: f.Entity, Time: now}, now)
			}
		}
		if b, ok := base[f.Key]; ok && b.Status == store.BaseRejected {
			f.Severity = f.Severity.Bump()
		}
		findings = append(findings, f)
	}

	// 4. Missing: known apps and ports that are gone.
	missing := map[string]store.BaselineEntry{}
	if !learning {
		for key, b := range base {
			if b.Pattern || b.Status == store.BaseRejected {
				continue
			}
			if _, present := res.Entities[key]; present {
				continue
			}
			if b.Kind == model.KindApp || b.Kind == model.KindContainer || b.Kind == model.KindListener {
				missing[key] = b
			}
		}
	}

	// 5. Alerts and notifications.
	e.processFindings(findings, now, res)

	// 6. Decorate the map and store history.
	m := res.Map
	applyStatus(m, status, findings, missing)
	if err := e.Store.AddEvents(changes); err != nil {
		e.Logf("events: %v", err)
	}
	h := mapHash(m)
	if h != e.lastHash || now.Sub(e.lastSnap) >= e.SnapshotEvery {
		if err := e.Store.SaveSnapshot(now, m); err != nil {
			e.Logf("snapshot: %v", err)
		}
		e.lastHash, e.lastSnap = h, now
	}

	e.mu.Lock()
	e.prev = res.Entities
	e.current = m
	e.lastScan = now
	e.scanDur = time.Since(start)
	e.scans++
	e.lastErrors = raw.Errors
	e.mu.Unlock()
	return nil
}

// injectEBPF adds short-lived processes and connections seen by eBPF so the
// graph includes connections that opened and closed between two scans.
func injectEBPF(raw *model.Raw, execs []model.Process, conns []model.Socket, cache *ProcCache) {
	if len(conns) == 0 {
		return
	}
	have := map[int]bool{}
	for _, p := range raw.Processes {
		have[p.PID] = true
	}
	for _, c := range conns {
		if !have[c.PID] {
			if p, ok := cache.Get(c.PID); ok {
				raw.Processes = append(raw.Processes, p)
				have[c.PID] = true
			} else {
				continue
			}
		}
		if p, ok := cache.Get(c.PID); ok {
			c.NetNS = p.NetNS
		}
		raw.Sockets = append(raw.Sockets, c)
	}
}

// Diff compares two entity sets.
func Diff(prev, cur map[string]model.Entity, now time.Time) []model.Change {
	var out []model.Change
	for k, e := range cur {
		p, ok := prev[k]
		if !ok {
			out = append(out, model.Change{Type: "added", Entity: e, Time: now})
		} else if p.Fingerprint != e.Fingerprint {
			pc := p
			out = append(out, model.Change{Type: "changed", Entity: e, Before: &pc, Time: now})
		}
	}
	for k, p := range prev {
		if _, ok := cur[k]; !ok {
			out = append(out, model.Change{Type: "removed", Entity: p, Time: now})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Entity.Key < out[j].Entity.Key })
	return out
}

// Match finds the baseline entry for key: exact first, then patterns.
func Match(base map[string]store.BaselineEntry, key string) (store.BaselineEntry, bool) {
	if b, ok := base[key]; ok {
		return b, true
	}
	for _, b := range base {
		if b.Pattern && Glob(b.Key, key) {
			return b, true
		}
	}
	return store.BaselineEntry{}, false
}

// Glob matches s against a pattern where * matches any run of characters.
func Glob(pattern, s string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == s
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for i := 1; i < len(parts)-1; i++ {
		idx := strings.Index(s, parts[i])
		if idx < 0 {
			return false
		}
		s = s[idx+len(parts[i]):]
	}
	return strings.HasSuffix(s, parts[len(parts)-1])
}

// fileFor returns the file whose change explains an entity, if any.
func (e *Engine) fileFor(ent model.Entity) string {
	switch ent.Kind {
	case model.KindCron, model.KindSSHKey:
		return ent.Attrs["file"]
	case model.KindUser:
		return "/etc/passwd"
	case model.KindService:
		unit := strings.TrimPrefix(ent.Attrs["unit"], "openrc:")
		if strings.HasPrefix(ent.Attrs["unit"], "openrc:") {
			return "/etc/runlevels/default/" + unit
		}
		return "/etc/systemd/system/" + unit
	}
	return ""
}

func (e *Engine) attribute(c model.Change, now time.Time) *model.Attribution {
	ent := c.Entity
	if f := e.fileFor(ent); f != "" {
		return e.Attr.ForFile(f, ent.Kind, now)
	}
	if c.Type == "removed" {
		return nil
	}
	pids := ent.PIDs
	if len(pids) == 0 && ent.App != "" {
		e.mu.RLock()
		if a, ok := e.prev[ent.App]; ok {
			pids = a.PIDs
		}
		e.mu.RUnlock()
	}
	return e.Attr.ForProcess(pids, now)
}

var newSev = map[string]model.Severity{
	model.KindApp: model.SevWarning, model.KindContainer: model.SevInfo, model.KindListener: model.SevWarning,
	model.KindOutbound: model.SevInfo, model.KindEdge: model.SevInfo, model.KindCron: model.SevWarning,
	model.KindUser: model.SevWarning, model.KindSSHKey: model.SevWarning, model.KindService: model.SevWarning,
	model.KindFile: model.SevInfo,
}

func newSeverity(ent model.Entity, at *model.Attribution) model.Severity {
	s := newSev[ent.Kind]
	if ent.Kind == model.KindSSHKey && ent.Attrs["user"] == "root" {
		s = model.SevCritical
	}
	if at != nil && at.Kind == "none" {
		switch ent.Kind {
		case model.KindCron, model.KindUser, model.KindSSHKey, model.KindService, model.KindListener:
			s = s.Bump()
		}
	}
	return s
}

var kindNoun = map[string]string{
	model.KindApp: "New app", model.KindContainer: "New container", model.KindListener: "New listening port",
	model.KindOutbound: "New outbound destination", model.KindEdge: "New internal connection",
	model.KindCron: "New cron job", model.KindUser: "New user", model.KindSSHKey: "New SSH key",
	model.KindService: "New enabled service",
}

// NewFinding builds the finding for an entity that is not in the baseline.
func NewFinding(ent model.Entity, at *model.Attribution) model.Finding {
	title := kindNoun[ent.Kind] + ": " + ent.Label
	if ent.Kind == model.KindApp || ent.Kind == model.KindContainer {
		title = kindNoun[ent.Kind] + ": " + ent.Label
	}
	detail := "This was not seen while Ghostline learned what is normal on this server."
	if at != nil && at.Kind == "none" {
		detail += " No human session caused it, which is the most suspicious case: malware, a compromised service, or an automated job."
	}
	return model.Finding{Key: "new:" + ent.Key, Rule: "new", Severity: newSeverity(ent, at), Title: title, Detail: detail, Entity: ent, Attr: at}
}

// ChangedFinding builds the finding for an entity whose fingerprint changed.
func ChangedFinding(ent model.Entity, b store.BaselineEntry, at *model.Attribution) model.Finding {
	sev := model.SevInfo
	detail := fmt.Sprintf("Before: %s. Now: %s.", b.FP, ent.Fingerprint)
	switch ent.Kind {
	case model.KindListener:
		sev = model.SevWarning
		detail = fmt.Sprintf("Was listening on %s, now on %s.", scopeWords(b.FP), scopeWords(ent.Fingerprint))
	case model.KindApp:
		sev = model.SevWarning
		detail = fmt.Sprintf("The program changed. Before: %s. Now: %s.", b.FP, ent.Fingerprint)
	case model.KindUser:
		sev = model.SevWarning
		detail = fmt.Sprintf("uid:gid:home:shell was %s, now %s.", b.FP, ent.Fingerprint)
	}
	return model.Finding{Key: "changed:" + ent.Key + ":" + shortHash(ent.Fingerprint), Rule: "changed", Severity: sev,
		Title: "Changed: " + ent.Label, Detail: detail, Entity: ent, Attr: at}
}

func scopeWords(s string) string {
	switch s {
	case "all":
		return "all interfaces"
	case "local":
		return "localhost only"
	}
	return s
}

func shortHash(s string) string {
	h := sha1.Sum([]byte(s))
	return fmt.Sprintf("%x", h[:4])
}

func (e *Engine) lookup(res *graph.Result) fix.Lookup {
	return func(key string) (model.Entity, bool) {
		ent, ok := res.Entities[key]
		return ent, ok
	}
}

// processFindings turns findings into alerts. An alert is raised (and
// notified) when a finding first appears, or appears again after it went away.
func (e *Engine) processFindings(fs []model.Finding, now time.Time, res *graph.Result) {
	present := map[string]bool{}
	for _, f := range fs {
		present[f.Key] = true
		newOccurrence := !e.active[f.Key]
		a, err := e.Store.AlertByKey(f.Key)
		if err != nil {
			e.Logf("alert lookup: %v", err)
			continue
		}
		if a == nil {
			a = &model.Alert{Key: f.Key, Rule: f.Rule, Severity: f.Severity, Title: f.Title, Detail: f.Detail,
				Entity: f.Entity, Attr: f.Attr, Status: model.StatusOpen, FirstSeen: now, LastSeen: now, Count: 1}
			a.Fix = fix.Suggest(f.Rule, f.Entity, e.lookup(res))
			if err := e.Store.SaveAlert(a); err != nil {
				e.Logf("save alert: %v", err)
				continue
			}
			e.Notifier.Notify("alert.new", a)
			continue
		}
		if !newOccurrence {
			continue
		}
		a.LastSeen = now
		a.Count++
		if f.Attr != nil {
			a.Attr = f.Attr
		}
		a.Entity = f.Entity
		event := ""
		switch a.Status {
		case model.StatusRejected:
			a.Severity = maxSev(a.Severity, f.Severity).Bump()
			a.Status = model.StatusOpen
			a.Detail = "You rejected this before and it happened again. " + f.Detail
			event = "alert.escalated"
		case model.StatusApproved:
			// The approval expired or was removed, so the finding is back.
			a.Status = model.StatusOpen
			event = "alert.reopened"
		case model.StatusSnoozed:
			if a.SnoozeUntil != nil && now.After(*a.SnoozeUntil) {
				a.Status, a.SnoozeUntil = model.StatusOpen, nil
				event = "alert.reopened"
			}
		case model.StatusOpen:
			if f.Severity > a.Severity {
				a.Severity = f.Severity
				event = "alert.escalated"
			}
		}
		if err := e.Store.SaveAlert(a); err != nil {
			e.Logf("save alert: %v", err)
		}
		if event != "" {
			e.Notifier.Notify(event, a)
		}
	}
	woke, _ := e.Store.WakeSnoozed(now)
	for _, a := range woke {
		e.Notifier.Notify("alert.reopened", a)
	}
	e.active = present
}

func maxSev(a, b model.Severity) model.Severity {
	if a > b {
		return a
	}
	return b
}

func applyStatus(m *graph.Map, status map[string]string, fs []model.Finding, missing map[string]store.BaselineEntry) {
	risks := map[string][]string{}
	for _, f := range fs {
		if f.Rule != "new" && f.Rule != "changed" {
			app := f.Entity.App
			if app == "" {
				app = f.Entity.Key
			}
			risks[app] = append(risks[app], f.Title)
			if f.Entity.Key != app {
				risks[f.Entity.Key] = append(risks[f.Entity.Key], f.Title)
			}
		}
	}
	nodes := map[string]*graph.Node{}
	for _, n := range m.Nodes {
		nodes[n.ID] = n
		n.Status = status[n.Key]
		if n.Status == "" {
			n.Status = "known"
		}
		if r := risks[n.Key]; len(r) > 0 {
			n.Risks = r
			if n.Status == "known" || n.Status == "learning" {
				n.Status = "risk"
			}
		}
		for i := range n.Ports {
			n.Ports[i].Status = status[n.Ports[i].Key]
			if len(risks[n.Ports[i].Key]) > 0 && n.Ports[i].Status != "rejected" {
				n.Ports[i].Status = "risk"
			}
		}
	}
	for _, e := range m.Edges {
		if s, ok := status[e.Key]; ok {
			e.Status = s
		} else {
			e.Status = "known"
		}
		if len(risks[e.Key]) > 0 {
			e.Status = "risk"
		}
		if to, ok := nodes[e.To]; ok && to.Kind == "external" && (e.Status == "ghost" || e.Status == "risk" || e.Status == "rejected") {
			to.Status = e.Status
		}
	}
	for _, n := range m.Nodes {
		if n.Kind == "external" && n.Status == "" {
			n.Status = "known"
		}
	}
	for _, it := range m.Items {
		it.Status = status[it.Key]
		if len(risks[it.Key]) > 0 && it.Status != "rejected" {
			it.Status = "risk"
		}
	}
	keys := make([]string, 0, len(missing))
	for k := range missing {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		b := missing[k]
		switch b.Kind {
		case model.KindApp, model.KindContainer:
			if _, ok := nodes[k]; !ok {
				n := &graph.Node{ID: k, Key: k, Kind: b.Kind, Label: strings.TrimPrefix(strings.TrimPrefix(k, "app:"), "docker/"), Status: "missing"}
				m.Nodes = append(m.Nodes, n)
				nodes[k] = n
			}
		}
	}
	for _, k := range keys {
		b := missing[k]
		if b.Kind != model.KindListener {
			continue
		}
		// listen:<app>:<proto>:<port>
		parts := strings.Split(strings.TrimPrefix(k, "listen:"), ":")
		if len(parts) < 3 {
			continue
		}
		app := "app:" + strings.Join(parts[:len(parts)-2], ":")
		n, ok := nodes[app]
		if !ok {
			continue
		}
		var port int
		fmt.Sscanf(parts[len(parts)-1], "%d", &port)
		n.Ports = append(n.Ports, graph.Port{Port: port, Proto: parts[len(parts)-2], Key: k, Status: "missing", Scope: b.FP})
	}
}

func mapHash(m *graph.Map) string {
	cp := *m
	cp.Time = time.Time{}
	b, _ := json.Marshal(cp)
	h := sha1.Sum(b)
	return fmt.Sprintf("%x", h)
}

// WatchedDirs returns the directories whose writes matter for attribution.
func WatchedDirs(users []model.User, extra []string) []string {
	set := map[string]bool{}
	add := func(p string) {
		if fi, err := os.Stat(p); err == nil {
			if fi.IsDir() {
				set[p] = true
			} else {
				set[filepath.Dir(p)] = true
			}
		}
	}
	for _, p := range []string{"/etc", "/etc/cron.d", "/var/spool/cron/crontabs", "/var/spool/cron", "/etc/crontabs",
		"/etc/systemd/system", "/etc/systemd/system/multi-user.target.wants", "/etc/sudoers.d", "/etc/ssh"} {
		add(p)
	}
	for _, files := range collect.AuthorizedKeyFiles(users) {
		for _, f := range files {
			add(filepath.Dir(f))
		}
	}
	for _, p := range extra {
		add(p)
	}
	out := make([]string, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// Raise records a one-off finding from outside the scan loop (tamper
// checks) as an alert and notifies. An existing alert with the same key is
// counted again instead.
func (e *Engine) Raise(f model.Finding) *model.Alert {
	now := time.Now()
	a, err := e.Store.AlertByKey(f.Key)
	if err != nil {
		e.Logf("alert lookup: %v", err)
		return nil
	}
	event := "alert.new"
	if a == nil {
		a = &model.Alert{Key: f.Key, Rule: f.Rule, Severity: f.Severity, Title: f.Title, Detail: f.Detail,
			Entity: f.Entity, Attr: f.Attr, Status: model.StatusOpen, FirstSeen: now, LastSeen: now, Count: 1}
	} else {
		a.LastSeen, a.Count, a.Status, a.SnoozeUntil = now, a.Count+1, model.StatusOpen, nil
		event = "alert.reopened"
	}
	if err := e.Store.SaveAlert(a); err != nil {
		e.Logf("save alert: %v", err)
		return nil
	}
	e.Notifier.Notify(event, a)
	return a
}
