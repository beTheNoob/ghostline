package engine

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/DhruvP2205/ghostline/internal/timefmt"

	"github.com/DhruvP2205/ghostline/internal/model"
	"github.com/DhruvP2205/ghostline/internal/store"
)

// Writer is a process seen writing to a watched path (from fanotify or eBPF).
type Writer struct {
	Path  string
	Time  time.Time
	Chain []model.Process // writer first, then its parents
}

// Writers remembers the last writers of watched directories.
type Writers struct {
	mu   sync.Mutex
	last map[string][]Writer // by directory
}

// NewWriters returns an empty set.
func NewWriters() *Writers { return &Writers{last: map[string][]Writer{}} }

// Add records a write.
func (w *Writers) Add(wr Writer) {
	w.mu.Lock()
	defer w.mu.Unlock()
	dir := filepath.Dir(wr.Path)
	list := append(w.last[dir], wr)
	if len(list) > 32 {
		list = list[len(list)-32:]
	}
	w.last[dir] = list
}

// Find returns the most recent writer of path (or of its directory) within window of t.
func (w *Writers) Find(path string, t time.Time, window time.Duration) *Writer {
	w.mu.Lock()
	defer w.mu.Unlock()
	var best *Writer
	for _, wr := range w.last[filepath.Dir(path)] {
		wr := wr
		d := t.Sub(wr.Time)
		if d < -window || d > window {
			continue
		}
		exact := wr.Path == path
		if best == nil || (exact && best.Path != path) || (exact == (best.Path == path) && wr.Time.After(best.Time)) {
			best = &wr
		}
	}
	return best
}

// Attributor links changes to the commands and sessions that caused them.
type Attributor struct {
	Store    *store.Store
	Cache    *ProcCache
	Writers  *Writers
	UserName func(uid int) string
	Root     string // filesystem root, for tests
}

// interesting tools for each kind of file change, used to rank candidate commands.
var kindTools = map[string][]string{
	model.KindCron:    {"crontab", "cron", "vim", "vi", "nano", "tee", "echo", "sed", "cp", "mv", "cat", "printf", "ed"},
	model.KindUser:    {"useradd", "adduser", "usermod", "userdel", "deluser", "vipw", "passwd", "/etc/passwd", "chsh", "sed", "echo", "tee", "newusers"},
	model.KindSSHKey:  {"authorized_keys", "ssh-copy-id", "ssh-import-id", "echo", "tee", "cat", "vim", "nano", "cp", "curl", "wget"},
	model.KindService: {"systemctl", "enable", "rc-update", "ln", "install", "apt", "dnf", "yum", "apk", "docker"},
	model.KindFile:    {"vim", "vi", "nano", "emacs", "sed", "tee", "echo", "cp", "mv", "patch", "ansible", "cat", "printf"},
}

// ForProcess attributes something done by one of pids, which appeared around t.
func (a *Attributor) ForProcess(pids []int, t time.Time) *model.Attribution {
	if len(pids) == 0 {
		return &model.Attribution{Kind: "unknown", Summary: "no process information", Confidence: "guess"}
	}
	// Prefer the newest process: it is the one that appeared.
	var procs []model.Process
	for _, pid := range pids {
		if p, ok := a.Cache.Get(pid); ok {
			procs = append(procs, p)
		}
	}
	if len(procs) == 0 {
		return &model.Attribution{Kind: "unknown", Summary: "process exited before it could be inspected", Confidence: "guess"}
	}
	sort.Slice(procs, func(i, j int) bool { return procs[i].Start.After(procs[j].Start) })
	return a.forChain(a.Cache.Ancestors(procs[0].PID), procs[0].Start, "")
}

// forChain attributes using a process and its parents. hint is a path or
// name the matching command is likely to mention.
func (a *Attributor) forChain(chain []model.Process, t time.Time, hint string) *model.Attribution {
	if len(chain) == 0 {
		return nil
	}
	p := chain[0]
	if t.IsZero() {
		t = p.Start
	}
	base := &model.Attribution{PID: p.PID, Process: procLabel(p), Time: t, SessionID: p.SessionID}
	if p.LoginUID >= 0 {
		base.LoginUser = a.userName(int(p.LoginUID))
	}
	base.User = a.userName(p.UID)

	// 1. A captured shell in the chain (the writer itself for shell builtins
	// like echo >>, or an ancestor): find the command it was running.
	for _, anc := range chain {
		cmds, err := a.Store.Commands(store.CommandFilter{ShellPID: anc.PID, Until: t.Add(time.Second), IncludeNoise: true, Limit: 10})
		if err != nil || len(cmds) == 0 {
			continue
		}
		var c *model.Command
		if hint != "" {
			c = commandAt(cmds, t, hint)
		} else {
			c = pickShellCommand(cmds, p, t)
		}
		if c != nil {
			return a.fromCommand(base, c, "exact")
		}
	}
	// 2. Same audit session (survives sudo, su and daemonizing).
	if p.SessionID > 0 {
		cmds, _ := a.Store.Commands(store.CommandFilter{SessionID: p.SessionID, Until: t.Add(time.Second), Since: t.Add(-10 * time.Minute), IncludeNoise: true, Limit: 20})
		if c := bestCommand(cmds, t, hint); c != nil {
			return a.fromCommand(base, c, "likely")
		}
	}
	// 3. Started by systemd, a container runtime or cron.
	for _, anc := range chain {
		switch {
		case anc.Container != "":
			if c := a.nearbyCommand(t, 90*time.Second, []string{"docker", "compose", "podman", "kubectl", "nerdctl"}); c != nil {
				return a.fromCommand(base, c, "likely")
			}
			base.Kind = "container"
			base.Summary = "started inside a container by the container runtime"
			base.Confidence = "exact"
			return base
		case anc.Comm == "cron" || anc.Comm == "crond" || anc.Comm == "CRON":
			base.Kind = "cron"
			base.Summary = fmt.Sprintf("started by a cron job (%s)", procLabel(p))
			base.Confidence = "exact"
			return base
		}
	}
	if p.Unit != "" {
		unit := strings.TrimSuffix(p.Unit, ".service")
		if c := a.nearbyCommand(t, 2*time.Minute, []string{unit}); c != nil {
			return a.fromCommand(base, c, "likely")
		}
		base.Kind = "service"
		base.Summary = "started by systemd unit " + p.Unit
		base.Confidence = "exact"
		return base
	}
	for _, anc := range chain {
		if packageManagers[anc.Comm] {
			base.Kind = "package"
			base.Summary = "installed by package manager: " + procLabel(anc)
			base.Confidence = "exact"
			return base
		}
	}
	if p.LoginUID >= 0 {
		base.Kind = "session"
		base.Summary = fmt.Sprintf("from a login session of %s (shell not captured)", base.LoginUser)
		base.Confidence = "likely"
		return base
	}
	base.Kind = "none"
	base.Summary = "no human session: started outside any login"
	base.Confidence = "likely"
	return base
}

var packageManagers = map[string]bool{
	"apt": true, "apt-get": true, "dpkg": true, "aptitude": true, "unattended-upgr": true, "yum": true, "dnf": true,
	"rpm": true, "apk": true, "zypper": true, "pacman": true, "snap": true, "snapd": true,
}

// byPackageManager looks for a package manager that ran around t. It is
// found through eBPF exec events or the last scans.
func (a *Attributor) byPackageManager(t time.Time) *model.Attribution {
	ps := a.Cache.Started(t.Add(-3*time.Minute), func(p model.Process) bool {
		return packageManagers[p.Comm] && !p.Start.After(t.Add(5*time.Second))
	})
	if len(ps) == 0 {
		return nil
	}
	sort.Slice(ps, func(i, j int) bool { return ps[i].Start.Before(ps[j].Start) })
	p := ps[0]
	at := a.forChain(a.Cache.Ancestors(p.PID), p.Start, "")
	if at != nil && at.Kind == "command" {
		at.Summary += " (package install)"
		return at
	}
	return &model.Attribution{Kind: "package", PID: p.PID, Process: procLabel(p), Time: p.Start, Confidence: "likely",
		User: a.userName(p.UID), Summary: fmt.Sprintf("package manager: `%s` at %s", procLabel(p), timefmt.Clock(p.Start))}
}

// ForFile attributes a change to a file that was modified at mtime.
func (a *Attributor) ForFile(path, kind string, t time.Time) *model.Attribution {
	if a.Root != "" {
		if fi, err := os.Stat(filepath.Join(a.Root, path)); err == nil {
			t = fi.ModTime()
		}
	} else if fi, err := os.Stat(path); err == nil {
		t = fi.ModTime()
	}
	if a.Writers != nil {
		if w := a.Writers.Find(path, t, 10*time.Second); w != nil && len(w.Chain) > 0 {
			if at := a.forChain(w.Chain, w.Time, path); at != nil {
				if at.Kind == "command" {
					at.Confidence = "exact"
				}
				return at
			}
		}
	}
	// No writer seen: rank the commands that were running at that moment.
	cands, _ := a.Store.CommandsRunningAt(t, 2*time.Second, 3*time.Second)
	var best *model.Command
	bestScore := -1
	for _, c := range cands {
		s := scoreCommand(c.Cmd, path, kindTools[kind])
		if s > bestScore {
			best, bestScore = c, s
		}
	}
	if best != nil && (bestScore > 0 || len(cands) == 1) {
		conf := "likely"
		if bestScore <= 0 {
			conf = "guess"
		}
		return a.fromCommand(&model.Attribution{Time: t}, best, conf)
	}
	if at := a.byPackageManager(time.Now()); at != nil {
		return at
	}
	if time.Since(t) > 10*time.Minute {
		return &model.Attribution{Kind: "unknown", Time: t, Confidence: "guess",
			Summary: fmt.Sprintf("appeared while Ghostline was not watching; %s is dated %s (copied in, restored, or installed by a package)", path, timefmt.Short(t))}
	}
	return &model.Attribution{Kind: "none", Time: t, Confidence: "likely",
		Summary: fmt.Sprintf("no human session: %s changed at %s with no captured command running", path, timefmt.Clock(t))}
}

func (a *Attributor) nearbyCommand(t time.Time, window time.Duration, words []string) *model.Command {
	cmds, _ := a.Store.Commands(store.CommandFilter{Since: t.Add(-window), Until: t.Add(2 * time.Second), IncludeNoise: false, Limit: 50})
	for _, c := range cmds {
		for _, w := range words {
			if strings.Contains(c.Cmd, w) {
				return c
			}
		}
	}
	return nil
}

// commandAt returns the shell command that was running at t (a file write).
func commandAt(cmds []*model.Command, t time.Time, hint string) *model.Command {
	// Commands typed quickly start within milliseconds of each other, so a
	// command naming the file beats one that merely started at the same time.
	for _, match := range []string{hint, filepath.Base(hint)} {
		for _, c := range cmds {
			if c.Start.After(t.Add(250*time.Millisecond)) || c.Start.Before(t.Add(-10*time.Second)) {
				continue
			}
			if c.End != nil && c.End.Before(t.Add(-time.Second)) {
				continue
			}
			if strings.Contains(c.Cmd, match) {
				return c
			}
		}
	}
	var best *model.Command
	for _, c := range cmds { // newest first
		if c.Start.After(t.Add(50 * time.Millisecond)) {
			continue
		}
		if c.End != nil && c.End.Before(t.Add(-500*time.Millisecond)) {
			if best == nil {
				best = c // finished just before: keep as fallback
			}
			continue
		}
		if strings.Contains(c.Cmd, filepath.Base(hint)) || best == nil || best.End != nil {
			return c
		}
	}
	if best != nil && best.End != nil && t.Sub(*best.End) > 3*time.Second {
		return nil
	}
	return best
}

// pickShellCommand chooses which of a shell's commands started process p
// at time t. Process start times are only precise to 10ms, so a command
// that started a few ms after p (the next command after a background job)
// must not win over the one that names p.
func pickShellCommand(cmds []*model.Command, p model.Process, t time.Time) *model.Command {
	names := map[string]bool{}
	if p.Comm != "" {
		names[p.Comm] = true
	}
	if p.Exe != "" {
		names[filepath.Base(p.Exe)] = true
	}
	for i, f := range strings.Fields(p.Cmdline) {
		if i < 3 && len(f) > 2 {
			names[filepath.Base(f)] = true
		}
	}
	running := func(c *model.Command) bool { return c.End == nil || !c.End.Before(t.Add(-2*time.Second)) }
	// cmds are newest first.
	for _, c := range cmds {
		if c.Start.After(t.Add(time.Second)) || c.Start.Before(t.Add(-time.Hour)) {
			continue
		}
		for _, w := range strings.FieldsFunc(c.Cmd, func(r rune) bool { return strings.ContainsRune(" \t;|&()<>'\"", r) }) {
			if names[w] || names[filepath.Base(w)] {
				return c
			}
		}
	}
	for _, c := range cmds {
		if !c.Start.After(t.Add(20*time.Millisecond)) && running(c) {
			return c
		}
	}
	return nil
}

func bestCommand(cmds []*model.Command, t time.Time, hint string) *model.Command {
	var best *model.Command
	bestScore := -1 << 30
	for _, c := range cmds {
		score := 0
		if c.End == nil || !c.End.Before(t.Add(-2*time.Second)) {
			score += 10 // was running at the time
		}
		if hint != "" && strings.Contains(c.Cmd, filepath.Base(hint)) {
			score += 5
		}
		if !c.Noise {
			score += 2
		}
		score -= int(t.Sub(c.Start) / time.Minute)
		if score > bestScore {
			best, bestScore = c, score
		}
	}
	return best
}

func scoreCommand(cmd, path string, tools []string) int {
	s := 0
	if strings.Contains(cmd, path) {
		s += 10
	} else if strings.Contains(cmd, filepath.Base(path)) {
		s += 5
	}
	for _, t := range tools {
		if strings.Contains(cmd, t) {
			s += 2
			break
		}
	}
	if IsReadOnly(cmd) {
		s -= 5
	}
	return s
}

// IsReadOnly is a rough check for commands that cannot have changed anything.
func IsReadOnly(cmd string) bool {
	if strings.ContainsAny(cmd, ">|") {
		return false
	}
	f := strings.Fields(cmd)
	if len(f) == 0 {
		return true
	}
	switch f[0] {
	case "ls", "cat", "less", "grep", "tail", "head", "ps", "top", "ss", "netstat", "ghostline":
		return true
	}
	return false
}

func (a *Attributor) fromCommand(base *model.Attribution, c *model.Command, conf string) *model.Attribution {
	at := *base
	at.Kind = "command"
	at.CommandID = c.ID
	at.Command = c.Cmd
	at.User = c.User
	at.LoginUser = c.LoginUser
	at.SSHFrom = c.SSHFrom
	at.SessionID = c.SessionID
	at.Confidence = conf
	if at.Time.IsZero() {
		at.Time = c.Start
	}
	who := c.User
	if c.LoginUser != "" && c.LoginUser != c.User {
		who = fmt.Sprintf("%s (as %s)", c.LoginUser, c.User)
	}
	via := "local terminal"
	if c.SSHFrom != "" {
		via = "SSH from " + c.SSHFrom
	} else if c.TTY == "" && c.Shell != "" {
		via = c.Shell + " session"
	}
	at.Summary = fmt.Sprintf("%s over %s via `%s` at %s", who, via, truncate(c.Cmd, 120), timefmt.Clock(c.Start))
	return &at
}

func (a *Attributor) userName(uid int) string {
	if a.UserName != nil {
		return a.UserName(uid)
	}
	return fmt.Sprintf("uid %d", uid)
}

func procLabel(p model.Process) string {
	if p.Cmdline != "" {
		return truncate(p.Cmdline, 100)
	}
	return p.Comm
}
