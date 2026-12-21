package engine

import (
	"sync"
	"time"

	"github.com/DhruvP2205/ghostline/internal/model"
)

// ProcCache remembers processes after they exit, so a change seen a moment
// later can still be traced up the process tree to the shell that caused it.
type ProcCache struct {
	mu     sync.Mutex
	procs  map[int]*cached
	recent []model.Process // exec'd since the last scan (from eBPF)
	conns  []model.Socket  // short connections since the last scan (from eBPF)
	keep   time.Duration
}

type cached struct {
	p    model.Process
	seen time.Time
	gone bool
}

// NewProcCache keeps exited processes for keep.
func NewProcCache(keep time.Duration) *ProcCache {
	return &ProcCache{procs: map[int]*cached{}, keep: keep}
}

// Update records a full scan.
func (c *ProcCache) Update(ps []model.Process, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	live := make(map[int]bool, len(ps))
	for _, p := range ps {
		live[p.PID] = true
		if old, ok := c.procs[p.PID]; ok && !old.gone && sameStart(old.p.Start, p.Start) && old.p.PPID > 1 && p.PPID != old.p.PPID {
			// The parent exited and the kernel re-parented this process to
			// init (or a subreaper). Remember who really started it.
			p.PPID = old.p.PPID
		}
		c.procs[p.PID] = &cached{p: p, seen: now}
	}
	for pid, e := range c.procs {
		if !live[pid] {
			e.gone = true
			if now.Sub(e.seen) > c.keep {
				delete(c.procs, pid)
			}
		}
	}
}

// Add records one process (from an eBPF exec event).
func (c *ProcCache) Add(p model.Process) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if old, ok := c.procs[p.PID]; ok {
		// Keep richer data from /proc if we have it.
		if p.Cgroup == "" {
			p.Cgroup, p.Unit, p.Container = old.p.Cgroup, old.p.Unit, old.p.Container
		}
	}
	c.procs[p.PID] = &cached{p: p, seen: time.Now()}
	c.recent = append(c.recent, p)
	if len(c.recent) > 4096 {
		c.recent = c.recent[len(c.recent)-4096:]
	}
}

// AddConn records a short-lived outbound connection (from eBPF).
func (c *ProcCache) AddConn(s model.Socket) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.conns = append(c.conns, s)
	if len(c.conns) > 4096 {
		c.conns = c.conns[len(c.conns)-4096:]
	}
}

// Drain returns and clears the processes and connections recorded by eBPF
// since the last call.
func (c *ProcCache) Drain() ([]model.Process, []model.Socket) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p, s := c.recent, c.conns
	c.recent, c.conns = nil, nil
	return p, s
}

// Get returns a cached process.
func (c *ProcCache) Get(pid int) (model.Process, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.procs[pid]
	if !ok {
		return model.Process{}, false
	}
	return e.p, true
}

// Ancestors returns the process and its parents, nearest first.
func (c *ProcCache) Ancestors(pid int) []model.Process {
	var out []model.Process
	seen := map[int]bool{}
	for pid > 1 && !seen[pid] && len(out) < 64 {
		seen[pid] = true
		p, ok := c.Get(pid)
		if !ok {
			break
		}
		out = append(out, p)
		pid = p.PPID
	}
	return out
}

// Len is the number of cached processes.
func (c *ProcCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.procs)
}

// Started returns cached processes that started at or after since and match.
func (c *ProcCache) Started(since time.Time, match func(model.Process) bool) []model.Process {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []model.Process
	for _, e := range c.procs {
		if !e.p.Start.Before(since) && match(e.p) {
			out = append(out, e.p)
		}
	}
	return out
}

func sameStart(a, b time.Time) bool {
	d := a.Sub(b)
	return d < time.Second && d > -time.Second
}
