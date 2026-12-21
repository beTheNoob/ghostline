package engine

import (
	"testing"
	"time"

	"github.com/DhruvP2205/ghostline/internal/model"
)

// A background job outlives the shell that started it. After the shell exits
// the kernel re-parents the job to PID 1, but the cache must still lead from
// the job back to the shell, or the change gets blamed on nobody.
func TestProcCacheKeepsOriginalParent(t *testing.T) {
	c := NewProcCache(time.Minute)
	start := time.Now().Add(-time.Second)
	shell := model.Process{PID: 40, PPID: 1, Comm: "bash", Start: start}
	job := model.Process{PID: 41, PPID: 40, Comm: "python3", Start: start}
	now := time.Now()
	c.Update([]model.Process{{PID: 1, Comm: "init"}, shell, job}, now)

	job.PPID = 1 // shell exited, job re-parented
	c.Update([]model.Process{{PID: 1, Comm: "init"}, job}, now.Add(2*time.Second))

	anc := c.Ancestors(41)
	if len(anc) < 2 || anc[1].Comm != "bash" {
		t.Fatalf("ancestors lost the shell: %+v", anc)
	}

	// A different process that reuses the PID must not inherit the old parent.
	reused := model.Process{PID: 41, PPID: 1, Comm: "other", Start: start.Add(time.Minute)}
	c.Update([]model.Process{{PID: 1, Comm: "init"}, reused}, now.Add(4*time.Second))
	if p, _ := c.Get(41); p.PPID != 1 {
		t.Fatalf("reused pid kept the old parent: %+v", p)
	}
}
