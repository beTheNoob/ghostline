package guard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DhruvP2205/ghostline/internal/model"
	"github.com/DhruvP2205/ghostline/internal/store"
)

func TestSelfFiles(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.json")
	rc := filepath.Join(dir, "bash.bashrc")
	hook := filepath.Join(dir, "hook.bash")
	os.WriteFile(cfg, []byte(`{"webhooks":[{"url":"https://hooks.example"}]}`), 0o600)
	os.WriteFile(rc, []byte("alias ll='ls -l'\n# >>> ghostline >>>\n. /x\n# <<< ghostline <<<\n"), 0o644)
	os.WriteFile(hook, []byte("trap ...\n"), 0o644)
	items := Items("", cfg, "", []string{hook}, []string{rc}, "# >>> ghostline >>>")
	before := Snapshot(items)
	if before[rc] != "hooked" || !strings.HasPrefix(before[cfg], "sha256:") {
		t.Fatalf("snapshot: %v", before)
	}
	if d := Diff(items, before, Snapshot(items)); len(d) != 0 {
		t.Fatalf("no change expected: %v", d)
	}

	// Someone silences alerts, removes the hook from bash.bashrc and deletes the hook.
	os.WriteFile(cfg, []byte(`{}`), 0o600)
	os.WriteFile(rc, []byte("alias ll='ls -l'\n"), 0o644)
	os.Remove(hook)
	d := Diff(items, before, Snapshot(items))
	if len(d) != 3 {
		t.Fatalf("want 3 changes, got %v", d)
	}
	titles := ""
	for _, c := range d {
		f := c.Finding()
		if f.Rule != Rule || f.Severity != model.SevCritical {
			t.Errorf("finding %+v", f)
		}
		titles += f.Title + "\n"
	}
	for _, want := range []string{"Ghostline file changed: " + cfg, "hook was removed from " + rc, "Ghostline file deleted: " + hook} {
		if !strings.Contains(titles, want) {
			t.Errorf("missing %q in\n%s", want, titles)
		}
	}
}

func TestGap(t *testing.T) {
	open := func() *store.Store {
		st, err := store.Open(filepath.Join(t.TempDir(), "gl.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { st.Close() })
		return st
	}
	now := time.Now()
	boot := now.Add(-30 * 24 * time.Hour)

	if f := Gap(open(), now, boot, 2*time.Minute); f != nil {
		t.Errorf("first start should be quiet: %+v", f)
	}

	st := open()
	Alive(st, now.Add(-30*time.Second))
	if f := Gap(st, now, boot, 2*time.Minute); f != nil {
		t.Errorf("short restart should be quiet: %+v", f)
	}

	st = open()
	Alive(st, now.Add(-20*time.Minute)) // killed: never said goodbye
	f := Gap(st, now, boot, 2*time.Minute)
	if f == nil || f.Severity != model.SevCritical || !strings.Contains(f.Title, "killed") {
		t.Fatalf("kill -9: %+v", f)
	}

	st = open()
	Stopped(st, now.Add(-20*time.Minute))
	f = Gap(st, now, boot, 2*time.Minute)
	if f == nil || f.Severity != model.SevWarning || !strings.Contains(f.Title, "was stopped") {
		t.Fatalf("clean stop: %+v", f)
	}

	st = open()
	Stopped(st, now.Add(-20*time.Minute))
	f = Gap(st, now, now.Add(-5*time.Minute), 2*time.Minute)
	if f == nil || f.Severity != model.SevInfo || !strings.Contains(f.Title, "rebooted") {
		t.Fatalf("reboot: %+v", f)
	}

	st = open()
	Alive(st, now.Add(-20*time.Minute))
	f = Gap(st, now, now.Add(-5*time.Minute), 2*time.Minute)
	if f == nil || f.Severity != model.SevWarning || !strings.Contains(f.Title, "unexpectedly") {
		t.Fatalf("crash and reboot: %+v", f)
	}
	// The clean-stop mark is used once: a later kill is not mistaken for a stop.
	Alive(st, now.Add(-10*time.Minute))
	if f := Gap(st, now, boot, 2*time.Minute); f == nil || f.Severity != model.SevCritical {
		t.Fatalf("stale stop mark: %+v", f)
	}
}
