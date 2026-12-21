package web

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/DhruvP2205/ghostline/internal/engine"
	"github.com/DhruvP2205/ghostline/internal/explain"
	"github.com/DhruvP2205/ghostline/internal/model"
	"github.com/DhruvP2205/ghostline/internal/store"
)

func openStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "gl.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func TestFindOrigin(t *testing.T) {
	st := openStore(t)
	t0 := time.Now().Add(-time.Hour)
	for i, c := range []string{
		"ls /opt/acme",
		"curl -fsSLo /opt/acme/sync-agent https://git.internal.example/acme/releases/v2/sync-agent",
		"chmod +x /opt/acme/sync-agent",
		"/opt/acme/sync-agent --check > /tmp/out.log",
		"cat /opt/acme/sync-agents.txt",
	} {
		st.AddCommand(&model.Command{Start: t0.Add(time.Duration(i) * time.Minute), User: "root", LoginUser: "alice", SSHFrom: "10.0.0.5", Cmd: c, Cwd: "/root"})
	}
	o := FindOrigin(st, "/opt/acme/sync-agent", time.Time{}, time.Time{})
	if o == nil || o.Cmd[:4] != "curl" || o.User != "alice (as root)" || o.SSHFrom != "10.0.0.5" {
		t.Fatalf("origin = %+v", o)
	}
	// A file changed before any command mentioned it has no captured origin.
	if o := FindOrigin(st, "/opt/acme/sync-agent", t0.Add(-time.Hour), time.Time{}); o != nil {
		t.Errorf("origin from the future: %+v", o)
	}
	// Downloads by bare name in the working directory count too.
	st.AddCommand(&model.Command{Start: t0.Add(10 * time.Minute), User: "bob", Cmd: "wget https://example.com/tools/fetcher", Cwd: "/srv"})
	if o := FindOrigin(st, "/srv/fetcher", time.Time{}, time.Time{}); o == nil || o.User != "bob" {
		t.Errorf("wget by name: %+v", o)
	}
	st.AddCommand(&model.Command{Start: t0.Add(11 * time.Minute), User: "carol", Cmd: `python3 -c "import urllib.request as u; u.urlretrieve('https://x.example/t', '/usr/local/bin/t2')"`, Cwd: "/"})
	if o := FindOrigin(st, "/usr/local/bin/t2", time.Time{}, time.Time{}); o == nil || o.User != "carol" {
		t.Errorf("download by URL: %+v", o)
	}
	if o := FindOrigin(st, "/srv/nothing-here", time.Time{}, time.Time{}); o != nil {
		t.Errorf("unexpected origin %+v", o)
	}
}

func TestTargetAndWords(t *testing.T) {
	for in, want := range map[[2]string]string{
		{"/usr/bin/python3.12", "python3 /opt/sync.py --once"}: "/opt/sync.py",
		{"/usr/bin/python3", "python3 -m http.server 8088"}:    "",
		{"/usr/bin/java", "java -Xmx1g -jar /srv/app.jar"}:     "/srv/app.jar",
		{"/opt/acme/agent", "/opt/acme/agent run"}:             "/opt/acme/agent",
		{"/usr/bin/bash", "bash /root/deploy.sh"}:              "/root/deploy.sh",
	} {
		if got := Target(explain.Input{Exe: in[0], Cmdline: in[1]}); got != want {
			t.Errorf("Target(%v) = %q, want %q", in, got, want)
		}
	}
	if !mentionsWord("cp x /opt/kworker && y", "kworker") || mentionsWord("ls /opt/kworkers", "kworker") {
		t.Error("mentionsWord")
	}
	if !redirectsTo("echo hi > /usr/local/bin/tool", "tool") || redirectsTo("tool > out.log", "tool") {
		t.Error("redirectsTo")
	}
}

func TestTeamDescriptions(t *testing.T) {
	st := openStore(t)
	dir := t.TempDir()
	exe := filepath.Join(dir, "backup-agent")
	os.WriteFile(exe, []byte("#!/bin/sh\necho backup\n"), 0o755)

	e := &Enricher{Store: st, Descriptions: map[string]string{"report-gen": "Builds the nightly PDF reports."}}
	in := explain.Input{Name: "backup-agent", Comm: "backup-agent", Exe: exe, PID: 9}
	e.Enrich(&in)
	if in.Note != nil {
		t.Fatalf("no description yet, got %+v", in.Note)
	}
	if in.SHA256 == "" || len(in.SHA256) != 64 {
		t.Errorf("sha256 = %q", in.SHA256)
	}

	// Approving the app's alert with a note makes the note its description.
	st.SaveAlert(&model.Alert{Key: "new:app:backup-agent", Rule: "new", Severity: model.SevWarning, Title: "New app: backup-agent",
		Entity: model.Entity{Key: "app:backup-agent", Kind: model.KindApp, Label: "backup-agent", App: "app:backup-agent"}, Status: model.StatusOpen,
		FirstSeen: time.Now(), LastSeen: time.Now(), Count: 1})
	as, _ := st.Alerts("open", 10)
	if _, err := engine.Decide(st, as[0].ID, engine.Decision{Action: "approve", Note: "Nightly backup to S3, owned by the ops team", By: "dj"}); err != nil {
		t.Fatal(err)
	}
	in = explain.Input{Name: "backup-agent", Comm: "backup-agent", Exe: exe, PID: 9}
	e.Enrich(&in)
	if in.Note == nil || in.Note.By != "dj" {
		t.Fatalf("note = %+v", in.Note)
	}
	in.Exe = "/opt/acme/backup-agent" // the test file sits in /tmp, which is a red flag of its own
	info := explain.Explain(in, nil)
	if info.Source != "team" || info.Verdict != explain.Normal || info.What != "Nightly backup to S3, owned by the ops team." {
		t.Errorf("%+v", info)
	}

	// Config descriptions work by app name.
	in = explain.Input{Name: "report-gen", Comm: "report-gen", Exe: "/opt/r/report-gen"}
	e.EnrichNote(&in)
	if in.Note == nil || in.Note.By != "config" {
		t.Errorf("config note = %+v", in.Note)
	}

	// A team description does not hide a disguise.
	in = explain.Input{Name: "kworker", Comm: "kworker", Exe: "/tmp/kworker", Note: &explain.Note{Text: "our tool"}}
	if info := explain.Explain(in, nil); info.Verdict != explain.Suspicious {
		t.Errorf("disguise hidden by description: %+v", info)
	}
}
