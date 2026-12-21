package explain

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakePkgs map[string]string

func (f fakePkgs) Owner(p string) string   { return f[p] }
func (f fakePkgs) Summary(p string) string { return f["summary:"+p] }

func TestKernelImpostor(t *testing.T) {
	in := Input{Name: "kworker", Comm: "kworker", Exe: "/tmp/.cache/kworker", Cmdline: "/tmp/.cache/kworker 600", PID: 68, User: "root"}
	got := Explain(in, fakePkgs{})
	if got.Verdict != Suspicious {
		t.Fatalf("verdict %s, want suspicious: %+v", got.Verdict, got)
	}
	if !strings.Contains(got.What, "kernel thread") || !strings.Contains(got.What, "/tmp/.cache/kworker") {
		t.Errorf("what: %s", got.What)
	}
	var disguised, tmp bool
	for _, s := range got.Signals {
		disguised = disguised || (s.Level == "bad" && strings.Contains(s.Text, "Disguised"))
		tmp = tmp || (s.Level == "bad" && strings.Contains(s.Text, "/tmp"))
	}
	if !disguised || !tmp {
		t.Errorf("signals: %+v", got.Signals)
	}
	if len(got.Checks) == 0 || !strings.Contains(got.Checks[0].Cmd, "68") {
		t.Errorf("checks: %+v", got.Checks)
	}
}

func TestRealKernelThread(t *testing.T) {
	got := Explain(Input{Comm: "kworker/0:1-events"}, nil)
	if got.Verdict != Normal || got.Category != "kernel" {
		t.Fatalf("%+v", got)
	}
}

func TestKnownDaemon(t *testing.T) {
	got := Explain(Input{Name: "sshd", Comm: "sshd", Exe: "/usr/sbin/sshd", PID: 1, Unit: "ssh.service", User: "root", Ports: []int{22}},
		fakePkgs{"/usr/sbin/sshd": "openssh-server"})
	if got.Verdict != Normal || got.Package != "openssh-server" || got.Group != "Remote access" {
		t.Fatalf("%+v", got)
	}
}

func TestDaemonWrongPlace(t *testing.T) {
	got := Explain(Input{Name: "sshd", Comm: "sshd", Exe: "/var/lib/sshd"}, fakePkgs{})
	if got.Verdict != Suspicious {
		t.Fatalf("%+v", got)
	}
	if d := Disguise("sshd", "/var/lib/sshd", false); d == "" {
		t.Error("Disguise missed sshd in /var/lib")
	}
	if d := Disguise("sshd", "/usr/sbin/sshd", false); d != "" {
		t.Errorf("Disguise flagged the real sshd: %s", d)
	}
	if d := Disguise("kworker", "/tmp/.cache/kworker", false); d == "" {
		t.Error("Disguise missed kworker")
	}
	if d := Disguise("nginx", "/usr/local/nginx/sbin/nginx", true); d != "" {
		t.Errorf("container nginx flagged: %s", d)
	}
	if d := Disguise("mdadm", "/usr/sbin/mdadm", false); d != "" {
		t.Errorf("mdadm flagged as kernel md: %s", d)
	}
}

func TestInterpreterScript(t *testing.T) {
	got := Explain(Input{Name: "python:http.server", Comm: "python3", Exe: "/usr/bin/python3.12", Cmdline: "python3 -m http.server 8088"}, fakePkgs{"/usr/bin/python3.12": "python3.12-minimal"})
	if !strings.Contains(got.What, "test web server") || got.Category != "web" {
		t.Fatalf("%+v", got)
	}
	got = Explain(Input{Comm: "node", Exe: "/usr/bin/node", Cmdline: "node /srv/app/server.js"}, nil)
	if !strings.Contains(got.What, "server.js") {
		t.Fatalf("%+v", got)
	}
}

func TestUnknownAndUnowned(t *testing.T) {
	got := Explain(Input{Comm: "acme-sync", Exe: "/opt/acme/bin/acme-sync", PID: 9}, fakePkgs{})
	if got.Verdict != Unknown || got.Known {
		t.Fatalf("%+v", got)
	}
	got = Explain(Input{Comm: "helper", Exe: "/usr/bin/helper", PID: 9}, fakePkgs{})
	if got.Verdict != WorthCheck {
		t.Fatalf("unowned file in /usr/bin should be worth a check: %+v", got)
	}
}

func TestMiner(t *testing.T) {
	got := Explain(Input{Comm: "systemd-helper", Exe: "/usr/local/bin/systemd-helper", Cmdline: "systemd-helper -o stratum+tcp://pool:3333"}, nil)
	if got.Verdict != Suspicious {
		t.Fatalf("%+v", got)
	}
}

func TestPackageIndex(t *testing.T) {
	root := t.TempDir()
	info := filepath.Join(root, "var/lib/dpkg/info")
	os.MkdirAll(info, 0o755)
	os.WriteFile(filepath.Join(info, "openssh-server.list"), []byte("/.\n/usr\n/usr/sbin\n/usr/sbin/sshd\n"), 0o644)
	os.WriteFile(filepath.Join(info, "coreutils:amd64.list"), []byte("/bin/ls\n"), 0o644)
	apk := filepath.Join(root, "lib/apk/db")
	os.MkdirAll(apk, 0o755)
	os.WriteFile(filepath.Join(apk, "installed"), []byte("P:busybox\nV:1\nF:bin\nR:busybox\n\nP:nginx\nF:usr/sbin\nR:nginx\n"), 0o644)
	x := &PackageIndex{Root: root}
	for path, want := range map[string]string{"/usr/sbin/sshd": "openssh-server", "/usr/bin/ls": "coreutils", "/bin/busybox": "busybox", "/usr/sbin/nginx": "nginx", "/tmp/x": ""} {
		if got := x.Owner(path); got != want {
			t.Errorf("Owner(%s) = %q, want %q", path, got, want)
		}
	}
}

func TestKnowledgeBaseIsTidy(t *testing.T) {
	for _, n := range Names() {
		e := known[n]
		if e.What == "" || Categories[e.Category] == "" || !strings.HasSuffix(e.What, ".") {
			t.Errorf("%s: incomplete entry %+v", n, e)
		}
	}
}
