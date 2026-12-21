package fswatch

import (
	"strings"
	"testing"
)

func TestUnifiedDiff(t *testing.T) {
	a := "Port 22\nPermitRootLogin no\nPasswordAuthentication no\nX11Forwarding no\n"
	b := "Port 2222\nPermitRootLogin no\nPasswordAuthentication yes\nX11Forwarding no\n"
	d := UnifiedDiff("/etc/ssh/sshd_config", a, b)
	for _, want := range []string{"--- /etc/ssh/sshd_config (before)", "-Port 22\n", "+Port 2222\n", "-PasswordAuthentication no", "+PasswordAuthentication yes", " PermitRootLogin no"} {
		if !strings.Contains(d, want) {
			t.Errorf("diff missing %q:\n%s", want, d)
		}
	}
	if UnifiedDiff("x", a, a) != "" {
		t.Errorf("identical files should give an empty diff")
	}
	created := UnifiedDiff("/etc/cron.d/x", "", "* * * * * root /tmp/x\n")
	if !strings.Contains(created, "@@ -0,0 +1,1 @@") || !strings.Contains(created, "+* * * * * root /tmp/x") {
		t.Errorf("new file diff:\n%s", created)
	}
	// Changes far apart become separate hunks.
	var long []string
	for i := 0; i < 40; i++ {
		long = append(long, "line")
	}
	a2 := strings.Join(long, "\n") + "\n"
	long[1], long[35] = "changed-a", "changed-b"
	d2 := UnifiedDiff("f", a2, strings.Join(long, "\n")+"\n")
	if strings.Count(d2, "@@ -") != 2 {
		t.Errorf("want 2 hunks:\n%s", d2)
	}
}

func TestWatchedFileFilter(t *testing.T) {
	w := &Watcher{Files: []string{"/etc/nginx", "/etc/passwd"}}
	for p, want := range map[string]bool{
		"/etc/nginx/nginx.conf":         true,
		"/etc/nginx/sites-enabled/app":  true,
		"/etc/passwd":                   true,
		"/etc/passwd-":                  false,
		"/etc/nginx/.nginx.conf.swp":    false,
		"/etc/nginx/4913":               false,
		"/home/dj/.ssh/authorized_keys": true,
		"/etc/hostname":                 false,
	} {
		if w.watchedFile(p) != want {
			t.Errorf("watchedFile(%s) != %v", p, want)
		}
	}
}
