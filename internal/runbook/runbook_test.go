package runbook

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DhruvP2205/ghostline/internal/model"
)

func cmds() []*model.Command {
	t := time.Now()
	return []*model.Command{
		{Start: t, User: "root", Cwd: "/srv/app", Cmd: "git pull"},
		{Start: t, User: "root", Cwd: "/srv/app", Cmd: "systemctl restart app"},
		{Start: t, User: "root", Cwd: "/srv/app", Cmd: "echo 'it'\"'\"'s done' >> /var/log/deploy.log"},
		{Start: t, User: "root", Cwd: "/tmp", Cmd: "for i in 1 2; do\n  echo $i\ndone"},
	}
}

func TestMarkdownAndScript(t *testing.T) {
	rb := FromCommands("Deploy app", cmds())
	rb.Steps[0].Note = "Get the latest code."
	md := Markdown(rb)
	for _, want := range []string{"# Deploy app", "## 1. Git: pull", "Get the latest code.", "```bash\ngit pull\n```", "## 3. Append to /var/log/deploy.log", "in `/srv/app`"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q:\n%s", want, md)
		}
	}
	sh := Script(rb)
	if !strings.HasPrefix(sh, "#!/usr/bin/env bash") || !strings.Contains(sh, "set -euo pipefail") || !strings.Contains(sh, "cd '/tmp'") {
		t.Errorf("script header:\n%s", sh)
	}
	if bash, err := exec.LookPath("bash"); err == nil {
		f := filepath.Join(t.TempDir(), "rb.sh")
		os.WriteFile(f, []byte(sh), 0o755)
		if out, err := exec.Command(bash, "-n", f).CombinedOutput(); err != nil {
			t.Errorf("generated script does not parse: %v\n%s\n%s", err, out, sh)
		}
	}
}

func TestStepTitle(t *testing.T) {
	for cmd, want := range map[string]string{
		"sudo apt-get install -y nginx":         "Install or update packages: install -y",
		"vim /etc/nginx/nginx.conf":             "Edit file /etc/nginx/nginx.conf",
		"mkdir -p /x && echo a >> /etc/crontab": "Append to /etc/crontab",
		"cat x > /etc/motd":                     "Write /etc/motd",
		"./deploy.sh":                           "Run ./deploy.sh",
		"curl -s localhost > /dev/null":         "Download",
	} {
		if got := StepTitle(cmd); got != want {
			t.Errorf("StepTitle(%q) = %q, want %q", cmd, got, want)
		}
	}
}
