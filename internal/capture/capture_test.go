package capture

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/DhruvP2205/ghostline/internal/store"
)

func TestMaskSecrets(t *testing.T) {
	cases := []struct{ in, want string }{
		{`export API_TOKEN=supersecret123`, `export API_TOKEN=****`},
		{`DB_PASSWORD="hunter2" ./run`, `DB_PASSWORD=**** ./run`},
		{`curl -H "Authorization: Bearer abc.def.ghi" https://x`, `curl -H "Authorization: Bearer ****" https://x`},
		{`git clone https://dj:ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa@github.com/x/y`, `git clone https://dj:****@github.com/x/y`},
		{`mysql -u root -pS3cret mydb`, `mysql -u root -p**** mydb`},
		{`app --password=abc --user bob`, `app --password=**** --user bob`},
		{`aws configure set aws_access_key_id AKIAABCDEFGHIJKLMNOP`, `aws configure set aws_access_key_id ****`},
		{`sshpass -p hunter2 ssh host`, `sshpass -p **** ssh host`},
		{`echo $TOKEN`, `echo $TOKEN`},
		{`mkdir -p /srv/app`, `mkdir -p /srv/app`},
		{`ls -la`, `ls -la`},
	}
	for _, c := range cases {
		got, masked := MaskSecrets(c.in)
		if got != c.want {
			t.Errorf("MaskSecrets(%q) = %q, want %q", c.in, got, c.want)
		}
		if masked != (c.in != c.want) {
			t.Errorf("MaskSecrets(%q) masked=%v", c.in, masked)
		}
	}
}

func TestIsNoise(t *testing.T) {
	noise := []string{"ls", "ls -la /etc", "cd /srv", "clear", "git status", "sudo systemctl status nginx", "sleep 3", ""}
	real := []string{"rm -rf /tmp/x", "echo hi > /etc/motd", "cat x | bash", "systemctl restart nginx", "ls; rm x", "crontab -e", "cat $(which x)"}
	for _, c := range noise {
		if !IsNoise(c) {
			t.Errorf("IsNoise(%q) = false, want true", c)
		}
	}
	for _, c := range real {
		if IsNoise(c) {
			t.Errorf("IsNoise(%q) = true, want false", c)
		}
	}
}

func TestUnescapeAndTime(t *testing.T) {
	if got := Unescape(`a\tb\nc\\d`); got != "a\tb\nc\\d" {
		t.Fatalf("Unescape = %q", got)
	}
	sec := time.Now().Unix()
	tm := ParseTime(strconv.FormatInt(sec, 10) + ",250000")
	if tm.Unix() != sec || tm.Nanosecond()/1e6 != 250 {
		t.Fatalf("ParseTime with a comma decimal = %v", tm)
	}
}

func newStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "gl.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func TestIngester(t *testing.T) {
	dir := t.TempDir()
	st := newStore(t)
	uid := os.Getuid()
	name := filepath.Join(dir, strconv.Itoa(uid)+".4242.123")
	body := "H\t1700000000.000001\t4242\tbash\t/dev/pts/1\t10.0.0.5 5555 10.0.0.10 22\t\troot\n" +
		"S\t1700000001.5\t4242\t/srv\texport API_TOKEN=abc123\n" +
		"E\t1700000001.6\t4242\t0\n" +
		"S\t1700000002\t4242\t/srv\tprintf 'a\\tb' > f\n" +
		"S\t1700000003\t4242\t/srv\tpartial line without newline"
	if err := os.WriteFile(name, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	// A forged file whose name claims another uid is ignored and removed.
	forged := filepath.Join(dir, strconv.Itoa(uid+1)+".1.1")
	_ = os.WriteFile(forged, []byte("S\t1\t1\t/\tevil\n"), 0o600)

	in := NewIngester(dir, st, func(int) string { return "dj" }, func(int) (int64, int64) { return 1000, 7 })
	n, err := in.Poll()
	if err != nil || n != 2 {
		t.Fatalf("Poll = %d, %v; want 2 complete commands", n, err)
	}
	cmds, _ := st.Commands(store.CommandFilter{IncludeNoise: true, Asc: true})
	if len(cmds) != 2 {
		t.Fatalf("got %d commands", len(cmds))
	}
	c := cmds[0]
	if c.Cmd != "export API_TOKEN=****" || !c.Masked {
		t.Errorf("secret not masked: %q", c.Cmd)
	}
	if c.SSHFrom != "10.0.0.5" || c.SessionID != 7 || c.Cwd != "/srv" || c.End == nil || *c.Exit != 0 {
		t.Errorf("bad command record: %+v", c)
	}
	if cmds[1].Cmd != "printf 'a\tb' > f" {
		t.Errorf("unescape: %q", cmds[1].Cmd)
	}
	if _, err := os.Stat(forged); !os.IsNotExist(err) {
		t.Errorf("forged spool file was not removed")
	}
	// The partial line is consumed once it is complete, and not duplicated.
	f, _ := os.OpenFile(name, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("\n")
	f.Close()
	if n, _ := in.Poll(); n != 1 {
		t.Fatalf("second poll = %d, want 1", n)
	}
	in2 := NewIngester(dir, st, nil, nil) // a restarted agent resumes from the stored offset
	if n, _ := in2.Poll(); n != 0 {
		t.Fatalf("restarted ingester re-read %d commands", n)
	}
}

// TestHooksInRealShells runs the hooks in real interactive bash and zsh
// sessions (via script(1)) and checks what reaches the spool.
func TestHooksInRealShells(t *testing.T) {
	if _, err := exec.LookPath("script"); err != nil {
		t.Skip("script(1) not installed")
	}
	for _, sh := range []string{"bash", "zsh"} {
		t.Run(sh, func(t *testing.T) {
			if _, err := exec.LookPath(sh); err != nil {
				t.Skip(sh + " not installed")
			}
			dir := t.TempDir()
			spool := filepath.Join(dir, "spool")
			os.Mkdir(spool, 0o777)
			hookFile := filepath.Join(dir, "hook")
			hook := BashHookFor(spool)
			// Skip system rc files (they may load an installed hook) and load ours first.
			args := "bash --noprofile --norc -i"
			if sh == "zsh" {
				hook = ZshHookFor(spool)
				args = "zsh -f -i"
			}
			cmds := ". " + hookFile + "\ncd /tmp\nexport MY_SECRET=topsecret\nfalse\necho done\nexit\n"
			os.WriteFile(hookFile, []byte(hook), 0o644)
			cmd := exec.Command("script", "-qfc", args, "/dev/null")
			cmd.Stdin = strings.NewReader(cmds)
			cmd.Env = append(os.Environ(), "SSH_CONNECTION=10.9.8.7 1 2 3", "HISTFILE=/dev/null")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Logf("shell output: %s", out)
			}
			time.Sleep(100 * time.Millisecond)
			st := newStore(t)
			in := NewIngester(spool, st, func(int) string { return "me" }, func(int) (int64, int64) { return -1, -1 })
			if _, err := in.Poll(); err != nil {
				t.Fatal(err)
			}
			got, _ := st.Commands(store.CommandFilter{IncludeNoise: true, Asc: true})
			var texts []string
			for _, c := range got {
				texts = append(texts, c.Cmd)
			}
			joined := strings.Join(texts, " | ")
			for _, want := range []string{"cd /tmp", "export MY_SECRET=****", "false", "echo done"} {
				if !strings.Contains(joined, want) {
					t.Errorf("%s: missing %q in captured commands: %s", sh, want, joined)
				}
			}
			if strings.Contains(joined, "__gl_") || strings.Contains(joined, "topsecret") {
				t.Errorf("%s: hook internals or secrets leaked: %s", sh, joined)
			}
			for _, c := range got {
				if c.Cmd == "false" && (c.Exit == nil || *c.Exit != 1) {
					t.Errorf("%s: exit code of false not recorded: %+v", sh, c.Exit)
				}
				if c.SSHFrom != "10.9.8.7" {
					t.Errorf("%s: ssh origin = %q", sh, c.SSHFrom)
				}
			}
		})
	}
}
