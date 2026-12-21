package capture

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/DhruvP2205/ghostline/internal/store"
)

// A secret typed in any of these shapes must never survive masking,
// whatever surrounds it.
var secretShapes = []string{
	`curl -H "Authorization: Bearer %s" https://x`,
	`mysql -u root --password=%s db`,
	`export API_TOKEN=%s`,
	`DB_PASSWORD='%s' ./run`,
	`git clone https://me:%s@example.com/r.git`,
	`sshpass -p %s ssh host`,
	`tool --token %s`,
}

var plainSecret = regexp.MustCompile(`^[A-Za-z0-9]{6,40}$`)

func FuzzMaskSecrets(f *testing.F) {
	f.Add("ls -la", "hunter2xyz", 0)
	f.Add("echo $(cat x) | sh", "supersecret123", 3)
	f.Add("-----BEGIN RSA PRIVATE KEY-----\nabc", "abcdef123456", 5)
	f.Fuzz(func(t *testing.T, around, secret string, shape int) {
		// 1. Any input: no panic, and masking twice changes nothing more.
		once, _ := MaskSecrets(around)
		twice, _ := MaskSecrets(once)
		if once != twice {
			t.Fatalf("not idempotent:\n%q\n%q", once, twice)
		}
		// 2. A planted secret in a known shape is always hidden.
		if !plainSecret.MatchString(secret) || strings.Contains(Mask, secret) {
			return
		}
		if shape < 0 {
			shape = -shape
		}
		cmd := strings.Replace(secretShapes[shape%len(secretShapes)], "%s", secret, 1)
		cmd = strings.ReplaceAll(around, "\x00", "") + " ; " + cmd
		out, masked := MaskSecrets(cmd)
		if !masked || strings.Contains(out[strings.LastIndex(out, " ; ")+3:], secret) {
			t.Fatalf("secret %q survived in %q", secret, out)
		}
	})
}

func FuzzSpoolLine(f *testing.F) {
	f.Add("H\t1700000000.5\t42\tbash\t/dev/pts/1\t10.0.0.5 5555 10.0.0.10 22\t\troot\nS\t1700000001\t42\t/srv\tls\nE\t1700000002\t42\t0\n")
	f.Add("S\t\t\t\t\n")
	f.Add("E\tnan\t-1\tx\n")
	f.Add("S\t1e400\t99999999999999999999\t/\tcmd\n")
	f.Fuzz(func(t *testing.T, body string) {
		dir := t.TempDir()
		st, err := store.Open(filepath.Join(t.TempDir(), "gl.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		name := filepath.Join(dir, strconv.Itoa(os.Getuid())+".42.1")
		if err := os.WriteFile(name, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		in := NewIngester(dir, st, func(int) string { return "u" }, func(int) (int64, int64) { return -1, -1 })
		if _, err := in.Poll(); err != nil {
			t.Fatalf("Poll: %v", err)
		}
	})
}

func FuzzUnescapeAndTime(f *testing.F) {
	f.Add(`a\tb\\n\x`)
	f.Add("1700000000,250000")
	f.Fuzz(func(t *testing.T, s string) {
		_ = Unescape(s)
		_ = ParseTime(s)
		_ = IsNoise(s)
	})
}
