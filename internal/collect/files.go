package collect

import (
	"crypto/sha256"
	"encoding/base64"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/DhruvP2205/ghostline/internal/model"
)

// CronFiles lists every crontab location Ghostline watches, as real paths
// (not prefixed with Root).
var CronDirs = struct {
	System    []string // files with a user column
	SystemDir []string
	UserDirs  []string // one file per user, no user column
}{
	System:    []string{"/etc/crontab"},
	SystemDir: []string{"/etc/cron.d"},
	UserDirs:  []string{"/var/spool/cron/crontabs", "/var/spool/cron", "/etc/crontabs"},
}

// CronJobs reads system and per-user crontabs (Debian, RHEL and Alpine layouts).
func (f FS) CronJobs() []model.CronJob {
	var out []model.CronJob
	files := append([]string{}, CronDirs.System...)
	for _, d := range CronDirs.SystemDir {
		ents, _ := os.ReadDir(f.P(d))
		for _, e := range ents {
			if !e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
				files = append(files, filepath.Join(d, e.Name()))
			}
		}
	}
	for _, file := range files {
		out = append(out, f.parseCrontab(file, "", true)...)
	}
	for _, d := range CronDirs.UserDirs {
		ents, _ := os.ReadDir(f.P(d))
		for _, e := range ents {
			if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
				continue
			}
			out = append(out, f.parseCrontab(filepath.Join(d, e.Name()), e.Name(), false)...)
		}
	}
	return out
}

func (f FS) parseCrontab(file, user string, hasUser bool) []model.CronJob {
	lines, err := readLines(f.P(file))
	if err != nil {
		return nil
	}
	var out []model.CronJob
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fs := strings.Fields(line)
		// Environment assignments like SHELL=/bin/sh or MAILTO="".
		if eq := strings.IndexByte(fs[0], '='); eq > 0 && !strings.ContainsAny(fs[0][:eq], "*/,-@") {
			continue
		}
		n := 5
		if strings.HasPrefix(fs[0], "@") {
			n = 1
		}
		if hasUser {
			n++
		}
		if len(fs) <= n {
			continue
		}
		job := model.CronJob{File: file, User: user, Line: line}
		sched := n
		if hasUser {
			sched = n - 1
			job.User = fs[n-1]
		}
		job.Schedule = strings.Join(fs[:sched], " ")
		job.Command = strings.Join(fs[n:], " ")
		out = append(out, job)
	}
	return out
}

// Users parses /etc/passwd.
func (f FS) Users() []model.User {
	lines, err := readLines(f.P("/etc/passwd"))
	if err != nil {
		return nil
	}
	var out []model.User
	for _, l := range lines {
		fs := strings.Split(l, ":")
		if len(fs) < 7 || strings.HasPrefix(l, "#") {
			continue
		}
		uid, err1 := strconv.Atoi(fs[2])
		gid, _ := strconv.Atoi(fs[3])
		if err1 != nil {
			continue
		}
		out = append(out, model.User{Name: fs[0], UID: uid, GID: gid, Home: fs[5], Shell: fs[6]})
	}
	return out
}

// AuthorizedKeyFiles returns the authorized_keys paths for each user.
func AuthorizedKeyFiles(users []model.User) map[string][]string {
	m := map[string][]string{}
	seen := map[string]bool{}
	for _, u := range users {
		if u.Home == "" || u.Home == "/" || u.Home == "/nonexistent" {
			continue
		}
		for _, n := range []string{"authorized_keys", "authorized_keys2"} {
			p := filepath.Join(u.Home, ".ssh", n)
			if !seen[p] {
				seen[p] = true
				m[u.Name] = append(m[u.Name], p)
			}
		}
	}
	return m
}

// SSHKeys reads every user's authorized_keys files.
func (f FS) SSHKeys(users []model.User) []model.SSHKey {
	var out []model.SSHKey
	files := AuthorizedKeyFiles(users)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, user := range names {
		for _, file := range files[user] {
			lines, err := readLines(f.P(file))
			if err != nil {
				continue
			}
			for _, l := range lines {
				if k, ok := ParseAuthorizedKey(l); ok {
					k.User, k.File = user, file
					out = append(out, k)
				}
			}
		}
	}
	return out
}

// ParseAuthorizedKey parses one authorized_keys line, with or without options.
func ParseAuthorizedKey(line string) (model.SSHKey, bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return model.SSHKey{}, false
	}
	fs := strings.Fields(line)
	for i := 0; i < len(fs)-1; i++ {
		if !isKeyType(fs[i]) {
			continue
		}
		blob, err := base64.StdEncoding.DecodeString(fs[i+1])
		if err != nil {
			continue
		}
		sum := sha256.Sum256(blob)
		return model.SSHKey{
			Type:        fs[i],
			Fingerprint: "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]),
			Comment:     strings.Join(fs[i+2:], " "),
			Line:        line,
		}, true
	}
	return model.SSHKey{}, false
}

func isKeyType(s string) bool {
	return strings.HasPrefix(s, "ssh-") || strings.HasPrefix(s, "ecdsa-") ||
		strings.HasPrefix(s, "sk-")
}

// Services lists enabled systemd units and OpenRC services, which is where
// persistence lives.
func (f FS) Services() []string {
	set := map[string]bool{}
	for _, root := range []string{"/etc/systemd/system"} {
		ents, _ := os.ReadDir(f.P(root))
		for _, e := range ents {
			name := e.Name()
			if e.IsDir() && (strings.HasSuffix(name, ".wants") || strings.HasSuffix(name, ".requires")) {
				sub, _ := os.ReadDir(f.P(root, name))
				for _, s := range sub {
					if strings.HasSuffix(s.Name(), ".service") || strings.HasSuffix(s.Name(), ".timer") {
						set[s.Name()] = true
					}
				}
			}
		}
	}
	// OpenRC (Alpine): /etc/runlevels/<level>/<service>
	levels, _ := os.ReadDir(f.P("/etc/runlevels"))
	for _, l := range levels {
		sub, _ := os.ReadDir(f.P("/etc/runlevels", l.Name()))
		for _, s := range sub {
			set["openrc:"+s.Name()] = true
		}
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// UnitFile finds the file that defines a systemd unit.
func (f FS) UnitFile(unit string) string {
	for _, d := range []string{"/etc/systemd/system", "/run/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"} {
		p := filepath.Join(d, unit)
		if _, err := os.Stat(f.P(p)); err == nil {
			return p
		}
	}
	return ""
}
