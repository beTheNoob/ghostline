// Package collect reads the live state of a Linux server from /proc, /etc and
// the Docker socket. Every path is resolved under FS.Root so tests can point
// the collectors at a fixture tree.
package collect

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/DhruvP2205/ghostline/internal/model"
	"github.com/DhruvP2205/ghostline/internal/secrets"
)

// FS locates the files the collectors read.
type FS struct {
	Root string // "" or "/" on a real system
}

// P returns an absolute path under Root.
func (f FS) P(parts ...string) string {
	p := filepath.Join(parts...)
	if f.Root == "" || f.Root == "/" {
		return p
	}
	return filepath.Join(f.Root, p)
}

const clockTicks = 100 // USER_HZ is 100 on every mainstream Linux build

var containerIDRe = regexp.MustCompile(`[0-9a-f]{64}`)

// BootTime returns when the machine booted. Process start times are counted
// from it, so it must be precise: btime in /proc/stat is cut to whole seconds,
// which can make a process look up to a second older than it is and break
// the match with the command that started it. now - /proc/uptime keeps the
// fraction.
func (f FS) BootTime() time.Time {
	if f.Root == "" || f.Root == "/" {
		if b, err := os.ReadFile("/proc/uptime"); err == nil {
			if fs := strings.Fields(string(b)); len(fs) > 0 {
				if up, err := strconv.ParseFloat(fs[0], 64); err == nil && up > 0 {
					return stableBoot(time.Now().Add(-time.Duration(up * float64(time.Second))))
				}
			}
		}
	}
	b, err := os.ReadFile(f.P("/proc/stat"))
	if err != nil {
		return time.Time{}
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "btime ") {
			n, _ := strconv.ParseInt(strings.TrimSpace(line[6:]), 10, 64)
			return time.Unix(n, 0)
		}
	}
	return time.Time{}
}

var (
	bootMu   sync.Mutex
	bootLast time.Time
)

// stableBoot returns the same boot time across scans unless the wall clock
// really moved (NTP step), so a process keeps one start time.
func stableBoot(t time.Time) time.Time {
	bootMu.Lock()
	defer bootMu.Unlock()
	if d := t.Sub(bootLast); bootLast.IsZero() || d > 500*time.Millisecond || d < -500*time.Millisecond {
		bootLast = t
	}
	return bootLast
}

var (
	selfCtrOnce sync.Once
	selfCtr     string
)

func (f FS) selfContainer() string {
	if f.Root != "" && f.Root != "/" {
		return ""
	}
	selfCtrOnce.Do(func() {
		if b, err := os.ReadFile("/proc/self/cgroup"); err == nil {
			_, _, selfCtr = parseCgroup(string(b))
		}
	})
	return selfCtr
}

// PIDs lists the numeric entries of /proc.
func (f FS) PIDs() []int {
	ents, err := os.ReadDir(f.P("/proc"))
	if err != nil {
		return nil
	}
	pids := make([]int, 0, len(ents))
	for _, e := range ents {
		if n, err := strconv.Atoi(e.Name()); err == nil {
			pids = append(pids, n)
		}
	}
	return pids
}

// Process reads one process. ok is false when the process is gone or is a
// kernel thread.
func (f FS) Process(pid int, boot time.Time) (model.Process, bool) {
	base := f.P("/proc", strconv.Itoa(pid))
	stat, err := os.ReadFile(filepath.Join(base, "stat"))
	if err != nil {
		return model.Process{}, false
	}
	p := model.Process{PID: pid, LoginUID: -1, SessionID: -1}
	// comm is wrapped in parentheses and may itself contain spaces or ')'.
	lp := bytes.IndexByte(stat, '(')
	rp := bytes.LastIndexByte(stat, ')')
	if lp < 0 || rp < lp {
		return p, false
	}
	p.Comm = string(stat[lp+1 : rp])
	fields := strings.Fields(string(stat[rp+1:]))
	// fields[0] is state (field 3 in proc(5)).
	if len(fields) < 20 {
		return p, false
	}
	p.PPID, _ = strconv.Atoi(fields[1])
	p.TTY, _ = strconv.Atoi(fields[4])
	flags, _ := strconv.ParseUint(fields[6], 10, 64)
	if flags&0x00200000 != 0 { // PF_KTHREAD
		return p, false
	}
	if st, err := strconv.ParseUint(fields[19], 10, 64); err == nil && !boot.IsZero() {
		p.Start = boot.Add(time.Duration(st) * time.Second / clockTicks)
	}
	if exe, err := os.Readlink(filepath.Join(base, "exe")); err == nil {
		if strings.HasSuffix(exe, " (deleted)") {
			p.Deleted = true
			exe = strings.TrimSuffix(exe, " (deleted)")
		}
		p.Exe = exe
	} else if pid == 2 || p.PPID == 2 {
		return p, false // kernel thread without the flag (very old kernels)
	}
	if cl, err := os.ReadFile(filepath.Join(base, "cmdline")); err == nil {
		// Secrets in arguments (curl -H "Authorization: ...", --password=...)
		// are hidden here, so no process command line is ever stored or shown with them.
		p.Cmdline, _ = secrets.Hide(strings.TrimSpace(strings.ReplaceAll(string(cl), "\x00", " ")))
	}
	if st, err := os.ReadFile(filepath.Join(base, "status")); err == nil {
		for _, line := range strings.Split(string(st), "\n") {
			if strings.HasPrefix(line, "Uid:") {
				fs := strings.Fields(line)
				if len(fs) >= 3 {
					p.UID, _ = strconv.Atoi(fs[2]) // effective uid
				}
				break
			}
		}
	}
	p.LoginUID = readAuditID(filepath.Join(base, "loginuid"))
	p.SessionID = readAuditID(filepath.Join(base, "sessionid"))
	if cg, err := os.ReadFile(filepath.Join(base, "cgroup")); err == nil {
		p.Cgroup, p.Unit, p.Container = parseCgroup(string(cg))
		// When the agent itself runs in a container, that container is "the host".
		if p.Container != "" && p.Container == f.selfContainer() {
			p.Container = ""
		}
	}
	if ns, err := os.Readlink(filepath.Join(base, "ns", "net")); err == nil {
		p.NetNS = parseNSInode(ns)
	}
	return p, true
}

func readAuditID(path string) int64 {
	b, err := os.ReadFile(path)
	if err != nil {
		return -1
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil || n == 4294967295 || n < 0 {
		return -1
	}
	return n
}

// parseCgroup returns the cgroup path, the systemd service unit and the
// container id found in /proc/<pid>/cgroup.
func parseCgroup(s string) (path, unit, container string) {
	for _, line := range strings.Split(strings.TrimSpace(s), "\n") {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			continue
		}
		// Prefer the unified hierarchy, then the systemd named hierarchy.
		if parts[0] == "0" || strings.Contains(parts[1], "name=systemd") || path == "" {
			path = parts[2]
		}
	}
	if id := containerIDRe.FindString(path); id != "" {
		container = id
	}
	if container == "" {
		segs := strings.Split(path, "/")
		for i := len(segs) - 1; i >= 0; i-- {
			if strings.HasSuffix(segs[i], ".service") {
				unit = segs[i]
				break
			}
		}
	}
	return path, unit, container
}

func parseNSInode(link string) uint64 {
	// "net:[4026531840]"
	i := strings.IndexByte(link, '[')
	j := strings.IndexByte(link, ']')
	if i < 0 || j <= i {
		return 0
	}
	n, _ := strconv.ParseUint(link[i+1:j], 10, 64)
	return n
}

// Processes reads every user-space process.
func (f FS) Processes() []model.Process {
	boot := f.BootTime()
	var out []model.Process
	for _, pid := range f.PIDs() {
		if p, ok := f.Process(pid, boot); ok {
			out = append(out, p)
		}
	}
	return out
}

// SocketInodes maps socket inode -> pid by walking /proc/<pid>/fd.
func (f FS) SocketInodes(pids []int) map[uint64]int {
	m := make(map[uint64]int)
	for _, pid := range pids {
		dir := f.P("/proc", strconv.Itoa(pid), "fd")
		d, err := os.Open(dir)
		if err != nil {
			continue
		}
		names, _ := d.Readdirnames(-1)
		d.Close()
		for _, n := range names {
			l, err := os.Readlink(filepath.Join(dir, n))
			if err != nil || !strings.HasPrefix(l, "socket:[") {
				continue
			}
			ino, err := strconv.ParseUint(l[8:len(l)-1], 10, 64)
			if err == nil {
				if _, seen := m[ino]; !seen {
					m[ino] = pid
				}
			}
		}
	}
	return m
}

// readLines is a small helper for line-oriented files.
func readLines(path string) ([]string, error) {
	fh, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer fh.Close()
	var lines []string
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	return lines, sc.Err()
}
