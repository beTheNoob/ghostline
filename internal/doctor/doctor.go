// Package doctor reports which Ghostline features work on this machine and why not.
package doctor

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/DhruvP2205/ghostline/internal/capture"
	"github.com/DhruvP2205/ghostline/internal/collect"
	"github.com/DhruvP2205/ghostline/internal/config"
	"github.com/DhruvP2205/ghostline/internal/ebpf"
	"github.com/DhruvP2205/ghostline/internal/install"
	"github.com/DhruvP2205/ghostline/internal/store"
)

// Check is one line of the report.
type Check struct {
	Name   string `json:"name"`
	Status string `json:"status"` // ok, warn, fail
	Detail string `json:"detail"`
	Fix    string `json:"fix,omitempty"`
}

// Runtime is what the running agent knows (nil when run from the CLI).
type Runtime struct {
	EBPF       string // "on", or the reason it is off
	Fanotify   bool
	Inotify    bool
	LastScan   time.Time
	ScanMillis int64
}

// Run performs every check.
func Run(cfg *config.Config, rt *Runtime) []Check {
	var out []Check
	add := func(name, status, detail, fix string) {
		out = append(out, Check{Name: name, Status: status, Detail: detail, Fix: fix})
	}

	if os.Geteuid() == 0 {
		add("Running as root", "ok", "Needed to see every process, socket and crontab.", "")
	} else {
		add("Running as root", "fail", "Without root, other users' processes, sockets and crontabs are hidden.", "sudo ghostline doctor")
	}

	rel := ebpf.KernelRelease()
	add("Kernel", "ok", rel, "")

	// /proc visibility (hidepid hides other users' processes).
	if b, err := os.ReadFile("/proc/self/mountinfo"); err == nil && strings.Contains(string(b), "hidepid=") && os.Geteuid() != 0 {
		add("/proc visibility", "warn", "/proc is mounted with hidepid; only root sees all processes.", "run as root")
	} else {
		n := len(collect.FS{}.PIDs())
		add("/proc visibility", "ok", fmt.Sprintf("%d processes visible", n), "")
	}

	// eBPF
	if rt != nil && rt.EBPF != "" {
		if rt.EBPF == "on" {
			add("eBPF mode", "ok", "Probes attached: process exec and TCP connect are seen as they happen, even if they last under a second.", "")
		} else {
			add("eBPF mode", "warn", "Off: "+rt.EBPF+". Using /proc polling, which can miss connections shorter than the poll interval.", "")
		}
	} else if ok, why := ebpf.Supported(); ok {
		if p, err := ebpf.Start(ebpf.Handlers{}); err == nil {
			p.Close()
			add("eBPF mode", "ok", "Probes load and attach on this kernel.", "")
		} else {
			if cfg.EBPF == "on" {
				add("eBPF mode", "fail", "Required by the config (\"ebpf\": \"on\"), but loading failed: "+err.Error()+". The agent will not start.", `set "ebpf": "auto" in /etc/ghostline/config.json to fall back to /proc polling`)
			} else {
				add("eBPF mode", "warn", "Supported kernel, but loading failed: "+err.Error()+". Falls back to /proc polling.", "check that tracefs is mounted: mount -t tracefs nodev /sys/kernel/tracing")
			}
		}
	} else {
		add("eBPF mode", "warn", why+". Falls back to /proc polling every "+cfg.PollInterval.String()+".", "")
	}

	// fanotify
	if rt != nil {
		if rt.Fanotify {
			add("File writer tracking", "ok", "fanotify active: file changes are linked to the exact process that wrote them.", "")
		} else {
			add("File writer tracking", "warn", "fanotify unavailable: the writer is inferred from captured commands running at that moment.", "")
		}
		if rt.Inotify {
			add("File change detection", "ok", "inotify active on crontabs, passwd, authorized_keys, units and watched files.", "")
		} else {
			add("File change detection", "fail", "inotify unavailable: file changes are only seen on the next scan.", "")
		}
	} else if fd, err := unix.FanotifyInit(unix.FAN_CLASS_NOTIF, unix.O_RDONLY); err == nil {
		unix.Close(fd)
		add("File writer tracking", "ok", "fanotify available.", "")
	} else {
		add("File writer tracking", "warn", "fanotify unavailable ("+err.Error()+"): the writer is inferred from captured commands.", "")
	}

	// Docker
	if _, err := os.Stat(collect.DockerSocket); err == nil {
		if d := collect.NewDocker(collect.DockerSocket); d != nil {
			if cs, err := d.Containers(); err == nil {
				add("Docker", "ok", fmt.Sprintf("Docker API reachable, %d running containers. Containers are watched from the host; nothing is installed inside them.", len(cs)), "")
			} else {
				add("Docker", "warn", "Socket exists but the API failed: "+err.Error(), "")
			}
		}
	} else {
		add("Docker", "ok", "Not installed (container grouping is skipped).", "")
	}

	// Init system
	switch install.DetectInit() {
	case "systemd":
		add("Service manager", "ok", "systemd", "")
	case "openrc":
		add("Service manager", "ok", "OpenRC (Alpine)", "")
	default:
		add("Service manager", "warn", "No systemd or OpenRC found; run `ghostline agent` under your own supervisor.", "")
	}

	// Shell hook
	hookFiles := []string{"/etc/profile.d/ghostline.sh"}
	for _, rc := range install.ShellRCFiles() {
		hookFiles = append(hookFiles, rc)
	}
	var have, missing []string
	for _, f := range hookFiles {
		b, err := os.ReadFile(f)
		if err == nil && strings.Contains(string(b), "ghostline") {
			have = append(have, f)
		} else if err == nil || f == "/etc/profile.d/ghostline.sh" {
			missing = append(missing, f)
		}
	}
	if len(have) > 0 && len(missing) == 0 {
		add("Command capture hook", "ok", "Installed in "+strings.Join(have, ", ")+". New bash and zsh shells (including sudo -i and su) are captured.", "")
	} else if len(have) > 0 {
		add("Command capture hook", "warn", "Installed in "+strings.Join(have, ", ")+" but not in "+strings.Join(missing, ", "), "sudo ghostline install --hook-only")
	} else {
		add("Command capture hook", "fail", "Not installed: changes can't be linked to commands.", "sudo ghostline install --hook-only")
	}
	if _, err := exec.LookPath("zsh"); err == nil {
		add("zsh", "ok", "zsh found; the zsh hook is installed alongside bash.", "")
	}
	if b, err := os.ReadFile("/etc/passwd"); err == nil {
		if users := UncapturedShells(string(b)); len(users) > 0 {
			add("Login shells", "warn", "Commands typed in these login shells are not captured (only bash and zsh are): "+strings.Join(users, ", ")+
				". Changes they make are still seen and traced through the process tree.", "chsh -s /bin/bash <user>")
		} else {
			add("Login shells", "ok", "Every login account uses bash or zsh, so typed commands are captured.", "")
		}
	}
	if fi, err := os.Stat(capture.SpoolDir); err == nil {
		mode := fi.Mode()
		if mode&os.ModeSticky != 0 && mode.Perm() == 0o733 {
			add("Command spool", "ok", capture.SpoolDir+" (mode 1733: shells can append, nobody can list or read others' files)", "")
		} else {
			add("Command spool", "warn", fmt.Sprintf("%s has mode %v; expected 1733", capture.SpoolDir, mode), "chmod 1733 "+capture.SpoolDir)
		}
	} else {
		add("Command spool", "fail", capture.SpoolDir+" missing", "sudo ghostline install --hook-only")
	}

	// Database
	if fi, err := os.Stat(cfg.DB); err == nil {
		add("Database", "ok", fmt.Sprintf("%s (%.1f MB)", cfg.DB, float64(fi.Size())/1e6), "")
		if st, err := store.Open(cfg.DB); err == nil {
			r, err := st.VerifyAudit()
			st.Close()
			switch {
			case err != nil:
				add("Audit log", "warn", "could not check: "+err.Error(), "ghostline audit verify")
			case r.OK:
				add("Audit log", "ok", fmt.Sprintf("%d entries, hash chain intact. Head %s", r.Entries, short(r.Head)), "")
			default:
				add("Audit log", "fail", fmt.Sprintf("BROKEN at entry %d: %s", r.BrokenAt, r.Problem), "ghostline audit list --from "+fmt.Sprint(r.BrokenAt))
			}
		}
	} else {
		add("Database", "warn", cfg.DB+" not created yet (the agent creates it on start)", "")
	}

	// Agent
	if rt != nil {
		add("Agent", "ok", fmt.Sprintf("Running; last scan %s ago, took %d ms", time.Since(rt.LastScan).Round(time.Second), rt.ScanMillis), "")
	} else if c, err := net.DialTimeout("tcp", cfg.Listen, 500*time.Millisecond); err == nil {
		c.Close()
		add("Agent", "ok", "Dashboard answering on "+cfg.Listen, "")
	} else {
		add("Agent", "fail", "Not reachable on "+cfg.Listen, "sudo systemctl start ghostline   (or: sudo ghostline agent)")
	}

	// Alerts
	ch := []string{}
	if cfg.SMTP != nil && cfg.SMTP.Host != "" {
		ch = append(ch, "email via "+cfg.SMTP.Host)
	}
	for _, w := range cfg.Webhooks {
		ch = append(ch, "webhook ("+orDefault(w.Format, "json")+")")
	}
	if len(ch) > 0 {
		add("Alert channels", "ok", strings.Join(ch, ", ")+"; minimum severity "+cfg.NotifyMin, "ghostline alert test")
	} else {
		add("Alert channels", "warn", "Only the dashboard inbox and CLI. Add smtp or webhooks to "+config.DefaultPath+" for push alerts.", "")
	}

	if cfg.Token == "" && !strings.HasPrefix(cfg.Listen, "127.") && !strings.HasPrefix(cfg.Listen, "localhost") {
		add("Dashboard access", "fail", "Listening on "+cfg.Listen+" without a token.", "set \"token\" in "+config.DefaultPath)
	} else {
		add("Dashboard access", "ok", "Listening on "+cfg.Listen+" with token authentication.", "")
	}
	var st syscall.Statfs_t
	if syscall.Statfs("/var/lib", &st) == nil {
		free := float64(st.Bavail) * float64(st.Bsize) / 1e9
		if free < 0.5 {
			add("Disk space", "warn", fmt.Sprintf("%.1f GB free in /var/lib", free), "")
		}
	}
	return out
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// short trims a "seq:hash" head for display.
func short(head string) string {
	if len(head) > 24 {
		return head[:24] + "…"
	}
	return head
}

// UncapturedShells lists login accounts (root and uid 1000+) whose shell
// the hook cannot capture, as "user (shell)". Accounts that cannot log in
// (nologin, false) are skipped.
func UncapturedShells(passwd string) []string {
	var out []string
	for _, line := range strings.Split(passwd, "\n") {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) < 7 || strings.HasPrefix(f[0], "#") {
			continue
		}
		uid := 0
		if _, err := fmt.Sscan(f[2], &uid); err != nil || (uid != 0 && (uid < 1000 || uid == 65534)) {
			continue
		}
		shell := f[6]
		base := shell[strings.LastIndex(shell, "/")+1:]
		switch base {
		case "bash", "zsh", "nologin", "false", "sync", "halt", "shutdown", "":
			continue
		}
		out = append(out, f[0]+" ("+shell+")")
	}
	return out
}
