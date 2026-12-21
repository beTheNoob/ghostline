// Package install sets Ghostline up on a server in one command: binary,
// background service (systemd or OpenRC), shell hook and config.
package install

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/DhruvP2205/ghostline/internal/timefmt"

	"github.com/DhruvP2205/ghostline/internal/capture"
	"github.com/DhruvP2205/ghostline/internal/config"
	"github.com/DhruvP2205/ghostline/internal/store"
)

// Paths used by the installer.
const (
	BinPath     = "/usr/local/bin/ghostline"
	ProfileHook = "/etc/profile.d/ghostline.sh"
	UnitPath    = "/etc/systemd/system/ghostline.service"
	OpenRCPath  = "/etc/init.d/ghostline"
	DataDir     = "/var/lib/ghostline"
	markBegin   = Marker
	// Marker starts the block Ghostline adds to shell startup files.
	Marker  = "# >>> ghostline >>>"
	markEnd = "# <<< ghostline <<<"
)

// Options for Install.
type Options struct {
	LearnFor  time.Duration
	Listen    string
	NoService bool
	HookOnly  bool
	Relearn   bool
	Out       io.Writer
}

// DetectInit returns systemd, openrc or "".
func DetectInit() string {
	if fi, err := os.Stat("/run/systemd/system"); err == nil && fi.IsDir() {
		return "systemd"
	}
	for _, p := range []string{"/sbin/openrc-run", "/sbin/openrc", "/usr/sbin/openrc"} {
		if _, err := os.Stat(p); err == nil {
			return "openrc"
		}
	}
	return ""
}

// ShellRCFiles returns the system-wide interactive rc files that exist.
func ShellRCFiles() []string {
	var out []string
	for _, f := range []string{"/etc/bash.bashrc", "/etc/bashrc", "/etc/zsh/zshrc", "/etc/zshrc"} {
		if _, err := os.Stat(f); err == nil {
			out = append(out, f)
		}
	}
	return out
}

// Install performs the full install. It is idempotent.
func Install(o Options) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("install needs root: run with sudo")
	}
	out := o.Out
	if out == nil {
		out = os.Stdout
	}
	step := func(format string, a ...any) { fmt.Fprintf(out, "  ✓ "+format+"\n", a...) }

	if err := InstallHook(); err != nil {
		return err
	}
	step("shell hook for bash and zsh (%s and system rc files)", ProfileHook)
	if o.HookOnly {
		return nil
	}

	self, err := os.Executable()
	if err != nil {
		return err
	}
	self, _ = filepath.EvalSymlinks(self)
	if self != BinPath {
		if err := copyFile(self, BinPath, 0o755); err != nil {
			return fmt.Errorf("copy binary: %w", err)
		}
	}
	step("binary at %s", BinPath)

	if err := os.MkdirAll(DataDir, 0o700); err != nil {
		return err
	}
	cfg, err := config.Load(config.DefaultPath)
	if err != nil {
		return err
	}
	_, statErr := os.Stat(config.DefaultPath)
	if cfg.Token == "" {
		cfg.Token = RandomToken()
	}
	if o.Listen != "" {
		cfg.Listen = o.Listen
	}
	if o.LearnFor > 0 {
		cfg.LearnFor.Duration = o.LearnFor
	}
	if err := cfg.Save(config.DefaultPath); err != nil {
		return err
	}
	if os.IsNotExist(statErr) {
		step("config at %s", config.DefaultPath)
	} else {
		step("config kept at %s", config.DefaultPath)
	}

	st, err := store.Open(cfg.DB)
	if err != nil {
		return err
	}
	if st.LearnUntil().IsZero() || o.Relearn {
		_ = st.SetLearnUntil(time.Now().Add(cfg.LearnFor.Duration))
	}
	learnUntil := st.LearnUntil()
	st.Close()
	step("learning what is normal until %s", timefmt.WeekdayClock(learnUntil.Local()))

	if !o.NoService {
		switch DetectInit() {
		case "systemd":
			if err := os.WriteFile(UnitPath, []byte(SystemdUnit), 0o644); err != nil {
				return err
			}
			for _, args := range [][]string{{"daemon-reload"}, {"enable", "--now", "ghostline.service"}, {"restart", "ghostline.service"}} {
				if b, err := exec.Command("systemctl", args...).CombinedOutput(); err != nil {
					return fmt.Errorf("systemctl %s: %v: %s", strings.Join(args, " "), err, b)
				}
			}
			step("systemd service ghostline.service enabled and started")
		case "openrc":
			if err := os.WriteFile(OpenRCPath, []byte(OpenRCScript), 0o755); err != nil {
				return err
			}
			_ = exec.Command("rc-update", "add", "ghostline", "default").Run()
			if b, err := exec.Command("rc-service", "ghostline", "restart").CombinedOutput(); err != nil {
				return fmt.Errorf("rc-service: %v: %s", err, b)
			}
			step("OpenRC service ghostline added and started")
		default:
			fmt.Fprintf(out, "  ! no systemd or OpenRC found: start the agent yourself with `%s agent &`\n", BinPath)
		}
	}
	return nil
}

// InstallHook writes the shell hook and spool directory.
func InstallHook() error {
	if err := os.MkdirAll(capture.HookDir, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(capture.HookDir, "hook.bash"), []byte(capture.BashHook), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(capture.HookDir, "hook.zsh"), []byte(capture.ZshHook), 0o644); err != nil {
		return err
	}
	if err := os.MkdirAll(capture.SpoolDir, 0o733); err != nil {
		return err
	}
	_ = os.Chmod(filepath.Dir(capture.SpoolDir), 0o711) // /var/lib/ghostline: traversable, not listable
	if err := os.Chmod(capture.SpoolDir, os.ModeSticky|0o733); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(ProfileHook), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(ProfileHook, []byte(capture.Loader), 0o644); err != nil {
		return err
	}
	for _, rc := range ShellRCFiles() {
		if err := addBlock(rc, capture.Loader); err != nil {
			return err
		}
	}
	return nil
}

// Uninstall removes the service and hook. Data is kept unless purge.
func Uninstall(purge bool, out io.Writer) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("uninstall needs root: run with sudo")
	}
	switch DetectInit() {
	case "systemd":
		_ = exec.Command("systemctl", "disable", "--now", "ghostline.service").Run()
		_ = os.Remove(UnitPath)
		_ = exec.Command("systemctl", "daemon-reload").Run()
	case "openrc":
		_ = exec.Command("rc-service", "ghostline", "stop").Run()
		_ = exec.Command("rc-update", "del", "ghostline", "default").Run()
		_ = os.Remove(OpenRCPath)
	}
	fmt.Fprintln(out, "  ✓ service removed")
	_ = os.Remove(ProfileHook)
	for _, rc := range ShellRCFiles() {
		_ = removeBlock(rc)
	}
	_ = os.RemoveAll(capture.HookDir)
	fmt.Fprintln(out, "  ✓ shell hook removed (open shells keep it until they exit)")
	if purge {
		_ = os.RemoveAll(DataDir)
		_ = os.RemoveAll(filepath.Dir(config.DefaultPath))
		fmt.Fprintln(out, "  ✓ data and config deleted")
	} else {
		fmt.Fprintf(out, "  • data kept in %s and %s (use --purge to delete)\n", DataDir, config.DefaultPath)
	}
	_ = os.Remove(BinPath)
	fmt.Fprintln(out, "  ✓ binary removed")
	return nil
}

func addBlock(path, body string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	s := string(b)
	block := markBegin + "\n" + body + markEnd + "\n"
	if i := strings.Index(s, markBegin); i >= 0 {
		j := strings.Index(s[i:], markEnd)
		if j >= 0 {
			s = s[:i] + block + strings.TrimPrefix(s[i+j+len(markEnd):], "\n")
			return os.WriteFile(path, []byte(s), 0o644)
		}
	}
	if !strings.HasSuffix(s, "\n") && s != "" {
		s += "\n"
	}
	return os.WriteFile(path, []byte(s+block), 0o644)
}

func removeBlock(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	s := string(b)
	i := strings.Index(s, markBegin)
	if i < 0 {
		return nil
	}
	j := strings.Index(s[i:], markEnd)
	if j < 0 {
		return nil
	}
	s = s[:i] + strings.TrimPrefix(s[i+j+len(markEnd):], "\n")
	return os.WriteFile(path, []byte(s), 0o644)
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".new"
	outF, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(outF, in); err != nil {
		outF.Close()
		return err
	}
	if err := outF.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, dst) // atomic, works while the old binary runs
}

// RandomToken returns a 128-bit hex token.
func RandomToken() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// SystemdUnit runs the agent.
const SystemdUnit = `[Unit]
Description=Ghostline: what changed on this server, and who changed it
Documentation=https://github.com/DhruvP2205/ghostline
After=network-online.target docker.service
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/ghostline agent
Restart=always
RestartSec=2
LimitMEMLOCK=infinity
Nice=5
# The agent only reads the system; it writes to its own data directory.
ProtectHome=read-only
ProtectSystem=full
ReadWritePaths=/var/lib/ghostline /etc/ghostline

[Install]
WantedBy=multi-user.target
`

// OpenRCScript runs the agent on Alpine.
const OpenRCScript = `#!/sbin/openrc-run
name="ghostline"
description="Ghostline server change tracker"
command="/usr/local/bin/ghostline"
command_args="agent"
# supervise-daemon restarts the agent if it dies, like Restart=always in systemd.
supervisor="supervise-daemon"
respawn_delay=2
respawn_max=0
output_log="/var/log/ghostline.log"
error_log="/var/log/ghostline.log"
depend() {
	need net
	after docker
}
`
