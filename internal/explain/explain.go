// Package explain says, in plain words, what a process is and whether it
// looks normal. It is built for someone who sees "kworker" or "multipathd" on
// a server for the first time and wants to know if they should worry.
package explain

import (
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/DhruvP2205/ghostline/internal/timefmt"
)

// Verdicts, from calm to alarming.
const (
	Normal     = "normal"     // a known program in its usual place
	Unknown    = "unknown"    // Ghostline does not know it, and nothing looks wrong
	WorthCheck = "check"      // something is unusual; worth a look
	Suspicious = "suspicious" // looks like malware or a disguise
)

// Signal is one observation behind the verdict.
type Signal struct {
	Level string `json:"level"` // good, info, warn, bad
	Text  string `json:"text"`
}

// Info is the explanation shown in the dashboard and the CLI.
type Info struct {
	Name     string   `json:"name"`
	What     string   `json:"what"`
	Category string   `json:"category"`
	Group    string   `json:"group"` // human name of the category
	Known    bool     `json:"known"`
	Verdict  string   `json:"verdict"`
	Headline string   `json:"headline"` // one line: what to make of it
	Signals  []Signal `json:"signals"`
	Package  string   `json:"package,omitempty"`
	Source   string   `json:"source"` // where What came from: team, ghostline, package, none
	Note     *Note    `json:"note,omitempty"`
	Origin   *Origin  `json:"origin,omitempty"`
	SHA256   string   `json:"sha256,omitempty"`
	Checks   []Check  `json:"checks"`
}

// Check is a read-only command a person can run to learn more.
type Check struct {
	Why string `json:"why"`
	Cmd string `json:"cmd"`
}

// Input is what we know about the process (or app) to explain.
type Input struct {
	Name      string // app label, e.g. "nginx", "python:http.server", "docker/web"
	AppKey    string // map key, e.g. "app:docker/web" (for team descriptions)
	Comm      string // kernel process name
	Exe       string // program path ("" for kernel threads)
	Cmdline   string
	PID       int
	PPID      int
	Parent    string // parent's process name
	User      string
	Unit      string // systemd unit
	Container string // container name or id when it runs in a container
	Image     string
	Start     time.Time
	Deleted   bool
	Ports     []int // ports it listens on
	Package   string
	Human     bool    // started from a captured human shell
	Note      *Note   // what your team wrote about it
	Origin    *Origin // the command that created the program file
	SHA256    string  // of the program file
	Now       time.Time
}

// Packages finds which installed package owns a file. It may be nil.
type Packages interface {
	Owner(path string) string
	Summary(pkg string) string
}

// Note is a description your team wrote for a program.
type Note struct {
	Text string    `json:"text"`
	By   string    `json:"by,omitempty"`
	At   time.Time `json:"at,omitempty"`
}

// Origin is the captured command that brought a program file onto the
// server (curl, wget, scp, git clone, cp, ...).
type Origin struct {
	CommandID int64     `json:"command_id"`
	Cmd       string    `json:"cmd"`
	User      string    `json:"user,omitempty"`
	SSHFrom   string    `json:"ssh_from,omitempty"`
	At        time.Time `json:"at"`
}

// Explain builds the explanation.
func Explain(in Input, pk Packages) Info {
	if in.Now.IsZero() {
		in.Now = time.Now()
	}
	name, script := names(in)
	out := Info{Name: name, Category: "unknown"}
	add := func(level, text string) { out.Signals = append(out.Signals, Signal{level, text}) }

	e, ok := lookup(name, in)
	if ok {
		out.Known = true
		out.What = e.What
		out.Category = e.Category
	}
	if script != "" {
		if se, found := known[script]; found {
			out.What = se.What
			out.Category = se.Category
			out.Known = true
		} else if ok {
			out.What = strings.TrimSuffix(e.What, ".") + ", running `" + script + "`."
		}
	}
	if in.Container != "" || in.Image != "" {
		if !out.Known {
			out.Category = "container"
		}
	}

	exe := in.Exe
	bad, warn := 0, 0

	// 1. Kernel thread impostors. Real kernel threads have no program file.
	if kt := kernelName(in.Comm); kt != "" || kernelName(filepath.Base(exe)) != "" || kernelName(name) != "" {
		if kt == "" {
			kt = kernelName(filepath.Base(exe))
		}
		if kt == "" {
			kt = kernelName(name)
		}
		if exe == "" && in.Cmdline == "" {
			out.Known, out.Category = true, "kernel"
			out.What = kernelWhat(kt)
			add("good", "Has no program file on disk, like every real kernel thread.")
		} else {
			bad++
			out.Category = "unknown"
			out.Known = false
			out.What = "It is named like a Linux kernel thread (" + kt + "), but it is a normal program file: " + exe + ". Real kernel threads have no program file and `ps` shows them in [brackets]."
			add("bad", "Disguised as a kernel thread. Crypto miners and backdoors use names like kworker so admins skip over them.")
		}
	}

	// 2. Where the program file is.
	switch {
	case exe == "":
	case in.Deleted:
		warn++
		add("warn", "Its program file was deleted after it started. Normal right after a package upgrade (restart it), but malware also deletes itself.")
	case strings.HasPrefix(exe, "/memfd:"):
		bad++
		add("bad", "Runs from memory only, with no file on disk. Fileless malware does this.")
	case hasPrefix(exe, dropDirs):
		bad++
		add("bad", "Runs from "+dirOf(exe, dropDirs)+", a folder anyone can write to. Installed software never runs from there.")
	case hiddenPart(exe) != "":
		warn++
		add("warn", "Runs from a hidden folder ("+hiddenPart(exe)+"). Hiding the program is a common malware trick, though some dev tools do it too.")
	case ok && len(e.Dirs) > 0 && !hasPrefix(exe, e.Dirs) && in.Container == "":
		bad++
		add("bad", "The real "+name+" lives in a system folder like /usr/sbin, but this one runs from "+filepath.Dir(exe)+". A program using a well-known name from the wrong place is a classic disguise.")
	case strings.HasPrefix(exe, "/opt/"):
		add("good", "Runs from "+filepath.Dir(exe)+"; /opt is the usual place for software installed outside the package manager.")
	case hasPrefix(exe, trustedDirs):
		add("good", "Runs from a system folder ("+filepath.Dir(exe)+").")
	case strings.HasPrefix(exe, "/home/") || strings.HasPrefix(exe, "/root/"):
		add("info", "Runs from a home folder, so a user installed or built it by hand.")
	default:
		add("info", "Runs from "+filepath.Dir(exe)+".")
	}

	// 3. Who installed it.
	pkg := in.Package
	if pkg == "" && pk != nil && exe != "" && in.Container == "" && !strings.HasPrefix(exe, "/memfd:") {
		pkg = pk.Owner(exe)
	}
	out.Package = pkg
	pkgSummary := ""
	if pkg != "" && pk != nil {
		pkgSummary = pk.Summary(pkg)
	}
	havePkgDB := pk != nil
	if a, ok := pk.(interface{ Available() bool }); ok {
		havePkgDB = a.Available()
	}
	switch {
	case in.Image != "":
		add("info", "Comes from the container image "+in.Image+".")
	case pkg != "":
		add("good", "Installed by the system package "+pkg+".")
	case exe != "" && in.Container == "" && havePkgDB && hasPrefix(exe, []string{"/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/"}):
		warn++
		add("warn", "Sits in a system folder but no installed package owns it. Someone copied it there by hand.")
	}

	// 3b. Who brought it here, when no package did.
	out.Origin, out.SHA256 = in.Origin, in.SHA256
	switch {
	case in.Origin != nil:
		o := in.Origin
		who := o.User
		if who == "" {
			who = "someone"
		}
		if o.SSHFrom != "" {
			who += " over SSH from " + o.SSHFrom
		}
		add("info", "Brought onto this server by "+who+" with `"+clip(o.Cmd, 120)+"` on "+timefmt.Short(o.At.Local())+".")
	case pkg == "" && in.Image == "" && in.Container == "" && exe != "" && !strings.HasPrefix(exe, "/memfd:"):
		add("info", "No package installed it and no captured command created it. It may predate Ghostline, or came by another route (a deploy tool, a copied disk, a script).")
	}

	// 4. How it was started.
	switch {
	case in.Unit != "" && !strings.HasPrefix(in.Unit, "session-") && !strings.HasPrefix(in.Unit, "user@"):
		add("good", "Started by systemd as the service "+in.Unit+".")
	case in.Human:
		add("info", "Started by a person from a terminal session.")
	case in.Container != "":
		add("info", "Runs inside a container.")
	case in.Parent != "":
		add("info", "Started by "+in.Parent+".")
	}
	if in.User == "root" && (bad > 0 || warn > 0) {
		add("warn", "Runs as root, so it can change anything on this server.")
	}
	if len(in.Ports) > 0 {
		ps := make([]string, len(in.Ports))
		for i, p := range in.Ports {
			ps[i] = strconv.Itoa(p)
		}
		add("info", "Accepts network connections on port "+strings.Join(ps, ", ")+".")
	}
	if miner.MatchString(in.Cmdline) {
		bad++
		add("bad", "Its command line looks like a crypto miner.")
	}

	// Where the description comes from: your team, then Ghostline's own
	// list, then the package's description.
	switch {
	case in.Note != nil && strings.TrimSpace(in.Note.Text) != "":
		out.Source, out.Note = "team", in.Note
		teamText := strings.TrimSuffix(strings.TrimSpace(in.Note.Text), ".") + "."
		switch {
		case bad > 0 && out.What != "":
			out.What = "Your team's description: " + teamText + " But Ghostline sees a problem: " + out.What
		case out.Known:
			out.What = teamText + " Ghostline adds: " + out.What
		default:
			out.What = teamText
		}
	case out.Known:
		out.Source = "ghostline"
	case pkgSummary != "":
		out.Source = "package"
		out.What = "From the " + pkg + " package: " + strings.TrimSuffix(pkgSummary, ".") + "."
	default:
		out.Source = "none"
	}
	if out.What == "" {
		out.What = "Ghostline has no description for \"" + name + "\". Use the checks below to see what it is and who started it."
	}

	switch {
	case bad > 0:
		out.Verdict = Suspicious
		out.Headline = "This looks like malware or a disguise. Find out who started it before doing anything else."
		if out.Source == "team" {
			out.Headline = "Your team described this program, but it looks wrong now. Check it before trusting the description."
		}
	case warn > 0:
		out.Verdict = WorthCheck
		out.Headline = "Probably fine, but something about it is unusual. Worth a quick look."
	case out.Source == "team":
		out.Verdict = Normal
		out.Headline = "Your team described this program, and nothing about it looks wrong."
	case out.Known:
		out.Verdict = Normal
		out.Headline = "A well-known program, running from where it should."
	case pkg != "":
		out.Verdict = Normal
		out.Headline = "Installed by a system package and running from where it should."
	default:
		out.Verdict = Unknown
		out.Headline = "Ghostline does not know this program. Nothing looks wrong, but check that you expected it."
		if in.Origin != nil {
			out.Headline = "Not a program Ghostline knows. Below is who brought it onto the server; check that it was expected."
		}
	}
	out.Group = Categories[out.Category]
	if out.Source == "team" && out.Category == "unknown" && bad == 0 {
		out.Group = "Your team's program"
	}
	out.Checks = checks(in, name, exe, pkg)
	return out
}

var miner = regexp.MustCompile(`(?i)(stratum\+(tcp|ssl)://|xmrig|--donate-level|cryptonight|randomx|minerd)`)

// names returns the name to look up and, for interpreters, the script.
func names(in Input) (name, script string) {
	label := strings.TrimPrefix(in.Name, "docker/")
	if i := strings.IndexByte(label, ':'); i > 0 {
		return label[:i], label[i+1:]
	}
	switch {
	case in.Comm != "":
		name = in.Comm
	case in.Exe != "":
		name = filepath.Base(in.Exe)
	default:
		name = label
	}
	if interpreters[strings.TrimRight(name, "0123456789.")] && in.Cmdline != "" {
		script = scriptOf(in.Cmdline)
	}
	return name, script
}

func lookup(name string, in Input) (entry, bool) {
	for _, n := range []string{name, filepath.Base(in.Exe), in.Comm, strings.TrimRight(name, "0123456789.")} {
		if n == "" {
			continue
		}
		if e, ok := known[n]; ok {
			return e, true
		}
	}
	if strings.HasPrefix(name, "postgres") {
		return known["postgres"], true
	}
	return entry{}, false
}

// scriptOf finds the script or module an interpreter runs.
func scriptOf(cmd string) string {
	f := strings.Fields(cmd)
	for i := 1; i < len(f); i++ {
		a := f[i]
		if a == "-m" && i+1 < len(f) {
			return f[i+1]
		}
		if a == "-jar" && i+1 < len(f) {
			return filepath.Base(f[i+1])
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		return filepath.Base(a)
	}
	return ""
}

// kernelName returns the kernel thread family a name belongs to, or "".
func kernelName(n string) string {
	if n == "" {
		return ""
	}
	n = strings.Trim(n, "[]")
	base := n
	if i := strings.IndexByte(base, '/'); i > 0 {
		base = base[:i]
	}
	base = strings.TrimRight(base, "0123456789")
	for _, k := range kernelThreads {
		if strings.HasSuffix(k, "_") || strings.HasSuffix(k, "/") {
			if strings.HasPrefix(n, k) {
				return strings.TrimRight(k, "_/")
			}
			continue
		}
		if base == k {
			return k
		}
	}
	return ""
}

func kernelWhat(k string) string {
	switch k {
	case "kworker":
		return "A kernel worker thread. The Linux kernel uses these for background jobs like writing data to disk and handling hardware events. There are always many of them."
	case "ksoftirqd":
		return "A kernel thread that finishes network and timer work when the CPU is busy. One per CPU core."
	case "kswapd":
		return "The kernel thread that frees memory by moving data to swap."
	case "jbd2":
		return "The kernel thread that keeps an ext4 disk's journal safe."
	case "migration":
		return "The kernel thread that moves programs between CPU cores. One per core."
	}
	return "An internal Linux kernel thread (" + k + "). It is part of the kernel itself, not a program anyone installed."
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n-1] + "…"
	}
	return s
}

func hasPrefix(s string, ps []string) bool {
	for _, p := range ps {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func dirOf(s string, ps []string) string {
	for _, p := range ps {
		if strings.HasPrefix(s, p) {
			return strings.TrimSuffix(p, "/")
		}
	}
	return filepath.Dir(s)
}

var devDotDirs = []string{"/.vscode-server/", "/.cursor-server/", "/.nvm/", "/.cargo/", "/.rustup/", "/.local/", "/.pyenv/", "/.sdkman/", "/.bun/", "/.deno/", "/.volta/", "/.npm/"}

func hiddenPart(exe string) string {
	for _, ok := range devDotDirs {
		if strings.Contains(exe, ok) {
			return ""
		}
	}
	for _, part := range strings.Split(exe, "/") {
		if strings.HasPrefix(part, ".") && part != "." && part != ".." {
			return part
		}
	}
	return ""
}

// checks lists safe, read-only commands that answer "what is this?".
func checks(in Input, name, exe, pkg string) []Check {
	var cs []Check
	if in.PID > 0 {
		p := strconv.Itoa(in.PID)
		cs = append(cs,
			Check{"Who runs it, since when, and its full command", "ps -o pid,ppid,user,lstart,args -p " + p},
			Check{"Its parent chain (what started it)", "pstree -aps " + p},
			Check{"The real program file behind the name", "ls -l /proc/" + p + "/exe"},
			Check{"Its network connections", "ss -tupnp | grep 'pid=" + p + ",'"},
		)
		if in.Container == "" {
			cs = append(cs, Check{"Which service (if any) owns it", "systemctl status " + p})
		}
	}
	if exe != "" && in.Container == "" && !strings.HasPrefix(exe, "/memfd:") {
		if pkg == "" {
			cs = append(cs, Check{"Which package installed it (none means copied by hand)", "dpkg -S " + exe + " 2>/dev/null || rpm -qf " + exe})
		}
		cs = append(cs, Check{"File type and fingerprint, to search online", "file " + exe + " && sha256sum " + exe})
	}
	if in.Container != "" {
		cs = append(cs, Check{"Container details", "docker inspect " + in.Container})
	}
	if name != "" && !strings.ContainsAny(name, " /'\"") {
		cs = append(cs, Check{"The manual page, if it has one", "man " + name})
	}
	return cs
}

// Names lists every program name in the knowledge base (for tests and docs).
func Names() []string {
	out := make([]string, 0, len(known))
	for k := range known {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Disguise reports whether a process uses a name that is not its own: a
// kernel thread name on a normal program, or a well-known daemon name run
// from outside the system folders. It returns a short reason, or "".
func Disguise(comm, exe string, inContainer bool) string {
	if exe == "" || strings.HasPrefix(exe, "/memfd:") {
		return ""
	}
	if kt := kernelName(comm); kt != "" {
		return "named like the kernel thread " + kt + " but runs the program " + exe
	}
	if kt := kernelName(filepath.Base(exe)); kt != "" {
		return "named like the kernel thread " + kt + " but runs the program " + exe
	}
	if inContainer {
		return ""
	}
	for _, n := range []string{comm, filepath.Base(exe)} {
		if e, ok := known[n]; ok && len(e.Dirs) > 0 && !hasPrefix(exe, e.Dirs) && !strings.HasPrefix(exe, "/home/") {
			return "uses the name of the system program " + n + " but runs from " + filepath.Dir(exe)
		}
	}
	return ""
}
