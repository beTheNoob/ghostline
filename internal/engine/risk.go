package engine

import (
	"fmt"
	"github.com/DhruvP2205/ghostline/internal/explain"
	"net"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/DhruvP2205/ghostline/internal/graph"
	"github.com/DhruvP2205/ghostline/internal/model"
)

// Risk rule ids. These fire with no baseline, so a server that was already
// compromised at install time is still caught.
const (
	RuleExecFromTmp   = "exec-from-tmp"
	RuleDeletedExe    = "deleted-exe"
	RuleWebShell      = "webserver-shell"
	RuleReverseShell  = "reverse-shell"
	RuleMiner         = "crypto-miner"
	RuleBadPort       = "suspicious-port"
	RuleBadIP         = "known-bad-ip"
	RuleUID0          = "uid0-user"
	RuleCronDownload  = "cron-download-exec"
	RuleDBExposed     = "database-exposed"
	RuleHiddenExe     = "hidden-exe"
	RuleWidenedListen = "listener-widened"
	RuleMasquerade    = "masquerade"
)

// RiskRule documents a rule for `ghostline rules` and the dashboard.
type RiskRule struct {
	ID       string         `json:"id"`
	Severity model.Severity `json:"severity"`
	Text     string         `json:"text"`
}

// RiskRules lists every built-in rule.
var RiskRules = []RiskRule{
	{RuleExecFromTmp, model.SevCritical, "A process is running from /tmp, /var/tmp or /dev/shm"},
	{RuleDeletedExe, model.SevWarning, "A process is running from a file that was deleted from disk"},
	{RuleWebShell, model.SevCritical, "A web server (nginx, apache, php-fpm, ...) started a shell"},
	{RuleReverseShell, model.SevCritical, "A command line looks like a reverse shell (bash -i >& /dev/tcp, nc -e, ...)"},
	{RuleMiner, model.SevCritical, "A process looks like a crypto miner (xmrig, stratum+tcp, ...)"},
	{RuleBadPort, model.SevCritical, "An outbound connection to a port used by backdoors, IRC or mining pools"},
	{RuleBadIP, model.SevCritical, "An outbound connection to an IP on the blocklist"},
	{RuleUID0, model.SevCritical, "A user other than root has UID 0"},
	{RuleCronDownload, model.SevCritical, "A cron job downloads and runs a script (curl | sh, wget -O- | bash, base64 -d | sh)"},
	{RuleDBExposed, model.SevWarning, "A database or cache listens on all interfaces"},
	{RuleHiddenExe, model.SevWarning, "A process runs from a hidden file or directory"},
	{RuleWidenedListen, model.SevWarning, "A service that listened on localhost now listens on all interfaces"},
	{RuleMasquerade, model.SevCritical, "A program disguises itself with a kernel thread name (kworker, ...) or a system daemon name run from the wrong folder"},
}

var (
	tmpDirs    = []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/"}
	webServers = map[string]bool{"nginx": true, "apache2": true, "httpd": true, "php-fpm": true, "lighttpd": true, "caddy": true, "tomcat": true, "uwsgi": true, "gunicorn": true}
	shells     = map[string]bool{"sh": true, "bash": true, "dash": true, "zsh": true, "ash": true, "ksh": true, "fish": true, "busybox": true}
	badPorts   = map[int]string{4444: "Metasploit default", 1337: "common backdoor", 31337: "common backdoor", 6666: "IRC", 6667: "IRC", 6668: "IRC", 6669: "IRC", 5555: "mining pool / adb", 3333: "mining pool (stratum)", 14444: "mining pool (stratum)", 45700: "mining pool (stratum)", 9050: "Tor SOCKS", 9001: "Tor relay"}
	dbPorts    = map[int]string{3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 27017: "MongoDB", 9200: "Elasticsearch", 11211: "Memcached", 5984: "CouchDB", 2379: "etcd"}
	reverseRe  = regexp.MustCompile(`(?i)(/dev/(tcp|udp)/[0-9a-z.\-]+/[0-9]+|\b(nc|ncat|netcat)\b.*\s-(e|c)\s|socat\b.*exec:|\bpty\.spawn\(|socket\.socket\(.*connect\(|\bmkfifo\b.*\b(nc|ncat)\b|\bsh\s+-i\b.*[<>]&)`)
	minerRe    = regexp.MustCompile(`(?i)(xmrig|minerd|cpuminer|cryptonight|stratum\+(tcp|ssl)://|nicehash|--donate-level)`)
	cronDownRe = regexp.MustCompile(`(?i)((curl|wget|fetch|lwp-download)\b[^|;]*\|\s*(sudo\s+)?(ba|da|z|k)?sh\b|base64\s+(-d|--decode)[^|]*\|\s*(ba|da|z)?sh\b|/dev/tcp/|(curl|wget)\b.*-[oO]\s*/(tmp|dev/shm|var/tmp)/\S+.*(&&|;)\s*(chmod|sh|bash|\./|/tmp|/dev/shm)|python[23]?\s+-c\s+.*(urllib|requests|socket))`)
)

// RiskInput is everything the rules look at.
type RiskInput struct {
	Raw      *model.Raw
	Result   *graph.Result
	Exec     []model.Process // short-lived processes seen by eBPF since the last scan
	Cache    *ProcCache
	BadIPs   map[string]bool
	BadNets  []*net.IPNet
	Previous map[string]model.Entity
}

// Risks evaluates the built-in rules.
func Risks(in RiskInput) []model.Finding {
	var out []model.Finding
	seen := map[string]bool{}
	add := func(f model.Finding) {
		if !seen[f.Key] {
			seen[f.Key] = true
			out = append(out, f)
		}
	}
	exeOf := map[int]string{}
	for _, p := range in.Raw.Processes {
		exeOf[p.PID] = p.Exe
	}
	for _, p := range in.Exec {
		exeOf[p.PID] = p.Exe
	}
	appEntity := func(pid int) model.Entity {
		if key, ok := in.Result.AppOf[pid]; ok {
			if e, ok := in.Result.Entities[key]; ok {
				return e
			}
			label := strings.TrimPrefix(strings.TrimPrefix(key, "app:"), "docker/")
			return model.Entity{Key: key, Kind: model.KindApp, Label: label, App: key, PIDs: []int{pid},
				Attrs: map[string]string{"exe": exeOf[pid]}}
		}
		return model.Entity{Key: "pid:" + strconv.Itoa(pid), Kind: model.KindApp, Label: "pid " + strconv.Itoa(pid), PIDs: []int{pid},
			Attrs: map[string]string{"exe": exeOf[pid]}}
	}

	procs := append([]model.Process{}, in.Raw.Processes...)
	procs = append(procs, in.Exec...)
	byPID := map[int]model.Process{}
	for _, p := range in.Raw.Processes {
		byPID[p.PID] = p
	}
	parentOf := func(p model.Process) (model.Process, bool) {
		if pp, ok := byPID[p.PPID]; ok {
			return pp, true
		}
		if in.Cache != nil {
			return in.Cache.Get(p.PPID)
		}
		return model.Process{}, false
	}

	for _, p := range procs {
		ent := appEntity(p.PID)
		ent.PIDs = []int{p.PID}
		exe := p.Exe
		for _, d := range tmpDirs {
			if strings.HasPrefix(exe, d) {
				add(model.Finding{Key: "risk:" + RuleExecFromTmp + ":" + exe, Rule: RuleExecFromTmp, Severity: model.SevCritical,
					Title:  fmt.Sprintf("Process running from %s: %s", strings.TrimSuffix(d, "/"), exe),
					Detail: fmt.Sprintf("pid %d (%s) runs %s. Legitimate software is almost never run from a temp directory; droppers and miners are.", p.PID, p.Comm, exe),
					Entity: ent})
			}
		}
		if p.Deleted && exe != "" && !strings.HasPrefix(exe, "/memfd:") {
			add(model.Finding{Key: "risk:" + RuleDeletedExe + ":" + exe, Rule: RuleDeletedExe, Severity: model.SevWarning,
				Title:  "Process running from a deleted file: " + exe,
				Detail: fmt.Sprintf("pid %d (%s). This is normal right after a package upgrade (restart the service), but malware also deletes itself after starting.", p.PID, p.Comm),
				Entity: ent})
		}
		if strings.HasPrefix(exe, "/memfd:") {
			add(model.Finding{Key: "risk:" + RuleDeletedExe + ":memfd:" + p.Comm, Rule: RuleDeletedExe, Severity: model.SevCritical,
				Title:  "Process running from memory only (memfd): " + strings.TrimPrefix(exe, "/memfd:"),
				Detail: fmt.Sprintf("pid %d has no file on disk. Fileless malware uses this.", p.PID), Entity: ent})
		}
		if why := explain.Disguise(p.Comm, exe, p.Container != ""); why != "" && !p.Deleted {
			add(model.Finding{Key: "risk:" + RuleMasquerade + ":" + exe, Rule: RuleMasquerade, Severity: model.SevCritical,
				Title:  fmt.Sprintf("Disguised process %s: %s", p.Comm, why),
				Detail: fmt.Sprintf("pid %d %s. Real kernel threads have no program file, and real system daemons run from system folders. Malware picks familiar names so admins skip over it.", p.PID, why),
				Entity: ent})
		}
		if hiddenPath(exe) {
			add(model.Finding{Key: "risk:" + RuleHiddenExe + ":" + exe, Rule: RuleHiddenExe, Severity: model.SevWarning,
				Title:  "Process running from a hidden path: " + exe,
				Detail: fmt.Sprintf("pid %d (%s)", p.PID, p.Comm), Entity: ent})
		}
		if shells[p.Comm] {
			if pp, ok := parentOf(p); ok && webServers[baseComm(pp)] {
				add(model.Finding{Key: "risk:" + RuleWebShell + ":" + baseComm(pp), Rule: RuleWebShell, Severity: model.SevCritical,
					Title:  fmt.Sprintf("Web server %s started a shell", baseComm(pp)),
					Detail: fmt.Sprintf("%s (pid %d) started %s (pid %d): %s. This is the classic sign of a web shell or remote code execution.", pp.Comm, pp.PID, p.Comm, p.PID, p.Cmdline),
					Entity: appEntity(pp.PID)})
			}
		}
		if reverseRe.MatchString(p.Cmdline) {
			add(model.Finding{Key: "risk:" + RuleReverseShell + ":" + ent.Key, Rule: RuleReverseShell, Severity: model.SevCritical,
				Title: "Possible reverse shell: " + truncate(p.Cmdline, 80), Detail: fmt.Sprintf("pid %d: %s", p.PID, p.Cmdline), Entity: ent})
		}
		if minerRe.MatchString(p.Cmdline) || minerRe.MatchString(p.Comm) {
			add(model.Finding{Key: "risk:" + RuleMiner + ":" + ent.Key, Rule: RuleMiner, Severity: model.SevCritical,
				Title: "Possible crypto miner: " + p.Comm, Detail: fmt.Sprintf("pid %d: %s", p.PID, p.Cmdline), Entity: ent})
		}
	}

	for _, e := range in.Result.Entities {
		switch e.Kind {
		case model.KindOutbound:
			port, _ := strconv.Atoi(e.Attrs["port"])
			ip := e.Attrs["ip"]
			if why, ok := badPorts[port]; ok {
				add(model.Finding{Key: "risk:" + RuleBadPort + ":" + e.Key, Rule: RuleBadPort, Severity: model.SevCritical,
					Title:  fmt.Sprintf("%s connects to port %d (%s)", appLabel(e.App), port, why),
					Detail: e.Label, Entity: e})
			}
			if in.isBad(ip) {
				add(model.Finding{Key: "risk:" + RuleBadIP + ":" + e.Key, Rule: RuleBadIP, Severity: model.SevCritical,
					Title: fmt.Sprintf("%s connects to blocklisted IP %s", appLabel(e.App), ip), Detail: e.Label, Entity: e})
			}
		case model.KindUser:
			if e.Attrs["uid"] == "0" && e.Attrs["name"] != "root" {
				add(model.Finding{Key: "risk:" + RuleUID0 + ":" + e.Attrs["name"], Rule: RuleUID0, Severity: model.SevCritical,
					Title:  fmt.Sprintf("User %s has UID 0 (full root rights)", e.Attrs["name"]),
					Detail: "Only root should have UID 0. A second UID 0 account is a common backdoor.", Entity: e})
			}
		case model.KindCron:
			if cronDownRe.MatchString(e.Attrs["command"]) {
				add(model.Finding{Key: "risk:" + RuleCronDownload + ":" + e.Key, Rule: RuleCronDownload, Severity: model.SevCritical,
					Title:  "Cron job downloads and runs code: " + truncate(e.Attrs["command"], 70),
					Detail: fmt.Sprintf("%s in %s runs `%s` on schedule %q.", e.Attrs["user"], e.Attrs["file"], e.Attrs["command"], e.Attrs["schedule"]),
					Entity: e})
			}
		case model.KindListener:
			port, _ := strconv.Atoi(e.Attrs["port"])
			if name, ok := dbPorts[port]; ok && e.Attrs["scope"] == "all" && !strings.HasPrefix(e.App, "app:docker/") {
				add(model.Finding{Key: "risk:" + RuleDBExposed + ":" + e.Key, Rule: RuleDBExposed, Severity: model.SevWarning,
					Title:  fmt.Sprintf("%s (%s) listens on all interfaces, port %d", appLabel(e.App), name, port),
					Detail: "Databases usually only need localhost or a private network. Check the firewall or bind it to 127.0.0.1.", Entity: e})
			}
			if prev, ok := in.Previous[e.Key]; ok && prev.Attrs["scope"] == "local" && e.Attrs["scope"] == "all" {
				add(model.Finding{Key: "risk:" + RuleWidenedListen + ":" + e.Key, Rule: RuleWidenedListen, Severity: model.SevWarning,
					Title:  fmt.Sprintf("%s port %s now listens on all interfaces (was localhost only)", appLabel(e.App), e.Attrs["port"]),
					Detail: e.Label, Entity: e})
			}
		}
	}
	return out
}

func (in RiskInput) isBad(ip string) bool {
	if in.BadIPs[ip] {
		return true
	}
	pip := net.ParseIP(ip)
	for _, n := range in.BadNets {
		if pip != nil && n.Contains(pip) {
			return true
		}
	}
	return false
}

func hiddenPath(exe string) bool {
	if exe == "" {
		return false
	}
	for _, part := range strings.Split(exe, "/") {
		if strings.HasPrefix(part, ".") && part != "." && part != ".." {
			// Editors and dev tools install into well-known dot dirs.
			for _, ok := range []string{"/.vscode-server/", "/.cursor-server/", "/.nvm/", "/.cargo/", "/.rustup/", "/.local/", "/.pyenv/", "/.sdkman/", "/.bun/", "/.deno/", "/.volta/", "/.claude/", "/.npm/"} {
				if strings.Contains(exe, ok) {
					return false
				}
			}
			return true
		}
	}
	return false
}

func baseComm(p model.Process) string {
	if p.Exe != "" {
		b := filepath.Base(p.Exe)
		if webServers[b] {
			return b
		}
	}
	c := p.Comm
	if i := strings.IndexAny(c, ": "); i > 0 {
		c = c[:i]
	}
	if strings.HasPrefix(c, "php-fpm") {
		return "php-fpm"
	}
	return c
}

func appLabel(app string) string {
	return strings.TrimPrefix(strings.TrimPrefix(app, "app:"), "docker/")
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}
