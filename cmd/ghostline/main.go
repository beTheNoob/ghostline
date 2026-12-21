// Command ghostline watches a Linux server, maps everything running on it,
// flags what is new or dangerous, and traces each change to the command and
// session that caused it.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/DhruvP2205/ghostline/internal/timefmt"

	"github.com/DhruvP2205/ghostline/internal/capture"
	"github.com/DhruvP2205/ghostline/internal/collect"
	"github.com/DhruvP2205/ghostline/internal/config"
	"github.com/DhruvP2205/ghostline/internal/doctor"
	"github.com/DhruvP2205/ghostline/internal/engine"
	"github.com/DhruvP2205/ghostline/internal/explain"
	"github.com/DhruvP2205/ghostline/internal/graph"
	"github.com/DhruvP2205/ghostline/internal/install"
	"github.com/DhruvP2205/ghostline/internal/model"
	"github.com/DhruvP2205/ghostline/internal/notify"
	"github.com/DhruvP2205/ghostline/internal/runbook"
	"github.com/DhruvP2205/ghostline/internal/store"
	"github.com/DhruvP2205/ghostline/internal/web"
)

var version = "dev"

const usage = `Ghostline: what changed on this server, and who changed it.

Setup
  install [--learn 24h] [--listen addr]   install binary, service and shell hook (one command)
  uninstall [--purge]                     remove everything (--purge also deletes data)
  doctor                                  show which features work on this machine and why
  web                                     print the dashboard link (with access token)

Watching
  agent                                   run the watcher and dashboard (the service runs this)
  status                                  learning state, alert counts, last scan
  scan [--json]                           one-off scan: apps, ports, connections, risk signals

Alerts
  alerts [--all|--status S]               list alerts (open by default)
  show <id>                               alert details, who caused it, suggested fix
  approve <id> [--scope exact|app|dest|port] [--for 7d] [--note "..."]
  reject <id> [--note "..."]              mark as not allowed; it re-alerts louder if it recurs
  snooze <id> [--for 4h]                  ask again later
  reopen <id>                             undo a decision
  fix <id>                                print the suggested undo commands (never run automatically)
  alert test                              send a sample alert through every channel
  test-receiver [--http :9099] [--smtp :2525] [--secret s]   catch webhooks and email locally

History
  timeline [--since 1h]                   changes, commands and file diffs, newest first
  commands [--since 1h] [--all] [--user u] [--session id]
  diffs [--since 24h] [--json] | diff <id>  file changes with before/after
  runbook list | create --title T <command ids...> | show <id> | export <id> [--format md|sh]
  baseline [list] | baseline relearn [--for 1h]
  explain <pid|name>                      what is this process, and should I worry? (plain words)
  describe <app|/path> "text" | --list    tell everyone what one of your own programs is
  audit [list] [--from N] [--json]         the hash-chained record of alerts, decisions and descriptions
  audit verify [--anchor seq:hash ...] [--db file]   check the chain; anchors are the X-Ghostline-Audit-Head values sent with alerts
  audit head                              print the latest seq:hash
  rules                                   list built-in risk signals
  hook bash|zsh                           print the shell hook
  version
`

func main() {
	if len(os.Args) < 2 {
		fmt.Print(usage)
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "install":
		err = cmdInstall(args)
	case "uninstall":
		err = cmdUninstall(args)
	case "agent", "run":
		err = cmdAgent(args)
	case "doctor":
		err = cmdDoctor(args)
	case "web", "dashboard":
		err = cmdWeb(args)
	case "status":
		err = cmdStatus(args)
	case "scan":
		err = cmdScan(args)
	case "alerts":
		err = cmdAlerts(args)
	case "show":
		err = cmdShow(args)
	case "approve", "reject", "snooze", "reopen":
		err = cmdDecide(cmd, args)
	case "fix":
		err = cmdFix(args)
	case "alert":
		if len(args) > 0 && args[0] == "test" {
			err = cmdAlertTest(args[1:])
		} else {
			err = fmt.Errorf("usage: ghostline alert test")
		}
	case "test-receiver":
		err = cmdReceiver(args)
	case "timeline":
		err = cmdTimeline(args)
	case "commands":
		err = cmdCommands(args)
	case "diffs":
		err = cmdDiffs(args)
	case "diff":
		err = cmdDiff(args)
	case "runbook", "runbooks":
		err = cmdRunbook(args)
	case "baseline":
		err = cmdBaseline(args)
	case "explain", "whatis":
		err = cmdExplain(args)
	case "describe":
		err = cmdDescribe(args)
	case "audit":
		err = cmdAudit(args)
	case "rules":
		for _, r := range engine.RiskRules {
			fmt.Printf("%-20s %-8s %s\n", r.ID, r.Severity, r.Text)
		}
	case "hook":
		if len(args) > 0 && args[0] == "zsh" {
			os.Stdout.WriteString(capture.ZshHook)
		} else {
			os.Stdout.WriteString(capture.BashHook)
		}
	case "version", "--version", "-v":
		fmt.Println("ghostline", version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// ---- helpers ----

func loadCfg() *config.Config {
	cfg, err := config.Load(os.Getenv("GHOSTLINE_CONFIG"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "config:", err)
		os.Exit(1)
	}
	if db := os.Getenv("GHOSTLINE_DB"); db != "" {
		cfg.DB = db
	}
	return cfg
}

func openStore() (*store.Store, *config.Config, error) {
	cfg := loadCfg()
	if _, err := os.Stat(cfg.DB); err != nil {
		if os.IsPermission(err) {
			return nil, cfg, fmt.Errorf("cannot read %s: run with sudo", cfg.DB)
		}
		return nil, cfg, fmt.Errorf("no database at %s: run `sudo ghostline install` first", cfg.DB)
	}
	st, err := store.Open(cfg.DB)
	if err != nil {
		if os.Geteuid() != 0 {
			err = fmt.Errorf("%w (try sudo)", err)
		}
		return nil, cfg, err
	}
	return st, cfg, nil
}

// interspersed lets flags appear after positional arguments.
func interspersed(fs *flag.FlagSet, args []string) []string {
	var pos []string
	for len(args) > 0 {
		_ = fs.Parse(args)
		args = fs.Args()
		if len(args) == 0 {
			break
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
	return pos
}

func parseSince(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	d, err := web.ParseFor(s)
	if err != nil {
		fmt.Fprintf(os.Stderr, "bad duration %q (use 30m, 2h, 7d)\n", s)
		os.Exit(2)
	}
	return time.Now().Add(-d)
}

var color = os.Getenv("NO_COLOR") == "" && isTTY()

func isTTY() bool {
	fi, err := os.Stdout.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func paint(code, s string) string {
	if !color {
		return s
	}
	return "\033[" + code + "m" + s + "\033[0m"
}

func sevColor(s model.Severity) string {
	switch s {
	case model.SevCritical:
		return paint("1;31", "CRITICAL")
	case model.SevWarning:
		return paint("33", "warning ")
	}
	return paint("34", "info    ")
}

func statusColor(s string) string {
	switch s {
	case "ghost", "risk", "rejected":
		return paint("31", s)
	case "changed":
		return paint("33", s)
	case "missing":
		return paint("90", s)
	case "learning":
		return paint("34", s)
	}
	return paint("32", s)
}

// ---- commands ----

func cmdInstall(args []string) error {
	fs := flag.NewFlagSet("install", flag.ExitOnError)
	learn := fs.String("learn", "24h", "how long to learn what is normal (e.g. 10m for a demo, 3d for weekly jobs)")
	listen := fs.String("listen", "", "dashboard address, default 127.0.0.1:7717")
	noService := fs.Bool("no-service", false, "do not install the background service")
	hookOnly := fs.Bool("hook-only", false, "only install the shell hook")
	relearn := fs.Bool("relearn", false, "restart the learning period")
	_ = fs.Parse(args)
	d, err := web.ParseFor(*learn)
	if err != nil {
		return fmt.Errorf("bad --learn: %v", err)
	}
	fmt.Println(paint("1", "Installing Ghostline"))
	if err := install.Install(install.Options{LearnFor: d, Listen: *listen, NoService: *noService, HookOnly: *hookOnly, Relearn: *relearn}); err != nil {
		return err
	}
	if *hookOnly {
		fmt.Println("\nOpen a new shell to start capturing commands.")
		return nil
	}
	cfg := loadCfg()
	if *noService || install.DetectInit() == "" {
		fmt.Printf("\n%s Start the agent with: sudo ghostline agent &\n", paint("1;32", "Ghostline is installed."))
	} else {
		fmt.Printf("\n%s\n", paint("1;32", "Ghostline is running."))
	}
	fmt.Printf("  Dashboard: %s\n", dashLink(cfg))
	if strings.HasPrefix(cfg.Listen, "127.") {
		fmt.Printf("             (from your laptop: ssh -L 7717:%s <server>, then open the link)\n", cfg.Listen)
	}
	fmt.Println("  Next:      open a new shell so your commands are captured, then run `ghostline doctor`.")
	return nil
}

func dashLink(cfg *config.Config) string {
	host := cfg.Listen
	if strings.HasPrefix(host, "0.0.0.0:") || strings.HasPrefix(host, ":") {
		_, port, _ := net.SplitHostPort(host)
		if h, err := os.Hostname(); err == nil {
			host = h + ":" + port
		}
	}
	return fmt.Sprintf("http://%s/#token=%s", host, cfg.Token)
}

func cmdUninstall(args []string) error {
	fs := flag.NewFlagSet("uninstall", flag.ExitOnError)
	purge := fs.Bool("purge", false, "also delete the database and config")
	_ = fs.Parse(args)
	return install.Uninstall(*purge, os.Stdout)
}

func cmdDoctor(args []string) error {
	cfg := loadCfg()
	checks := doctor.Run(cfg, nil)
	fails := 0
	for _, c := range checks {
		mark := paint("32", "✓")
		switch c.Status {
		case "warn":
			mark = paint("33", "!")
		case "fail":
			mark = paint("31", "✕")
			fails++
		}
		fmt.Printf("%s %-22s %s\n", mark, c.Name, c.Detail)
		if c.Fix != "" && c.Status != "ok" {
			fmt.Printf("  %-22s fix: %s\n", "", paint("36", c.Fix))
		}
	}
	if fails > 0 {
		os.Exit(1)
	}
	return nil
}

func cmdWeb(args []string) error {
	cfg := loadCfg()
	if cfg.Token == "" {
		return fmt.Errorf("no token in %s: run `sudo ghostline install` or run as root", config.DefaultPath)
	}
	fmt.Println(dashLink(cfg))
	if strings.HasPrefix(cfg.Listen, "127.") {
		fmt.Fprintf(os.Stderr, "From your laptop: ssh -N -L 7717:%s <this-server>, then open the link above.\n", cfg.Listen)
	}
	return nil
}

func cmdStatus(args []string) error {
	st, cfg, err := openStore()
	if err != nil {
		return err
	}
	defer st.Close()
	lu := st.LearnUntil()
	if time.Now().Before(lu) {
		fmt.Printf("Learning:  %s (until %s, %s left)\n", paint("34", "yes"), timefmt.WeekdayClock(lu.Local()), time.Until(lu).Round(time.Minute))
	} else {
		fmt.Printf("Learning:  done since %s; anything new is flagged\n", timefmt.WeekdayShort(lu.Local()))
	}
	fmt.Printf("Baseline:  %d known items\n", st.BaselineCount())
	c := st.AlertCounts()
	fmt.Printf("Alerts:    %d open (%s critical, %s warning, %d info)\n", c["open"], paint("31", strconv.Itoa(c["critical"])), paint("33", strconv.Itoa(c["warning"])), c["info"])
	var m graph.Map
	if ts, ok, _ := st.SnapshotAt(time.Now(), &m); ok {
		fmt.Printf("Last map:  %s ago, %d nodes, %d connections\n", time.Since(ts).Round(time.Second), len(m.Nodes), len(m.Edges))
	}
	conn, err := net.DialTimeout("tcp", cfg.Listen, 500*time.Millisecond)
	if err == nil {
		conn.Close()
		fmt.Printf("Agent:     %s, dashboard on %s\n", paint("32", "running"), cfg.Listen)
	} else {
		fmt.Printf("Agent:     %s (start it with `sudo systemctl start ghostline`)\n", paint("31", "not reachable"))
	}
	return nil
}

func cmdScan(args []string) error {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "print JSON")
	_ = fs.Parse(args)
	raw := collect.New().Collect()
	res := graph.Build(raw, graph.Options{SelfPID: os.Getpid(), MinAge: 10 * time.Second})
	eng := engine.New(nil, nil, nil)
	eng.SetBadIPs(DefaultBadIPs)
	risks := engine.Risks(engine.RiskInput{Raw: raw, Result: res, BadIPs: eng.BadIPs, BadNets: eng.BadNets})
	if *asJSON {
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"map": res.Map, "risks": risks})
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, paint("1", "APP\tKIND\tPORTS\tPROGRAM"))
	for _, n := range res.Map.Nodes {
		if n.Kind != model.KindApp && n.Kind != model.KindContainer {
			continue
		}
		var ports []string
		for _, p := range n.Ports {
			ports = append(ports, fmt.Sprintf(":%d/%s(%s)", p.Port, p.Proto, p.Scope))
		}
		prog := strings.Join(n.Exe, ",")
		if n.Image != "" {
			prog = n.Image
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", n.Label, n.Kind, strings.Join(ports, " "), prog)
	}
	tw.Flush()
	fmt.Println()
	fmt.Println(paint("1", "CONNECTIONS"))
	for _, e := range res.Map.Edges {
		fmt.Printf("  %s → %s :%d (%s, %d)\n", strings.TrimPrefix(e.From, "app:"), strings.TrimPrefix(strings.TrimPrefix(e.To, "app:"), "ext:"), e.Port, e.Kind, e.Count)
	}
	fmt.Printf("\n%d cron jobs, %d users, %d SSH keys, %d enabled services\n", len(raw.Cron), len(raw.Users), len(raw.SSHKeys), len(raw.Services))
	if len(risks) > 0 {
		fmt.Println()
		fmt.Println(paint("1;31", "RISK SIGNALS"))
		for _, r := range risks {
			fmt.Printf("  %s %s\n", sevColor(r.Severity), r.Title)
		}
	} else {
		fmt.Println(paint("32", "\nNo built-in risk signals."))
	}
	return nil
}

func cmdAlerts(args []string) error {
	fs := flag.NewFlagSet("alerts", flag.ExitOnError)
	all := fs.Bool("all", false, "all statuses")
	status := fs.String("status", "open", "open, snoozed, rejected, approved")
	asJSON := fs.Bool("json", false, "print JSON")
	_ = fs.Parse(args)
	st, _, err := openStore()
	if err != nil {
		return err
	}
	defer st.Close()
	s := *status
	if *all {
		s = ""
	}
	as, err := st.Alerts(s, 200)
	if err != nil {
		return err
	}
	if *asJSON {
		return json.NewEncoder(os.Stdout).Encode(as)
	}
	if len(as) == 0 {
		fmt.Println("No alerts.")
		return nil
	}
	sort.SliceStable(as, func(i, j int) bool { return as[i].Severity > as[j].Severity })
	for _, a := range as {
		who := ""
		if a.Attr != nil {
			who = a.Attr.Summary
		}
		fmt.Printf("%s #%-4d %s %s\n", sevColor(a.Severity), a.ID, a.Title, paint("90", "("+a.Status+", "+ago(a.LastSeen)+")"))
		if who != "" {
			fmt.Printf("               %s %s\n", paint("90", "who:"), who)
		}
	}
	fmt.Println(paint("90", "\nghostline show <id> · approve <id> · reject <id> · snooze <id>"))
	return nil
}

func ago(t time.Time) string {
	d := time.Since(t)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds ago", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	}
	return fmt.Sprintf("%dd ago", int(d.Hours()/24))
}

func argID(args []string) (int64, []string, error) {
	for i, a := range args {
		if n, err := strconv.ParseInt(strings.TrimPrefix(a, "#"), 10, 64); err == nil {
			return n, append(append([]string{}, args[:i]...), args[i+1:]...), nil
		}
	}
	return 0, args, fmt.Errorf("missing or bad id: give a number, e.g. 12")
}

func cmdShow(args []string) error {
	id, _, err := argID(args)
	if err != nil {
		return err
	}
	st, _, err := openStore()
	if err != nil {
		return err
	}
	defer st.Close()
	a, err := st.Alert(id)
	if err != nil {
		return err
	}
	fmt.Printf("%s #%d %s\n", sevColor(a.Severity), a.ID, paint("1", a.Title))
	fmt.Printf("  status:     %s\n", a.Status)
	fmt.Printf("  what:       %s\n", a.Entity.Label)
	fmt.Printf("  seen:       %s (first %s, %d times)\n", a.LastSeen.Local().Format(time.RFC1123), ago(a.FirstSeen), a.Count)
	if a.Attr != nil {
		fmt.Printf("  who:        %s\n", a.Attr.Summary)
		if a.Attr.Confidence != "" {
			fmt.Printf("  confidence: %s\n", a.Attr.Confidence)
		}
		if a.Attr.Process != "" {
			fmt.Printf("  process:    %s (pid %d)\n", a.Attr.Process, a.Attr.PID)
		}
	}
	if a.Detail != "" {
		fmt.Printf("\n  %s\n", a.Detail)
	}
	if a.Note != "" {
		fmt.Printf("  note:       %s (%s)\n", a.Note, a.DecidedBy)
	}
	if (a.Entity.Kind == model.KindApp || a.Entity.Kind == model.KindContainer) && len(a.Entity.PIDs) > 0 {
		fs := collect.FS{}
		if p, ok := fs.Process(a.Entity.PIDs[0], fs.BootTime()); ok {
			pk := &explain.PackageIndex{}
			in := web.InputFor(p, parents(fs, p.PPID), nil, uidName(p.UID))
			in.Name, in.AppKey = a.Entity.Label, engine.DescriptionKey(a.Entity)
			(&web.Enricher{Store: st, Packages: pk, Descriptions: loadCfg().Descriptions}).Enrich(&in)
			info := explain.Explain(in, pk)
			fmt.Printf("\n  %s %s\n  %s\n", paint("1", "What is this?"), info.What, info.Headline)
			fmt.Printf("  %s\n", paint("90", "More: ghostline explain "+strconv.Itoa(p.PID)))
		}
	}
	if a.Fix != nil {
		fmt.Printf("\n  %s %s\n", paint("1", "Suggested fix:"), a.Fix.Summary)
		for _, c := range a.Fix.Commands {
			fmt.Printf("    %s\n", paint("36", c))
		}
		if a.Fix.Warning != "" {
			fmt.Printf("  %s %s\n", paint("33", "!"), a.Fix.Warning)
		}
	}
	if a.Attr != nil && a.Attr.CommandID != 0 {
		if c, err := st.Command(a.Attr.CommandID); err == nil {
			cmds, _ := st.Commands(store.CommandFilter{ShellPID: c.ShellPID, Since: c.Start.Add(-10 * time.Minute), Until: c.Start.Add(10 * time.Minute), Asc: true, IncludeNoise: true, Limit: 30})
			fmt.Printf("\n  %s\n", paint("1", "Session around it:"))
			for _, x := range cmds {
				mark := "  "
				if x.ID == c.ID {
					mark = paint("33", "▶ ")
				}
				fmt.Printf("  %s%s %s %s\n", mark, paint("90", timefmt.Clock(x.Start.Local())), paint("90", "#"+strconv.FormatInt(x.ID, 10)), x.Cmd)
			}
		}
	}
	return nil
}

func cmdDecide(action string, args []string) error {
	fs := flag.NewFlagSet(action, flag.ExitOnError)
	scope := fs.String("scope", "exact", "exact, app (any port/destination for this app), dest (this host, any port), port (any host on this port)")
	dur := fs.String("for", "", "approval lifetime or snooze length, e.g. 7d, 4h")
	note := fs.String("note", "", "why")
	pos := interspersed(fs, args)
	id, _, err := argID(pos)
	if err != nil {
		return fmt.Errorf("usage: ghostline %s <id> [flags]", action)
	}
	d, err := web.ParseFor(*dur)
	if err != nil {
		return err
	}
	st, _, err := openStore()
	if err != nil {
		return err
	}
	defer st.Close()
	by := os.Getenv("SUDO_USER")
	if by == "" {
		by = os.Getenv("USER")
	}
	if by == "" {
		by = "root"
		if os.Geteuid() != 0 {
			by = "uid" + strconv.Itoa(os.Geteuid())
		}
	}
	if ssh := strings.Fields(os.Getenv("SSH_CONNECTION")); len(ssh) > 0 {
		by += " over SSH from " + ssh[0]
	}
	a, err := engine.Decide(st, id, engine.Decision{Action: action, Scope: *scope, Note: *note, For: d, By: by + " (cli)"})
	if err != nil {
		return err
	}
	fmt.Printf("#%d %s: %s\n", a.ID, a.Status, a.Title)
	// Tell the team, so a quiet approval by an intruder does not go unseen.
	cfg := loadCfg()
	host, _ := os.Hostname()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	n := notify.New(cfg, host)
	n.AuditHead = st.AuditHead
	for ch, err := range n.SendNow(ctx, notify.DecisionEvent(action), a) {
		if err != nil {
			fmt.Fprintf(os.Stderr, "could not tell %s about this decision: %v\n", ch, err)
		}
	}
	if action == "reject" && a.Fix != nil {
		fmt.Printf("Suggested fix (run it yourself if you agree):\n")
		for _, c := range a.Fix.Commands {
			fmt.Printf("  %s\n", paint("36", c))
		}
	}
	return nil
}

func cmdFix(args []string) error {
	id, _, err := argID(args)
	if err != nil {
		return err
	}
	st, _, err := openStore()
	if err != nil {
		return err
	}
	defer st.Close()
	a, err := st.Alert(id)
	if err != nil {
		return err
	}
	if a.Fix == nil {
		return fmt.Errorf("no generic fix for this kind of alert; see `ghostline show %d`", id)
	}
	fmt.Printf("# %s\n# Review before running. Ghostline never runs these for you.\n", a.Fix.Summary)
	for _, c := range a.Fix.Commands {
		fmt.Println(c)
	}
	return nil
}

func cmdAlertTest(args []string) error {
	cfg := loadCfg()
	host, _ := os.Hostname()
	d := notify.New(cfg, host)
	if len(d.Channels) == 0 {
		return fmt.Errorf("no alert channels configured. Add \"smtp\" or \"webhooks\" to %s, for example:\n%s", config.DefaultPath, exampleChannels)
	}
	d.Backoff = 500 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	failed := false
	for name, err := range d.Test(ctx) {
		if err != nil {
			failed = true
			fmt.Printf("%s %s: %v\n", paint("31", "✕"), name, err)
		} else {
			fmt.Printf("%s %s: delivered\n", paint("32", "✓"), name)
		}
	}
	if failed {
		os.Exit(1)
	}
	return nil
}

const exampleChannels = `  "notify_min_severity": "warning",
  "smtp": {"host": "localhost", "port": 1025, "from": "ghostline@server", "to": ["you@example.com"], "tls": "none"},
  "webhooks": [{"url": "https://hooks.slack.com/services/...", "format": "slack"},
               {"url": "http://127.0.0.1:9099/hook", "secret": "change-me"}]`

func cmdReceiver(args []string) error {
	fs := flag.NewFlagSet("test-receiver", flag.ExitOnError)
	httpAddr := fs.String("http", "127.0.0.1:9099", "webhook listen address (empty to disable)")
	smtpAddr := fs.String("smtp", "127.0.0.1:2525", "SMTP listen address (empty to disable)")
	secret := fs.String("secret", "", "verify X-Ghostline-Signature with this secret")
	_ = fs.Parse(args)
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	r := &notify.Receiver{Secret: *secret, OnMsg: func(m notify.Received) {
		fmt.Printf("\n%s %s\n", paint("1;32", "▶ received "+m.Kind), timefmt.Clock(m.Time))
		if m.Valid != nil {
			if *m.Valid {
				fmt.Println(paint("32", "  signature valid"))
			} else {
				fmt.Println(paint("31", "  signature INVALID"))
			}
		}
		for k, v := range m.Headers {
			fmt.Printf("  %s: %s\n", k, v)
		}
		if m.From != "" {
			fmt.Printf("  from %s to %s\n", m.From, strings.Join(m.To, ", "))
		}
		body := m.Body
		var pretty any
		if json.Unmarshal([]byte(body), &pretty) == nil {
			b, _ := json.MarshalIndent(pretty, "  ", "  ")
			body = string(b)
		}
		fmt.Println("  " + strings.ReplaceAll(strings.TrimSpace(body), "\n", "\n  "))
	}}
	if *smtpAddr != "" {
		l, err := net.Listen("tcp", *smtpAddr)
		if err != nil {
			return err
		}
		go r.ServeSMTP(ctx, l)
		fmt.Printf("SMTP sink on %s   → config: \"smtp\": {\"host\": \"%s\", \"port\": %s, \"from\": \"ghostline@localhost\", \"to\": [\"you@localhost\"], \"tls\": \"none\"}\n", *smtpAddr, hostOf(*smtpAddr), portOf(*smtpAddr))
	}
	if *httpAddr != "" {
		// Listen before printing, so a bad or busy address is an error, not a hang.
		l, err := net.Listen("tcp", *httpAddr)
		if err != nil {
			return err
		}
		srv := &http.Server{Handler: r, ReadHeaderTimeout: 5 * time.Second}
		go func() { <-ctx.Done(); srv.Close() }()
		fmt.Printf("Webhook receiver on http://%s/hook   → config: \"webhooks\": [{\"url\": \"http://%s/hook\"%s}]\n", *httpAddr, *httpAddr, map[bool]string{true: ", \"secret\": \"" + *secret + "\"", false: ""}[*secret != ""])
		go func() { _ = srv.Serve(l) }()
	}
	fmt.Println("Waiting for alerts (Ctrl-C to stop). Try: sudo ghostline alert test")
	<-ctx.Done()
	return nil
}

func hostOf(a string) string { h, _, _ := net.SplitHostPort(a); return h }
func portOf(a string) string { _, p, _ := net.SplitHostPort(a); return p }

func cmdTimeline(args []string) error {
	fs := flag.NewFlagSet("timeline", flag.ExitOnError)
	since := fs.String("since", "1h", "how far back")
	all := fs.Bool("all", false, "include routine commands")
	_ = fs.Parse(args)
	st, _, err := openStore()
	if err != nil {
		return err
	}
	defer st.Close()
	from := parseSince(*since)
	type row struct {
		t    time.Time
		line string
	}
	var rows []row
	evs, _ := st.Events(from, time.Time{}, "", 1000)
	for _, e := range evs {
		tag := map[string]string{"added": paint("31", "added  "), "removed": paint("90", "removed"), "changed": paint("33", "changed")}[e.Type]
		l := tag + " " + e.Label
		if e.Attr != nil && e.Attr.Summary != "" {
			l += "\n" + strings.Repeat(" ", 18) + paint("90", "↳ "+e.Attr.Summary)
		}
		rows = append(rows, row{e.Time, l})
	}
	cmds, _ := st.Commands(store.CommandFilter{Since: from, IncludeNoise: *all, Limit: 1000})
	for _, c := range cmds {
		who := c.User
		if c.LoginUser != "" && c.LoginUser != c.User {
			who = c.LoginUser + "→" + c.User
		}
		rows = append(rows, row{c.Start, fmt.Sprintf("%s %s %s %s", paint("35", "command"), paint("90", "#"+strconv.FormatInt(c.ID, 10)), paint("90", who+":"), c.Cmd)})
	}
	ds, _ := st.FileDiffs(from, "", 200)
	for _, d := range ds {
		l := fmt.Sprintf("%s %s %s", paint("32", "diff   "), paint("90", "#"+strconv.FormatInt(d.ID, 10)), d.Path)
		if d.Attr != nil {
			l += "\n" + strings.Repeat(" ", 18) + paint("90", "↳ "+d.Attr.Summary)
		}
		rows = append(rows, row{d.Time, l})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].t.Before(rows[j].t) })
	for _, r := range rows {
		fmt.Printf("%s  %s\n", paint("90", timefmt.Clock(r.t.Local())), r.line)
	}
	if len(rows) == 0 {
		fmt.Println("Nothing in this period.")
	}
	return nil
}

func cmdCommands(args []string) error {
	fs := flag.NewFlagSet("commands", flag.ExitOnError)
	since := fs.String("since", "24h", "how far back")
	all := fs.Bool("all", false, "include routine commands (ls, cd, ...)")
	user := fs.String("user", "", "only this user")
	session := fs.Int64("session", 0, "only this audit session id")
	q := fs.String("q", "", "search text")
	_ = fs.Parse(args)
	st, _, err := openStore()
	if err != nil {
		return err
	}
	defer st.Close()
	cmds, err := st.Commands(store.CommandFilter{Since: parseSince(*since), IncludeNoise: *all, User: *user, SessionID: *session, Search: *q, Asc: true, Limit: 2000})
	if err != nil {
		return err
	}
	for _, c := range cmds {
		exit := paint("90", "…")
		if c.Exit != nil {
			if *c.Exit == 0 {
				exit = paint("32", "0")
			} else {
				exit = paint("31", strconv.Itoa(*c.Exit))
			}
		}
		who := c.User
		if c.LoginUser != "" && c.LoginUser != c.User {
			who = c.LoginUser + "→" + c.User
		}
		from := ""
		if c.SSHFrom != "" {
			from = " ssh:" + c.SSHFrom
		}
		fmt.Printf("%s %s %-3s %s %s\n", paint("90", fmt.Sprintf("#%-5d %s", c.ID, timefmt.MonthDayClock(c.Start.Local()))), paint("36", who+from), exit, paint("90", c.Cwd+"$"), c.Cmd)
	}
	if len(cmds) == 0 {
		fmt.Println("No commands captured in this period. Open a new shell after `ghostline install` so the hook loads.")
	}
	return nil
}

func cmdDiffs(args []string) error {
	fs := flag.NewFlagSet("diffs", flag.ExitOnError)
	since := fs.String("since", "24h", "how far back")
	asJSON := fs.Bool("json", false, "print JSON")
	_ = fs.Parse(args)
	st, _, err := openStore()
	if err != nil {
		return err
	}
	defer st.Close()
	ds, err := st.FileDiffs(parseSince(*since), "", 200)
	if err != nil {
		return err
	}
	if *asJSON {
		return json.NewEncoder(os.Stdout).Encode(ds)
	}
	for _, d := range ds {
		who := ""
		if d.Attr != nil {
			who = d.Attr.Summary
		}
		fmt.Printf("#%-4d %s %s\n      %s\n", d.ID, paint("90", timefmt.MonthDayClock(d.Time.Local())), d.Path, paint("90", who))
	}
	if len(ds) == 0 {
		fmt.Println("No file changes recorded.")
	}
	return nil
}

func cmdDiff(args []string) error {
	fs := flag.NewFlagSet("diff", flag.ExitOnError)
	before := fs.Bool("before", false, "print the full file as it was before")
	after := fs.Bool("after", false, "print the full file as it was after")
	pos := interspersed(fs, args)
	id, _, err := argID(pos)
	if err != nil {
		return err
	}
	st, _, err := openStore()
	if err != nil {
		return err
	}
	defer st.Close()
	d, err := st.FileDiff(id)
	if err != nil {
		return err
	}
	if *before {
		fmt.Print(d.Before)
		return nil
	}
	if *after {
		fmt.Print(d.After)
		return nil
	}
	if d.Attr != nil {
		fmt.Println(paint("90", "# "+d.Attr.Summary))
	}
	for _, l := range strings.Split(d.Diff, "\n") {
		switch {
		case strings.HasPrefix(l, "+++"), strings.HasPrefix(l, "---"):
			fmt.Println(paint("1", l))
		case strings.HasPrefix(l, "+"):
			fmt.Println(paint("32", l))
		case strings.HasPrefix(l, "-"):
			fmt.Println(paint("31", l))
		case strings.HasPrefix(l, "@@"):
			fmt.Println(paint("36", l))
		default:
			fmt.Println(l)
		}
	}
	fmt.Println(paint("90", fmt.Sprintf("# restore the old version: sudo ghostline diff %d --before > %s", d.ID, d.Path)))
	return nil
}

func cmdRunbook(args []string) error {
	if len(args) == 0 {
		args = []string{"list"}
	}
	st, _, err := openStore()
	if err != nil {
		return err
	}
	defer st.Close()
	switch args[0] {
	case "list":
		rbs, err := st.Runbooks()
		if err != nil {
			return err
		}
		for _, r := range rbs {
			fmt.Printf("#%-4d %s %s\n", r.ID, r.Title, paint("90", fmt.Sprintf("(%d steps, %s)", len(r.Steps), timefmt.Short(r.Created.Local()))))
		}
		if len(rbs) == 0 {
			fmt.Println("No runbooks. Create one: ghostline runbook create --title \"Deploy app\" 12 13 14   (ids from `ghostline commands`)")
		}
	case "create":
		fs := flag.NewFlagSet("runbook create", flag.ExitOnError)
		title := fs.String("title", "", "title")
		summary := fs.String("summary", "", "what it is for")
		session := fs.Int64("session", 0, "use every non-routine command of this audit session")
		pos := interspersed(fs, args[1:])
		var ids []int64
		for _, p := range pos {
			if a, b, ok := strings.Cut(p, "-"); ok {
				x, err1 := strconv.ParseInt(a, 10, 64)
				y, err2 := strconv.ParseInt(b, 10, 64)
				if err1 != nil || err2 != nil || x > y || y-x >= 500 {
					return fmt.Errorf("bad range %q (use e.g. 20-25, at most 500 ids)", p)
				}
				for i := x; i <= y; i++ {
					ids = append(ids, i)
				}
				continue
			}
			n, err := strconv.ParseInt(p, 10, 64)
			if err != nil {
				return fmt.Errorf("bad command id %q", p)
			}
			ids = append(ids, n)
		}
		f := store.CommandFilter{IDs: ids, IncludeNoise: true, Asc: true, Limit: 1000}
		if *session != 0 {
			f = store.CommandFilter{SessionID: *session, Asc: true, Limit: 1000}
		}
		if len(ids) == 0 && *session == 0 {
			return fmt.Errorf("give command ids (e.g. 12 13 20-25) or --session <id>")
		}
		cmds, err := st.Commands(f)
		if err != nil {
			return err
		}
		if len(cmds) == 0 {
			return fmt.Errorf("no captured commands with those ids (see `ghostline commands --all`)")
		}
		if *title == "" {
			*title = "Runbook " + timefmt.Minute(time.Now())
		}
		rb := runbook.FromCommands(*title, cmds)
		rb.Summary = *summary
		if err := st.SaveRunbook(rb); err != nil {
			return err
		}
		fmt.Printf("Runbook #%d created with %d steps. Edit titles and notes in the dashboard, or export it:\n  ghostline runbook export %d --format md\n", rb.ID, len(rb.Steps), rb.ID)
	case "show", "export":
		fs := flag.NewFlagSet("runbook export", flag.ExitOnError)
		format := fs.String("format", "md", "md or sh")
		pos := interspersed(fs, args[1:])
		if *format != "md" && *format != "sh" {
			return fmt.Errorf("unknown format %q (use md or sh)", *format)
		}
		id, _, err := argID(pos)
		if err != nil {
			return err
		}
		rb, err := st.Runbook(id)
		if err != nil {
			return err
		}
		if *format == "sh" {
			fmt.Print(runbook.Script(rb))
		} else {
			fmt.Print(runbook.Markdown(rb))
		}
	default:
		return fmt.Errorf("usage: ghostline runbook list|create|show|export")
	}
	return nil
}

func cmdBaseline(args []string) error {
	st, cfg, err := openStore()
	if err != nil {
		return err
	}
	defer st.Close()
	if len(args) > 0 && args[0] == "relearn" {
		fs := flag.NewFlagSet("relearn", flag.ExitOnError)
		dur := fs.String("for", cfg.LearnFor.String(), "learning period")
		_ = fs.Parse(args[1:])
		d, err := web.ParseFor(*dur)
		if err != nil {
			return err
		}
		if err := st.SetLearnUntil(time.Now().Add(d)); err != nil {
			return err
		}
		fmt.Printf("Learning again until %s. Approvals and rejections are kept.\n", timefmt.WeekdayClock(time.Now().Add(d)))
		return nil
	}
	b, err := st.Baseline()
	if err != nil {
		return err
	}
	keys := make([]string, 0, len(b))
	for k := range b {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		e := b[k]
		extra := ""
		if e.Note != "" {
			extra += " \"" + e.Note + "\""
		}
		if e.By != "" {
			extra += " by " + e.By
		}
		if e.Expires != nil {
			extra += " until " + timefmt.Short(e.Expires.Local())
		}
		tag := map[string]string{"learned": paint("32", "learned "), "approved": paint("32", "approved"), "rejected": paint("31", "rejected")}[e.Status]
		fmt.Printf("%s %s%s\n", tag, k, paint("90", extra))
	}
	return nil
}

func cmdAudit(args []string) error {
	sub := "list"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub, args = args[0], args[1:]
	}
	// --db checks a copy, e.g. a database pulled off a server under suspicion.
	var st *store.Store
	var err error
	for i := 0; i < len(args); i++ {
		if args[i] == "--db" && i+1 < len(args) {
			if _, serr := os.Stat(args[i+1]); serr != nil {
				return serr
			}
			st, err = store.Open(args[i+1])
			args = append(args[:i:i], args[i+2:]...)
			break
		}
	}
	if st == nil && err == nil {
		st, _, err = openStore()
	}
	if err != nil {
		return err
	}
	defer st.Close()
	switch sub {
	case "head":
		h := st.AuditHead()
		if h == "" {
			return fmt.Errorf("the audit log is empty")
		}
		fmt.Println(h)
	case "verify":
		var anchors []string
		for i := 0; i < len(args); i++ {
			switch {
			case args[i] == "--anchor" && i+1 < len(args):
				anchors = append(anchors, args[i+1])
				i++
			case strings.HasPrefix(args[i], "--anchor="):
				anchors = append(anchors, strings.TrimPrefix(args[i], "--anchor="))
			default:
				return fmt.Errorf("usage: ghostline audit verify [--anchor seq:hash ...]")
			}
		}
		r, err := st.VerifyAudit(anchors...)
		if err != nil {
			return err
		}
		if !r.OK {
			fmt.Printf("%s audit log BROKEN at entry %d: %s\n", paint("1;31", "✕"), r.BrokenAt, r.Problem)
			os.Exit(3)
		}
		fmt.Printf("%s audit log intact: %d entries, head %s", paint("32", "✓"), r.Entries, r.Head)
		if len(anchors) > 0 {
			fmt.Printf(", %d anchor(s) match", len(anchors))
		}
		fmt.Println()
	case "list":
		fs := flag.NewFlagSet("audit", flag.ExitOnError)
		from := fs.Int64("from", 1, "first entry")
		asJSON := fs.Bool("json", false, "print JSON")
		_ = fs.Parse(args)
		es, err := st.AuditEntries(*from, 0)
		if err != nil {
			return err
		}
		if *asJSON {
			if es == nil {
				es = []store.AuditEntry{}
			}
			return json.NewEncoder(os.Stdout).Encode(es)
		}
		for _, e := range es {
			fmt.Printf("%-6d %s %-16s %-40s %s\n", e.Seq, timefmt.MonthDayClock(e.Time.Local()), e.Kind, truncateRunes(e.Subject, 40), paint("90", e.Hash[:12]))
		}
		if len(es) == 0 {
			fmt.Println("The audit log is empty.")
		}
	default:
		return fmt.Errorf("usage: ghostline audit [list|verify|head]")
	}
	return nil
}

func truncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}
