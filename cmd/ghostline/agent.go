package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/DhruvP2205/ghostline/internal/capture"
	"github.com/DhruvP2205/ghostline/internal/collect"
	"github.com/DhruvP2205/ghostline/internal/config"
	"github.com/DhruvP2205/ghostline/internal/doctor"
	"github.com/DhruvP2205/ghostline/internal/ebpf"
	"github.com/DhruvP2205/ghostline/internal/engine"
	"github.com/DhruvP2205/ghostline/internal/explain"
	"github.com/DhruvP2205/ghostline/internal/fswatch"
	"github.com/DhruvP2205/ghostline/internal/guard"
	"github.com/DhruvP2205/ghostline/internal/install"
	"github.com/DhruvP2205/ghostline/internal/model"
	"github.com/DhruvP2205/ghostline/internal/notify"
	"github.com/DhruvP2205/ghostline/internal/store"
	"github.com/DhruvP2205/ghostline/internal/web"
)

func cmdAgent(args []string) error {
	fs := flag.NewFlagSet("agent", flag.ExitOnError)
	cfgPath := fs.String("config", config.DefaultPath, "config file")
	listen := fs.String("listen", "", "dashboard address (overrides config)")
	dbPath := fs.String("db", "", "database path (overrides config)")
	learn := fs.Duration("learn", 0, "learning period if none is set yet (overrides config)")
	ebpfMode := fs.String("ebpf", "", "auto, on or off (overrides config)")
	_ = fs.Parse(args)

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	if *listen != "" {
		cfg.Listen = *listen
	}
	if *dbPath != "" {
		cfg.DB = *dbPath
	}
	if *learn > 0 {
		cfg.LearnFor.Duration = *learn
	}
	if *ebpfMode != "" {
		cfg.EBPF = *ebpfMode
	}
	if os.Geteuid() != 0 {
		log.Printf("warning: not running as root; other users' processes, sockets and crontabs are invisible")
	}
	st, err := store.Open(cfg.DB)
	if err != nil {
		return err
	}
	defer st.Close()
	if st.LearnUntil().IsZero() {
		_ = st.SetLearnUntil(time.Now().Add(cfg.LearnFor.Duration))
	}
	host, _ := os.Hostname()
	if cfg.DashboardURL == "" {
		cfg.DashboardURL = "http://" + cfg.Listen
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	notifier := notify.New(cfg, host)
	notifier.AuditHead = st.AuditHead
	notifier.Start(ctx)
	defer notifier.Stop()

	col := collect.New()
	eng := engine.New(st, col, notifier)
	eng.Graph.IgnoreApps = cfg.IgnoreApps
	eng.SetBadIPs(DefaultBadIPs)
	eng.SetBadIPs(cfg.BadIPs)
	if cfg.BadIPsFile != "" {
		if b, err := os.ReadFile(cfg.BadIPsFile); err == nil {
			eng.SetBadIPs(strings.Split(string(b), "\n"))
		} else {
			log.Printf("bad_ips_file: %v", err)
		}
	}

	// Debounced rescans triggered by file events.
	trigger := make(chan struct{}, 1)
	kick := func() {
		select {
		case trigger <- struct{}{}:
		default:
		}
	}

	rt := &doctor.Runtime{}
	var rtMu sync.Mutex

	// eBPF
	if cfg.EBPF != "off" {
		fsys := collect.FS{}
		boot := fsys.BootTime()
		probe, err := ebpf.Start(ebpf.Handlers{
			Exec: func(p model.Process) {
				// Enrich with cgroup and session data while the process is alive.
				if full, ok := fsys.Process(p.PID, boot); ok {
					full.Cmdline = firstNonEmpty(full.Cmdline, p.Cmdline)
					p = full
				}
				eng.Cache.Add(p)
			},
			Connect: func(s model.Socket) { eng.Cache.AddConn(s) },
		})
		if err != nil {
			rt.EBPF = err.Error()
			if cfg.EBPF == "on" {
				return fmt.Errorf("ebpf: %w", err)
			}
			log.Printf("eBPF off (%v); polling /proc every %s", err, cfg.PollInterval)
		} else {
			rt.EBPF = "on"
			defer probe.Close()
			log.Printf("eBPF probes attached (exec, tcp connect)")
		}
	} else {
		rt.EBPF = "disabled in config"
	}

	// First scan so users and processes are known before the watchers start.
	if err := eng.Scan(); err != nil {
		log.Printf("scan: %v", err)
	}

	// Was the agent missing for a while? Then say so, loudly when it was killed.
	allowed := 3 * cfg.PollInterval.Duration
	if allowed < 2*time.Minute {
		allowed = 2 * time.Minute
	}
	if f := guard.Gap(st, time.Now(), collect.FS{}.BootTime(), allowed); f != nil {
		eng.Raise(*f)
	}
	guard.Alive(st, time.Now())
	items := selfItems()
	selfState := guard.Snapshot(items)

	// Command capture.
	ing := capture.NewIngester(capture.SpoolDir, st, eng.UserName, func(pid int) (int64, int64) {
		p, ok := collect.FS{}.Process(pid, time.Time{})
		if !ok {
			return -1, -1
		}
		return p.LoginUID, p.SessionID
	})
	// File watching.
	users := collect.FS{}.Users()
	w := &fswatch.Watcher{
		Dirs: engine.WatchedDirs(users, cfg.WatchFiles), Files: cfg.WatchFiles, Store: st,
		Attr: eng.Attr, Writers: eng.Attr.Writers, Logf: log.Printf,
		OnChange:        func(string) { kick() },
		BeforeAttribute: func() { _, _ = ing.Poll() },
	}
	if err := w.Start(ctx); err != nil {
		log.Printf("file watch: %v", err)
	}
	rt.Fanotify, rt.Inotify = w.Fanotify, w.Inotify

	eng.BeforeScan = func() { _, _ = ing.Poll() }
	go func() {
		t := time.NewTicker(400 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if _, err := os.Stat(capture.SpoolDir); err == nil {
					if n, _ := ing.Poll(); n > 0 {
						kick()
					}
				}
			}
		}
	}()

	// Dashboard.
	pkgs := &explain.PackageIndex{}
	srv := &web.Server{Engine: eng, Store: st, Notifier: notifier, Token: cfg.Token, Host: host, Packages: pkgs, Enricher: &web.Enricher{Store: st, Descriptions: cfg.Descriptions, Packages: pkgs},
		Doctor: func() any {
			s := eng.Status()
			rtMu.Lock()
			r := *rt
			rtMu.Unlock()
			r.LastScan, r.ScanMillis = s.LastScan, s.ScanMillis
			return doctor.Run(cfg, &r)
		},
		Features: func() map[string]any {
			return map[string]any{"ebpf": rt.EBPF, "fanotify": rt.Fanotify, "inotify": rt.Inotify}
		},
	}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return fmt.Errorf("dashboard: %w", err)
	}
	httpSrv := &http.Server{Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("dashboard: %v", err)
		}
	}()
	log.Printf("ghostline agent running: dashboard on http://%s (learning until %s)", cfg.Listen, st.LearnUntil().Local().Format(time.RFC1123))

	ticker := time.NewTicker(cfg.PollInterval.Duration)
	defer ticker.Stop()
	prune := time.NewTicker(time.Hour)
	defer prune.Stop()
	rewatch := time.NewTicker(30 * time.Second)
	defer rewatch.Stop()
	selfCheck := time.NewTicker(10 * time.Second)
	defer selfCheck.Stop()
	if cfg.HeartbeatURL != "" {
		go heartbeat(ctx, cfg.HeartbeatURL, cfg.HeartbeatEvery.Duration)
	}
	for {
		select {
		case <-ctx.Done():
			// Say goodbye off the box before going quiet.
			now := time.Now()
			f := guard.StoppingFinding("stop signal", now)
			a := &model.Alert{Key: f.Key, Rule: f.Rule, Severity: f.Severity, Title: f.Title, Detail: f.Detail, Entity: f.Entity,
				Status: model.StatusOpen, FirstSeen: now, LastSeen: now, Count: 1}
			_ = st.SaveAlert(a)
			bye, c := context.WithTimeout(context.Background(), 8*time.Second)
			notifier.SendNow(bye, "alert.new", a)
			c()
			guard.Stopped(st, time.Now())
			shut, c2 := context.WithTimeout(context.Background(), 3*time.Second)
			_ = httpSrv.Shutdown(shut)
			c2()
			log.Printf("ghostline agent stopped")
			return nil
		case <-selfCheck.C:
			guard.Alive(st, time.Now())
			cur := guard.Snapshot(items)
			changes := guard.Diff(items, selfState, cur)
			if len(changes) > 0 {
				_, _ = ing.Poll()
			}
			for _, ch := range changes {
				f := ch.Finding()
				f.Attr = eng.Attr.ForFile(ch.Item.Path, "file", time.Now())
				eng.Raise(f)
				log.Printf("tamper: %s", f.Title)
			}
			selfState = cur
			continue
		case <-ticker.C:
		case <-trigger:
			time.Sleep(250 * time.Millisecond) // let a burst of writes finish
		case <-prune.C:
			if err := st.Prune(cfg.History.Duration); err != nil {
				log.Printf("prune: %v", err)
			}
			continue
		case <-rewatch.C:
			w.Refresh(engine.WatchedDirs(collect.FS{}.Users(), cfg.WatchFiles))
			continue
		}
		if err := eng.Scan(); err != nil {
			log.Printf("scan: %v", err)
		}
	}
}

// selfItems lists Ghostline's own files that exist now, so a later change,
// deletion or removed hook is noticed.
func selfItems() []guard.Item {
	exe, _ := os.Executable()
	if r, err := filepath.EvalSymlinks(exe); err == nil {
		exe = r
	}
	cfgPath := os.Getenv("GHOSTLINE_CONFIG")
	if cfgPath == "" {
		cfgPath = config.DefaultPath
	}
	exists := func(p string) string {
		if _, err := os.Stat(p); err == nil {
			return p
		}
		return ""
	}
	unit := exists(install.UnitPath)
	if unit == "" {
		unit = exists(install.OpenRCPath)
	}
	var hooks []string
	for _, h := range []string{install.ProfileHook, filepath.Join(capture.HookDir, "hook.bash"), filepath.Join(capture.HookDir, "hook.zsh")} {
		if exists(h) != "" {
			hooks = append(hooks, h)
		}
	}
	var rcs []string
	for _, rc := range install.ShellRCFiles() {
		if b, err := os.ReadFile(rc); err == nil && strings.Contains(string(b), install.Marker) {
			rcs = append(rcs, rc)
		}
	}
	return guard.Items(exe, exists(cfgPath), unit, hooks, rcs, install.Marker)
}

// heartbeat tells an outside service "still alive" on a schedule.
func heartbeat(ctx context.Context, url string, every time.Duration) {
	if every <= 0 {
		every = 5 * time.Minute
	}
	client := &http.Client{Timeout: 10 * time.Second}
	ping := func() {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			log.Printf("heartbeat: %v", err)
			return
		}
		req.Header.Set("User-Agent", "ghostline-heartbeat/1")
		resp, err := client.Do(req)
		if err != nil {
			log.Printf("heartbeat: %v", err)
			return
		}
		resp.Body.Close()
		if resp.StatusCode >= 300 {
			log.Printf("heartbeat: %s answered %s", url, resp.Status)
		}
	}
	ping()
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			ping()
		}
	}
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// DefaultBadIPs is a tiny built-in blocklist (documentation and test ranges
// plus a few long-lived C2 examples); add your own feed with bad_ips_file.
var DefaultBadIPs = []string{
	"198.51.100.66", // TEST-NET-2, used by the demo "attacker"
}
