package main

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/DhruvP2205/ghostline/internal/timefmt"

	"github.com/DhruvP2205/ghostline/internal/collect"
	"github.com/DhruvP2205/ghostline/internal/explain"
	"github.com/DhruvP2205/ghostline/internal/graph"
	"github.com/DhruvP2205/ghostline/internal/model"
	"github.com/DhruvP2205/ghostline/internal/web"
)

// cmdExplain answers "what is this process, and should I worry?" straight
// from /proc, so it works even when the agent is not running.
func cmdExplain(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: ghostline explain <pid|name>")
	}
	fs := collect.FS{}
	boot := fs.BootTime()
	var procs []model.Process
	if pid, err := strconv.Atoi(args[0]); err == nil {
		p, ok := fs.Process(pid, boot)
		if !ok {
			return fmt.Errorf("no process with pid %d", pid)
		}
		procs = append(procs, p)
	} else {
		for _, p := range fs.Processes() {
			if p.Comm == args[0] || filepath.Base(p.Exe) == args[0] {
				procs = append(procs, p)
			}
		}
		if len(procs) == 0 {
			return fmt.Errorf("no running process named %q (try a pid)", args[0])
		}
	}
	pk := &explain.PackageIndex{}
	p := procs[0]
	in := web.InputFor(p, parents(fs, p.PPID), nil, uidName(p.UID))
	in.Name = graph.AppName(p)
	enricher(pk).Enrich(&in)
	info := explain.Explain(in, pk)
	if len(procs) > 1 {
		fmt.Printf("%d processes match; explaining pid %d.\n\n", len(procs), p.PID)
	}
	printExplain(info, p)
	return nil
}

// enricher adds team descriptions and file origins when the database is
// readable (root); without it, explain still works from /proc alone.
func enricher(pk *explain.PackageIndex) *web.Enricher {
	e := &web.Enricher{Packages: pk}
	cfg := loadCfg()
	e.Descriptions = cfg.Descriptions
	if st, _, err := openStore(); err == nil {
		e.Store = st
	}
	return e
}

// cmdDescribe saves your team's description of a program.
func cmdDescribe(args []string) error {
	if len(args) == 0 || args[0] == "--list" || args[0] == "list" {
		st, _, err := openStore()
		if err != nil {
			return err
		}
		defer st.Close()
		ds, err := st.Descriptions()
		if err != nil {
			return err
		}
		if len(ds) == 0 {
			fmt.Println("No descriptions yet. Add one: ghostline describe <app-name|/path/to/file> \"what it is\"")
		}
		for _, d := range ds {
			fmt.Printf("%-32s %s %s\n", d.Key, d.Text, paint("90", "("+d.By+", "+timefmt.Day(d.At.Local())+")"))
		}
		return nil
	}
	if len(args) < 2 {
		return errors.New(`usage: ghostline describe <app-name|/path/to/file> "what it is"   (empty text removes it)`)
	}
	key := "app:" + args[0]
	if strings.HasPrefix(args[0], "/") {
		key = "path:" + filepath.Clean(args[0])
	}
	st, _, err := openStore()
	if err != nil {
		return err
	}
	defer st.Close()
	by := os.Getenv("SUDO_USER")
	if by == "" {
		by = uidName(os.Getuid())
	}
	if err := st.SetDescription(key, strings.Join(args[1:], " "), by+" (cli)"); err != nil {
		return err
	}
	fmt.Printf("Saved. Everyone who looks at %s will see this description.\n", args[0])
	return nil
}

func parents(fs collect.FS, pid int) []model.Process {
	var out []model.Process
	b := fs.BootTime()
	for i := 0; pid > 1 && i < 32; i++ {
		p, ok := fs.Process(pid, b)
		if !ok {
			break
		}
		out = append(out, p)
		pid = p.PPID
	}
	return out
}

func uidName(uid int) string {
	if u, err := user.LookupId(strconv.Itoa(uid)); err == nil {
		return u.Username
	}
	return "uid" + strconv.Itoa(uid)
}

func printExplain(info explain.Info, p model.Process) {
	color := map[string]string{explain.Normal: "32", explain.Unknown: "36", explain.WorthCheck: "33", explain.Suspicious: "1;31"}[info.Verdict]
	fmt.Printf("%s  %s  %s\n", paint("1", info.Name), paint(color, strings.ToUpper(info.Verdict)), paint("90", info.Group))
	if p.PID > 0 {
		fmt.Printf("%s\n", paint("90", fmt.Sprintf("pid %d · %s", p.PID, clip(p.Cmdline, 160))))
	}
	fmt.Printf("\n%s\n\n%s\n\n", info.What, paint(color, info.Headline))
	mark := map[string]string{"good": paint("32", "✓"), "info": paint("36", "•"), "warn": paint("33", "!"), "bad": paint("31", "✕")}
	for _, s := range info.Signals {
		fmt.Printf("  %s %s\n", mark[s.Level], s.Text)
	}
	if info.Note != nil {
		fmt.Printf("\n  %s %s\n", paint("1", "Described by:"), info.Note.By)
	}
	if info.SHA256 != "" {
		fmt.Printf("  %s %s\n", paint("1", "SHA-256:"), info.SHA256)
	}
	if len(info.Checks) > 0 {
		fmt.Printf("\n%s\n", paint("1", "Find out more (read-only commands):"))
		for _, c := range info.Checks {
			fmt.Printf("  %s\n    %s\n", paint("90", "# "+c.Why), paint("36", c.Cmd))
		}
	}
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n-1] + "…"
	}
	return s
}
