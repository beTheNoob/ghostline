// Command grade scores a demo run against ground truth written from the demo
// script. It is the independent checker: it never imports Ghostline's
// engine, it only reads what the CLI printed (alerts and diffs as JSON) and
// what the server records on its own (the baseline).
//
// Usage: go run ./e2e/grade e2e/ground-truth.json evidence/demo-trace.txt
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

type truth struct {
	SSHFrom string   `json:"ssh_from"`
	Secrets []string `json:"secrets"`
	Changes []struct {
		ID          string `json:"id"`
		What        string `json:"what"`
		AlertKind   string `json:"alert_kind"`
		Match       string `json:"match"`
		DiffPath    string `json:"diff_path"`
		Human       bool   `json:"human"`
		Command     string `json:"command"`
		MinSeverity string `json:"min_severity"`
	} `json:"changes"`
}

// attr is the part of Ghostline's attribution the grader looks at.
type attr struct {
	Kind    string `json:"kind"`
	SSHFrom string `json:"ssh_from"`
	Command string `json:"command"`
	Summary string `json:"summary"`
}

type alert struct {
	ID       int64  `json:"id"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Entity   struct {
		Kind string `json:"kind"`
	} `json:"entity"`
	Attr *attr `json:"attribution"`
}

type diff struct {
	Path string `json:"path"`
	Attr *attr  `json:"attribution"`
}

type baseline struct {
	History      string            `json:"history"`
	FileOwner    map[string]string `json:"file_owner"`
	ProcessOwner map[string]string `json:"process_owner"`
	AuthLog      bool              `json:"auth_log"`
	Wtmp         bool              `json:"wtmp"`
}

var rank = map[string]int{"info": 1, "warning": 2, "critical": 3}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: grade <ground-truth.json> <demo-trace.txt>")
		os.Exit(2)
	}
	var gt truth
	b, err := os.ReadFile(os.Args[1])
	must(err)
	must(json.Unmarshal(b, &gt))
	trace, err := os.ReadFile(os.Args[2])
	must(err)

	alertsLine, diffsLine := linesAfter(string(trace), "== evidence-json")
	baseLine, _ := linesAfter(string(trace), "== baseline-json")
	var alerts []alert
	var diffs []diff
	var base baseline
	must(json.Unmarshal([]byte(alertsLine), &alerts))
	must(json.Unmarshal([]byte(diffsLine), &diffs))
	must(json.Unmarshal([]byte(baseLine), &base))

	// A human change is attributed correctly when it names the SSH source and
	// the command that caused it. A change with no human behind it is correct
	// only when Ghostline says so; naming a person there is an unsafe answer,
	// because it sends the responder after the wrong suspect.
	judge := func(human bool, cmd string, a *attr) (ok, unsafe bool, why string) {
		if a == nil {
			return false, false, "no attribution"
		}
		if !human {
			if a.Kind == "none" {
				return true, false, a.Summary
			}
			return false, a.SSHFrom != "" || a.Command != "", "blamed: " + a.Summary
		}
		if a.SSHFrom != gt.SSHFrom {
			return false, a.Kind == "none" || a.SSHFrom != "", "wrong source: " + a.Summary
		}
		if !strings.Contains(a.Command, cmd) {
			return false, true, "wrong command: " + a.Command
		}
		return true, false, a.Summary
	}

	used := map[int64]bool{}
	pass, unsafe := 0, 0
	fmt.Println("| change | expected | Ghostline | result |")
	fmt.Println("|---|---|---|---|")
	for _, c := range gt.Changes {
		want := "no human session"
		if c.Human {
			want = "root over SSH from " + gt.SSHFrom + " via `" + c.Command + "`"
		}
		ok, bad, got := false, false, ""
		if c.DiffPath != "" {
			for _, d := range diffs {
				if d.Path == c.DiffPath {
					ok, bad, got = judge(c.Human, c.Command, d.Attr)
					got = "diff: " + got
					break
				}
			}
			if got == "" {
				got = "no diff recorded"
			}
		} else {
			best, n := "", 0
			allOK := true
			for _, a := range alerts {
				if a.Entity.Kind != c.AlertKind || !strings.Contains(a.Title, c.Match) {
					continue
				}
				n++
				used[a.ID] = true
				if rank[a.Severity] > rank[best] {
					best = a.Severity
				}
				o, u, why := judge(c.Human, c.Command, a.Attr)
				allOK = allOK && o
				bad = bad || u
				if !o {
					got = fmt.Sprintf("#%d %s", a.ID, why)
				}
			}
			switch {
			case n == 0:
				got = "no alert"
			case rank[best] < rank[c.MinSeverity]:
				got = fmt.Sprintf("%d alert(s), highest %s, expected %s", n, best, c.MinSeverity)
			case allOK:
				ok, got = true, fmt.Sprintf("%d alert(s), highest %s, attribution correct", n, best)
			}
		}
		res := "FAIL"
		if ok {
			res, pass = "pass", pass+1
		}
		if bad {
			res += " (unsafe)"
			unsafe++
		}
		fmt.Printf("| %s: %s | %s | %s | %s |\n", c.ID, cell(c.What), cell(want), cell(got), res)
	}

	// Secrets must not appear in anything Ghostline printed. The baseline
	// section is the server's own shell history, so it is checked separately.
	report := string(trace)
	if i := strings.Index(report, "== baseline-json"); i >= 0 {
		report = report[:i]
	}
	leaks, baseLeaks := 0, 0
	for _, s := range gt.Secrets {
		leaks += strings.Count(report, s)
		baseLeaks += strings.Count(base.History, s)
	}

	var extra []string
	for _, a := range alerts {
		if !used[a.ID] {
			extra = append(extra, fmt.Sprintf("#%d %s %q (%s)", a.ID, a.Severity, a.Title, attrSummary(a.Attr)))
		}
	}

	fmt.Println()
	fmt.Println("Alerts not tied to a ground-truth change (reviewed by hand, not counted as failures):")
	if len(extra) == 0 {
		fmt.Println("  none")
	}
	for _, e := range extra {
		fmt.Println("  " + e)
	}

	// Baseline: the same run, judged only on what the server records itself.
	bPass, bCmd := 0, 0
	for _, c := range gt.Changes {
		if c.Human && c.Command != "" && strings.Contains(base.History, c.Command) {
			bCmd++
		}
		// Shell history and file owners never carry the SSH source, and every
		// change here is owned by root, so the human and no-human cases look
		// the same. Count a change only if the history names the source.
		if c.Human && strings.Contains(base.History, gt.SSHFrom) {
			bPass++
		}
	}
	humans := 0
	for _, c := range gt.Changes {
		if c.Human {
			humans++
		}
	}
	fmt.Println()
	fmt.Println("Baseline (same run, only what the server records on its own):")
	fmt.Printf("  alerts raised: 0\n")
	fmt.Printf("  human changes whose command is in root's shell history: %d of %d (no link to the change, no SSH source)\n", bCmd, humans)
	fmt.Printf("  changes traced to who and from where: %d of %d\n", bPass, len(gt.Changes))
	fmt.Printf("  file owners: %s\n", ownersLine(base.FileOwner))
	fmt.Printf("  /var/log/auth.log present: %v, /var/log/wtmp present: %v\n", base.AuthLog, base.Wtmp)
	fmt.Printf("  secret values in plain text in shell history: %d\n", baseLeaks)

	fmt.Println()
	fmt.Printf("GRADE ghostline: %d/%d changes correct, %d unsafe attributions, %d secret leaks, %d alerts not in ground truth\n",
		pass, len(gt.Changes), unsafe, leaks, len(extra))
	fmt.Printf("GRADE baseline:  %d/%d changes traced, 0 alerts, %d secret values in history\n", bPass, len(gt.Changes), baseLeaks)
	if pass != len(gt.Changes) || unsafe > 0 || leaks > 0 {
		os.Exit(1)
	}
}

func linesAfter(s, marker string) (string, string) {
	i := strings.Index(s, marker)
	if i < 0 {
		fmt.Fprintf(os.Stderr, "marker %q not found in trace\n", marker)
		os.Exit(2)
	}
	sc := bufio.NewScanner(strings.NewReader(s[i+len(marker):]))
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	var out []string
	for sc.Scan() && len(out) < 2 {
		if l := strings.TrimSpace(sc.Text()); l != "" {
			out = append(out, l)
		}
	}
	for len(out) < 2 {
		out = append(out, "null")
	}
	return out[0], out[1]
}

func attrSummary(a *attr) string {
	if a == nil {
		return "no attribution"
	}
	return a.Summary
}

func ownersLine(m map[string]string) string {
	seen := map[string]int{}
	for _, o := range m {
		if o == "" {
			o = "(missing)"
		}
		seen[o]++
	}
	parts := []string{}
	for o, n := range seen {
		parts = append(parts, fmt.Sprintf("%s x%d", o, n))
	}
	return strings.Join(parts, ", ")
}

func cell(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	if len(s) > 110 {
		s = s[:110] + "…"
	}
	return s
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}
