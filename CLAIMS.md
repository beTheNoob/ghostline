# CLAIMS.md

Every number in the README, where it comes from, and how to reproduce it. If a number here and a file in `evidence/` disagree, the file wins and this page is wrong.

## Evidence anchor

`evidence/SHA256SUMS` lists the SHA-256 of every evidence file. Its own SHA-256 is:

```
971c85991cb44c145ae2e9a2b0cadb1a97d9881c4b9fe7cb4c75c35cc872f0b0  evidence/SHA256SUMS
```

Check with `sha256sum evidence/SHA256SUMS` and `cd evidence && sha256sum -c SHA256SUMS`. Re-running `sudo make evidence` produces new traces and a new digest, because the traces hold run times, dates, process ids and one-time tokens.

## Claims

| # | Claim | Number | Source | Reproduce |
|---|---|---|---|---|
| 1 | Ground-truth changes attributed correctly | 9 of 9, in each of 3 runs, with eBPF on, and in the one-command judge demo | `evidence/grade-1.md`, `grade-2.md`, `grade-3.md`, `grade-ebpf.md`, `judge-demo.txt`, line starting `GRADE ghostline` | `sudo make evidence`, `./demo.sh` |
| 2 | Changes with no human behind them reported as "no human session" | 3 of 3 (planted cron alert, planted cron file diff, hidden binary) | rows `planted-cron`, `planted-cron-file`, `hidden-binary` in each grade file | same |
| 3 | Unsafe attributions (blaming a person for a change no person made, or the wrong person or command) | 0 | `GRADE ghostline` line | same |
| 4 | Planted secrets in Ghostline's output | 0 | `GRADE ghostline` line; the grader searches everything before `== baseline-json` | same |
| 5 | Alerts not tied to a ground-truth change | 0 in each /proc run; 2 with eBPF on ("New app: python" and its connection to the web server: the short-lived download, traced to the right SSH command) | "Alerts not tied to a ground-truth change" in each grade file | same |
| 6 | Baseline: changes traced to who and from where | 0 of 9 | `GRADE baseline` line | same |
| 7 | Baseline: human commands present in root's shell history | 6 of 6, with no link to the change and no SSH source | "Baseline" block in each grade file | same |
| 8 | Baseline: planted secrets in plain text in shell history | 2 | `GRADE baseline` line | same |
| 9 | Service install checks | 42 of 42: 21 under systemd (Ubuntu 24.04) and 21 under OpenRC (Alpine), covering install, bash and zsh capture (and `su -` under systemd), a real sshd key login whose new port and cron line are traced to the SSH session and command, restart gap, kill and restart, uninstall | `evidence/install-check.txt` | `sudo make install-check` |
| 10 | CLI checks, good and hostile input, for every command except install, uninstall and agent (those are in claim 9) | 87 of 87 | `evidence/cli-check.txt` | `sudo make cli-check` |
| 11 | Dashboard checks in headless Chrome | 31 of 31 | `evidence/ui-check.txt` | `sudo make ui-check` |
| 12 | Audit log tampering caught | 7 of 7 cases: edited data, kind and time, deleted entry, re-linked chain (`TestAuditDetectsTampering`), truncation and rewrite against an anchor (`TestAuditAnchorsCatchTruncationAndRewrite`); plus the demo catching an edited copy | `internal/store/audit_test.go`; `== audit log` in each demo trace | `go test -run Audit ./internal/store/` |
| 13 | Tests | 64 test functions; all 15 test packages pass with the race detector | `evidence/unit-tests.txt` (`go test -race ./...`; the container demo is skipped there and run separately as claims 1 to 8) | `make test` |
| 14 | eBPF probes load and report exec (with the right pid and parent) and connect on a live kernel, on the host and inside a container | pass, both | `evidence/ebpf-tests.txt` | `sudo GHOSTLINE_E2E=1 go test ./internal/ebpf/` |
| 15 | Fuzz targets (duration parser, secret masking, spool lines, unescape and time, authorized_keys, /proc/net) | 6 of 6 pass, 30 s each in the recorded run | `evidence/fuzz.txt` | `make fuzz` |
| 16 | Only install and `rpm -qf` start processes | 2 allowed files, 0 others | `e2e/guardrail_test.go` | `go test -run TestOnlyKnownProcessLaunches ./e2e/` |
| 17 | Build time from an empty module and build cache | about 35 s, including module downloads, on the evidence machine | measured once, not in `evidence/` | `GOMODCACHE=$(mktemp -d) GOCACHE=$(mktemp -d) make build` |
| 18 | One-command demo, build included | about 1 minute (57 s measured with a warm Go cache) | measured, not in `evidence/` | `time ./demo.sh --no-keep` |
| 19 | Cost | $0: no paid APIs, no model calls, no accounts | n/a | n/a |

Environment for these runs: `evidence/environment.txt` (Go 1.26.0, Linux 6.18, Docker 29.9, Node 22).

## What the evidence contains that looks like a secret

- `supersecret123` and `abcdef123456` appear only in the `== baseline-json` line of each trace. They are fake values the demo types on purpose, and that line is the server's own `~/.bash_history`, shown as the baseline.
- Each trace prints a dashboard token (`#token=...`). It belonged to a throwaway container that no longer exists.
- The SSH public key `demo-key@ghostline-test` is a public key made for the demo. There is no private key in the repository.
- Test files contain fake tokens in the shape of GitHub and AWS keys, used to test masking.
- Traces show the real date and time each run happened. They are left as recorded.
- `evidence/judge-demo.txt` is `./demo.sh --no-keep`, which removes its container and prints no dashboard token.

## How the grade is computed

`e2e/grade` reads only the trace: `ghostline alerts --all --json` and `ghostline diffs --json` (printed under `== evidence-json` before any approve or reject), and the server's own records (under `== baseline-json`). It never imports Ghostline's code. For each change in `e2e/ground-truth.json` it needs:

- an alert of the right kind that mentions the change (or, for file changes, a diff of that path),
- severity at least the expected level,
- for a human change, attribution with SSH source `10.0.0.5` and a command containing the expected text, on every matching alert,
- for a change with no human behind it, attribution kind `none`.

An answer that names a person for a no-human change, or the wrong person or command for a human one, is counted as unsafe. The grader exits non-zero on any failure, unsafe answer or leak, and `TestDemoStory` runs it on every end-to-end run.
