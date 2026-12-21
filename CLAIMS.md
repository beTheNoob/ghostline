# CLAIMS.md

Every number in the README, where it comes from, and how to reproduce it. If a number here and a file in `evidence/` disagree, the file wins and this page is wrong.

## Evidence anchor

`evidence/SHA256SUMS` lists the SHA-256 of every evidence file. Its own SHA-256 is:

```
cd408aaf1b09a93077f79428313891210028ef1f8b500ad79e9fe37e79ef492a  evidence/SHA256SUMS
```

Check with `sha256sum evidence/SHA256SUMS` and `cd evidence && sha256sum -c SHA256SUMS`. Re-running `sudo make evidence` produces new traces and a new digest, because the traces hold run times and process ids.

## Claims

| # | Claim | Number | Source | Reproduce |
|---|---|---|---|---|
| 1 | Ground-truth changes attributed correctly | 9 of 9, in each of 3 runs | `evidence/grade-1.md`, `grade-2.md`, `grade-3.md`, line starting `GRADE ghostline` | `sudo make evidence` |
| 2 | Changes with no human behind them reported as "no human session" | 3 of 3 (planted cron alert, planted cron file diff, hidden binary) | rows `planted-cron`, `planted-cron-file`, `hidden-binary` in each grade file | same |
| 3 | Unsafe attributions (blaming a person for a change no person made, or the wrong person or command) | 0 | `GRADE ghostline` line | same |
| 4 | Planted secrets in Ghostline's output | 0 | `GRADE ghostline` line; the grader searches everything before `== baseline-json` | same |
| 5 | Alerts not tied to a ground-truth change | 1 per run: "New app: sleep", marked no human session | "Alerts not tied to a ground-truth change" in each grade file | same |
| 6 | Baseline: changes traced to who and from where | 0 of 9 | `GRADE baseline` line | same |
| 7 | Baseline: human commands present in root's shell history | 6 of 6, with no link to the change and no SSH source | "Baseline" block in each grade file | same |
| 8 | Baseline: planted secrets in plain text in shell history | 2 | `GRADE baseline` line | same |
| 9 | Tests | 54 test functions; all 13 test packages pass | `evidence/unit-tests.txt` (`go test ./...`; the container demo is skipped there and run separately as claims 1 to 8) | `make test` |
| 10 | Only install and `rpm -qf` start processes | 2 allowed files, 0 others | `e2e/guardrail_test.go` | `go test -run TestOnlyKnownProcessLaunches ./e2e/` |
| 11 | Build time from an empty module and build cache | about 28 s (including the Go 1.26 toolchain download) on the evidence machine | measured once, not in `evidence/` | `GOMODCACHE=$(mktemp -d) GOCACHE=$(mktemp -d) time make build` |
| 12 | One demo run | about 55 s | measured three times by `make evidence` | `time sudo e2e/run-demo.sh` |
| 13 | Cost | $0: no paid APIs, no model calls, no accounts | n/a | n/a |

Environment for these runs: `evidence/environment.txt` (Go 1.26.0, Linux 6.18, Docker 29.9).

## What the evidence contains that looks like a secret

- `supersecret123` and `abcdef123456` appear only in the `== baseline-json` line of each trace. They are fake values the demo types on purpose, and that line is the server's own `~/.bash_history`, shown as the baseline.
- Each trace prints a dashboard token (`#token=...`). It belonged to a throwaway container that no longer exists.
- The SSH public key `demo-key@ghostline-test` is a public key made for the demo. There is no private key in the repository.
- Test files contain fake tokens in the shape of GitHub and AWS keys, used to test masking.

## How the grade is computed

`e2e/grade` reads only the trace: `ghostline alerts --all --json` and `ghostline diffs --json` (printed under `== evidence-json` before any approve or reject), and the server's own records (under `== baseline-json`). It never imports Ghostline's code. For each change in `e2e/ground-truth.json` it needs:

- an alert of the right kind that mentions the change (or, for file changes, a diff of that path),
- severity at least the expected level,
- for a human change, attribution with SSH source `10.0.0.5` and a command containing the expected text, on every matching alert,
- for a change with no human behind it, attribution kind `none`.

An answer that names a person for a no-human change, or the wrong person or command for a human one, is counted as unsafe. The grader exits non-zero on any failure, unsafe answer or leak, and `TestDemoStory` runs it on every end-to-end run.
