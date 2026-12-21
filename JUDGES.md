# JUDGES.md: how to check every claim

**Fastest check: `./demo.sh`** (Linux and Docker only, about a minute). It builds Ghostline, runs the demo story, grades it against `e2e/ground-truth.json`, and leaves the dashboard up for the "Try to break it" list below.

Each rubric criterion, and the file or command that proves it. Commands run from the repository root on Linux. The demo and the live checks need root and Docker; the dashboard check also needs Node 18+ and Chrome.

## Rubric to proof

| Criterion (weight) | Claim | Proof |
|---|---|---|
| Functionality (30%): core features work | Every ground-truth change is traced to the right person and command, or to "no human session" | `sudo make evidence`, then read `evidence/grade-1.md`. Ground truth: `e2e/ground-truth.json`. Grader: `e2e/grade/main.go` |
| Functionality: runs from the README | One command from a clean checkout, Go not required | `./demo.sh`; `evidence/judge-demo.txt` |
| Functionality: real installs | Install, hooked bash/zsh/su capture, a real sshd key login traced to its command, restart gap, kill and restart, uninstall, under systemd and OpenRC | `sudo make install-check`; `evidence/install-check.txt` |
| Functionality: bad input does not crash | Every CLI command and API route rejects bad ids, durations, scopes, formats and bodies with a clear error; parsers and masking survive fuzzing | `sudo make cli-check` (`evidence/cli-check.txt`); `go test -run TestHostileInput ./internal/web/`; `make fuzz` (`evidence/fuzz.txt`) |
| Functionality: the dashboard works | Every page and button, driven in Chrome | `sudo make ui-check`; `evidence/ui-check.txt` |
| Discipline Mastery, Freestyle (30%): originality | Change detection joined with command capture; "no human session" as a signal | README "The problem", "What Ghostline does" and "How it differs"; the 2:23 demo video; any alert in `evidence/demo-trace-1.txt` under `== results` |
| Discipline Mastery: carried far enough to be used | Install, service, dashboard, alerts, tamper evidence, audit log | EXTRAS.md, each feature with how it was verified; `ghostline doctor` |
| Code Quality (20%) | One package per concern, lint clean, race-free tests | `make lint`; `go test -race ./...`; [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) walks through every package |
| Innovation (20%) | Ranked evidence chain for attribution | `internal/engine/attribute.go`, `forChain` and `ForFile` |
| Innovation | Commands captured by the shell, forgery-checked by uid | `internal/capture/spool.go` |
| Innovation | Audit log whose head leaves the server with every alert | `internal/store/audit.go`; `ghostline audit verify --anchor seq:hash`; `== audit log` in any demo trace |
| Safety: Ghostline never runs a fix | Only install and a read-only `rpm -qf` start processes | `go test -run TestOnlyKnownProcessLaunches ./e2e/` |
| Safety: secrets never stored | Tokens and passwords are masked before storage | `grep -c supersecret123 evidence/demo-trace-1.txt` finds the value only in the `== baseline-json` line (the server's own shell history), never in Ghostline's output. The grader counts this as `secret leaks` |
| Baseline | What the server records without Ghostline | Bottom of `evidence/grade-1.md`, from the `== baseline-json` section of the same trace |
| Evidence is untouched | Traces match their hashes | `cd evidence && sha256sum -c SHA256SUMS`; the digest of `SHA256SUMS` is in CLAIMS.md |
| README says how AI was used | | README "How AI tools were used" |

## Try to break it

Things we expect to hold. Tell us if they do not. Start the demo with `./demo.sh`, then open a shell in it with `docker exec -it ghostline-demo bash`; the dashboard is at the link printed at the end. Commands typed in that shell are captured (it is not an SSH session, so they show no SSH source).

1. **Plant something without a terminal.** Run `setsid bash -c 'echo "* * * * * root /bin/true" > /etc/cron.d/x' </dev/null &`. Expect a critical "New cron job" alert with "no human session".
2. **Forge another user's commands.** As a normal user, write a file into `/var/lib/ghostline/spool/` named with root's uid. Expect Ghostline to ignore it (the owner does not match the uid in the name).
3. **Leak a secret.** Type `mysql -u root --password=hunter2` or `curl -H "Authorization: Bearer xyz"` in a hooked shell. Expect `****` in `ghostline commands`, the dashboard and the database.
4. **Silence it.** Remove the hook block from `/etc/bash.bashrc`, or stop the agent. Expect a tamper alert, or a last "agent is stopping" alert at the webhook and a gap alert on restart.
5. **Approve your own malware quietly.** Run `ghostline approve <id>` as root, or POST to the API with a forged `"by"` field. Expect the decision at every configured webhook, with who decided set by the server.
6. **Rewrite history.** Note the `X-Ghostline-Audit-Head` the webhook received, change any row of the `audit` table (or delete one), then run `ghostline audit verify --anchor <that head>`. Expect "BROKEN" and exit code 3. Rebuilding the whole chain still fails the anchor check.
7. **Make it act.** Look for any path where a suggested fix runs. The guardrail test above fails if any new file starts a process.
8. **Feed it bad input.** `ghostline approve 1 --scope everything`, `ghostline snooze 1 --for -5h`, `curl` the API without the token or the `X-Ghostline` header, or with `{"for":"forever"}`. Expect a clear error and no change.

## Known failure modes

See README "Honest limits". In short: everything was checked in containers (the demo's SSH login is simulated; the install check's is real), the baseline is narrow, only bash and zsh are captured, and the scenario is our own.
