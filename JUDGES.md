# JUDGES.md: how to check every claim

Each rubric criterion, and the file or command that proves it. Commands run from the repository root on Linux. The demo and evidence steps need root and Docker.

## Rubric to proof

| Criterion (weight) | Claim | Proof |
|---|---|---|
| Functionality (30%): core features work | Every ground-truth change is traced to the right person and command, or to "no human session" | `sudo make evidence`, then read `evidence/grade-1.md`. Ground truth: `e2e/ground-truth.json`. Grader: `e2e/grade/main.go` |
| Functionality: runs from the README | Build and demo in a few minutes from a clean checkout | `make build` then `sudo e2e/run-demo.sh` |
| Functionality: bad input does not crash | Masking, parsers and the web API reject bad input | `make test`; `internal/capture/capture_test.go`, `internal/web/server_test.go`, `internal/collect/collect_test.go` |
| Discipline Mastery, Freestyle (30%): originality | Change detection joined with command capture; "no human session" as a signal | README "Why it exists"; any alert in `evidence/demo-trace-1.txt` under `== results` |
| Discipline Mastery: carried far enough to be used | Install, service, dashboard, alerts, tamper evidence | EXTRAS.md, each with its test status; `ghostline doctor` |
| Code Quality (20%) | One package per concern, lint clean | `make lint`; layout in `internal/` |
| Innovation (20%) | Ranked evidence chain for attribution | `internal/engine/attribute.go`, `forChain` and `ForFile` |
| Innovation | Commands captured by the shell, forgery-checked by uid | `internal/capture/spool.go` |
| Safety: Ghostline never runs a fix | Only install and a read-only `rpm -qf` start processes | `go test -run TestOnlyKnownProcessLaunches ./e2e/` |
| Safety: secrets never stored | Tokens and passwords are masked before storage | `grep -c supersecret123 evidence/demo-trace-1.txt` finds the value only in the `== baseline-json` line (the server's own shell history), never in Ghostline's output. The grader counts this as `secret leaks` |
| Baseline | What the server records without Ghostline | Bottom of `evidence/grade-1.md`, from the `== baseline-json` section of the same trace |
| Evidence is untouched | Traces match their hashes | `cd evidence && sha256sum -c SHA256SUMS`; the digest of `SHA256SUMS` is in CLAIMS.md |
| README says how AI was used | | README "How AI tools were used" |

## Try to break it

Things we expect to work. Tell us if they do not.

1. **Plant something without a terminal.** In the demo container (`KEEP=1 sudo e2e/run-demo.sh`, then `docker exec -it ghostline-demo bash`), run `setsid bash -c 'echo "* * * * * root /bin/true" > /etc/cron.d/x' </dev/null &`. Expect a critical "New cron job" alert with "no human session".
2. **Forge another user's commands.** As a normal user, write a file into `/var/lib/ghostline/spool/` named with root's uid. Expect Ghostline to ignore it (owner does not match the uid in the name).
3. **Leak a secret.** Type `mysql -u root --password=hunter2` or `curl -H "Authorization: Bearer xyz"` in a hooked shell. Expect `****` in `ghostline commands`, the dashboard and the database.
4. **Silence it.** Remove the hook block from `/etc/bash.bashrc`, or `kill` the agent. Expect a tamper alert or a last "agent is stopping" alert at the webhook.
5. **Approve your own malware.** Run `ghostline approve <id>` as root. Expect the decision, with who and from where, at every configured webhook.
6. **Make it act.** Look for any path where a suggested fix runs. The guardrail test above is meant to make that impossible without editing the test.
7. **Feed it a bad request.** `curl -X POST http://127.0.0.1:7717/api/alerts/1/approve` without the token or the `X-Ghostline` header. Expect 401 or 403.

## Known failure modes

See README "Honest limits". In short: the graded runs are a container simulation with eBPF off, the baseline is narrow, and there is one noise alert per run.
