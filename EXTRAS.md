# Extras

Everything beyond the one job in the README, and how each was verified for this version. "Live" means it ran for real in the checks listed, not only in unit tests. Anything that could not be verified was removed rather than left in.

| Feature | What you get | How it was verified |
|---|---|---|
| Service install | `ghostline install` sets up the binary, a systemd unit or an OpenRC service (supervised, so a killed agent restarts), and the bash/zsh hook. `uninstall --purge` removes all of it | Live: `make install-check`, 21 checks under systemd on Ubuntu and 21 under OpenRC on Alpine, including a real sshd key login whose new port and cron line are traced to the SSH session and command |
| App and container grouping | Processes grouped by systemd unit, container or process tree. Docker Compose and Swarm (`docker stack deploy`) stacks grouped by label, with the connections between them | Live: Compose stack from `e2e/stack-demo.sh` and a Swarm stack, both grouped with the right edges. Unit tests in `internal/graph`, `internal/collect` |
| Live web map and time slider | Apps, ports and connections, scrubbable back through history, with replay | Live: `make ui-check` scrubs the slider, replays and returns to live |
| Baseline learning | A learning period (24h by default) where everything is normal; new things alert after it | Unit tests and every demo run (8s learning) |
| 13 built-in risk signals | /tmp exec, disguised kernel threads, deleted binaries, reverse shells, miners, `curl \| sh` cron and more (`ghostline rules`) | Unit tests for each; 4 fire in the graded demo (cron download-and-run, /tmp exec, hidden path, disguised kernel thread) |
| Alert inbox | Approve with scope and expiry, reject, snooze, reopen; rejected things escalate if they return | Live: CLI check (every action and bad input) and UI check (every button, result read back from the API) |
| File diffs | Before/after for sshd_config, crontabs, authorized_keys, sudoers and more, with the writer | Graded: 2 of the 9 ground-truth changes are diffs |
| Suggested fixes | Copyable undo commands, never run | Unit tests; `e2e/guardrail_test.go` proves only install and `rpm -qf` can start a process |
| Runbook builder | Tick commands in the timeline and export Markdown or a bash script | Live: UI check creates one from the timeline and downloads both exports; CLI check; `bash -n` on exports in unit tests |
| "What is this?" | Plain-language explanation of each app, its package, disguise detection | Live: package lookups on Debian (dpkg), Alpine (apk) and Rocky Linux 9 (rpm) containers; demo `explain` steps |
| Team descriptions and download origin | Your own description for your tools; who downloaded a binary, from where, and its SHA-256 | Live: demo run, CLI check, UI check (description saved from the alert panel) |
| SMTP and webhook alerts | Signed JSON, Slack or Discord format, retries, decisions with who decided | Unit tests against fake SMTP and HTTP servers; every demo run delivers signed webhooks to the built-in receiver. Not tested against real Slack or Discord |
| Tamper alerts and heartbeat | Changes to Ghostline itself, a last alert when stopped, a gap report on restart, a heartbeat for an outside monitor | Live: demo removes the hook and stops the agent; install check restarts and kills it; heartbeat pings reach the receiver in every demo run |
| Hash-chained audit log | Every alert, decision, baseline change and description in a SHA-256 chain; the head travels with every alert; `ghostline audit verify [--anchor seq:hash] [--db copy]`; shown on the Health page | 7 tamper cases in `internal/store/audit_test.go` plus 4 concurrent writers; demo verifies against the webhook's anchor, then catches an edited copy |
| eBPF mode | Exec and TCP connect tracepoints, falls back to /proc. Pids are reported in the agent's own pid namespace, so they match /proc inside a container | Live: probes load and report the right pid and parent on the host and inside a container on kernel 6.18 (`evidence/ebpf-tests.txt`) and on the WSL2 kernel 6.6; graded demo runs with eBPF on score 9 of 9 |
| `doctor` / Health page | Which features work on this machine and why not, including login accounts whose shell cannot be captured | Live: install check (systemd and OpenRC detected), UI check; unit test for the login-shell check |
| One-command demo | `./demo.sh` builds, runs the story, grades it and keeps the dashboard up; needs only Docker | Live: `evidence/judge-demo.txt`, and run from a clean unzip of the release zip |

## Removed in this version

| What | Why |
|---|---|
| Kubernetes pod grouping | It read a Docker label that modern clusters (containerd) never set, so it could not work there, and there was no cluster to test it on |
| linux/arm64 release builds | The binary only ran under emulation, where every process looks like the emulator, so nothing could be verified |
| `install.sh` (curl \| sh installer) and the CI release job | Both download or publish a GitHub release, and there is no public repository yet. Add them back with the repository |
