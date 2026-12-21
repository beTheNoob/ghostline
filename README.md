# Ghostline

**Code Olympics Edition 03 · Freestyle lane.** When something changes on a Linux server, Ghostline tells you who changed it: the user, the SSH source and the exact command, or "no human session" when nobody typed it.

| Headline (demo scenario, 3 graded runs) | Ghostline | Baseline: what the server records on its own |
|---|---|---|
| Changes traced to the right person and command | **9 of 9** in every run | 0 of 9 |
| Changes with no human behind them flagged as such | **3 of 3** | 0 of 3 (all files owned by root, nothing tells them apart) |
| Wrong-person attributions (unsafe answers) | **0** | n/a |
| Planted secrets that reached Ghostline's output | **0** | 2 (both in plain text in `~/.bash_history`) |
| Alerts with no matching ground-truth change | 1 (the demo script's own `sleep`, correctly marked "no human session") | n/a |
| Cost per run | $0, no paid services or API keys | $0 |

Graded by an independent checker ([`e2e/grade`](e2e/grade/main.go)) against [`e2e/ground-truth.json`](e2e/ground-truth.json), which is written from the demo script and never read by Ghostline. Raw traces and grades are in [`evidence/`](evidence/), every number is sourced in [CLAIMS.md](CLAIMS.md), and [JUDGES.md](JUDGES.md) maps each rubric criterion to the command that proves it.

## The one job

> **Trigger:** a listener, cron job, SSH key, user, service, process or watched config file changes on the server.
> **Action:** Ghostline joins the change to the shell session and command that caused it.
> **Verified result:** an alert or file diff that names the user, SSH source and command, or says "no human session" and raises the severity.

"Done" for this version means: 9 of 9 ground-truth changes attributed correctly, 0 unsafe attributions, 0 secret leaks, in 3 of 3 consecutive runs. Everything else Ghostline does (the map, "What is this?", runbooks, alert channels) is listed separately in [EXTRAS.md](EXTRAS.md) with its own test status.

## Why it exists

Monitoring tools tell you *that* port 8088 opened or that a cron file changed. Shell history tells you *what someone typed*. Nothing joins the two, so the first question after every surprise ("who did this, and why?") means grepping logs and asking around in chat. Ghostline joins them, and a change that cannot be traced to a person is a red flag in its own right: that is what a dropper planting a cron job looks like.

## Run it

You need Linux, Go 1.26+ (fetched automatically by `go` if you have 1.21+) and, for the demo, Docker. No API keys, no accounts.

```sh
make build                 # static binary in bin/ghostline, about 30 s from an empty cache
sudo e2e/run-demo.sh       # the demo story in a throwaway container, about 1 min
sudo make evidence         # unit tests + 3 graded demo runs written to evidence/, about 3 min
```

On a real server:

```sh
sudo ./bin/ghostline install --learn 24h   # binary, systemd or OpenRC service, shell hook
ghostline web                              # dashboard link with its access token
ghostline doctor                           # what works on this machine, and why not
```

The dashboard listens on `127.0.0.1:7717`; from your laptop use `ssh -L 7717:127.0.0.1:7717 you@server`. Open a new shell so the command hook loads.

### The demo story

Someone "SSHes in" from 10.0.0.5, starts a web server on port 8088, adds a `curl | bash` line to root's crontab, adds an SSH key, edits `sshd_config` with `sed`, runs a `curl` with an API token, then downloads and starts a tool. Separately, a background job with no terminal plants `/etc/cron.d/sysupdate` and runs `/tmp/.cache/kworker`. All IPs are documentation ranges and nothing is fetched from them.

Ghostline traces each human change to its exact command, masks the token, stores the file diffs, and flags the planted cron job and the disguised binary as critical with "no human session". The full output of three runs is in [`evidence/`](evidence/).

## Design decisions

- **Go, one static binary.** Install is copying one file. Pure-Go SQLite and cilium/ebpf mean no cgo; the eBPF object is compiled once and embedded.
- **/proc first, eBPF as an accelerator.** Polling /proc works everywhere, including containers. eBPF (exec and TCP connect tracepoints) catches short-lived processes and triggers an immediate scan. `doctor` says which mode is active.
- **Commands are captured by the shell.** A small bash/zsh hook appends to a per-shell spool file in a sticky, write-only directory. The agent checks that each file's owner matches the uid in its name, so one user cannot forge another's commands. Secrets are masked inside the agent before anything is stored.
- **Attribution is a ranked chain of evidence.** A captured shell in the process ancestry beats the audit session id, which beats container, cron and package-manager detection, then systemd unit, then login session. For file writes, fanotify gives the writer. If nothing human is found the answer is "no human session", and for persistence changes that raises the severity.
- **Least power: Ghostline never acts.** Suggested fixes are printed, never run, and the dashboard has no "kill" button. The only processes Ghostline starts are `systemctl`/`rc-service` during install and a read-only `rpm -qf` lookup. `e2e/guardrail_test.go` fails the build if any other file starts a process.
- **Root is the trust boundary, so evidence leaves the box.** Anyone with root can tamper with a monitor. Instead of pretending otherwise, every approve/reject/snooze and every change to Ghostline itself is pushed to email and signed webhooks immediately, and an optional heartbeat makes silence visible.
- **Local-only dashboard.** 127.0.0.1 by default, a random token in the URL fragment (never sent in requests or logs), a custom header required for state changes, and a strict CSP.

## How AI tools were used

Ghostline was built with Claude (Claude Code) acting as developer and architect, directed by the team. The team set the product scope, the hackathon requirements and what was out of scope; Claude chose the stack, designed the architecture and wrote the code, tests, eBPF program, dashboard, grader and docs. Every feature was checked by running it: unit tests, real shell sessions, the eBPF probes as root, the container demo and the independent grader. The team reviews the code and can explain every part of it, as the rules require.

## Honest limits

- **The demo is a simulation.** The "SSH session" is `bash -i` with `SSH_CONNECTION` set, inside a container; no real sshd runs. Attribution behind a real sshd is covered by the manual VM checklist in [docs/TESTING.md](docs/TESTING.md), which has not been re-run for this version.
- **The baseline is a narrow one.** It is what this container records by itself: shell history, file owners and process owners. The container has no `auth.log`; on a real server `auth.log` would show the SSH login from 10.0.0.5, but still not which command made which change. It is not a comparison with auditd, osquery or Falco, which were not run.
- **eBPF is off in the graded runs** (`--ebpf off`), so they test the /proc polling path. The eBPF loader is tested separately when run as root on a kernel with BTF.
- **One scenario, written by us.** The rules provide no official test inputs, so the ground truth is our own scenario. It has 9 changes; it is not a benchmark.
- **One unexpected alert per run:** "New app: sleep", which is the demo script's own background `sleep`. Ghostline correctly says no human session started it, but it is noise.
- **Root can still blind it.** Ghostline makes tampering loud (alerts, last-gasp alert, heartbeat), not impossible.
- **Not hash-chained.** Decisions are pushed off the box, but the local alert store is not a tamper-evident chain.
- **Linux only.** No fleet view, no macOS or Windows agent, no automatic blocking.

## License

MIT, see [LICENSE](LICENSE).
