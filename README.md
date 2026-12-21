# Ghostline

**Code Olympics Edition 03 · Freestyle lane.** When something changes on a Linux server, Ghostline tells you who changed it: the user, the SSH source and the exact command, or "no human session" when nobody typed it.

| Headline | Result | Proof |
|---|---|---|
| Ground-truth changes traced to the right person and command | **9 of 9** in each of 3 runs, and 9 of 9 with eBPF on | `evidence/grade-*.md` |
| Changes with no human behind them flagged as such | **3 of 3** | same |
| Wrong-person attributions (unsafe answers) | **0** | same |
| Planted secrets that reached Ghostline's output | **0** | same |
| Baseline: what the server records on its own | 0 of 9 traced, both secrets in plain text in shell history | same |
| Real service install, capture, restart, kill, uninstall | **36 of 36** checks (systemd on Ubuntu, OpenRC on Alpine) | `evidence/install-check.txt` |
| Every CLI command, with good and hostile input (install, uninstall and agent are covered by the install check) | **87 of 87** | `evidence/cli-check.txt` |
| Every dashboard page and button, in Chrome | **30 of 30** | `evidence/ui-check.txt` |
| Audit log tampering caught (edit, delete, re-link, truncate, rewrite) | **7 of 7** cases | `internal/store/audit_test.go`, demo trace |
| Cost | $0: no paid services, no API keys, no model calls | |

The grader ([`e2e/grade`](e2e/grade/main.go)) is independent of Ghostline's code and scores each run against [`e2e/ground-truth.json`](e2e/ground-truth.json), which is written from the demo script. Every number above is sourced in [CLAIMS.md](CLAIMS.md), and [JUDGES.md](JUDGES.md) maps each rubric criterion to the command that proves it.

## The one job

> **Trigger:** a listener, cron job, SSH key, user, service, process or watched config file changes on the server.
> **Action:** Ghostline joins the change to the shell session and command that caused it.
> **Verified result:** an alert or file diff that names the user, SSH source and command, or says "no human session" and raises the severity.

Everything else Ghostline does is listed in [EXTRAS.md](EXTRAS.md), each with how it was verified.

## Why it exists

After a surprise on a server, the first question is "who did this?". The information exists in pieces: the shell history, the login records, the process tree, the file that changed. Joining them by hand means grepping logs and asking around in chat. Ghostline joins them as the change happens, and treats a change that no person caused as a red flag in its own right, because that is what a dropper planting a cron job looks like.

### How it differs from auditd, osquery and Falco

These are mature tools, and Ghostline is not a replacement for them. They record or match low-level events. Ghostline starts from the change in server state and answers who caused it.

- **auditd** records the system calls you write rules for, with the login user id (`auid`) and session of each process, and `pam_tty_audit` can record what was typed for `aureport --tty`. It does not tell you that a new cron line or listening port appeared, or which typed command caused it; you reconstruct that with `ausearch`. Ghostline reads the same kernel session id as one of its clues.
- **osquery** answers SQL queries about the system: listening ports, crontabs, SSH keys, users. Process and socket events need the audit subsystem, which is off by default (`--disable_audit=true`). Its `shell_history` table reads users' history files as they are, with no masking and no link to what each command changed.
- **Falco** raises an alert when a system call matches a rule, with fields such as `user.loginuid`, `proc.cmdline` and the process ancestors (`proc.aname`). You write or tune a rule per behaviour. It does not keep a model of the server to tell what is new, or tie a change to the command line someone typed over SSH.

What Ghostline adds is the join (change → command → SSH source), the verdict when there is no person behind a change, plain-language "What is this?" explanations, an approve/reject inbox whose decisions leave the server, and secrets masked before anything is stored. We have not run auditd, osquery or Falco side by side with Ghostline; this comparison comes from their documentation ([pam_tty_audit](https://www.man7.org/linux/man-pages/man8/pam_tty_audit.8.html), [osquery process auditing](https://osquery.readthedocs.io/en/stable/deployment/process-auditing/), [Falco fields](https://falco.org/docs/reference/rules/supported-fields)).

## Run it

You need Linux, Go 1.26+ (fetched automatically by `go` 1.21+) and, for the demo, Docker. No API keys, no accounts.

```sh
make build                 # static binary in bin/ghostline
sudo e2e/run-demo.sh       # the demo story in a throwaway container, about 1 min
make test                  # unit tests
```

On a real server:

```sh
sudo ./bin/ghostline install --learn 24h   # binary, systemd or OpenRC service, shell hook
ghostline web                              # dashboard link with its access token
ghostline doctor                           # what works on this machine, and why not
```

The dashboard listens on `127.0.0.1:7717`; from your laptop use `ssh -L 7717:127.0.0.1:7717 you@server`. Open a new shell so the command hook loads. `sudo ghostline uninstall --purge` removes everything.

### Checks you can run

| Command | What it does | Needs |
|---|---|---|
| `make test` | unit and integration tests | Go |
| `make lint` | `go vet` and `gofmt` | Go |
| `sudo e2e/run-demo.sh` | the demo story, printed | Docker |
| `sudo make e2e` | the demo, graded, plus live eBPF probes and alert channels | Docker, root |
| `sudo make install-check` | real install under systemd (Ubuntu) and OpenRC (Alpine) | Docker, root |
| `sudo make cli-check` | every CLI command with good and hostile input | Docker, root |
| `sudo make ui-check` | every dashboard page and button in headless Chrome | Docker, Node 18+, Chrome |
| `sudo make evidence` | all of the above, written to `evidence/` with a SHA256SUMS file | all of the above |

Behind a TLS-inspecting proxy, set `EXTRA_CA=/path/to/ca.crt`; if Docker Hub rate-limits you, set `REGISTRY=mirror.gcr.io/library/`.

### The demo story

Someone "SSHes in" from 10.0.0.5, starts a web server on port 8088, adds a `curl | bash` line to root's crontab, adds an SSH key, edits `sshd_config` with `sed`, runs a `curl` with an API token, then downloads and starts a tool. Separately, a background job with no terminal plants `/etc/cron.d/sysupdate` and runs `/tmp/.cache/kworker`. All IPs are documentation ranges and nothing is fetched from them.

Ghostline traces each human change to its exact command, masks the token, stores the file diffs, and flags the planted cron job and the disguised binary as critical with "no human session". The demo then rejects and approves alerts, removes the command hook and stops the agent (both reported to the webhook), and finally edits a copy of the database to show the audit log catching it.

## Design decisions

- **Go, one static binary.** Install is copying one file. Pure-Go SQLite and cilium/ebpf mean no cgo; the eBPF object is compiled once and embedded. Release builds are linux/amd64 only, because that is the only platform the checks above run on.
- **/proc first, eBPF as an accelerator.** Polling /proc works everywhere, including containers. eBPF (exec and TCP connect tracepoints) catches short-lived processes and triggers an immediate scan. `doctor` says which mode is active.
- **Commands are captured by the shell.** A small bash/zsh hook in interactive shells appends to a per-shell spool file in a sticky, write-only directory. The agent checks that each file's owner matches the uid in its name, so one user cannot forge another's commands. Secrets are masked inside the agent before anything is stored.
- **Attribution is a ranked chain of evidence.** A captured shell in the process ancestry beats the kernel audit session id, which beats container, cron and package-manager detection, then the systemd unit, then the login session. For file writes, fanotify gives the writer. If nothing human is found the answer is "no human session", and for persistence changes that raises the severity.
- **Least power: Ghostline never acts.** Suggested fixes are printed, never run, and the dashboard has no "kill" button. The only processes Ghostline starts are `systemctl`/`rc-service` during install and a read-only `rpm -qf` lookup. `e2e/guardrail_test.go` fails if any other file starts a process.
- **Root is the trust boundary, so evidence leaves the box.** Anyone with root can tamper with a monitor. So every approve/reject/snooze, and every change to Ghostline itself, is pushed to email and signed webhooks right away, with who decided set by the server, never by the client. An optional heartbeat makes silence visible.
- **A hash-chained audit log, anchored off the server.** Every alert, decision, baseline change and description is appended to a chain where each entry's SHA-256 covers the one before. Editing, deleting or re-linking an entry breaks the chain at that point. Root could rebuild the whole chain, so the current head (`seq:hash`) goes out with every email and webhook, and `ghostline audit verify --anchor seq:hash` proves the log still contains it, unchanged.
- **Refuse bad input.** Every API route and CLI command rejects malformed ids, durations, scopes, formats and bodies with a clear error instead of guessing.
- **Local-only dashboard.** 127.0.0.1 by default, a random token passed in the URL fragment, so it never appears in a request URL or a server log, a custom header required for state changes, and a strict CSP.

## How AI tools were used

Ghostline was built with Claude (Claude Code) acting as developer and architect, directed by the team. The team set the product scope, the hackathon requirements and what was out of scope; Claude chose the stack, designed the architecture and wrote the code, tests, eBPF program, dashboard, grader, checks and docs. Every feature was checked by running it: unit tests, real shell sessions, the eBPF probes as root, real service installs, the container demo, the independent grader, and a browser driving the dashboard. Bugs found that way were fixed and covered by tests. The team reviews the code and can explain every part of it, as the rules require.

## Honest limits

- **The demo is a simulation.** The "SSH session" is an interactive `bash -i` with `SSH_CONNECTION` set, inside a container; no real sshd runs. The install check does the same under real systemd and OpenRC. Nobody has yet run the manual checklist in [docs/TESTING.md](docs/TESTING.md) on a real VM with a real SSH login for this version.
- **Only interactive shells are captured.** Commands inside scripts and `bash -c` are not captured one by one; changes they make are attributed through the process tree instead (the script, its session, or "no human session").
- **The baseline is a narrow one.** It is what the demo container records by itself: shell history, file owners and process owners. The container has no `auth.log`; on a real server `auth.log` would show the SSH login, but still not which command made which change.
- **One scenario, written by us.** The rules provide no official test inputs, so the ground truth is our own scenario with 9 changes. It is not a benchmark.
- **Noise.** Each run has alerts outside the ground truth: "New app: sleep" (the demo script's own background `sleep`) and, with eBPF on, the script's own `python3`. Ghostline correctly says no human started them, but they are noise.
- **Root can still blind it.** Ghostline makes tampering loud (alerts, last-gasp alert, heartbeat, the anchored audit log), not impossible. The audit log only proves a rewrite if someone kept an anchor that left the server.
- **Alert channels are tested against local stand-ins.** Email, Slack and Discord formats are checked against fake servers and the built-in receiver, not real Slack or Discord.
- **Linux amd64 only.** Kubernetes pods (which run on containerd, not the Docker API) are not grouped. No fleet view, no macOS or Windows agent, no automatic blocking.

## License

MIT, see [LICENSE](LICENSE).
