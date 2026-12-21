# How Ghostline works: a walkthrough of the code

This page is for anyone who has to explain Ghostline: what each part does, how a change on the server becomes an alert that names a person, and where to look in the code. Line counts are approximate and exclude tests.

## The path of one change

Take the demo's "someone adds `curl ... | bash` to root's crontab over SSH".

1. **The shell records the command.** The hook (`internal/capture/hooks.go`) is loaded by every interactive bash or zsh. Before each command runs, it appends a line `S <time> <shell pid> <cwd> <command>` to its own file in `/var/lib/ghostline/spool/`, using only shell builtins. When the command finishes it appends `E <time> <pid> <exit code>`. The first line of each file (`H`) holds the SSH source, tty and user.
2. **The agent reads the spool.** `capture.Ingester.Poll` (`internal/capture/spool.go`) reads new bytes from each file. It trusts the file's owner, not its name or content: a file named for uid 0 but owned by uid 1000 is ignored and deleted. Secrets are masked (`internal/secrets`) before the command is stored in SQLite. Process command lines read from /proc or eBPF go through the same masking, so a token passed as an argument to a short-lived `curl` is never stored either.
3. **The change is noticed.** inotify sees the crontab change at once (`internal/fswatch`), and fanotify, where available, records which process wrote it. Either way the next scan runs.
4. **A scan reads the server.** `collect` reads processes, sockets, crontabs, users, SSH keys, services and containers from `/proc`, `/etc` and the Docker socket. `graph` turns that into apps, stacks, connections and a flat list of entities with stable keys such as `cron:/var/spool/cron/crontabs/root:<hash>`.
5. **The engine compares with the baseline.** `engine.Scan` (`internal/engine/engine.go`, steps numbered 1 to 6 in the code) drains the spool first, so a change is never attributed before its command is stored. During learning, every entity is added to the baseline. After learning, an entity that is not in the baseline is new. Built-in risk rules (`risk.go`) run on every scan, even while learning; "cron downloads and runs code" fires here.
6. **Attribution.** `Attributor` (`attribute.go`) answers "who did this?" with a ranked chain of evidence:
   - the process that wrote the file (fanotify) or owns the new socket or process, and its parents (`ProcCache` remembers processes after they exit, and the parent they had before being re-parented);
   - a captured shell among those parents, and the command it was running at that moment: this is an **exact** answer;
   - otherwise the kernel audit session id, which survives `sudo`, `su` and daemonising;
   - otherwise container runtime, cron, systemd unit or package manager;
   - for a file change with no writer seen, the captured commands running at that moment, scored by how well they match the file;
   - if none of these finds a person: **"no human session"**, which raises the severity for persistence changes such as cron jobs and SSH keys.
7. **The alert goes out.** The alert is stored with its attribution and a suggested fix (`internal/fix`, printed, never run). `notify` sends it to email and signed webhooks (JSON, Slack, Discord), each carrying the audit log head. Every save also appends to the hash-chained audit log (`internal/store/audit.go`).
8. **A person decides.** `approve`, `reject`, `snooze` and `reopen` (CLI or dashboard) call `engine.Decide` (`decide.go`). An approval with a scope (`exact`, `app`, `dest`, `port`) adds a baseline rule; a rejection makes a recurrence louder. Who decided is set by the server, and the decision is sent to every channel at once.

## Packages

| Package | What it does | Size |
|---|---|---|
| `cmd/ghostline` | The single binary: CLI commands (`main.go`), the agent loop (`agent.go`), `explain` output | ~1,650 lines |
| `internal/capture` | Shell hooks, spool ingestion with the owner check, "noise" filter for read-only commands | ~420 |
| `internal/secrets` | Hides passwords, tokens and keys in command lines; used on typed commands and on every process command line, from /proc and from eBPF | ~60 |
| `internal/collect` | Reads `/proc` (processes, sockets), crontabs, users, SSH keys, services, Docker containers and Compose/Swarm stacks | ~790 |
| `internal/graph` | Builds apps, stacks, connections and entities from a scan; skips short-lived non-network processes (under 10 s) | ~690 |
| `internal/engine` | Scan loop, baseline comparison, 13 risk rules, attribution, decisions, process cache | ~1,770 |
| `internal/ebpf` | Optional kernel probes on exec and TCP connect (CO-RE, embedded object). They catch processes that live under one poll and trigger an immediate scan. Pids are translated into the agent's pid namespace so they match `/proc`, also inside a container and under WSL2 | ~280 + C |
| `internal/fswatch` | inotify on watched files and fanotify for "which process wrote this" | ~520 |
| `internal/store` | SQLite (pure Go): alerts, baseline, commands, diffs, snapshots, runbooks, descriptions, audit chain | ~1,130 |
| `internal/notify` | SMTP and webhooks with HMAC signatures and retries; the local `test-receiver` | ~700 |
| `internal/guard` | Watches Ghostline itself: hook removed, binary or config changed, agent stopped, gaps after restart | ~225 |
| `internal/explain` | Plain-language "what is this process?": a built-in knowledge base plus the owning package (dpkg, apk, rpm) | ~1,090 |
| `internal/fix` | The undo command suggested for each kind of change | ~150 |
| `internal/runbook` | Turns selected commands into Markdown and a re-runnable shell script | ~140 |
| `internal/web` | Dashboard (embedded HTML, CSS, JS) and JSON API on 127.0.0.1:7717 | ~1,080 |
| `internal/install` | `install` and `uninstall`: binary, systemd unit or OpenRC script, hook files, config | ~340 |
| `internal/doctor` | Which features work on this machine, and why not | ~265 |
| `internal/config`, `model`, `timefmt` | Config file, shared types, time formatting | ~480 |
| `e2e/grade` | Independent grader: reads only a demo trace and `e2e/ground-truth.json`, never Ghostline's code | ~290 |

## Design choices worth being able to defend

- **Why the shell hook writes files instead of calling the agent.** A builtin `printf >>` costs well under a millisecond and starts no process, so it cannot slow down or break a shell, and it still works when the agent is down (the agent catches up from the stored offset).
- **Why the spool directory is mode 1733.** Like `/tmp` but not listable: any user can create a file, nobody can read or list other users' files, and the sticky bit stops deletion. The agent then checks that the owner matches the uid in the file name.
- **Why "no human session" is a finding, not a gap.** Admins change servers from shells. A cron job or SSH key that appears with no shell, no audit session, no package manager and no service behind it is what a dropper looks like.
- **Why it never acts.** A monitor that can kill processes is a weapon if it is wrong or compromised. `e2e/guardrail_test.go` fails the build if any file other than the installer and the read-only `rpm -qf` lookup starts a process.
- **Why the audit head leaves the server.** Root can edit the database, and could even rebuild the whole hash chain. It cannot change the `seq:hash` values already sitting in the team's inbox or chat, so `ghostline audit verify --anchor` against one of those proves the history up to that point is unchanged.
- **Why polling plus eBPF, not eBPF only.** Polling `/proc` works everywhere, including inside containers and on old kernels. eBPF is an accelerator, and `doctor` says which mode is active.

## Tests, and what each proves

| Where | What |
|---|---|
| `internal/*/..._test.go` | Unit tests per package, run with the race detector (`make test`) |
| `internal/*/fuzz_test.go` | Fuzzing of the duration parser, secret masking, spool lines, authorized_keys and `/proc/net` parsing (`make fuzz`) |
| `e2e/e2e_test.go` | The demo story in a container, graded, with heartbeat and audit checks |
| `e2e/guardrail_test.go` | No new code path starts a process |
| `e2e/install-check` | Real install under systemd and OpenRC, including a real SSH login |
| `e2e/cli-check` | Every CLI command with good and hostile input |
| `e2e/ui-check` | Every dashboard page and button in headless Chrome |
| `e2e/record-evidence.sh` | Runs all of the above and writes `evidence/` with a SHA256SUMS file |
