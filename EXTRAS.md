# Extras

Everything beyond the one job in the README. Each line says how it is tested, so nothing here is claimed beyond its test status.

| Feature | What you get | Test status |
|---|---|---|
| One-command install | Binary, systemd or OpenRC service and shell hook | Install without a service manager runs in every demo run. Real systemd install runs in CI (`TestInstallWithSystemd`); not run for this version's evidence |
| App and container grouping | Processes grouped by systemd unit, container or process tree; Compose, Swarm and Kubernetes stacks by label | Unit tests (`internal/graph`); `e2e/stack-demo.sh` is manual |
| Live web map and time slider | Apps, ports and connections, scrubbable back through history | Web API unit tests; the map itself is checked by eye, no browser test |
| Baseline learning | First 24h (configurable) is learned as normal | Unit tests and every demo run (8s learning) |
| 13 built-in risk signals | /tmp exec, disguised kernel threads, deleted binaries, reverse shells, miners, `curl \| sh` cron and more (`ghostline rules`) | Unit tests; 4 rules fire in the graded demo (cron download-and-run, /tmp exec, hidden path, disguised kernel thread) |
| Alert inbox | Approve with scope and expiry, reject, snooze, reopen; rejected items escalate if they return | Unit tests and the demo's reject and approve steps |
| File diffs | Before/after for sshd_config, crontabs, authorized_keys, sudoers and more | Graded (2 of the 9 ground-truth changes are diffs) |
| Suggested fixes | Copyable undo commands, never run | Unit tests; `e2e/guardrail_test.go` proves the fix code cannot start a process |
| Runbook builder | Turn commands into Markdown or a bash script | Unit tests (`bash -n` on exports) and the demo |
| "What is this?" | Plain-language explanation of each app, package source, disguise detection | Unit tests and the demo's `explain` steps |
| Team descriptions and download origin | Your own description for your tools; who downloaded a binary and its SHA-256 | Demo run checks |
| SMTP and webhook alerts | Signed JSON, Slack or Discord format, retries | Unit tests against fake servers and `TestAlertChannels` |
| Tamper alerts and heartbeat | Changes to Ghostline itself, stop and gap alerts, outside heartbeat | Demo run removes the hook and stops the agent; the webhook receives both |
| eBPF mode | Exec and TCP connect tracepoints, falls back to /proc | Loader test as root; off in the graded runs |
| `doctor` | Which features work on this machine and why not | Printed in every demo run, not graded |
