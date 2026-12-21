# RUBRIC.md: Code Olympics Edition 03, as it applies to Ghostline

Copied from the official rules. Ghostline competes in **Lane 4, Freestyle**. A line is ticked only when the proof in [JUDGES.md](JUDGES.md) exists and was checked in the run recorded in `evidence/`.

## Hard rules

| Rule (from the rulebook) | Applies to Ghostline | Status |
|---|---|---|
| Any language. Frameworks and libraries allowed in Precision, Endurance and Freestyle; Sprint is standard library only | Go, with cilium/ebpf, x/sys and modernc.org/sqlite. Allowed in Freestyle | ☑ |
| Sprint line count: 300 non-blank, non-comment lines | Not our lane | n/a |
| Precision tests: a suite that runs with one command | Not our lane, but `make test` and `sudo make evidence` exist anyway | n/a |
| A **public GitHub repository** | github.com/beTheNoob/ghostline, created and pushed by the team | ☐ |
| README **names the discipline** | First line of README.md: "Freestyle lane" | ☑ |
| README says **how to run** the project | README "Try it in one command" | ☑ |
| README gives **the decisions behind it** | README "Design decisions" | ☑ |
| README has **a live link, a build or a short video** | A build: `./demo.sh` builds and runs it in one command (Docker only), `make build` gives one static binary. A 2:23 demo video (1080p60, https://youtu.be/PQ5zpMROuug) linked from the README "Demo video" section. No downloadable release until the public repository exists | ☑ build and video |
| **AI tools**: someone on the team can explain every part of the code | Team to confirm before submitting | ☐ |
| **AI tools**: README says how the tools were used | README "How AI tools were used" | ☑ |

## Scoring (same for all lanes)

| Weight | Criterion | What the rules say | Where Ghostline shows it | Status |
|---|---|---|---|---|
| 30% | Functionality | Core features behave as described | 9 of 9 graded changes in each of 3 runs and in the eBPF run (`evidence/grade-*.md`); every extra feature verified, see EXTRAS.md | ☑ |
| | | Handles bad input without crashing | 87 CLI checks with good and hostile input (`evidence/cli-check.txt`); `TestHostileInput` for the web API; 6 fuzz targets on the parsers and secret masking (`evidence/fuzz.txt`) | ☑ |
| | | A judge can run it from the README | `./demo.sh`: one command, Docker only, about 1 minute, prints the grade and leaves the dashboard up (`evidence/judge-demo.txt`); real installs checked under systemd and OpenRC | ☑ |
| 30% | Discipline Mastery (Freestyle: originality of the idea and how far it was taken) | Originality | Joins "what changed" with "who typed what"; "no human session" as a signal; README compares with auditd, osquery and Falco | ☑ argued in README |
| | | How far it was taken | Service install, eBPF, dashboard, alert channels, tamper alerts, anchored audit log; each verified in EXTRAS.md. Unproven features were removed, not left in | ☑ |
| 20% | Code Quality | Readable structure, sensible names, separation of concerns, comments that explain why | One package per concern (`internal/collect`, `engine`, `capture`, `store`...), walked through in docs/ARCHITECTURE.md; `make lint` clean; tests run with the race detector | ☑ |
| 20% | Innovation | An unexpected approach, or a familiar problem solved better | Ranked evidence chain for attribution; shell-hook spool with uid check; audit-log head sent off the box with every alert | ☑ |

## Freestyle lane: what wins and what loses

| From the rules | Ghostline | Status |
|---|---|---|
| Wins: an idea the judges have not seen | README "The problem" and the demo video; the risk is that judges see it as auditd or Falco, so the README says how it differs | ◐ judges decide |
| Wins: carried far enough to be used | One-command install under systemd and OpenRC (42 of 42 live checks, including a real SSH login), doctor, uninstall | ☑ |
| Wins: a README that shows why it exists | README "The problem", "What Ghostline does" and screenshots | ☑ |
| Loses: novelty with nothing underneath | 64 test functions and 6 fuzz targets, a graded end-to-end run, live CLI, dashboard and install checks | ☑ |
| Loses: a pitch instead of a program | It runs; see `evidence/` | ☑ |
| Loses: a clone of a well-known tool | README "How it differs from auditd, osquery and Falco", from their documentation; not benchmarked side by side | ☑ |

## Not stated in the rules

Written down rather than guessed. If the organisers publish them, replace "not stated".

| Item | Value |
|---|---|
| Submission deadline | Not stated in the rules |
| Allowed coding window | Not stated for Freestyle (only Sprint's "what loses" mentions code generated outside the window) |
| Video length limit | Not stated (a video is one of three options; ours is 2:23) |
| Required license | Not stated. Ghostline is MIT |
| Setup-time limit | Not stated |
| Team size | Alone or up to four |
| Official test inputs | None provided. Our own scenario and ground truth are used instead, and labelled as ours |
| Number of judges | "Several", scores adjusted for jury size |

## Playbook items that do not apply

The team's hackathon playbook assumes an AI agent product. Ghostline calls no model, so these are not applicable and are not claimed: primary-model live runs, fallback models, API quota and cost caps (cost is $0), keyless replay of recorded model answers, a kill switch for model calls, and an adversarial model stand-in.

## Final checklist

- ☐ Public GitHub repository created and pushed (github.com/beTheNoob/ghostline, by the team)
- ☐ Steady commit history in the repository (this version ships as a zip without history)
- ☑ Live results, baseline and independent grade committed (`evidence/`)
- ☑ README headline, CLAIMS.md and `evidence/` agree number for number
- ☑ Fresh-cache build timed
- ☑ Real install, real SSH login, restart, kill and uninstall checked under systemd and OpenRC (in containers)
- ☑ One-command demo for judges (`./demo.sh`), tested from a clean unzip
- ☐ Manual checklist in docs/TESTING.md run by a person on a real VM
- ☑ README section on how Ghostline differs from auditd, osquery and Falco
- ☑ License present (MIT)
- ☑ No real secrets in the repo, traces or screenshots (planted demo values only, see CLAIMS.md)
- ☑ Every feature either verified or removed (EXTRAS.md)
- ☑ Video: 2:23 demo, 1080p60 on YouTube: https://youtu.be/PQ5zpMROuug, linked from the README
- ☐ Team confirms it can explain every part of the code (docs/ARCHITECTURE.md is the starting point)
