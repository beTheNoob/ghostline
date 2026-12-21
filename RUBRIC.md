# RUBRIC.md: Code Olympics Edition 03, as it applies to Ghostline

Copied from the official rules. Ghostline competes in **Lane 4, Freestyle**. Tick a line only when the proof in [JUDGES.md](JUDGES.md) exists and has been checked.

## Hard rules

| Rule (from the rulebook) | Applies to Ghostline | Status |
|---|---|---|
| Any language. Frameworks and libraries allowed in Precision, Endurance and Freestyle; Sprint is standard library only | Go, with cilium/ebpf, x/sys and modernc.org/sqlite. Allowed in Freestyle | ☑ |
| Sprint line count: 300 non-blank, non-comment lines | Not our lane | n/a |
| Precision tests: a suite that runs with one command | Not our lane, but `make test` and `sudo make evidence` exist anyway | n/a |
| A **public GitHub repository** | Not created yet | ☐ |
| README **names the discipline** | First line of README.md: "Freestyle lane" | ☑ |
| README says **how to run** the project | README "Run it" | ☑ |
| README gives **the decisions behind it** | README "Design decisions" | ☑ |
| README has **a live link, a build or a short video** | A build (`make build`, plus `make release` binaries). No video for now, by the team's choice. A release on the public repo would make the build downloadable | ☐ until the repo has a release |
| **AI tools**: someone on the team can explain every part of the code | Team to confirm before submitting | ☐ |
| **AI tools**: README says how the tools were used | README "How AI tools were used" | ☑ |

## Scoring (same for all lanes)

| Weight | Criterion | What the rules say | Where Ghostline shows it | Status |
|---|---|---|---|---|
| 30% | Functionality | Core features behave as described | 9 of 9 graded changes, 3 of 3 runs (`evidence/grade-*.md`) | ☑ |
| | | Handles bad input without crashing | Unit tests for masking, parsing and the web API; no fuzzing yet | ◐ |
| | | A judge can run it from the README | `make build` and `sudo e2e/run-demo.sh`; build timed from an empty cache, see CLAIMS.md | ☑ |
| 30% | Discipline Mastery (Freestyle: originality of the idea and how far it was taken) | Originality | Joins "what changed" with "who typed what"; "no human session" as a signal | ☑ argued in README "Why it exists" |
| | | How far it was taken | Installer, service, eBPF, dashboard, alert channels, tamper alerts; see EXTRAS.md | ☑ |
| 20% | Code Quality | Readable structure, sensible names, separation of concerns, comments that explain why | Package per concern (`internal/collect`, `engine`, `capture`...); `make lint` | ☑ |
| 20% | Innovation | An unexpected approach, or a familiar problem solved better | Ranked evidence chain for attribution; shell-hook spool with uid check; tamper evidence pushed off the box | ☑ |

## Freestyle lane: what wins and what loses

| From the rules | Ghostline | Status |
|---|---|---|
| Wins: an idea the judges have not seen | README "Why it exists" says what is new; the risk is that judges see it as auditd or Falco | ◐ |
| Wins: carried far enough to be used | One-command install, systemd and OpenRC, doctor | ☑ |
| Wins: a README that shows why it exists | README "Why it exists" | ☑ |
| Loses: novelty with nothing underneath | 54 tests and a graded end-to-end run | ☑ |
| Loses: a pitch instead of a program | It runs; see evidence/ | ☑ |
| Loses: a clone of a well-known tool | README must say how it differs from auditd, osquery and Falco. Not written yet | ☐ |

## Not stated in the rules

Write these down rather than guess. If the organisers publish them, replace "not stated".

| Item | Value |
|---|---|
| Submission deadline | Not stated in the rules |
| Allowed coding window ("code written in the window") | Not stated for Freestyle (only Sprint's "what loses" mentions code generated outside the window) |
| Video length limit | Not stated (a video is one of three options; no video for now) |
| Required license | Not stated. Ghostline is MIT |
| Setup-time limit | Not stated. Endurance asks for "setup a judge can follow in minutes", which we meet anyway |
| Team size | Alone or up to four |
| Official test inputs | None provided. Our own scenario and ground truth are used instead, and labelled as ours |
| Number of judges | "Several", scores adjusted for jury size |

## Playbook items that do not apply

The team's hackathon playbook assumes an AI agent product. Ghostline calls no model, so these are not applicable and are not claimed: primary-model live runs, fallback models, API quota and cost caps (cost is $0), keyless replay of recorded model answers, a kill switch for model calls, and an adversarial model stand-in.

## Final checklist

- ☐ Public GitHub repository created and pushed
- ☐ Steady commit history in the repository (this version ships as a zip without history)
- ☑ Live results, baseline and independent grade committed (`evidence/`)
- ☑ README headline, CLAIMS.md and `evidence/grade-*.md` agree number for number
- ☑ Fresh-cache build timed
- ☐ Fresh-clone setup re-tested on a clean VM by a person
- ☐ README section on how Ghostline differs from auditd, osquery and Falco
- ☑ License present (MIT)
- ☑ No real secrets in the repo, traces or screenshots (planted demo values only, see CLAIMS.md)
- ☐ Video: not now, by the team's choice
