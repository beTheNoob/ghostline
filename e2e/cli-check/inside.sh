#!/usr/bin/env bash
# Runs inside the demo container: every CLI command with good input must exit
# 0, every bad input must exit non-zero with a message, and nothing may panic.
G=ghostline; pass=0; fail=0
t() { # t <want: ok|err> <command...>
  want=$1; shift
  out=$(timeout 20 "$@" 2>&1); rc=$?
  verdict=PASS
  if printf '%s' "$out" | grep -q 'panic:\|goroutine [0-9]'; then verdict=FAIL; why="panicked"
  elif [ $rc = 124 ]; then verdict=FAIL; why="hung"
  elif [ "$want" = ok ] && [ $rc != 0 ]; then verdict=FAIL; why="exit $rc: $(printf '%s' "$out" | tail -1)"
  elif [ "$want" = err ] && [ $rc = 0 ]; then verdict=FAIL; why="accepted bad input"
  elif [ "$want" = err ] && [ -z "$out" ]; then verdict=FAIL; why="failed silently"
  else why="exit $rc"; fi
  [ $verdict = PASS ] && pass=$((pass+1)) || fail=$((fail+1))
  printf '%s  %-4s %-60s %s\n' "$verdict" "$want" "$(echo "$*" | cut -c1-60)" "$why"
}
id() { $G alerts --all --json | python3 -c "import json,sys; print(next(a['id'] for a in json.load(sys.stdin) if $1))"; }
APP=$(id 'a["title"].startswith("New app: sync-agent")')
PORT=$(id 'a["entity"]["kind"]=="listener"')
RISK=$(id 'a["rule"]=="masquerade"')
t ok $G version; t ok $G help; t ok $G status; t ok $G doctor; t ok $G web
t ok $G scan; t ok $G scan --json; t ok $G alerts; t ok $G alerts --all; t ok $G alerts --json
t ok $G alerts --status rejected; t ok $G show $RISK; t ok $G fix $RISK
t ok $G snooze $APP --for 4h; t ok $G reopen $APP
t ok $G approve $APP --scope exact --for 1h --note "cli check"; t ok $G reopen $APP
t ok $G approve $PORT --scope app --for 7d; t ok $G reopen $PORT
t ok $G reject $APP --note "cli check"; t ok $G reopen $APP
t ok $G timeline --since 1h; t ok $G commands --since 1h; t ok $G commands --all --user root
t ok $G diffs --since 1h; t ok $G diffs --json; t ok $G diff 1
t ok $G runbook create --title "CLI check" 1-3; t ok $G runbook list; t ok $G runbook show 1
t ok $G runbook export 1 --format md; t ok $G runbook export 1 --format sh
t ok $G baseline; t ok $G explain kworker; t ok $G explain 1; t ok $G whatis python3
t ok $G describe sync-agent "set by the CLI check"; t ok $G describe /opt/acme/sync-agent "per file"; t ok $G describe --list
t ok $G describe sync-agent ""
t ok $G rules; t ok $G hook bash; t ok $G hook zsh; t ok $G alert test
t ok $G audit; t ok $G audit list --json; t ok $G audit head; t ok $G audit verify
t ok $G audit verify --anchor "$($G audit head)"
echo "--- bad input"
t err $G; t err $G nosuchcommand; t err $G show; t err $G show abc; t err $G show 99999
t err $G approve; t err $G approve abc; t err $G approve 99999
t err $G approve $APP --scope nonsense; t err $G approve $APP --scope dest
t err $G approve $APP --for banana; t err $G snooze $APP --for -5h; t err $G snooze $APP --for 0
t err $G approve $APP --for 99999d
t err $G timeline --since banana; t err $G commands --since 99999999h
t err $G diff; t err $G diff 99999; t err $G fix 99999
t err $G runbook show 99999; t err $G runbook export 1 --format pdf; t err $G runbook nonsense
t err $G runbook create --title T; t err $G runbook create --title T 99999; t err $G runbook create --title T abc
t err $G runbook create --title T 9-3
t err $G explain; t err $G explain 999999; t err $G explain ../../etc/passwd
t err $G describe onlyname; t err $G baseline relearn --for banana; t err $G alert; t err $G alert nonsense
t err $G audit nonsense; t err $G audit verify --anchor nonsense; t err $G audit verify --anchor "1:$(printf '0%.0s' $(seq 64))"
t err $G audit verify --db /nonexistent.db
t err $G test-receiver --http 127.0.0.1:notaport --smtp ""
echo "CLI CHECK: $pass passed, $fail failed"
[ $fail = 0 ]
