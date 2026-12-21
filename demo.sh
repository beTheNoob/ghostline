#!/usr/bin/env bash
# One command for judges:  ./demo.sh
#
# Builds Ghostline, runs the demo story in a throwaway container, grades the
# result against e2e/ground-truth.json with the independent grader, and leaves
# the dashboard running so you can look around. Needs only Docker (Go is used
# if it is installed, otherwise the build runs in a golang container).
#
#   ./demo.sh             run the demo and keep the dashboard up
#   ./demo.sh --ebpf      the same, with the eBPF probes on
#   ./demo.sh --no-keep   run, grade, and remove the container (for CI)
#   ./demo.sh stop        remove the demo container
#
# Environment: PORT (dashboard port on this machine, default 7717),
# REGISTRY (image prefix, e.g. mirror.gcr.io/library/ if Docker Hub
# rate-limits you), EXTRA_CA (a CA bundle for the Go build container,
# behind a TLS-inspecting proxy).
set -euo pipefail
cd "$(dirname "$0")"

NAME=ghostline-demo
PORT="${PORT:-7717}"
REGISTRY="${REGISTRY:-}"
EBPF=off
KEEP=1
OUT=demo-output

say() { printf '\n\033[1m%s\033[0m\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

for arg in "$@"; do
  case "$arg" in
    stop) docker rm -f "$NAME" >/dev/null 2>&1 && echo "demo container removed" || echo "no demo container running"; exit 0 ;;
    --ebpf) EBPF=on ;;
    --no-keep) KEEP= ;;
    -h|--help) sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown option $arg (try --help)" ;;
  esac
done

[ "$(uname -s)" = Linux ] || die "the demo needs Linux (it uses /proc, fanotify and eBPF in a privileged container)"
command -v docker >/dev/null || die "Docker is not installed"
docker info >/dev/null 2>&1 || die "cannot reach Docker. Start it, or run with sudo"

say "1/4  Build"
mkdir -p bin "$OUT"
if command -v go >/dev/null 2>&1 && go version | grep -E 'go1\.(2[1-9]|[3-9][0-9])' >/dev/null; then
  echo "using $(go version | cut -d' ' -f3) on this machine (it fetches Go 1.26 if needed)"
  GOTOOLCHAIN=auto CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o bin/ghostline ./cmd/ghostline
  GOTOOLCHAIN=auto go build -o bin/grade ./e2e/grade
else
  echo "Go not found, building in ${REGISTRY}golang:1.26"
  extra=()
  if [ -n "${EXTRA_CA:-}" ]; then extra+=(-v "$EXTRA_CA:/etc/ssl/certs/extra-ca.crt:ro" -e SSL_CERT_FILE=/etc/ssl/certs/extra-ca.crt); fi
  for v in HTTP_PROXY HTTPS_PROXY NO_PROXY http_proxy https_proxy no_proxy; do [ -n "${!v:-}" ] && extra+=(-e "$v=${!v}"); done
  # A proxy on this machine's loopback is only reachable from the host network.
  case "${HTTPS_PROXY:-}${https_proxy:-}" in *127.0.0.1*|*localhost*) extra+=(--network host) ;; esac
  docker run --rm "${extra[@]}" -v "$PWD:/src" -w /src -e CGO_ENABLED=0 "${REGISTRY}golang:1.26" \
    sh -c 'go build -buildvcs=false -trimpath -ldflags "-s -w" -o bin/ghostline ./cmd/ghostline && go build -buildvcs=false -o bin/grade ./e2e/grade'
fi
echo "built bin/ghostline ($(du -h bin/ghostline | cut -f1)) and bin/grade"

say "2/4  Run the demo story (about a minute)"
echo "A person \"SSHes in\" from 10.0.0.5 and makes 6 changes; a background job with no"
echo "terminal plants a cron file and a disguised binary. Ghostline has to say who did what."
docker rm -f "$NAME" >/dev/null 2>&1 || true
docker run -d --name "$NAME" --privileged --hostname demo-server \
  -p "127.0.0.1:$PORT:7717" -e KEEP=1 -e LISTEN=0.0.0.0:7717 -e EBPF="$EBPF" \
  -v "$PWD/bin/ghostline:/usr/local/bin/ghostline:ro" \
  -v "$PWD/e2e/demo-scenario.sh:/demo.sh:ro" \
  "${REGISTRY}python:3.12-slim" \
  bash -c 'apt-get -qq update >/dev/null 2>&1 && apt-get -qq install -y curl >/dev/null 2>&1; bash /demo.sh' >/dev/null
trace="$OUT/trace.txt"
for _ in $(seq 300); do
  docker logs "$NAME" >"$trace" 2>&1 || true
  grep -q '^== keeping the container up' "$trace" && break
  if [ "$(docker inspect -f '{{.State.Running}}' "$NAME" 2>/dev/null)" != true ]; then
    grep -A8 '^== the agent did not start' "$trace" >&2 || tail -20 "$trace" >&2
    die "the demo container stopped early; full output in $trace"
  fi
  printf '.'
  sleep 1
done
echo
grep -q '^== keeping the container up' "$trace" || die "the demo did not finish in 5 minutes; see $trace"
sed -i '/^== keeping the container up/,$d' "$trace"
echo "full output: $trace"

say "3/4  What Ghostline reported"
awk '/^== results/{on=1; next} on && /^ghostline show/{exit} on' "$trace"
echo
echo "-- tamper evidence"
awk '/^== audit log/{on=1; next} /^== baseline-json/{exit} on && /audit log|exit 3/' "$trace"

say "4/4  Independent grade against e2e/ground-truth.json"
status=0
bin/grade e2e/ground-truth.json "$trace" | tee "$OUT/grade.md" || status=$?

if [ -n "$KEEP" ]; then
  token=$(grep -oE '#token=[0-9a-f]+' "$trace" | sed -n 1p)
  say "Look around"
  echo "Dashboard:   http://127.0.0.1:$PORT/$token"
  echo "CLI:         docker exec -it $NAME ghostline alerts --all"
  echo "             docker exec -it $NAME ghostline show 3"
  echo "             docker exec -it $NAME ghostline audit verify"
  echo "A shell:     docker exec -it $NAME bash   (see JUDGES.md \"Try to break it\")"
  echo "Stop:        ./demo.sh stop"
else
  docker rm -f "$NAME" >/dev/null 2>&1 || true
fi
exit "$status"
