#!/usr/bin/env bash
# Records the evidence behind every number in README.md and CLAIMS.md.
# Usage: sudo make evidence   (RUNS=3 graded demo runs by default)
# Needs root, Docker, Node 18+ and Chrome. Files in evidence/ are
# overwritten, never deleted. Set EXTRA_CA / REGISTRY as for install-check.
set -uo pipefail
cd "$(dirname "$0")/.."
RUNS="${RUNS:-3}"
out=evidence
mkdir -p "$out"
fail=0
step() { echo "== $1"; }
record() { # record <name> <file> <command...>: run, keep the output, note failure
  local name=$1 file=$2; shift 2
  if "$@" > "$out/$file" 2>&1; then echo "   pass  $name"; else echo "   FAIL  $name (see $out/$file)"; fail=1; fi
}

{
  echo "go: $(go version)"
  echo "kernel: $(uname -sr)"
  echo "docker: $(docker version --format '{{.Server.Version}}' 2>/dev/null || echo none)"
  echo "node: $(node --version 2>/dev/null || echo none)"
  echo "commit: $(git rev-parse HEAD 2>/dev/null || echo 'not a git checkout')"
} > "$out/environment.txt"

step "lint and unit tests (race detector on)"
record lint lint.txt make lint
record "unit tests" unit-tests.txt go test -race -count=1 ./...
make build >/dev/null

step "graded demo runs"
for i in $(seq 1 "$RUNS"); do
  record "demo run $i" "demo-trace-$i.txt" bash e2e/run-demo.sh
  record "grade run $i" "grade-$i.md" go run ./e2e/grade e2e/ground-truth.json "$out/demo-trace-$i.txt"
  grep '^GRADE' "$out/grade-$i.md" | sed 's/^/   /'
done
record "demo run with eBPF on" demo-trace-ebpf.txt env EBPF=on bash e2e/run-demo.sh
record "grade eBPF run" grade-ebpf.md go run ./e2e/grade e2e/ground-truth.json "$out/demo-trace-ebpf.txt"
grep '^GRADE' "$out/grade-ebpf.md" | sed 's/^/   /'

step "eBPF probes on this kernel, on the host and inside a container"
go test -c -o /tmp/ghostline-ebpf.test ./internal/ebpf/
record "eBPF live probes" ebpf-tests.txt sh -c 'echo "-- host"; GHOSTLINE_E2E=1 /tmp/ghostline-ebpf.test -test.count=1 -test.v -test.run TestLiveProbes &&
  echo "-- inside a container (own pid namespace)" &&
  docker run --rm --privileged -e GHOSTLINE_E2E=1 -v /tmp/ghostline-ebpf.test:/t:ro "${REGISTRY:-}python:3.12-slim" /t -test.count=1 -test.v -test.run TestLiveProbes'

step "fuzz the parsers and secret masking (${FUZZTIME:-30s} each)"
record "fuzz" fuzz.txt make fuzz FUZZTIME="${FUZZTIME:-30s}"
grep -c '^ok' "$out/fuzz.txt" | sed 's/^/   fuzz targets passed: /'

step "the one-command judge demo"
record "./demo.sh" judge-demo.txt env REGISTRY="${REGISTRY:-}" ./demo.sh --no-keep
grep '^GRADE ghostline' "$out/judge-demo.txt" | sed 's/^/   /'

step "service install under systemd and OpenRC"
record "install check" install-check.txt e2e/install-check/run.sh
grep -cE '^PASS' "$out/install-check.txt" | sed 's/^/   checks passed: /'

step "every CLI command, good and bad input"
record "CLI check" cli-check.txt e2e/cli-check/run.sh
grep '^CLI CHECK' "$out/cli-check.txt" | sed 's/^/   /'

step "every dashboard page and button in Chrome"
record "UI check" ui-check.txt e2e/ui-check/run.sh
grep '^UI CHECK' "$out/ui-check.txt" | sed 's/^/   /'

(cd "$out" && sha256sum environment.txt lint.txt unit-tests.txt demo-trace-*.txt grade-*.md ebpf-tests.txt \
  fuzz.txt judge-demo.txt install-check.txt cli-check.txt ui-check.txt > SHA256SUMS)
echo "evidence digest: $(sha256sum "$out/SHA256SUMS" | cut -d' ' -f1)"
exit "$fail"
