#!/usr/bin/env bash
# Records the evidence behind the numbers in README.md and CLAIMS.md:
# unit tests, RUNS demo runs in a throwaway container, and the independent
# grade of each run. Usage: sudo make evidence   (RUNS=3 by default)
# Files in evidence/ are overwritten, never deleted.
set -euo pipefail
cd "$(dirname "$0")/.."
RUNS="${RUNS:-3}"
out=evidence
mkdir -p "$out"

{
  echo "go: $(go version)"
  echo "kernel: $(uname -sr)"
  echo "docker: $(docker version --format '{{.Server.Version}}' 2>/dev/null || echo none)"
  echo "commit: $(git rev-parse HEAD 2>/dev/null || echo 'not a git checkout')"
} > "$out/environment.txt"

go test -count=1 ./... > "$out/unit-tests.txt" 2>&1 || { cat "$out/unit-tests.txt"; exit 1; }
make build >/dev/null

fail=0
for i in $(seq 1 "$RUNS"); do
  echo "demo run $i of $RUNS"
  bash e2e/run-demo.sh > "$out/demo-trace-$i.txt" 2>&1 || fail=1
  go run ./e2e/grade e2e/ground-truth.json "$out/demo-trace-$i.txt" > "$out/grade-$i.md" 2>&1 || fail=1
  grep '^GRADE' "$out/grade-$i.md"
done

(cd "$out" && sha256sum environment.txt unit-tests.txt demo-trace-*.txt grade-*.md > SHA256SUMS)
echo "evidence digest: $(sha256sum "$out/SHA256SUMS" | cut -d' ' -f1)"
exit "$fail"
