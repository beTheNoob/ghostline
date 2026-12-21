#!/usr/bin/env bash
# Runs every CLI command, with good and bad input, inside the demo container.
# Needs root and Docker. Usage: sudo make cli-check
set -euo pipefail
cd "$(dirname "$0")/../.."
make build >/dev/null
docker rm -f ghostline-demo >/dev/null 2>&1 || true
trap 'docker rm -f ghostline-demo >/dev/null 2>&1 || true' EXIT
KEEP=1 bash e2e/run-demo.sh >/dev/null
logs() { docker logs ghostline-demo 2>&1 || true; }
for i in $(seq 120); do logs | grep -c 'keeping the container up' >/dev/null && break; sleep 1; done
docker cp e2e/cli-check/inside.sh ghostline-demo:/cli-check.sh
docker exec ghostline-demo bash /cli-check.sh
