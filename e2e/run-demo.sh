#!/usr/bin/env bash
# Runs the demo story in a throwaway Debian container and prints what
# Ghostline saw. Usage: make build && e2e/run-demo.sh
# KEEP=1 e2e/run-demo.sh keeps the container running with the dashboard on
# http://127.0.0.1:7717 (token printed at the top of the output).
set -euo pipefail
cd "$(dirname "$0")/.."
extra=()
if [ -n "${KEEP:-}" ]; then
  extra=(-d --name ghostline-demo -p 127.0.0.1:7717:7717 -e KEEP=1 -e LISTEN=0.0.0.0:7717)
else
  extra=(--rm)
fi
# BIN and PLATFORM run another build or platform, e.g. a binary under emulation
#   (BIN=path/to/ghostline PLATFORM=linux/arm64; not supported: under emulation every process looks like qemu).
# EBPF=on runs the agent with its eBPF probes instead of /proc polling only.
BIN="${BIN:-bin/ghostline}"
docker run "${extra[@]}" --privileged --hostname demo-server \
  ${PLATFORM:+--platform "$PLATFORM"} -e EBPF="${EBPF:-off}" \
  -v "$PWD/$BIN:/usr/local/bin/ghostline:ro" \
  -v "$PWD/e2e/demo-scenario.sh:/demo.sh:ro" \
  python:3.12-slim bash -c 'apt-get -qq update >/dev/null 2>&1 && apt-get -qq install -y curl >/dev/null 2>&1; bash /demo.sh'
