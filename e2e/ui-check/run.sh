#!/usr/bin/env bash
# Starts the demo with the dashboard kept up, then clicks through every page
# and action in headless Chrome and checks each result through the API.
# Needs root, Docker, Node 18+ and Chrome. Usage: sudo make ui-check
# CHROME=/path/to/chrome overrides the browser; SHOTS=dir keeps screenshots.
set -euo pipefail
cd "$(dirname "$0")/../.."
make build >/dev/null
(cd e2e/ui-check && [ -d node_modules ] || npm install --silent --no-audit --no-fund >/dev/null)
docker rm -f ghostline-demo >/dev/null 2>&1 || true
trap 'docker rm -f ghostline-demo >/dev/null 2>&1 || true' EXIT
KEEP=1 bash e2e/run-demo.sh >/dev/null
logs() { docker logs ghostline-demo 2>&1 || true; }
for i in $(seq 120); do logs | grep -c 'keeping the container up' >/dev/null && break; sleep 1; done
token=$(logs | grep -o 'token=[0-9a-f]*' | head -n 1 | cut -d= -f2 || true)
shots="${SHOTS:-$(mktemp -d)}"; mkdir -p "$shots"
CHROME="${CHROME:-$(command -v google-chrome || command -v chromium || command -v chromium-browser)}" \
  node e2e/ui-check/ui-check.js "http://127.0.0.1:7717/#token=$token" "$shots"
