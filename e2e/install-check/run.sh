#!/usr/bin/env bash
# Installs the real binary as a service under systemd (Ubuntu) and OpenRC
# (Alpine), checks capture, restart, kill and uninstall --purge, and prints
# PASS/FAIL lines. Needs root and Docker. Usage: sudo make install-check
# EXTRA_CA=/path/ca.crt adds a CA for package downloads behind a TLS proxy.
# REGISTRY=mirror.gcr.io/library/ pulls the base images from a Docker Hub mirror.
set -euo pipefail
cd "$(dirname "$0")/../.."
make build >/dev/null
ctx=$(mktemp -d)
trap 'docker rm -f gl-ic-systemd gl-ic-openrc >/dev/null 2>&1 || true' EXIT
cp e2e/install-check/*.Dockerfile "$ctx/"
if [ -n "${EXTRA_CA:-}" ]; then cp "$EXTRA_CA" "$ctx/extra-ca.crt"; else : > "$ctx/extra-ca.crt"; fi
proxy=(--build-arg "REGISTRY=${REGISTRY:-docker.io/library/}")
for v in HTTP_PROXY HTTPS_PROXY http_proxy https_proxy; do [ -n "${!v:-}" ] && proxy+=(--build-arg "$v=${!v}"); done
fail=0
for init in systemd openrc; do
  echo "== $init"
  docker build -q --network host "${proxy[@]}" -f "$ctx/$init.Dockerfile" -t "gl-ic-$init" "$ctx" >/dev/null
  extra=()
  [ "$init" = systemd ] && extra=(--cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw --tmpfs /run --tmpfs /run/lock)
  docker run -d --name "gl-ic-$init" --privileged "${extra[@]}" \
    -v "$PWD/bin:/opt/gl:ro" -v "$PWD/e2e/install-check/check-$init.sh:/check.sh:ro" "gl-ic-$init" >/dev/null
  sleep 5
  out=$(docker exec "gl-ic-$init" bash /check.sh 2>&1)
  echo "$out" | grep -E '^(PASS|FAIL)'
  echo "$out" | grep -q '^FAIL' && fail=1
  docker rm -f "gl-ic-$init" >/dev/null
done
exit $fail
