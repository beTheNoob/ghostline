#!/usr/bin/env bash
# Starts a small "shop" stack (web, api, db, worker) with the labels Docker
# Compose sets, so the map shows it as one group with labeled connections.
# Uses only the python:3.12-slim image. Remove with: e2e/stack-demo.sh down
set -euo pipefail
NET=shop_default
if [ "${1:-}" = "down" ]; then
  docker rm -f shop-web-1 shop-api-1 shop-db-1 shop-worker-1 >/dev/null 2>&1 || true
  docker network rm $NET >/dev/null 2>&1 || true
  exit 0
fi
IMG=python:3.12-slim
L=(--label com.docker.compose.project=shop --network $NET)
docker network create $NET >/dev/null 2>&1 || true
hold='import socket,sys,time
s=socket.create_connection((sys.argv[1],int(sys.argv[2])))
time.sleep(10**6)'
serve='import socket,sys,threading,time
l=socket.socket(); l.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); l.bind(("0.0.0.0",int(sys.argv[1]))); l.listen()
keep=[]
while True:
    c,_=l.accept(); keep.append(c)'
docker run -d --name shop-db-1 "${L[@]}" --label com.docker.compose.service=db $IMG python -c "$serve" 5432 >/dev/null
sleep 1
docker run -d --name shop-api-1 "${L[@]}" --label com.docker.compose.service=api $IMG sh -c "python -c '$hold' shop-db-1 5432 & exec python -c '$serve' 5000" >/dev/null
sleep 1
docker run -d --name shop-web-1 "${L[@]}" -p 8080:8000 --label com.docker.compose.service=web $IMG sh -c "python -c '$hold' shop-api-1 5000 & exec python -m http.server 8000" >/dev/null
docker run -d --name shop-worker-1 "${L[@]}" --label com.docker.compose.service=worker $IMG python -c "$hold" shop-api-1 5000 >/dev/null
docker ps --format '{{.Names}}\t{{.Status}}\t{{.Ports}}' | grep shop
