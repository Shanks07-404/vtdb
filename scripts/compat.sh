#!/usr/bin/env bash
# Diff VT-DB against a real Redis, end to end over the network.
#
#   scripts/compat.sh                  # starts a throwaway redis-server
#   REDIS_ADDR=127.0.0.1:6379 scripts/compat.sh   # use a running Redis
#
# Builds vtdb and vtdb-compat, starts `vtdb serve` on a temporary file, runs
# the scripted and randomized pipelines against both, and exits 1 on any
# difference. Keys live under a per-run prefix and are deleted afterwards;
# only VT-DB's supported commands are ever sent to Redis.
set -euo pipefail
cd "$(dirname "$0")/.."

tmp=$(mktemp -d)
pids=()
cleanup() {
  for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  rm -rf "$tmp"
}
trap cleanup EXIT

go build -o "$tmp/vtdb" ./cmd/vtdb
go build -o "$tmp/vtdb-compat" ./cmd/vtdb-compat

if [[ -z "${REDIS_ADDR:-}" ]]; then
  port=${REDIS_PORT:-6399}
  redis-server --port "$port" --bind 127.0.0.1 --save '' --appendonly no >"$tmp/redis.log" 2>&1 &
  pids+=($!)
  REDIS_ADDR=127.0.0.1:$port
fi

token="compat-$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"
vt_addr=127.0.0.1:${VTDB_PORT:-8079}
VTDB_TOKENS="$token=compat" VTDB_ADDR="$vt_addr" "$tmp/vtdb" serve "$tmp/compat.vtdb" 2>"$tmp/vtdb.log" &
pids+=($!)

for _ in $(seq 50); do
  if curl -sf "http://$vt_addr/healthz" >/dev/null 2>&1; then break; fi
  sleep 0.1
done
curl -sf "http://$vt_addr/healthz" >/dev/null || { cat "$tmp/vtdb.log"; echo "vtdb did not start" >&2; exit 2; }

"$tmp/vtdb-compat" -redis "$REDIS_ADDR" -url "http://$vt_addr" -token "$token" "$@"
# Stop the server (it holds the file lock), then verify the file it left.
kill -INT "${pids[-1]}"; wait "${pids[-1]}" 2>/dev/null || true
"$tmp/vtdb" check "$tmp/compat.vtdb"
