#!/usr/bin/env bash
# The measurement run on a local validator.
#   scripts/run-local.sh [out-dir]       (default runs/<today>)
# Needs: solana-test-validator and cargo-build-sbf from Agave 4.4 or newer (v1 transactions), Node 20.19+, npm deps.
# Builds the programs, starts a fresh validator with them at new random addresses, sends every case, writes
# <out-dir>/raw.json and <out-dir>/run.log, stops the validator. Nothing touches a public cluster.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT="${1:-runs/$(date -u +%F)}"
mkdir -p "$OUT"
WORK="$(mktemp -d)"
trap 'kill "${VPID:-}" 2>/dev/null || true; rm -rf "$WORK"' EXIT

./scripts/build.sh >/dev/null
declare -a ARGS=()
PROGRAMS="{"
add() { # name arch file
  solana-keygen new --no-bip39-passphrase --silent --force -o "$WORK/$1_$2.json" >/dev/null
  local id; id="$(solana-keygen pubkey "$WORK/$1_$2.json")"
  ARGS+=(--bpf-program "$id" "target/deploy/$2/$1.so")
  PROGRAMS+="\"$1_$2\":\"$id\","
}
add ed25519_introspect v3
add ed25519_introspect v2
add wots_verify v3
add wots_verify v2
add falcon512_verify v2
add mldsa44_verify v2
PROGRAMS="${PROGRAMS%,}}"

solana-test-validator --version | tee "$OUT/versions.txt"
cargo-build-sbf --version >> "$OUT/versions.txt"
node --version >> "$OUT/versions.txt"
# Own ports, so the run never talks to another local validator.
PORT="${RPC_PORT:-18899}"
if curl -s -m 2 "http://127.0.0.1:$PORT" >/dev/null 2>&1; then echo "port $PORT is busy: set RPC_PORT" >&2; exit 1; fi
solana-test-validator --reset --quiet --ledger "$WORK/ledger" --rpc-port "$PORT" --faucet-port $((PORT + 1001)) \
  --gossip-port $((PORT - 898)) --dynamic-port-range $((PORT - 799))-$((PORT - 700)) "${ARGS[@]}" &
VPID=$!
for _ in $(seq 1 60); do
  curl -s -X POST -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"getHealth"}' "http://127.0.0.1:$PORT" | grep -q '"ok"' && break
  sleep 1
done
npx tsc -p tsconfig.test.json
RPC="http://127.0.0.1:$PORT" PROGRAMS="$PROGRAMS" node build/scripts/measure.js "$OUT/raw.json" | tee "$OUT/run.log"
