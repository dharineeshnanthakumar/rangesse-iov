#!/usr/bin/env bash
# Start the CS and the PCS on localhost. Ctrl-C stops both.
#
#   scripts/run_local.sh            # then, in another terminal:
#   .venv/bin/python scripts/demo_services.py
#
# Files go to $RUN_DIR (default: local/), including the admin token the demo reads.
# Both servers listen on 127.0.0.1 without TLS, which spec section 4 allows on loopback
# only; give the servers --tls-cert and --tls-key for anything else. Settings can be
# overridden with environment variables: CS_PORT, PCS_PORT, ADMIN_PORT, any RANGESSE_*
# config value (for example RANGESSE_DELTA_S, RANGESSE_S, RANGESSE_I1_MODE), and
# RANGESSE_KEY_PASSPHRASE.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RUN_DIR="${RUN_DIR:-$ROOT/local}"
PY="$ROOT/.venv/bin/python"
CS_PORT="${CS_PORT:-8001}"
PCS_PORT="${PCS_PORT:-8000}"
ADMIN_PORT="${ADMIN_PORT:-8002}"

# Demo defaults: a short batch interval, and s = 3 so that two batches stay unmerged
# until the demo forces a consolidation after its deletes
export RANGESSE_DELTA_S="${RANGESSE_DELTA_S:-10}"
export RANGESSE_S="${RANGESSE_S:-3}"
if [[ -z "${RANGESSE_KEY_PASSPHRASE:-}" ]]; then
    echo "RANGESSE_KEY_PASSPHRASE is not set: using a fixed passphrase for local testing only." >&2
    export RANGESSE_KEY_PASSPHRASE="local-testing-only"
fi

mkdir -p "$RUN_DIR"
chmod 700 "$RUN_DIR"
for name in cs_token admin_token; do
    if [[ ! -s "$RUN_DIR/$name" ]]; then
        (umask 077 && "$PY" -c 'from rangesse.crypto import new_token; print(new_token())' > "$RUN_DIR/$name")
    fi
done

"$PY" -m rangesse.cloud.server \
    --db "$RUN_DIR/cloud.sqlite" --trace "$RUN_DIR/trace.jsonl" \
    --token-file "$RUN_DIR/cs_token" --port "$CS_PORT" &
CS_PID=$!
trap 'kill "$CS_PID" "${PCS_PID:-}" 2>/dev/null || true; wait 2>/dev/null || true' EXIT INT TERM

# Wait until the CS accepts connections (it has no unauthenticated endpoint to poll)
for _ in $(seq 1 100); do
    if "$PY" -c "import socket,sys; socket.create_connection(('127.0.0.1', $CS_PORT), 0.2)" 2>/dev/null; then
        break
    fi
    sleep 0.1
done

"$PY" -m rangesse.pcs.server \
    --state "$RUN_DIR/pcs.sqlite" --keys "$RUN_DIR/master_keys.sealed" \
    --cs-url "http://127.0.0.1:$CS_PORT" --cs-token-file "$RUN_DIR/cs_token" \
    --admin-token-file "$RUN_DIR/admin_token" \
    --port "$PCS_PORT" --admin-port "$ADMIN_PORT" &
PCS_PID=$!

echo "CS:        http://127.0.0.1:$CS_PORT  (trace: $RUN_DIR/trace.jsonl)"
echo "PCS:       http://127.0.0.1:$PCS_PORT"
echo "PCS admin: http://127.0.0.1:$ADMIN_PORT  (local only; token in $RUN_DIR/admin_token)"
echo "Delta = ${RANGESSE_DELTA_S}s, s = ${RANGESSE_S}. Ctrl-C to stop."
wait
