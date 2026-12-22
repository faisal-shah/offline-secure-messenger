#!/usr/bin/env bash
# Launch two OSM simulator instances and the local Companion web app bridge.
#
# Pair 1: OSM-Alice (port 19200)
# Pair 2: OSM-Bob   (port 19201)
# Web app: http://127.0.0.1:8787/ (lists both simulators)
#
# Usage:  ./tests/launch_test_session.sh
# Stop:   ./tests/launch_test_session.sh stop

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(dirname "$SCRIPT_DIR")"
OSM_BIN="$REPO_DIR/osm/build/secure_communicator"
BRIDGE="$REPO_DIR/companion-app/run_local.py"
PIDFILE="/tmp/osm-test-session.pids"
LOGDIR="/tmp/osm-test-logs"

PORT_ALICE=19200
PORT_BOB=19201
WEB_PORT=8787

stop_all() {
    if [[ -f "$PIDFILE" ]]; then
        echo "Stopping test session..."
        while read -r pid name; do
            if kill -0 "$pid" 2>/dev/null; then
                kill "$pid" 2>/dev/null && echo "  Stopped $name (PID $pid)" || true
            fi
        done < "$PIDFILE"
        rm -f "$PIDFILE"
        echo "All processes stopped."
    else
        echo "No active test session found."
    fi
}

if [[ "${1:-}" = "stop" ]]; then
    stop_all
    exit 0
fi

stop_all >/dev/null 2>&1 || true

if [[ ! -x "$OSM_BIN" ]]; then
    echo "ERROR: OSM binary not found at $OSM_BIN"
    echo "Build it first: cd osm/build && cmake .. && make -j\$(nproc)"
    exit 1
fi

mkdir -p "$LOGDIR" "$REPO_DIR/osm/build/alice" "$REPO_DIR/osm/build/bob"
rm -f "$REPO_DIR/osm/build/alice/osm_data.img" \
      "$REPO_DIR/osm/build/alice/device_root.bin" \
      "$REPO_DIR/osm/build/bob/osm_data.img" \
      "$REPO_DIR/osm/build/bob/device_root.bin"
rm -rf "$REPO_DIR/osm/build/alice/sdcard" "$REPO_DIR/osm/build/bob/sdcard"

: > "$PIDFILE"

echo "============================================================"
echo "  Offline Secure Messenger — Test Session"
echo "============================================================"

( cd "$REPO_DIR/osm/build/alice" && \
  "$OSM_BIN" --port "$PORT_ALICE" --name Alice < /dev/null \
  >"$LOGDIR/osm_alice.log" 2>&1 ) &
PID=$!
echo "$PID OSM-Alice" >> "$PIDFILE"
echo "  Started OSM-Alice (port $PORT_ALICE, PID $PID)"

( cd "$REPO_DIR/osm/build/bob" && \
  "$OSM_BIN" --port "$PORT_BOB" --name Bob < /dev/null \
  >"$LOGDIR/osm_bob.log" 2>&1 ) &
PID=$!
echo "$PID OSM-Bob" >> "$PIDFILE"
echo "  Started OSM-Bob   (port $PORT_BOB, PID $PID)"

python3 "$BRIDGE" --port "$WEB_PORT" >"$LOGDIR/web_bridge.log" 2>&1 &
PID=$!
echo "$PID Web bridge" >> "$PIDFILE"
echo "  Started web app bridge (port $WEB_PORT, PID $PID)"

sleep 1
for port in "$PORT_ALICE" "$PORT_BOB"; do
    if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
        exec 3>&- 3<&-
        echo "  Port $port listening"
    else
        echo "  WARNING: port $port not listening — check $LOGDIR"
    fi
done

cat <<INFO

  Web app: http://127.0.0.1:$WEB_PORT/
  Simulators: localhost TCP $PORT_ALICE (Alice), $PORT_BOB (Bob)

  Workflow:
    1. On each simulator: generate keypair, Continue, and set a 6-12 digit PIN.
    2. In the web app, Pair the simulator from the sidebar.
    3. Approve "Pair new host?" on the simulator's touch UI.
    4. Complete key exchange / send messages on the OSM devices.
    5. Copy recipient-tagged ciphertext from the web queue; paste incoming
       ciphertext into Send to deliver it to the selected OSM.

  Logs:
    $LOGDIR/osm_alice.log
    $LOGDIR/osm_bob.log
    $LOGDIR/web_bridge.log

  Stop all: $0 stop
INFO
