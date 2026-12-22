#!/usr/bin/env bash
# Compatibility wrapper for the unified developer CLI (./dev).
# Prefer: ./dev up (foreground)  /  ./dev up -d  /  ./dev down
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(dirname "$SCRIPT_DIR")"

if [[ "${1:-}" == "stop" ]]; then
    echo "launch_test_session.sh is deprecated; use './dev down'." >&2
    exec "$REPO_DIR/dev" down
fi

echo "launch_test_session.sh is deprecated; use './dev up' or './dev up -d'." >&2
exec "$REPO_DIR/dev" up --detach "$@"
