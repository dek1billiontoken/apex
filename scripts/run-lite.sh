#!/usr/bin/env bash
set -euo pipefail

# One-command launcher for APEX Embedded Lite Mode (zero PostgreSQL, Bubblewrap sandbox).
# Usage:
#   ./scripts/run-lite.sh [extra apex flags...]

export APEX_MODE="${APEX_MODE:-lite}"
export APEX_SQLITE_PATH="${APEX_SQLITE_PATH:-./data/apex-lite.db}"
export APEX_SANDBOX_BACKEND="${APEX_SANDBOX_BACKEND:-bwrap}"
export APEX_ADDR="${APEX_ADDR:-127.0.0.1:8787}"

mkdir -p "$(dirname "${APEX_SQLITE_PATH}")"

if command -v bwrap >/dev/null 2>&1; then
  echo "[apex-lite] Sandbox backend: ${APEX_SANDBOX_BACKEND} ($(command -v bwrap))"
else
  echo "[apex-lite] Warning: bwrap not found in PATH; install bubblewrap or set APEX_SANDBOX_BACKEND=docker" >&2
fi

echo "[apex-lite] Mode: ${APEX_MODE} | SQLite: ${APEX_SQLITE_PATH} | Listen: ${APEX_ADDR}"

if [[ -x "./target/release/apex" ]]; then
  exec ./target/release/apex -addr "${APEX_ADDR}" "$@"
elif command -v apex >/dev/null 2>&1; then
  exec apex -addr "${APEX_ADDR}" "$@"
else
  exec cargo run -p apex-cli -- -addr "${APEX_ADDR}" "$@"
fi
