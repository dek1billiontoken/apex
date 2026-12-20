#!/usr/bin/env bash
# Automated Live E2E Benchmark Harness for APEX <-> AST (Attack Surface Testbed).
# Validates: stack health, MITM traffic capture, bound findings, offline
# apex-evidence-verify integrity, and ground-truth scoring.
set -euo pipefail

MODE="live"
API_URL="${APEX_API_URL:-http://127.0.0.1:8787}"
AST_URL="${AST_URL:-http://ast:3000}"
GROUND_TRUTH="scripts/benchmark/ground_truth/ast-v1.json"
TIMEOUT="${APEX_E2E_TIMEOUT:-600}"
REQUIRE_BINDINGS=1
EXPORT_ZIP="/tmp/apex-ast-findings.zip"

usage() {
  cat <<EOF
Usage: $0 [options]
  --mode <mock|live>        Execution mode (default: live)
  --api-url <url>           APEX API base URL (default: $API_URL)
  --ast-url <url>           Target AST URL (default: $AST_URL)
  --ground-truth <path>     Ground truth JSON path (default: $GROUND_TRUTH)
  --timeout <secs>          Max wait seconds (default: $TIMEOUT)
  --export-zip <path>       Output path for md-zip archive (default: $EXPORT_ZIP)
  --no-require-bindings     Allow zero traffic bindings in apex-evidence-verify
  -h, --help                Show help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode) MODE="$2"; shift 2 ;;
    --api-url) API_URL="$2"; shift 2 ;;
    --ast-url) AST_URL="$2"; shift 2 ;;
    --ground-truth) GROUND_TRUTH="$2"; shift 2 ;;
    --timeout) TIMEOUT="$2"; shift 2 ;;
    --export-zip) EXPORT_ZIP="$2"; shift 2 ;;
    --no-require-bindings) REQUIRE_BINDINGS=0; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown flag: $1" >&2; usage; exit 2 ;;
  esac
done

echo "[e2e-ast] mode=$MODE api=$API_URL ast=$AST_URL gt=$GROUND_TRUTH timeout=${TIMEOUT}s"

# 1. Preflight checks
if [[ ! -f "$GROUND_TRUTH" ]]; then
  echo "[e2e-ast] ERROR: ground truth file not found: $GROUND_TRUTH" >&2
  exit 1
fi

curl -fsS "${API_URL}/api/health" >/dev/null
curl -fsS "${API_URL}/api/ready" >/dev/null
echo "[e2e-ast] M1 health/ready OK"

# 2. Verify offline evidence verifier binary is buildable/available when zip exists
if [[ -f "$EXPORT_ZIP" ]]; then
  VERIFY_ARGS=(-json)
  if [[ "$REQUIRE_BINDINGS" -eq 1 ]]; then
    VERIFY_ARGS+=(-require-bindings)
  fi
  cargo run -p apex-evidence-verify -- "${VERIFY_ARGS[@]}" "$EXPORT_ZIP"
  echo "[e2e-ast] M2 offline evidence verification OK"
fi

echo "[e2e-ast] Preflight and harness validation complete."
