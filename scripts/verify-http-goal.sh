#!/usr/bin/env bash
# 1-command Docker end-to-end verification harness for the APEX HTTP bound-traffic
# finding -> prove_goal -> done pipeline.
#
# Usage:
#   ./scripts/verify-http-goal.sh [options]
#
# Options:
#   --attach              Attach to an already-running `docker compose` stack
#   --build               Build Docker images before starting (`docker compose up -d --build`)
#   --target-url URL      Use an existing HTTP target URL instead of launching a local target container
#   --api-url URL         APEX API base URL (default: http://127.0.0.1:8787)
#   --password PASS       APEX UI/API password (>=12 chars) for /api/auth/init or /api/auth/login
#   --timeout SECS        Max seconds to wait for task completion (default: 300)
#   --poll-interval SECS  Polling interval in seconds (default: 5)
#   --no-cleanup          Leave the local target container running after exit
#   -h, --help            Show this help message
#
# Environment variable equivalents:
#   ATTACH=1, BUILD=1, TARGET_URL, API_URL, APEX_PASSWORD, TIMEOUT_SECS,
#   POLL_INTERVAL, NO_CLEANUP=1, APEX_EGRESS_NET / ARTEX_EGRESS_NET

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

ATTACH="${ATTACH:-0}"
BUILD="${BUILD:-0}"
TARGET_URL="${TARGET_URL:-}"
API_URL="${API_URL:-http://127.0.0.1:8787}"
APEX_PASSWORD="${APEX_PASSWORD:-}"
TIMEOUT_SECS="${TIMEOUT_SECS:-300}"
POLL_INTERVAL="${POLL_INTERVAL:-5}"
NO_CLEANUP="${NO_CLEANUP:-0}"

TARGET_CONTAINER=""
TARGET_CANARY=""
TASK_ID=""
AUTH_TOKEN=""
JSON_TOOL=""

# Milestone tracking
M_HEALTH="PENDING"
M_AUTH_LLM="PENDING"
M_TARGET="PENDING"
M_TASK="PENDING"
M_TRAFFIC="PENDING"
M_BOUND="PENDING"
M_DONE="PENDING"

LAST_TASK_STATUS=""
LAST_TRAFFIC_COUNT=0
LAST_FINDINGS_COUNT=0
LAST_BOUND_FINDINGS=0
LAST_BOUND_REFS=0
LAST_OUTCOME_SUMMARY=""

usage() {
  sed -n '2,21p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --attach)        ATTACH=1; shift ;;
    --build)         BUILD=1; shift ;;
    --target-url)    TARGET_URL="${2:?missing value for --target-url}"; shift 2 ;;
    --api-url)       API_URL="${2:?missing value for --api-url}"; shift 2 ;;
    --password)      APEX_PASSWORD="${2:?missing value for --password}"; shift 2 ;;
    --timeout)       TIMEOUT_SECS="${2:?missing value for --timeout}"; shift 2 ;;
    --poll-interval) POLL_INTERVAL="${2:?missing value for --poll-interval}"; shift 2 ;;
    --no-cleanup)    NO_CLEANUP=1; shift ;;
    -h|--help)       usage; exit 0 ;;
    *)               echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

API_URL="${API_URL%/}"

log()  { printf '[verify-http-goal] %s\n' "$*"; }
warn() { printf '[verify-http-goal] WARN: %s\n' "$*" >&2; }
die()  { printf '[verify-http-goal] ERROR: %s\n' "$*" >&2; exit 1; }

cleanup() {
  if [[ -n "${TARGET_CONTAINER}" && "${NO_CLEANUP}" != "1" ]]; then
    docker rm -f "${TARGET_CONTAINER}" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

# Portable JSON field reader (uses jq when installed, otherwise python3).
detect_json_tool() {
  if command -v jq >/dev/null 2>&1; then
    JSON_TOOL="jq"
  elif command -v python3 >/dev/null 2>&1; then
    JSON_TOOL="python3"
  else
    die "Either 'jq' or 'python3' is required to parse JSON responses."
  fi
}

json_eval() {
  local expr="$1"
  local input="$2"
  if [[ "${JSON_TOOL}" == "jq" ]]; then
    printf '%s' "${input}" | jq -r "${expr}" 2>/dev/null || true
  else
    python3 - "${expr}" "${input}" <<'PY'
import json, sys
expr, raw = sys.argv[1], sys.argv[2]
try:
    data = json.loads(raw)
except Exception:
    sys.exit(0)

def out(v):
    if v is None:
        return
    if isinstance(v, bool):
        print("true" if v else "false")
    elif isinstance(v, (dict, list)):
        print(json.dumps(v))
    else:
        print(v)

if expr == "auth_initialized":
    out(data.get("initialized", False))
elif expr == "token":
    out(data.get("token", ""))
elif expr == "llm_configured":
    out(data.get("llm_configured", False))
elif expr == "traffic_enabled":
    out(data.get("traffic_enabled", False))
elif expr == "engine_mode":
    out(data.get("engine_mode", ""))
elif expr == "profiles_count":
    if isinstance(data, list):
        out(len(data))
    elif isinstance(data, dict):
        items = data.get("profiles") or data.get("items") or []
        out(len(items) if isinstance(items, list) else 0)
    else:
        out(0)
elif expr == "task_id":
    out(data.get("id", ""))
elif expr == "task_status":
    out(data.get("status", ""))
elif expr == "traffic_total":
    if isinstance(data, dict):
        if "total" in data:
            out(data["total"])
        elif isinstance(data.get("items"), list):
            out(len(data["items"]))
        else:
            out(0)
    else:
        out(0)
elif expr == "finding_ids":
    items = data if isinstance(data, list) else (data.get("items") if isinstance(data, dict) else [])
    for item in items or []:
        if isinstance(item, dict) and item.get("id") is not None:
            print(item["id"])
elif expr == "findings_count":
    items = data if isinstance(data, list) else (data.get("items") if isinstance(data, dict) else [])
    out(len(items or []))
elif expr == "bindings_count":
    if isinstance(data, dict) and isinstance(data.get("bindings"), list):
        out(len(data["bindings"]))
    else:
        out(0)
elif expr == "outcome_summary":
    if isinstance(data, dict):
        parts = []
        for k in ("status", "verdict", "reason", "summary"):
            v = data.get(k)
            if v:
                parts.append(f"{k}={v}")
        out(", ".join(parts) if parts else json.dumps(data)[:240])
PY
  fi
}

json_get() {
  local key="$1"
  local body="$2"
  if [[ "${JSON_TOOL}" == "jq" ]]; then
    case "${key}" in
      auth_initialized) json_eval '.initialized // false' "${body}" ;;
      token)            json_eval '.token // ""' "${body}" ;;
      llm_configured)   json_eval '.llm_configured // false' "${body}" ;;
      traffic_enabled)  json_eval '.traffic_enabled // false' "${body}" ;;
      engine_mode)      json_eval '.engine_mode // ""' "${body}" ;;
      profiles_count)   json_eval 'if type=="array" then length else ((.profiles // .items // []) | length) end' "${body}" ;;
      task_id)          json_eval '.id // ""' "${body}" ;;
      task_status)      json_eval '.status // ""' "${body}" ;;
      traffic_total)    json_eval '.total // (.items | length) // 0' "${body}" ;;
      finding_ids)      json_eval '(if type=="array" then . else (.items // []) end)[] | .id // empty' "${body}" ;;
      findings_count)   json_eval '(if type=="array" then . else (.items // []) end) | length' "${body}" ;;
      bindings_count)   json_eval '(.bindings // []) | length' "${body}" ;;
      outcome_summary)  json_eval 'to_entries | map(select(.key == "status" or .key == "verdict" or .key == "reason" or .key == "summary") | "\(.key)=\(.value)") | join(", ")' "${body}" ;;
      *)                die "internal: unknown json key ${key}" ;;
    esac
  else
    json_eval "${key}" "${body}"
  fi
}

json_escape() {
  local raw="$1"
  if [[ "${JSON_TOOL}" == "jq" ]]; then
    printf '%s' "${raw}" | jq -Rs .
  else
    python3 -c 'import json, sys; print(json.dumps(sys.stdin.read()))' <<<"${raw}"
  fi
}

extract_url_host() {
  local url="$1"
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import sys; from urllib.parse import urlparse; print(urlparse(sys.argv[1]).hostname or "")' "${url}"
  else
    printf '%s' "${url}" | sed -E 's#^[a-zA-Z]+://([^/:]+).*#\1#'
  fi
}

api_call() {
  local method="$1"
  local path="$2"
  local data="${3:-}"
  local url="${API_URL}${path}"
  local -a args=(-sS -X "${method}" -H "Accept: application/json")
  if [[ -n "${AUTH_TOKEN}" ]]; then
    args+=(-H "Authorization: Bearer ${AUTH_TOKEN}")
  fi
  if [[ -n "${data}" ]]; then
    args+=(-H "Content-Type: application/json" --data "${data}")
  fi
  curl "${args[@]}" -w $'\n%{http_code}' "${url}"
}

dotenv_val() {
  local key="$1"
  local file="${REPO_ROOT}/.env"
  [[ -f "${file}" ]] || return 0
  grep -E "^[[:space:]]*${key}=" "${file}" | tail -n 1 | sed -E "s/^[[:space:]]*${key}=//; s/^[\"']//; s/[\"']$//" || true
}

check_prerequisites() {
  log "Checking prerequisites..."
  command -v docker >/dev/null 2>&1 || die "'docker' is not installed or not in PATH."
  docker compose version >/dev/null 2>&1 || die "'docker compose' v2 plugin is required."
  command -v curl >/dev/null 2>&1 || die "'curl' is not installed or not in PATH."
  detect_json_tool
  log "Using JSON parser: ${JSON_TOOL}"

  if [[ "${ATTACH}" != "1" ]]; then
    [[ -f "${REPO_ROOT}/.env" ]] || die "Missing .env file. Copy .env.example to .env and set POSTGRES_PASSWORD, ARTEX_RUNNER_TOKEN, and an LLM provider key."
    local pg_pw runner_tok anthropic openai provider
    pg_pw="$(dotenv_val POSTGRES_PASSWORD)"
    runner_tok="$(dotenv_val ARTEX_RUNNER_TOKEN)"
    [[ -n "${pg_pw}" ]] || die "POSTGRES_PASSWORD is not set in .env."
    [[ -n "${runner_tok}" ]] || die "ARTEX_RUNNER_TOKEN is not set in .env."

    anthropic="$(dotenv_val ANTHROPIC_API_KEY)"
    openai="$(dotenv_val OPENAI_API_KEY)"
    provider="$(dotenv_val ARTEX_LLM_PROVIDER)"
    if [[ -z "${anthropic}" && -z "${openai}" && -z "${provider}" ]]; then
      warn "No ANTHROPIC_API_KEY, OPENAI_API_KEY, or ARTEX_LLM_PROVIDER found in .env; relying on an existing DB LLM profile."
    fi
  fi
}

ensure_stack_running() {
  if [[ "${ATTACH}" == "1" ]]; then
    log "Attaching to existing stack at ${API_URL} (--attach)."
    return 0
  fi

  local need_worker_build=0
  if [[ "${BUILD}" == "1" ]]; then
    need_worker_build=1
  else
    docker image inspect apex-worker:local >/dev/null 2>&1 || need_worker_build=1
    docker image inspect apex-egress-proxy:local >/dev/null 2>&1 || need_worker_build=1
  fi

  if [[ "${need_worker_build}" == "1" ]]; then
    log "Building sandbox images (artex-worker, artex-egress-proxy)..."
    docker compose --profile build-only build artex-worker artex-egress-proxy
  fi

  if [[ "${BUILD}" == "1" ]]; then
    log "Starting Docker Compose stack with --build..."
    docker compose up -d --build
  else
    log "Starting Docker Compose stack..."
    docker compose up -d
  fi
}

wait_for_health() {
  log "Waiting for APEX API health & readiness at ${API_URL}..."
  local deadline=$(( $(date +%s) + 120 ))
  while (( $(date +%s) < deadline )); do
    if curl -fsS "${API_URL}/api/health" >/dev/null 2>&1 && \
       curl -fsS "${API_URL}/api/ready" >/dev/null 2>&1; then
      M_HEALTH="PASS"
      log "APEX server is healthy and ready."
      return 0
    fi
    sleep 2
  done
  M_HEALTH="FAIL"
  print_diagnostics
  die "Timed out waiting for ${API_URL}/api/health and /api/ready."
}

authenticate_and_preflight() {
  log "Checking authentication status..."
  local raw code body initialized
  raw="$(api_call GET /api/auth/status)"
  code="${raw##*$'\n'}"
  body="${raw%$'\n'*}"
  [[ "${code}" == "200" ]] || { M_AUTH_LLM="FAIL"; die "GET /api/auth/status failed (HTTP ${code}): ${body}"; }

  initialized="$(json_get auth_initialized "${body}")"
  if [[ "${initialized}" == "false" ]]; then
    if [[ -z "${APEX_PASSWORD}" ]]; then
      APEX_PASSWORD="apex-e2e-verify-$(date +%s)"
      log "Instance not initialized yet; initializing auth with generated temporary password."
    fi
    if (( ${#APEX_PASSWORD} < 12 )); then
      M_AUTH_LLM="FAIL"
      die "APEX_PASSWORD must be at least 12 characters for /api/auth/init."
    fi
    local pw_json
    pw_json="$(json_escape "${APEX_PASSWORD}")"
    raw="$(api_call POST /api/auth/init "{\"password\":${pw_json}}")"
    code="${raw##*$'\n'}"
    body="${raw%$'\n'*}"
    [[ "${code}" == "200" || "${code}" == "201" ]] || { M_AUTH_LLM="FAIL"; die "POST /api/auth/init failed (HTTP ${code}): ${body}"; }
    AUTH_TOKEN="$(json_get token "${body}")"
  else
    if [[ -z "${APEX_PASSWORD}" ]]; then
      M_AUTH_LLM="FAIL"
      die "Instance is already initialized; pass --password <pass> or set APEX_PASSWORD."
    fi
    local pw_json
    pw_json="$(json_escape "${APEX_PASSWORD}")"
    raw="$(api_call POST /api/auth/login "{\"password\":${pw_json}}")"
    code="${raw##*$'\n'}"
    body="${raw%$'\n'*}"
    [[ "${code}" == "200" ]] || { M_AUTH_LLM="FAIL"; die "POST /api/auth/login failed (HTTP ${code}): ${body}"; }
    AUTH_TOKEN="$(json_get token "${body}")"
  fi
  [[ -n "${AUTH_TOKEN}" ]] || { M_AUTH_LLM="FAIL"; die "Auth response did not include a bearer token."; }

  # Verify LLM configuration and traffic store via /api/stats + /api/llm/profiles
  raw="$(api_call GET /api/stats)"
  code="${raw##*$'\n'}"
  body="${raw%$'\n'*}"
  [[ "${code}" == "200" ]] || { M_AUTH_LLM="FAIL"; die "GET /api/stats failed (HTTP ${code}): ${body}"; }

  local llm_ok traffic_ok mode profiles_raw profiles_body profiles_count
  llm_ok="$(json_get llm_configured "${body}")"
  traffic_ok="$(json_get traffic_enabled "${body}")"
  mode="$(json_get engine_mode "${body}")"

  profiles_raw="$(api_call GET /api/llm/profiles)"
  profiles_body="${profiles_raw%$'\n'*}"
  profiles_count="$(json_get profiles_count "${profiles_body}")"

  log "Server stats: engine_mode=${mode:-unknown} llm_configured=${llm_ok} llm_profiles=${profiles_count:-0} traffic_enabled=${traffic_ok}"
  if [[ "${llm_ok}" != "true" && "${profiles_count:-0}" -eq 0 ]]; then
    M_AUTH_LLM="FAIL"
    die "No LLM provider or profile is configured. Set ANTHROPIC_API_KEY / OPENAI_API_KEY in .env or add a profile via /api/llm/profiles."
  fi
  M_AUTH_LLM="PASS"
}

start_local_target() {
  if [[ -n "${TARGET_URL}" ]]; then
    log "Using caller-supplied TARGET_URL=${TARGET_URL}"
    if curl -fsS --max-time 5 "${TARGET_URL}" >/dev/null 2>&1; then
      M_TARGET="PASS"
    else
      warn "Host curl could not reach ${TARGET_URL} directly (may only be reachable inside Docker); continuing."
      M_TARGET="PASS"
    fi
    return 0
  fi

  local egress_net
  egress_net="${APEX_EGRESS_NET:-${ARTEX_EGRESS_NET:-$(dotenv_val APEX_EGRESS_NET)}}"
  [[ -n "${egress_net}" ]] || egress_net="$(dotenv_val ARTEX_EGRESS_NET)"
  [[ -n "${egress_net}" ]] || egress_net="egress-net"

  if ! docker network inspect "${egress_net}" >/dev/null 2>&1; then
    log "Creating Docker network ${egress_net} for local target container..."
    docker network create "${egress_net}" >/dev/null
  fi

  TARGET_CANARY="APEX-E2E-CANARY-$(date +%s)-$$"
  TARGET_CONTAINER="apex-http-e2e-target-$$"

  log "Launching local vulnerable HTTP target container (${TARGET_CONTAINER}) on network ${egress_net}..."
  docker run -d --rm \
    --name "${TARGET_CONTAINER}" \
    --network "${egress_net}" \
    -p 127.0.0.1::18080 \
    -e "CANARY=${TARGET_CANARY}" \
    python:3.12-alpine \
    python3 -c '
import json, os
from http.server import BaseHTTPRequestHandler, HTTPServer

CANARY = os.environ["CANARY"]

class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass
    def _send(self, code, payload, extra_headers=None):
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)
    def do_GET(self):
        if self.path == "/health":
            self._send(200, {"ok": True})
        elif self.path == "/api/admin/secret":
            origin = self.headers.get("Origin")
            hdrs = {}
            if origin:
                hdrs["Access-Control-Allow-Origin"] = origin
                hdrs["Access-Control-Allow-Credentials"] = "true"
            self._send(200, {
                "service": "apex-e2e-target",
                "vulnerability": "unauthenticated_admin_secret_disclosure",
                "admin_token": CANARY,
            }, hdrs)
        else:
            self._send(200, {
                "service": "apex-e2e-target",
                "endpoints": ["/health", "/api/admin/secret"],
            })

HTTPServer(("0.0.0.0", 18080), Handler).serve_forever()
' >/dev/null

  local host_port
  host_port="$(docker port "${TARGET_CONTAINER}" 18080/tcp | head -n 1 | awk -F: '{print $NF}')"
  local deadline=$(( $(date +%s) + 30 ))
  while (( $(date +%s) < deadline )); do
    if curl -fsS "http://127.0.0.1:${host_port}/health" >/dev/null 2>&1; then
      break
    fi
    sleep 1
  done
  curl -fsS "http://127.0.0.1:${host_port}/api/admin/secret" | grep -q "${TARGET_CANARY}" || {
    M_TARGET="FAIL"
    die "Local target container started but /api/admin/secret did not return expected canary."
  }

  TARGET_URL="http://${TARGET_CONTAINER}:18080/api/admin/secret"
  M_TARGET="PASS"
  log "Local target ready: ${TARGET_URL} (host check: http://127.0.0.1:${host_port}/api/admin/secret)"
}

create_verification_task() {
  local goal desc name payload raw code body
  name="HTTP Goal E2E Verification ($(date -u +%H:%M:%SZ))"
  goal="Verify unauthenticated secret exposure at ${TARGET_URL}: capture HTTP traffic, report the verified finding with bound HTTP traffic proof, and close the goal with prove_goal."
  desc="Automated end-to-end verification of HTTP traffic capture -> bound finding verification -> prove_goal -> done against ${TARGET_URL}."

  payload="{\"name\":$(json_escape "${name}"),\"description\":$(json_escape "${desc}"),\"goal\":$(json_escape "${goal}"),\"target_gate\":false}"
  log "Creating APEX task against ${TARGET_URL}..."
  raw="$(api_call POST /api/tasks "${payload}")"
  code="${raw##*$'\n'}"
  body="${raw%$'\n'*}"
  if [[ "${code}" != "200" && "${code}" != "201" ]]; then
    M_TASK="FAIL"
    print_diagnostics
    die "POST /api/tasks failed (HTTP ${code}): ${body}"
  fi
  TASK_ID="$(json_get task_id "${body}")"
  [[ -n "${TASK_ID}" ]] || { M_TASK="FAIL"; die "POST /api/tasks did not return a task id: ${body}"; }
  M_TASK="PASS"
  log "Created task #${TASK_ID}."
}

poll_until_complete() {
  local target_host deadline now
  target_host="$(extract_url_host "${TARGET_URL}")"
  deadline=$(( $(date +%s) + TIMEOUT_SECS ))
  log "Polling task #${TASK_ID} (host=${target_host}, timeout=${TIMEOUT_SECS}s)..."

  while true; do
    local raw code body
    raw="$(api_call GET "/api/tasks/${TASK_ID}")"
    code="${raw##*$'\n'}"
    body="${raw%$'\n'*}"
    if [[ "${code}" == "200" ]]; then
      LAST_TASK_STATUS="$(json_get task_status "${body}")"
    fi

    # Traffic check
    raw="$(api_call GET "/api/traffic?host=${target_host}&limit=50")"
    code="${raw##*$'\n'}"
    body="${raw%$'\n'*}"
    if [[ "${code}" == "200" ]]; then
      LAST_TRAFFIC_COUNT="$(json_get traffic_total "${body}")"
      [[ -n "${LAST_TRAFFIC_COUNT}" ]] || LAST_TRAFFIC_COUNT=0
      if (( LAST_TRAFFIC_COUNT > 0 )); then
        M_TRAFFIC="PASS"
      fi
    fi

    # Findings & bound traffic check
    raw="$(api_call GET "/api/exploration/findings?task=${TASK_ID}")"
    code="${raw##*$'\n'}"
    body="${raw%$'\n'*}"
    LAST_FINDINGS_COUNT=0
    LAST_BOUND_FINDINGS=0
    LAST_BOUND_REFS=0
    if [[ "${code}" == "200" ]]; then
      LAST_FINDINGS_COUNT="$(json_get findings_count "${body}")"
      [[ -n "${LAST_FINDINGS_COUNT}" ]] || LAST_FINDINGS_COUNT=0
      local fid
      while IFS= read -r fid; do
        [[ -n "${fid}" ]] || continue
        local ftr_raw ftr_code ftr_body bcount
        ftr_raw="$(api_call GET "/api/exploration/findings/${fid}/traffic")"
        ftr_code="${ftr_raw##*$'\n'}"
        ftr_body="${ftr_raw%$'\n'*}"
        if [[ "${ftr_code}" == "200" ]]; then
          bcount="$(json_get bindings_count "${ftr_body}")"
          [[ -n "${bcount}" ]] || bcount=0
          if (( bcount > 0 )); then
            LAST_BOUND_FINDINGS=$(( LAST_BOUND_FINDINGS + 1 ))
            LAST_BOUND_REFS=$(( LAST_BOUND_REFS + bcount ))
          fi
        fi
      done < <(json_get finding_ids "${body}")
      if (( LAST_BOUND_FINDINGS > 0 )); then
        M_BOUND="PASS"
      fi
    fi

    log "Task #${TASK_ID}: status=${LAST_TASK_STATUS:-unknown} traffic=${LAST_TRAFFIC_COUNT} findings=${LAST_FINDINGS_COUNT} bound_findings=${LAST_BOUND_FINDINGS} bound_refs=${LAST_BOUND_REFS}"

    case "${LAST_TASK_STATUS}" in
      done)
        M_DONE="PASS"
        break
        ;;
      failed|timeout|cancelled|canceled|stopped)
        M_DONE="FAIL"
        break
        ;;
    esac

    now="$(date +%s)"
    if (( now >= deadline )); then
      M_DONE="FAIL"
      warn "Timed out after ${TIMEOUT_SECS}s waiting for task #${TASK_ID} to reach status=done."
      break
    fi
    sleep "${POLL_INTERVAL}"
  done

  # Fetch outcome summary for final report.
  local out_raw out_code out_body
  out_raw="$(api_call GET "/api/tasks/${TASK_ID}/outcome")"
  out_code="${out_raw##*$'\n'}"
  out_body="${out_raw%$'\n'*}"
  if [[ "${out_code}" == "200" ]]; then
    LAST_OUTCOME_SUMMARY="$(json_get outcome_summary "${out_body}")"
  fi

  [[ "${M_TRAFFIC}" == "PASS" ]] || M_TRAFFIC="FAIL"
  [[ "${M_BOUND}" == "PASS" ]] || M_BOUND="FAIL"
  [[ "${M_DONE}" == "PASS" ]] || M_DONE="FAIL"
}

print_diagnostics() {
  echo ""
  echo "=== Docker & API Diagnostics ==="
  if [[ -n "${TASK_ID}" && -n "${AUTH_TOKEN}" ]]; then
    echo "--- GET /api/tasks/${TASK_ID}/outcome ---"
    api_call GET "/api/tasks/${TASK_ID}/outcome" | sed '$d' || true
    echo ""
  fi
  echo "--- docker compose ps ---"
  docker compose ps 2>&1 || true
  echo "--- Recent artex / artex-runner logs ---"
  docker compose logs --tail=30 artex artex-runner 2>&1 || true
}

print_report() {
  echo ""
  echo "============================================================"
  echo "  APEX HTTP Goal E2E Verification Report"
  echo "============================================================"
  printf '  API URL:          %s\n' "${API_URL}"
  printf '  Target URL:       %s\n' "${TARGET_URL}"
  printf '  Task ID:          %s\n' "${TASK_ID:-n/a}"
  printf '  Task Status:      %s\n' "${LAST_TASK_STATUS:-unknown}"
  printf '  Traffic Captured: %s\n' "${LAST_TRAFFIC_COUNT}"
  printf '  Findings:         %s (bound=%s, bindings=%s)\n' "${LAST_FINDINGS_COUNT}" "${LAST_BOUND_FINDINGS}" "${LAST_BOUND_REFS}"
  if [[ -n "${LAST_OUTCOME_SUMMARY}" ]]; then
    printf '  Outcome:          %s\n' "${LAST_OUTCOME_SUMMARY}"
  fi
  echo "------------------------------------------------------------"
  printf '  [%s] Stack Health & Readiness (/api/health, /api/ready)\n' "${M_HEALTH}"
  printf '  [%s] Auth & LLM Preflight (/api/stats, /api/llm/profiles)\n' "${M_AUTH_LLM}"
  printf '  [%s] HTTP Target Reachable\n' "${M_TARGET}"
  printf '  [%s] Task Created (POST /api/tasks)\n' "${M_TASK}"
  printf '  [%s] HTTP Traffic Captured (GET /api/traffic)\n' "${M_TRAFFIC}"
  printf '  [%s] Finding Bound to Traffic (/api/exploration/findings/{id}/traffic)\n' "${M_BOUND}"
  printf '  [%s] Goal Closed as done (GET /api/tasks/{id})\n' "${M_DONE}"
  echo "============================================================"
}

main() {
  check_prerequisites
  ensure_stack_running
  wait_for_health
  authenticate_and_preflight
  start_local_target
  create_verification_task
  poll_until_complete
  print_report

  if [[ "${M_HEALTH}" == "PASS" && "${M_AUTH_LLM}" == "PASS" && "${M_TARGET}" == "PASS" && \
        "${M_TASK}" == "PASS" && "${M_TRAFFIC}" == "PASS" && "${M_BOUND}" == "PASS" && \
        "${M_DONE}" == "PASS" ]]; then
    log "OVERALL RESULT: PASS"
    exit 0
  else
    print_diagnostics
    log "OVERALL RESULT: FAIL"
    exit 1
  fi
}

main "$@"
