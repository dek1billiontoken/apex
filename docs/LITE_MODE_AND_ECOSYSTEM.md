# APEX Lite Mode, CLI, Red↔Blue Ecosystem & Enterprise Operations Guide

This guide covers the capabilities added across the 6 engineering tracks in APEX.

## 1. Embedded Lite Mode (Zero PostgreSQL, Zero Docker)

Run APEX locally with embedded SQLite (`WAL`, `busy_timeout=5000`, `foreign_keys=ON`) and Bubblewrap (`bwrap`) sandboxing:

```bash
# Option A: One-command launcher
./scripts/run-lite.sh

# Option B: Direct CLI boot (zero PostgreSQL)
apex --lite -addr 127.0.0.1:8787
# or
APEX_MODE=lite apex -addr 127.0.0.1:8787
```

Lite Mode boots `apex_server::lite_server` directly over `SqliteDB` and exposes `/api/ready`, `/api/tasks`, `/api/tasks/{id}`, `/api/tasks/{id}/status`, `/api/tasks/{id}/scope` (`GET`/`POST`), `/api/tasks/{id}/findings` (`GET`/`POST`), `/api/tasks/{id}/events` (live SSE stream), `/api/tasks/{id}/import/reddog`, `/api/exploration/findings`, and `/api/exploration/findings/export` (supporting `json`, `csv`, `md-single`, `sarif`, `sarif-evidence`, `redguard-json`, `defectdojo`, and `jira`). `apex run --tui` and `apex run --json-events` auto-detect Lite Mode via `/api/ready`.

Environment variables:
- `APEX_MODE=lite` (default: `full`)
- `APEX_SQLITE_PATH=./data/apex-lite.db` (supports `:memory:` for ephemeral test runs)
- `APEX_SANDBOX_BACKEND=bwrap` (supported: `docker`, `bwrap`, `local`, `auto`)

Configuration validation is available via `apex_config::Config::validate_for_mode()`.

## 2. First-Class `apex-cli` Workflows

### Headless CI/CD Run (`apex run`)
```bash
apex run \
  --server http://127.0.0.1:8787 \
  --scope https://staging.example.com \
  --authorized \
  --json-events \   # or --tui for live ANSI terminal dashboard
  --exit-on-severity high
```
- Exit codes: `0` (below threshold), `1` (runtime/config error), `2` (severity threshold breached).
- Real-time SSE streaming from `GET /api/tasks/{id}/events` feeds live `status`, `finding`, `scope_added`, and `tool_call` events directly into `--tui` and `--json-events` (with automatic fallback to polling if SSE is unavailable).
- Normalized `CliEvent` JSONL stream and `TuiDashboard` renderer live in `crates/apex-cli/src/{events.rs,tui.rs}`.

### Export & Red↔Blue Import (`apex export`, `apex import-reddog`)
```bash
# Export findings in SARIF 2.1.0, RedGuard JSON, DefectDojo v2, Jira v3 ADF, JSON, or CSV
apex export --task-id 42 --format sarif-evidence --output findings-evidence.sarif.json
apex export --task-id 42 --format sarif --output findings.sarif.json
apex export --task-id 42 --format redguard-json --output redguard-bundle.json
apex export --task-id 42 --format defectdojo --output defectdojo.json
apex export --task-id 42 --format jira --output jira-issues.json

# Ingest a reddog SAST JSON or SARIF report into an APEX task for grey-box verification
apex import-reddog --task-id 42 --file reddog-report.json --min-severity medium
```

## 3. Red↔Blue Ecosystem Bridge & Enterprise Reporting

- **Inbound SAST (`reddog` → `apex`)**: `POST /api/tasks/{id}/import/reddog` (8 MiB body guard) parses `reddog-report.json` or SARIF 2.1.0 and builds a prioritized, deduplicated grey-box verification plan (`crates/apex-agent/src/reddog_ingest.rs`).
- **Outbound Findings (`apex` → `redguard` / DefectDojo / Jira / SARIF)**:
  - `GET /api/exploration/findings/export?format=sarif|sarif-evidence|redguard-json|defectdojo|jira|json|csv|markdown` (also available in the Web UI Findings export dialog)
  - Deterministic SHA-256 traffic evidence artifacts & attachments via `apex_report::evidence_sarif::findings_sarif_auto_evidence`.

## 4. LLM Model Tiering, Micro-USD Cost Control & Fallback Tool Parsing

- **Role-aware tiering** (`crates/apex-llmpool/src/tiering.rs`): Routes `planner`/`main`/`reporter` to `Frontier`, `worker` to `Fast`, and `worker_recon` to `Local`, with automatic escalation on stall limits, malformed tool calls, or context window overflow, and cost-cap downgrade at low remaining budget.
- **Integer micro-USD ledger** (`crates/apex-llmpool/src/cost.rs`): `CostLedger` tracks task, intent, and per-tier spend (`record_for_tier`, `CostLedgerSnapshot`, `BudgetAlertLevel::{Unlimited, Normal, Warning80, Exhausted}`).
- **Agent budget env vars** (`crates/apex-agent/src/budget.rs`):
  - `APEX_TASK_BUDGET_COST_MICROUSD`
  - `APEX_INTENT_BUDGET_COST_MICROUSD`
- **Local-LLM fallback tool parser** (`crates/apex-agent/src/fallback_tool_parser.rs`): Recovers fenced JSON and `<tool_call>` XML invocations against the request allowlist and exposes `parse_error_count()` / `should_escalate()` for automatic tier escalation.

## 5. Enterprise ChatBridge Webhooks (Slack, Discord, Microsoft Teams)

All three routes are mounted as `Perm::Public` signature/SSRF-verified webhooks and apply approved/denied decisions directly to `srv.interceptor.decide(...)`.

- `POST /api/chatbridge/slack/interactions`: Fail-closed `X-Slack-Signature` HMAC-SHA256 verification (`APEX_SLACK_SIGNING_SECRET`, ±300s replay window) + `block_actions` parser.
- `POST /api/chatbridge/discord/interactions`: `PING` (`type: 1`) + `MESSAGE_COMPONENT` (`type: 3`) parser.
- `POST /api/chatbridge/teams/interactions`: Bot Framework `serviceUrl` SSRF allowlist + Adaptive Card `Action.Submit` parser.

## 6. Automated APEX ↔ AST E2E Benchmark & Scorer

- Isolated Compose overlay: `docker-compose.e2e-ast.yml` (keeps `APEX_SANDBOX=off` strictly inside `e2e-ast-net`).
- Verification harness & ground truth: `scripts/verify-apex-ast.sh` and `scripts/benchmark/ground_truth/ast-v1.json`.
- Precision / Recall / F1 / Evidence-rate scorer:
  ```bash
  python3 scripts/benchmark/score_ast.py \
    --truth scripts/benchmark/ground_truth/ast-v1.json \
    --findings findings.sarif.json \
    --min-recall 0.75
  ```
- GitHub Actions CI: `.github/workflows/e2e-ast.yml` (validates harness & runs scorer tests on PRs; supports manual `workflow_dispatch` live runs).
