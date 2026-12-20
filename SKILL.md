---
name: apex
description: Run authorized security assessments, Red↔Blue SAST→DAST verification, and evidence-backed SARIF/DefectDojo/Jira exports using APEX (Zero-DB Lite Mode or Full Server Mode).
---

# APEX Skill

Use this skill when running authorized security assessments, verifying SAST findings from `reddog`, or exporting evidence-backed security reports (`sarif-evidence`, `redguard-json`, `defectdojo`, `jira`).

> Only scan targets explicitly authorized by the user or defined in the project's scope configuration.

## Quick Start: Zero-DB Lite Mode (SQLite + SSE)

Start APEX without PostgreSQL:

```bash
APEX_MODE=lite APEX_SQLITE_PATH=./apex.sqlite apex --lite
```

Check readiness:

```bash
curl -fsS http://127.0.0.1:8787/api/ready
```

## Create a Task, Approve Scope, and Trigger Autonomous Lite Runner

```bash
# 1. Create task
TASK_ID=$(curl -fsS -X POST http://127.0.0.1:8787/api/tasks \
  -H 'content-type: application/json' \
  -d '{"name":"web-audit","goal":"Verify HTTP security headers, cookies, and exposures"}' \
  | jq -r '.id // .task_id')

# 2. Register authorized scope
curl -fsS -X POST "http://127.0.0.1:8787/api/tasks/${TASK_ID}/scope" \
  -H 'content-type: application/json' \
  -d '{"kind":"url","value":"http://127.0.0.1:8080"}'

# 3. Start autonomous Lite runner (returns 202 Accepted)
curl -fsS -X POST "http://127.0.0.1:8787/api/tasks/${TASK_ID}/run"

# 4. Stream live SSE events
curl -N "http://127.0.0.1:8787/api/tasks/${TASK_ID}/events"
```

## Headless CLI (`apex run`)

For CI/CD or agent workflows against a running server:

```bash
apex run \
  --server http://127.0.0.1:8787 \
  --target http://127.0.0.1:8080 \
  --goal "Verify security posture" \
  --json-events \
  --format sarif-evidence \
  --output apex-results.sarif
```

Exit codes: `0` pass, `2` findings at/above threshold, `1` runtime error.

## Red↔Blue: Import `reddog` SAST Report

```bash
curl -fsS -X POST "http://127.0.0.1:8787/api/tasks/${TASK_ID}/import/reddog" \
  -H 'content-type: application/json' \
  --data-binary @reddog-report.json
```

## Export Verified Findings

Supported formats: `sarif`, `sarif-evidence` (SHA-256 evidence hashes), `redguard-json`, `defectdojo`, `jira` (ADF), `json`.

```bash
curl -fsS "http://127.0.0.1:8787/api/exploration/findings/export?format=sarif-evidence" \
  -o apex-results.sarif
```

## Reusable GitHub Action

```yaml
- uses: dek1billiontoken/apex@main
  with:
    lite: 'true'
    target: 'http://127.0.0.1:8080'
    format: 'sarif-evidence'
    output-file: 'apex-results.sarif'
```
