# Frontend-to-Backend API Parity Report (`web/` vs `crates/apex-server/`)

- **Initial Audit Branch**: `feat/frontend-api-parity` (base `main` @ `1c19e13`, merged via PR #8)
- **Refreshed Against**: `main` @ `c16be4f` (2026-12-12, post-PR #12–#14)
- **Audit Scope**: Full 1-to-1 comparison of every HTTP/SSE call site in `web/src/lib/api.ts`, `web/src/lib/api-fetch.ts`, `web/src/lib/side-questions.ts`, `web/src/hooks/`, `web/src/app/`, and `web/src/components/` against all mounted routes in `crates/apex-server/src/router.rs` and handler implementations in `crates/apex-server/src/handlers/**`, `auth.rs`, `chatbridge_api.rs`, `chatupload.rs`, `conversations.rs`, and `broadcast.rs`.
- **Owned Modifications**: Original parity fixes in PR #8 were scoped to `web/**` and `docs/FRONTEND_PARITY_REPORT.md`; subsequent backend closures landed in PR #12–#14 and are tracked below.

---

## Post-Merge Parity Update (PR #12–#14 + Final Parity Wave)

Following the initial audit in PR #8 (`feat/frontend-api-parity`), three backend parity PRs merged into `main` (PR #12 `e6e750a`, PR #13 `29675c2`, PR #14 `c16be4f`) alongside LLM usage recording (PR #11 `e146dff`), built-in file/web tools (PR #10 `a2b3d53`), live MCP/skills registry wiring (PR #9 `cc938b6`), and the HTTP goal proof harness (PR #7 `2bf9c47`). The tables below reconcile the 26 Section 2 backend gaps against `main` @ `c16be4f`.

### Resolved in `main` (PR #12–#14)

| PR & Merge Commit | Section 2 Gap Area | What Is Now Resolved in `main` |
| --- | --- | --- |
| **PR #12** (`e6e750a` / `cad24d9`, `feat/backend-llm-exploration-parity`) | **§2.2 & §2.3 Side Questions + SSE** | Mounted `GET/POST/DELETE /api/tasks/{id}/chat/side-questions`, `/api/tasks/{id}/intents/{iid}/side-questions`, and `DELETE` on `/api/conversations/{id}/side-questions` & `/api/tasks/{id}/side-questions` in `router.rs`; backed `handlers/chat.rs` with `apex_db` side-questions persistence (`SideExchange`/`SideHistory`, `client_request_id`) and scoped `/api/side-questions/{requestID}/events` SSE to emit `"snapshot"` / `"cleared"` events. |
| **PR #12** (`e6e750a` / `cad24d9`) | **§2.5 Findings, Retests, Deepen & Tokens** | `handlers/exploration.rs` now parses `task_id`, `report_state`, `verification_status`, `vulnclass`/`vuln_class`, `sort`, `asset_scope`, `page`, `page_size` on `GET /api/exploration/findings` and returns paginated `{ items, total, page, page_size }` with both `vulnclass` and `vuln_class`; `PATCH` accepts `vulnclass`/`vuln_class`; `retests` accepts `notes`/`note` and returns `created`; `deepen` accepts `description`/`goal`; `GET /api/exploration/tokens` returns `{ workers, sessions, total, by_worker }`. |
| **PR #12** (`e6e750a` / `cad24d9`) | **§2.6 LLM Records, Pool, Profiles & Models** | `handlers/llm.rs` now supports `model`, `session`, `task`, `page`, `size` (plus legacy `q`, `limit`, `offset`) returning `{ records, items, total, page, size }`, `{ tasks }`, and `{ models }`; `GET /api/llm/pool` returns `{ enabled, bind_fallback, chain, ... }` and `POST /api/llm/pool/reset` accepts both `id` and `profile_id`; `POST /api/llm/profiles` persists `price_*_per_m`, `session_header_mode`, `session_recovery_mode`, `prompt_cache_key_mode`, and `retry`; `POST /api/llm/models` probes the provider and returns `{ ok, models }`. |
| **PR #13** (`29675c2` / `0389a05`, `feat/backend-tools-skills-workspace-parity`) | **§2.7 Tools, MCP, Skills & Visibility** | `handlers/agents.rs` now returns wrapped `{ tools }` with usage counts & masked `exec` configs, persists `description`/`schema`/`agents`/`enabled` on `PUT /api/tools/{key}`, executes dry-runs on `POST /api/tools/custom/test` (`{ output, is_error, ok, input }`), and returns `python_interpreter` on `/api/settings/python/detect`; persists full `MCPServer` config and wires live discovery on `POST /api/mcp/{id}/refresh`; parses/writes YAML-frontmatter `SKILL.md` (`{ skills }`), wires multipart/zip `POST /api/skills/upload` via `skill_zip`, and wraps `{ files }`/`{ calls }`/`{ missing }`; backs `/api/visibility/*` and `/api/agents/{key}/visibility` with Postgres visibility tables returning `{ agents: string[] }`. |
| **PR #13** (`29675c2` / `0389a05`) | **§2.8 Workspace List & Upload** | `handlers/workspace.rs` now returns `{ path, entries: [{ name, path, dir, size, mtime }] }` on `GET /api/workspace/list` and parses confined multipart `FormData` uploads into `?path=<dir>` on `POST /api/workspace/upload` (retaining raw-bytes fallback). |
| **PR #14** (`c16be4f` / `ad21b3d`, `feat/backend-traffic-cli-wiring`) | **§2.8 Traffic List, Stream, HAR & Tamper Hooks** | `handlers/traffic.rs` now supports full query filters (`page`, `size`, `q`, `body`, `path`, `rewritten`, `resp_min`, `resp_max`, `sort`, `order`, `company` alongside legacy params) returning `{ enabled, exchanges, items, total, page, size }`; serves JSON `TrafficStreamPage` pagination on `GET /api/traffic/stream?exchange=...` (keeping SSE otherwise); delegates ingest, HAR import/export (mirroring `X-APEX-HAR-*` headers), and tamper hook CRUD/versions/dry-run/rollback (`version` and `version_id`, live `reload_tamper_hooks`) to `traffic_ingest`, `traffic_har`, and `traffic_hooks`; wraps `{ hosts }`, `{ hooks, enabled_by_env }`, `{ versions }`, and `{ deleted, reclaimed }`. PR #14 also normalized Go-style `:port` listen addresses in `apex-cli` and wired `goal_gate_check` into `POST /api/tasks`. |

### Remaining Backend Gaps Targeted in the Final Parity Wave (Open on `main` @ `c16be4f`)

The following items from Section 2 remain open in `crates/apex-server/src/` on `main` @ `c16be4f` and are targeted by the final parity wave (items marked *(frontend-mitigated)* already avoid crashes via `web/src/lib/api-compat.ts` adapters):

- **§2.1 Auth (`crates/apex-server/src/auth.rs:471`)**: `POST /api/auth/change-password` still returns `401 Unauthorized` instead of `403 Forbidden` when the current password is incorrect.
- **§2.4 Tasks (`crates/apex-server/src/handlers/tasks.rs`)**:
  - `GET /api/tasks`: still returns a bare `Task[]` without `?company=` filtering or `active` wrapper *(frontend-mitigated)*.
  - `GET /api/task-archives`: still reads only `limit` without `page`/`size`/`q`/`state` pagination and filtering *(frontend-mitigated)*.
  - `GET /api/tasks/{id}/egress`: still returns `{ task_id, egress: grants }` rather than the full `TaskEgressView` contract.
  - `GET /api/tasks/{id}/asset-refs`: still ignores `?asset_id=` and returns bare `[{ id, kind, value }]` instead of `{ intents, facts, findings }`.
  - `POST /api/tasks/{id}/assets`: still deserializes only `{ asset_ids: Vec<i64> }` (rejects `{ scope: CompanyScopeRule[] }`).
  - `PUT /api/tasks/{id}/llm`: still persists only `llm_profile_ids` and returns plain `Task` without `active_llm_profile_id`, `llm_rotate`, or transition metadata.
  - `POST /api/tasks/{id}/intents/{iid}/{messages,rerun}` & `POST /api/tasks/{id}/intents/rerun-blocked`: still stub handlers returning `{ ok: true, ... }` without `task_runtime` wiring.
- **§2.5 Exploration Pagination (`crates/apex-server/src/handlers/exploration.rs`)**: `GET /api/exploration/{nodes,activity,activity/history,intents,main-sessions}` still return bare arrays without session/cursor pagination envelopes (`has_more`, `cursor`, `snapshot_cursor`, `current`) *(frontend-mitigated)*.
- **§2.6 LLM Probe (`crates/apex-server/src/handlers/llm.rs:107-112`)**: `POST /api/llm/test` still returns stub `{ ok: true }` instead of running a live provider probe.
- **§2.7 Agent Detail Aggregate (`crates/apex-server/src/handlers/agents.rs:99-119`)**: `GET /api/agents/{key}` still returns flat `{ key, name, role, prompt, enabled }` rather than the full `AgentDetail` aggregate.
- **§2.8 Assets, Notify, Intercept & Logs**:
  - `GET /api/assets` (`handlers/assets.rs`): still returns bare `Asset[]` and ignores `?dsl=` *(frontend-mitigated)*.
  - `GET /api/notify/channels` & `GET /api/notify/deliveries` (`handlers/settings.rs`): channels returns a bare array; deliveries ignores `channel_id`/`state`/`page`/`page_size` filters *(frontend-mitigated)*.
  - `GET /api/intercept/rules`, `GET /api/asset-intercept/rules`, and `GET /api/intercept/judge/usage` (`handlers/intercept.rs`): rule listings return bare arrays; `judge/usage` parses `?limit=` instead of `?days=` *(frontend-mitigated)*.
  - `GET /api/logs/history` (`handlers/settings.rs`): still delegates to `get_logs` (`?since=`) returning a bare array instead of `?before=` reverse pagination `{ items, has_more }` *(frontend-mitigated)*.

---

## 1. Summary Statistics (Initial PR #8 Audit Baseline @ `1c19e13`)

| Metric | Count | Notes |
| --- | ---: | --- |
| Backend mounted route patterns (`router.rs` `reg!`) | 250 | 316 HTTP verb registrations (`get`/`post`/`put`/`patch`/`delete`); expanded in PR #12 with task-chat & intent side-question routes + `DELETE` handlers |
| Frontend endpoint call sites audited | 301 | 293 methods in `web/src/lib/api.ts` + 8 SSE/HTTP calls in `side-questions.ts`, `use-side-questions.ts`, `logs/page.tsx`, `browser/page.tsx`, `sessions-tab.tsx` |
| Endpoints matching cleanly out of the box | 237 | Including `conversations.rs` (8/8), `chatbridge_api.rs` (3/3), `chatupload.rs` (1/1), finding-traffic (6/6), `findings/export`, `intercept/pending*`, `intercept/judge`, `target-gate/posture`, `llm/policy` |
| Mismatches fixed or defensively normalized in `web/` | 45 | Via `web/src/lib/api-compat.ts`, `web/src/lib/api.ts`, `change-password-dialog.tsx`, `system/logs/page.tsx`, `sessions-tab.tsx` |
| Initial backend-only handler/routing gaps (at PR #8) | 26 | See **Post-Merge Parity Update** above for items resolved in PR #12–#14 vs. items targeted in the final parity wave |
| Backend routes not yet wired in frontend UI | 16 | New Rust endpoints (`POST /api/assets`, `GET /api/companies/{id}`, `POST /api/companies/reattribute`, `/api/skill-gaps`, `/api/tasks/{id}/outcome`, `/lessons*`, `/retarget`, `/coverage/frontier`, `/coverage/waive`, `/api/llm/context/summary`, `/api/traffic/ingest`, `/rewrite-rules*`, `/api/proxy-pool*`, `target-pins*`, `target-gate/exemptions*`) |
| Pure APEX branding & identifier migration | Complete (100% APEX) | All visible UI branding, i18n locale catalogs (`fr`, `pt-BR`, `tr`, `vi`, `zh-CN`), account username, storage/cookie keys, DOM events, and HAR headers migrated to pure APEX (0 remaining legacy compatibility identifiers) |

---

## 2. Complete Mismatch & Gap Matrix (Initial PR #8 Baseline)

Status legend (at initial PR #8 audit; refer to **Post-Merge Parity Update** above for current `main` @ `c16be4f` resolution status):
- **Fixed (Frontend)**: Fully resolved in `web/` without requiring backend edits.
- **Mitigated (Frontend) + Backend Gap**: Frontend now handles both Rust and legacy shapes cleanly (no crash/422), while backend still lacks full semantics/filtering/persistence.
- **Backend Gap**: Cannot be resolved solely in frontend (404/405, wrong protocol, stub handler, dropped persistence fields, or wrong HTTP status).

### 2.1 Auth & Session Lifecycle

| Frontend Location | Method & Path | Frontend Expectation | Backend Status (`crates/apex-server/src/`) | Resolution |
| --- | --- | --- | --- | --- |
| `web/src/lib/api.ts:388`, `change-password-dialog.tsx:54` | `POST /api/auth/change-password` | Sent `{ old_password, new_password }`, expected `{ ok }`, did not persist returned JWT. | `auth.rs:448-485`: expects `{ current_password, new_password }` (422 on `old_password`), rotates `pwd_version`, returns `{ token }`. | **Fixed (Frontend)**: Sends both `old_password` & `current_password`, normalizes `{ token }` → `{ ok: true, token }`, and calls `auth.setToken(res.token)` in `change-password-dialog.tsx`. |
| `web/src/lib/api-fetch.ts:61-69`, `web/scripts/auth.test.mjs:276` | `POST /api/auth/change-password` (wrong password) | Expects `403` (`ForbiddenError`) on wrong current password so 401 remains strictly "session expired → logout". | `auth.rs:471`: returns `401 Unauthorized` ("Current password is incorrect"), causing frontend to clear session and redirect to `/login`. | **Backend Gap**: Change `auth.rs:471` to `ApiError::forbidden("Current password is incorrect")` (matching `web/scripts/auth.test.mjs:276`). |

### 2.2 SSE Streams

| Frontend Location | Method & Path | Frontend Expectation | Backend Status (`crates/apex-server/src/`) | Resolution |
| --- | --- | --- | --- | --- |
| `web/src/app/(main)/system/logs/page.tsx:107-118` | `GET /api/logs/stream?since=0` | Attached only `es.onmessage` (default `"message"` event). | `handlers/settings.rs:118`: emits named SSE `event: log`. `SSEStream` only invokes `onmessage` for `"message"` events, silently dropping all live logs. | **Fixed (Frontend)**: Listens to both `es.onmessage` and `es.addEventListener("log", ...)`. |
| `web/src/app/(main)/function/tasks/detail/_tabs/sessions-tab.tsx:853-897` | `GET /api/exploration/activity/stream` | Attached only `es.onmessage` and parsed raw `Activity` JSON. | `broadcast.rs:94` + `task_runtime.rs:518-524`: emits named `event: activity` with envelope `{ task_id, activity }` (broadcast across all tasks). | **Fixed (Frontend)**: Listens to `onmessage`, `"activity"`, `"retarget"`, `"target_fingerprint"`, and uses `unwrapActivitySSEFrame(e.data, taskId)` to unwrap and filter by `taskId`. |
| `web/src/hooks/use-side-questions.ts:133-149` | `GET /api/side-questions/{requestID}/events` | Listens for `"snapshot"` and `"cleared"` SSE events scoped to `requestID`. | `handlers/chat.rs:103-109`: ignores `request_id` and publishes `"side_question"` events. | **Resolved in PR #12** (originally Backend Gap): `handlers/chat.rs` now scopes side-question SSE to `request_id` and emits `"snapshot"` / `"cleared"` events. |

### 2.3 Side Questions

| Frontend Location | Method & Path | Frontend Expectation | Backend Status (`crates/apex-server/src/`) | Resolution |
| --- | --- | --- | --- | --- |
| `web/src/app/(main)/function/tasks/detail/_tabs/sessions-tab.tsx:1143`, `side-questions.ts:39-63` | `GET/POST/DELETE /api/tasks/{id}/chat/side-questions` | List, create, and clear task-chat side questions. | `router.rs:59-62`: **404 Not Found** (only `/api/conversations/{id}/side-questions` was mounted). | **Resolved in PR #12**: Mounted and implemented in `router.rs` & `handlers/chat.rs`. |
| `web/src/app/(main)/function/tasks/detail/_tabs/sessions-tab.tsx:1145`, `side-questions.ts:39-63` | `GET/POST/DELETE /api/tasks/{id}/intents/{iid}/side-questions` | List, create, and clear worker-intent side questions. | `router.rs:59-62`: **404 Not Found**. | **Resolved in PR #12**: Mounted and implemented in `router.rs` & `handlers/chat.rs`. |
| `web/src/lib/side-questions.ts:58` | `DELETE /api/conversations/{id}/side-questions` | Clear side-question transcript. | `router.rs:59-62`: **405 Method Not Allowed** (only `GET`/`POST` registered). | **Resolved in PR #12**: Added `DELETE` handler in `router.rs` & `handlers/chat.rs`. |
| `web/src/lib/side-questions.ts:44-55` | `POST /api/conversations/{id}/side-questions` | Sends `{ question, client_request_id }`, expects `SideExchange` (`{ id, ordinal, status, question, answer, ... }`). | `handlers/chat.rs:86-101`: returned `{ request_id, key, status: "queued" }`. | **Resolved in PR #12**: Persists `client_request_id` and returns full `SideExchange` record. |

### 2.4 Tasks, Categories, Templates, Archives, Goals, Scope, Egress

| Frontend Location | Method & Path | Frontend Expectation | Backend Status (`crates/apex-server/src/`) | Resolution |
| --- | --- | --- | --- | --- |
| `web/src/lib/api.ts:394` | `GET /api/tasks` | `{ tasks: Task[], active: string }`, optional `?company=`. | `handlers/tasks.rs:13-16`: returns bare `Task[]` and ignores `?company=`. | **Mitigated (Frontend) + Backend Gap**: `normalizeTaskList` unwraps bare array; backend should support `?company=` and `active`. |
| `web/src/lib/api.ts:431,454` | `GET /api/task-categories`, `GET /api/task-templates` | `{ categories }` / `{ templates }`. | `handlers/tasks.rs:268-271,305-308`: return bare arrays. | **Fixed (Frontend)**: `unwrapList` handles bare arrays and wrapped objects. |
| `web/src/lib/api.ts:446` | `POST /api/tasks/category/batch` | Sent string `task_ids: string[]`, expected `{ items, category }`. | `handlers/tasks.rs:253-266`: expects `task_ids: Vec<i64>` (422 on strings) and returns `204 No Content`. | **Fixed (Frontend)**: Converts `task_ids` via `toNumericIds` and defaults `204` to `{ items: [], category: null }`. |
| `web/src/lib/api.ts:498-516` | `GET /api/task-archives`, `POST /api/tasks/archive/batch`, `/task-archives/{restore,delete}/batch` | Paginated `TaskArchivePage`; batch payloads `{ task_ids }` / `{ archive_ids }` expecting `{ items }`. | `handlers/tasks.rs:815-912`: list only reads `limit`; batch endpoints expect `{ ids: Vec<i64> }` (422!) and return bare arrays. | **Mitigated (Frontend) + Backend Gap**: Frontend sends `ids` alongside legacy keys and normalizes page/batch responses; backend should add `page/size/q/state` filtering. |
| `web/src/lib/api.ts:544` | `POST /api/active` | Sent `{ id }`, expected `{ active }`. | `handlers/tasks.rs:468-478`: reads `{ task_id: Option<i64> }`, returns `{ active_task_id }`. | **Fixed (Frontend)**: Sends `{ id, task_id }` and normalizes `{ active_task_id }` → `{ active }`. |
| `web/src/lib/api.ts:565-580` | `GET/POST/PATCH /api/tasks/{id}/goals` | `{ goals }`; sends `{ text, vulnclass }`; expects `{ id, text, state, vulnclass, ts }`. | `handlers/tasks.rs:671-729`: returns bare array `[{ id, title, status, achieved }]`; `POST/PATCH` expect `{ title, description }` (422!). | **Fixed (Frontend)**: Sends dual `{ text, title, vulnclass, description }` and normalizes goals via `normalizeTaskGoals` / `normalizeTaskGoal`. |
| `web/src/lib/api.ts:586,601,612,722` | `GET /api/tasks/{id}/{constraints,intercept-rules,scope,intent-assets}` | Wrapped objects `{ constraints }`, `{ rules }`, `{ scope }`, `{ assets }`. | `handlers/tasks.rs:557-563,663-669,744-755`, `intercept.rs:169-175`: return bare arrays. | **Fixed (Frontend)**: `unwrapList` handles both bare arrays and wrapped objects. |
| `web/src/lib/api.ts:616` | `POST /api/tasks/{id}/scope` | Sent `{ kind, value, reason }`. | `handlers/tasks.rs:566-571`: reads `note` instead of `reason`. | **Fixed (Frontend)**: Sends `{ kind, value, reason, note: reason ?? "" }`. |
| `web/src/lib/api.ts:614` | `GET /api/tasks/{id}/egress` | Expects `TaskEgressView` (`sandbox_mode`, `domains`, `cidrs`, `allow_rule_count`, `entries`, ...). | `handlers/tasks.rs:183-189`: returns `{ task_id, egress: grants }`. | **Backend Gap**: Return full `TaskEgressView` shape from `task_egress`. |
| `web/src/lib/api.ts:621` | `GET /api/tasks/{id}/asset-refs?asset_id=` | Expects `CoverageAssetRefs` (`{ intents, facts, findings }`). | `handlers/tasks.rs:625-641`: ignores `asset_id` and returns bare `[{ id, kind, value }]`. | **Backend Gap**: Filter by `asset_id` and return `{ intents, facts, findings }`. |
| `web/src/lib/api.ts:719` | `POST /api/tasks/{id}/assets` (`registerTaskAssetScopes`) | Sends `{ scope: CompanyScopeRule[] }`. | `handlers/tasks.rs:644-659`: only deserializes `{ asset_ids: Vec<i64> }` (422 for `{ scope }`). | **Backend Gap**: Accept optional `scope` rules alongside `asset_ids`. |
| `web/src/lib/api.ts:461-474` | `PUT /api/tasks/{id}/llm` | Sends `{ llm_profile_ids, active_llm_profile_id, llm_rotate }`, expects `{ ..., reopened_intents, switch_event }`. | `handlers/tasks.rs:927-941`: reads only `llm_profile_ids`, returns plain `Task`. | **Backend Gap**: Persist `active_llm_profile_id`/`llm_rotate` and return transition metadata. |
| `web/src/lib/api.ts:531-543` | `POST /api/tasks/{id}/intents/{iid}/{messages,rerun}`, `/intents/rerun-blocked` | Expects `accepted` / `reopened` execution semantics. | `handlers/tasks.rs:1042-1065`: stub handlers returning `{ ok: true, task_id, ... }`. | **Backend Gap**: Wire intent messaging and rerun logic to `task_runtime`. |

### 2.5 Exploration, Findings, Retests, Activity, Audit

| Frontend Location | Method & Path | Frontend Expectation | Backend Status (`crates/apex-server/src/`) | Resolution |
| --- | --- | --- | --- | --- |
| `web/src/lib/api.ts:753-770` | `GET /api/exploration/findings` | Sends `task_id, report_state, verification_status, vulnclass, sort, asset_scope, page, limit`; expects `FindingsPage` with `vulnclass`. | `handlers/exploration.rs`: originally returned bare `DBFinding[]` with `vuln_class` and ignored filters. | **Resolved in PR #12** (and frontend-normalized): Backend now parses filters/sort/pagination and returns paginated `{ items, total, page, page_size }` with `vulnclass` + `vuln_class`. |
| `web/src/lib/api.ts:771-784` | `GET /api/exploration/findings/groups`, `/asset-tree` | `{ items, total, finding_total, page, page_size }` and `{ nodes, finding_total, truncated }`. | `handlers/exploration.rs`: originally returned `{ groups, total, page_size }` and `{ items }`. | **Fixed (Frontend) + Aligned in PR #12**: Frontend normalizes both shapes; PR #12 aligned grouped pagination metadata. |
| `web/src/lib/api.ts:905-920` | `PATCH /api/exploration/findings/{id}` | Sent `vulnclass`. | `handlers/exploration.rs`: originally expected only `vuln_class`. | **Fixed (Frontend) + Resolved in PR #12**: Backend now accepts both `vulnclass` and `vuln_class`. |
| `web/src/lib/api.ts:922-941` | `GET/POST /api/exploration/findings/{id}/retests`, `/retests/active`, `/deepen` | `{ retests }`; `POST /retests` sends `{ notes }` & reads `created`; `POST /deepen` sends `{ description }`. | `handlers/exploration.rs`: originally read `{ note }`/`{ goal }` and returned `{ reused }`. | **Fixed (Frontend) + Resolved in PR #12**: Backend now accepts `notes`/`note` & `description`/`goal` and returns `created`. |
| `web/src/lib/api.ts:943-1020` | `GET /api/exploration/{tokens,nodes,activity,activity/history,intents,main-sessions}` | Wrapped objects `{ workers, sessions, total }`, `ExplorationNodePage`, `{ items, cursor }`, `{ items, snapshot_cursor, earliest_cursor, has_more }`, `{ items, has_more }`, `{ sessions, current }`. | `handlers/exploration.rs`: `tokens` resolved in PR #12 (`{ workers, sessions, total, by_worker }`); `nodes`/`activity`/`activity/history`/`intents`/`main-sessions` still return bare arrays. | **Partially Resolved in PR #12 (`tokens`); Mitigated (Frontend) + Remaining Backend Gap**: `nodes`/`activity`/`history`/`intents`/`main-sessions` session/pagination envelopes remain for final parity wave. |
| `web/src/lib/api.ts:1022,1277` | `GET /api/audit`, `POST /api/gc` | `{ entries, attributions }` and `{ removed }`. | `handlers/exploration.rs`: returns bare `[]` and `{ expired_sessions_deleted }`. | **Fixed (Frontend)**: `normalizeAudit` & `normalizeGC` bridge both shapes. |

### 2.6 LLM Profiles, Pool, Records

| Frontend Location | Method & Path | Frontend Expectation | Backend Status (`crates/apex-server/src/`) | Resolution |
| --- | --- | --- | --- | --- |
| `web/src/lib/api.ts:1694-1715` | `GET /api/llm/records`, `/records/tasks`, `/records/by-model` | Sends `model, session, task, page, size`; expects `{ records, total }`, `{ tasks }`, `{ models }`. | `handlers/llm.rs`: originally parsed only `task, q, limit, offset` and returned `{ items, total }` + bare arrays. | **Resolved in PR #12**: Backend now supports `model`, `session`, `task`, `page`, `size` and returns `{ records, items, total, page, size }`, `{ tasks }`, `{ models }`. |
| `web/src/lib/api.ts:1380-1393` | `GET /api/llm/pool`, `POST /api/llm/pool/reset`, `POST /api/llm/models`, `POST /api/llm/test` | Pool expects `{ enabled, bind_fallback, chain }`; reset sends `{ id }`; models expects `{ ok, models }`; test performs real probe. | `handlers/llm.rs`: `pool`, `pool/reset`, and `models` implemented in PR #12; `test_llm` (`handlers/llm.rs:107-112`) remains stub `{ ok: true }`. | **Partially Resolved in PR #12 (`pool`, `pool/reset`, `models`); Remaining Backend Gap (`POST /api/llm/test`)**. |
| `web/src/lib/api.ts:1345-1376` | `POST /api/llm/profiles` | Sends pricing (`price_*_per_m`), affinity (`session_header_mode`, `session_recovery_mode`, `prompt_cache_key_mode`), and `retry` override. | `handlers/llm.rs`: originally dropped pricing, affinity modes, and `retry`. | **Resolved in PR #12**: Persists pricing, affinity modes, and `retry` overrides in `handlers/llm.rs`. |

### 2.7 Agents, Tools, MCP, Skills, Commands, Visibility

| Frontend Location | Method & Path | Frontend Expectation | Backend Status (`crates/apex-server/src/`) | Resolution |
| --- | --- | --- | --- | --- |
| `web/src/lib/api.ts:1396,1454,1474,1476,1484,1506-1510,1542,1571-1580,1677-1691` | `GET /api/agents`, `/triggers`, `/prompts`, `/variables`, `/tools`, `/mcp`, `/mcp/{id}/tools`, `POST /mcp/{id}/refresh`, `GET /skills`, `/files`, `/usage`, `/missing`, `/commands`, `/commands/stats` | Wrapped objects (`{ agents }`, `{ tools }`, `{ servers }`, `{ skills }`, `{ commands, total }`, `{ stats }`, etc.). | `handlers/agents.rs`: tools, MCP, and skills endpoints now return wrapped objects (PR #13); remaining endpoints handled by frontend unwrappers. | **Fixed (Frontend) + Wrapped in PR #13 (Tools/MCP/Skills)**. |
| `web/src/lib/api.ts:1436,1478` | `PUT /api/agents/{key}/prompt`, `POST /api/agents/{key}/prompt/preview` | Sent `{ template, note }` / `{ template, sample }`. | `handlers/agents.rs`: expects `{ prompt }` (422!). | **Fixed (Frontend)**: Sends `{ template, prompt: template, ... }`. |
| `web/src/lib/api.ts:1503` | `POST /api/settings/python/detect` | Expects `{ python_interpreter }`. | `handlers/agents.rs`: PR #13 added `python_interpreter` alongside `available`, `python`, `version`. | **Fixed (Frontend) + Resolved in PR #13**. |
| `web/src/lib/api.ts:1397` | `GET /api/agents/{key}` | Expects `AgentDetail` (`{ agent, prompt, variables, versions, visibility, ... }`). | `handlers/agents.rs:99-119`: returns flat `{ key, name, role, prompt, enabled }`. | **Backend Gap**: Return full `AgentDetail` aggregate. |
| `web/src/lib/api.ts:1485,1497` | `PUT /api/tools/{key}`, `POST /api/tools/custom/test` | Persists `schema` & `agents`; test returns `{ output, is_error }`. | `handlers/agents.rs`: PR #13 persists `schema`/`agents` and executes custom tools via `customtool` returning `{ output, is_error, ok, input }`. | **Resolved in PR #13**. |
| `web/src/lib/api.ts:1506-1510` | `GET/POST /api/mcp`, `POST /api/mcp/{id}/refresh` | Full `MCPServer` fields (`command/args/env/url/timeout_seconds/tools`); upsert by `id`. | `handlers/agents.rs`: PR #13 backed MCP CRUD with `DB::list_mcp`/`DB::save_mcp` and wired live tool discovery on `refresh`. | **Resolved in PR #13**. |
| `web/src/lib/api.ts:1542-1564` | `GET/POST /api/skills`, `POST /api/skills/upload` | `SkillItem[]` metadata; `POST /skills` sends `{ name, description, license, compatibility, mcps, instructions }`; `upload` expects `{ name, files }`. | `handlers/agents.rs`: PR #13 implemented YAML-frontmatter `SKILL.md` parsing/writing and `skill_zip` multipart/raw zip upload. | **Resolved in PR #13**. |
| `web/src/lib/api.ts:1583-1591` | `/api/visibility/*` | Sends `{ agent_id, kind, resource_id, visible }` / `{ agent_id, skill_name, visible }`; expects `{ agents: string[] }`. | `handlers/agents.rs`: PR #13 wired Postgres visibility tables accepting `resource_id`/`skill_name`/`id` and returning `{ agents: string[] }`. | **Resolved in PR #13**. |

### 2.8 Assets, Workspace, Traffic, Intercept, Notify, Logs

| Frontend Location | Method & Path | Frontend Expectation | Backend Status (`crates/apex-server/src/`) | Resolution |
| --- | --- | --- | --- | --- |
| `web/src/lib/api.ts:690-715` | `GET /api/assets` | `{ count, total, assets }` with `?dsl=`. | `handlers/assets.rs:12-41`: returns bare `Asset[]` and ignores `dsl`. | **Mitigated (Frontend) + Backend Gap**: `normalizeAssetsList` unwraps bare array; backend needs `dsl` query filtering and total count. |
| `web/src/lib/api.ts:624` | `GET /api/workspace/list` | `{ path, entries: [{ name, path, dir, size, mtime }] }`. | `handlers/workspace.rs`: PR #13 returns `{ path, entries: [{ name, path, dir, size, mtime }] }`. | **Fixed (Frontend) + Resolved in PR #13**. |
| `web/src/lib/api.ts:630-640` | `POST /api/workspace/upload` | Multipart `FormData` upload to `?path=<dir>`. | `handlers/workspace.rs`: PR #13 parses multipart `FormData` file parts into confined `?path=<dir>` (with raw-bytes fallback). | **Resolved in PR #13**. |
| `web/src/lib/api.ts:1024-1055` | `GET /api/traffic` | Sends `page, size, q, body, path, rewritten, resp_min, resp_max, sort, order, company`; expects `{ enabled, exchanges, total, ... }`. | `handlers/traffic.rs`: PR #14 implemented full filter/sort/company/pagination parity and `{ enabled, exchanges, items, total, page, size }`. | **Resolved in PR #14**. |
| `web/src/lib/api.ts:1058` | `GET /api/traffic/stream?exchange=&offset=&limit=&direction=` | JSON `TrafficStreamPage` (`{ items, total, message_total }`) for WS/SSE frames of one exchange. | `handlers/traffic.rs`: PR #14 returns paginated JSON `TrafficStreamPage` when `?exchange=` is present and preserves SSE otherwise. | **Resolved in PR #14**. |
| `web/src/lib/api.ts:1126-1155` | `GET /api/traffic/{hosts,hooks,hooks/{id}/versions}`, `POST /hooks/{id}/rollback`, `GET /export/har` | Wrapped lists; rollback sends `{ version }`; HAR headers. | `handlers/traffic.rs`: PR #14 delegated to `traffic_har`/`traffic_hooks`, mirrored `X-APEX-HAR-*` headers, accepted `version`/`version_id`, and wrapped list responses. | **Resolved in PR #14**. |
| `web/src/lib/api.ts:1181,1212` | `GET /api/notify/channels`, `GET /api/notify/deliveries` | `{ channels }` and `{ deliveries, total, page, page_size }`. | `handlers/settings.rs:182-185,221-224`: bare array for channels; `{ items, total }` ignoring filter params for deliveries. | **Mitigated (Frontend) + Backend Gap**: Frontend normalizes both responses; backend should apply `channel_id`/`state`/`page`/`page_size` filters. |
| `web/src/lib/api.ts:1594,1604,1674` | `GET /api/intercept/rules`, `/api/asset-intercept/rules`, `/api/intercept/judge/usage?days=` | `{ rules }`; `?days=` window. | `handlers/intercept.rs:29-32,225-228,681-690`: bare arrays for rules; `judge/usage` reads `?limit=` instead of `?days=`. | **Mitigated (Frontend) + Backend Gap**: Frontend unwraps bare rule arrays; backend should accept `?days=` on `judge/usage`. |
| `web/src/app/(main)/system/logs/page.tsx:129-133` | `GET /api/logs/history?before=&limit=200` | Expects `{ items, has_more }` with `?before=` cursor. | `handlers/settings.rs:102-107`: returns bare array and parses `?since=`. | **Mitigated (Frontend) + Backend Gap**: `normalizeLogsHistory` handles bare array; backend should support `?before=` reverse pagination. |

---

## 3. Pure APEX Branding & Identifier Audit

The repository is now **100% pure APEX**, with all visible UI copy, i18n locale catalogs, runtime identifiers, storage/cookie keys, DOM events, HTTP headers, and documentation standardized on APEX—leaving **no remaining legacy compatibility identifiers**.

### Visible UI, Config & Locale Branding
- **Package & Dev Config**: `web/package.json` (`"name": "apex-web"`), `web/next.config.mjs` (proxy comment).
- **App Config & Metadata**: `web/src/config/app-config.ts` (`name`, `copyright`, `meta.title`), `web/src/hooks/use-current-user.ts` (fallback user), `web/src/lib/auth.ts` (JWT `sub` fallback `"APEX"`), `web/src/lib/types.ts` (header/field comments).
- **Auth & Shell UI**: `web/src/app/(auth)/login/page.tsx` (logo alt, welcome text, Terms of Use & AGPL disclaimer), `web/src/app/(auth)/setup/page.tsx` (logo alt, setup prompt), `web/src/app/(main)/_components/sidebar/app-sidebar.tsx` (logo alt), `web/src/app/(main)/_components/main-content.tsx` (`RELEASES_URL` → `https://github.com/dek1billiontoken/apex/releases`, update banner copy).
- **Feature & System Pages**: `function/browser/page.tsx`, `function/traffic/_components/tamper-hooks-panel.tsx` (`APEX_TAMPER_HOOKS_ENABLED`), `system/chat-bridge/page.tsx`, `system/logs/page.tsx` (mock startup banner), `system/notify/_components/channel-fields.ts` (`apex@example.com`), `system/notify/page.tsx` (`https://apex.example.com`), `system/settings/noise-profile-card.tsx` (`APEX_NOISE_PROFILE`), `system/settings/page.tsx` (`X-Keenable-Title: APEX`).
- **API & Mock Data**: `web/src/lib/api.ts` (mock report title `# APEX Penetration Test Report — Acme Corp`, HAR filename `apex-traffic.har`, `X-APEX-HAR-*` headers), `web/src/lib/mock/data.ts` (mock User-Agent & prompt strings).
- **All 5 i18n Catalogs**: `web/src/i18n/locales/{fr,pt-BR,tr,vi,zh-CN}.json` (all keys and translated values standardized on APEX).

### Pure APEX Runtime & Storage Identifiers (No Legacy Compatibility Fallbacks)
- **`APEX` account username** (`login/page.tsx`, `change-password-dialog.tsx`): Matches `crates/apex-server/src/auth.rs` (`pub const APEX_USERNAME: &str = "APEX"`).
- **`apex_token` storage & cookie key** (`auth.ts`, `api-fetch.ts`, `proxy.ts`, `scripts/auth.test.mjs`) and **`apex.locale` i18n key** (`i18n/index.ts`, `scripts/i18n.test.mjs`): Unified across frontend auth, proxy middleware, i18n, and unit tests.
- **Browser `localStorage` preference keys & custom DOM events** (`apex-update-dismissed`, `apex-sidebar-closed-groups`, `apex.chat.*`, `apex_finding_list_preferences`, `apex_task_*`, `apex_chat_send_mode`, `apex-active-company`, `apex:navigation`, `apex:target-gate-posture-refresh`): Standardized exclusively on `apex` prefixes with zero legacy aliases.
- **`X-APEX-HAR-*` headers** (`api.ts`, `api-compat.ts`, `handlers/traffic.rs`): Pure `X-APEX-HAR-*` contract with no legacy fallback headers.

---

## 4. Verification Results

Executed in `/tmp/wt-frontend/web` on Node `v18.20.4` using the system `esbuild` loader (no `node_modules` installed into `/working_dir`):

| Check / Suite | Result | Details |
| --- | --- | --- |
| `src/lib/api-compat.test.mjs` (new) | **10 / 10 PASS** | All request/response normalizers, `unwrapActivitySSEFrame`, `normalizeChangePasswordResp`, `normalizeHARExportHeaders` |
| `src/**/*.test.mjs` (51 suites) | **230 / 230 PASS** | All reducer, lib, state, and posture integration tests pass (2 component tests `markdown.test.mjs` & `scroll-to-bottom-button.test.mjs` require `react-markdown`/`radix-ui` from full `npm install`) |
| `scripts/{i18n,polling,replay,tamper-hooks,traffic-stream,upload}.test.mjs` | **48 / 48 PASS** | 0 failures across all 6 suites |
| `scripts/auth.test.mjs` | **39 / 39 behavioral PASS** | All cookie/token/401/403/upload/changePassword tests pass (1 static AST test requires the `typescript` parser package; direct-network invariant separately verified clean via `grep` across all modified files) |
| `scripts/check-i18n.mjs` | **PASS** | 2,789 literal keys verified against 2,863 entries across all 5 locales (`fr`, `pt-BR`, `tr`, `vi`, `zh-CN`) |
| `esbuild` TS/TSX syntax & transform check | **21 / 21 PASS** | Every modified/created `.ts` and `.tsx` file compiles cleanly |

---

## 5. Inter-Agent Coordination Notes

- Posted full backend gap summary by ownership area (`@llm-usage`, `@file-web-tools`, `@mcp-skills`, `@docker-http`) to `/tmp/apex-coord/MESSAGES.log`.
- Confirmed alignment with `docker-http`'s update standardizing on `APEX_TAMPER_HOOKS_ENABLED` in `traffic_hooks.rs` (frontend tamper-hooks banner updated to `APEX_TAMPER_HOOKS_ENABLED`).
- Confirmed `file-web-tools` kept `handlers/agents.rs` and `handlers/workspace.rs` untouched on its branch; backend parity for those handlers subsequently landed in PR #13.
