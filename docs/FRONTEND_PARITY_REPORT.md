# Frontend-to-Backend API Parity Report (`web/` vs `crates/apex-server/`)

- **Branch**: `feat/frontend-api-parity` (base `main` @ `1c19e13`)
- **Audit Scope**: Full 1-to-1 comparison of every HTTP/SSE call site in `web/src/lib/api.ts`, `web/src/lib/api-fetch.ts`, `web/src/lib/side-questions.ts`, `web/src/hooks/`, `web/src/app/`, and `web/src/components/` against all mounted routes in `crates/apex-server/src/router.rs` and handler implementations in `crates/apex-server/src/handlers/**`, `auth.rs`, `chatbridge_api.rs`, `chatupload.rs`, `conversations.rs`, and `broadcast.rs`.
- **Owned Modifications**: Strictly scoped to `web/**` and `docs/FRONTEND_PARITY_REPORT.md` (zero edits to `crates/**`).

---

## 1. Summary Statistics

| Metric | Count | Notes |
| --- | ---: | --- |
| Backend mounted route patterns (`router.rs` `reg!`) | 250 | 316 HTTP verb registrations (`get`/`post`/`put`/`patch`/`delete`) |
| Frontend endpoint call sites audited | 301 | 293 methods in `web/src/lib/api.ts` + 8 SSE/HTTP calls in `side-questions.ts`, `use-side-questions.ts`, `logs/page.tsx`, `browser/page.tsx`, `sessions-tab.tsx` |
| Endpoints matching cleanly out of the box | 237 | Including `conversations.rs` (8/8), `chatbridge_api.rs` (3/3), `chatupload.rs` (1/1), finding-traffic (6/6), `findings/export`, `intercept/pending*`, `intercept/judge`, `target-gate/posture`, `llm/policy` |
| Mismatches fixed or defensively normalized in `web/` | 45 | Via `web/src/lib/api-compat.ts`, `web/src/lib/api.ts`, `change-password-dialog.tsx`, `system/logs/page.tsx`, `sessions-tab.tsx` |
| Remaining backend-only handler/routing gaps | 26 | Unmounted routes, stub handlers, dropped body fields, query param gaps, or wrong HTTP status/protocol (details below) |
| Backend routes not yet wired in frontend UI | 16 | New Rust endpoints (`POST /api/assets`, `GET /api/companies/{id}`, `POST /api/companies/reattribute`, `/api/skill-gaps`, `/api/tasks/{id}/outcome`, `/lessons*`, `/retarget`, `/coverage/frontier`, `/coverage/waive`, `/api/llm/context/summary`, `/api/traffic/ingest`, `/rewrite-rules*`, `/api/proxy-pool*`, `target-pins*`, `target-gate/exemptions*`) |
| ARTEX → APEX visible branding updates | 102 | Across 21 source/config files + 5 i18n locale catalogs (`fr`, `pt-BR`, `tr`, `vi`, `zh-CN`); 63 compatibility identifiers deliberately preserved |

---

## 2. Complete Mismatch & Gap Matrix

Status legend:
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
| `web/src/hooks/use-side-questions.ts:133-149` | `GET /api/side-questions/{requestID}/events` | Listens for `"snapshot"` and `"cleared"` SSE events scoped to `requestID`. | `handlers/chat.rs:103-109`: ignores `request_id` and publishes `"side_question"` events. | **Backend Gap**: Scope side-question SSE stream to `request_id` and emit `"snapshot"` / `"cleared"` events. |

### 2.3 Side Questions

| Frontend Location | Method & Path | Frontend Expectation | Backend Status (`crates/apex-server/src/`) | Resolution |
| --- | --- | --- | --- | --- |
| `web/src/app/(main)/function/tasks/detail/_tabs/sessions-tab.tsx:1143`, `side-questions.ts:39-63` | `GET/POST/DELETE /api/tasks/{id}/chat/side-questions` | List, create, and clear task-chat side questions. | `router.rs:59-62`: **404 Not Found** (only `/api/conversations/{id}/side-questions` is mounted). | **Backend Gap**: Mount task-chat side-question routes in `router.rs`. |
| `web/src/app/(main)/function/tasks/detail/_tabs/sessions-tab.tsx:1145`, `side-questions.ts:39-63` | `GET/POST/DELETE /api/tasks/{id}/intents/{iid}/side-questions` | List, create, and clear worker-intent side questions. | `router.rs:59-62`: **404 Not Found**. | **Backend Gap**: Mount intent side-question routes in `router.rs`. |
| `web/src/lib/side-questions.ts:58` | `DELETE /api/conversations/{id}/side-questions` | Clear side-question transcript. | `router.rs:59-62`: **405 Method Not Allowed** (only `GET`/`POST` registered). | **Backend Gap**: Add `delete(...)` handler to side-questions route. |
| `web/src/lib/side-questions.ts:44-55` | `POST /api/conversations/{id}/side-questions` | Sends `{ question, client_request_id }`, expects `SideExchange` (`{ id, ordinal, status, question, answer, ... }`). | `handlers/chat.rs:86-101`: returns `{ request_id, key, status: "queued" }`. | **Backend Gap**: Return full `SideExchange` record and persist `client_request_id`. |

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
| `web/src/lib/api.ts:614` | `GET /api/tasks/{id}/egress` | Expects `TaskEgressView` (`sandbox_mode`, `domains`, `cidrs`, `allow_rule_count`, `entries`, ...). | `handlers/tasks.rs:175-181`: returns `{ task_id, egress: grants }`. | **Backend Gap**: Return full `TaskEgressView` shape from `task_egress`. |
| `web/src/lib/api.ts:621` | `GET /api/tasks/{id}/asset-refs?asset_id=` | Expects `CoverageAssetRefs` (`{ intents, facts, findings }`). | `handlers/tasks.rs:617-633`: ignores `asset_id` and returns bare `[{ id, kind, value }]`. | **Backend Gap**: Filter by `asset_id` and return `{ intents, facts, findings }`. |
| `web/src/lib/api.ts:719` | `POST /api/tasks/{id}/assets` (`registerTaskAssetScopes`) | Sends `{ scope: CompanyScopeRule[] }`. | `handlers/tasks.rs:636-651`: only deserializes `{ asset_ids: Vec<i64> }` (422 for `{ scope }`). | **Backend Gap**: Accept optional `scope` rules alongside `asset_ids`. |
| `web/src/lib/api.ts:461-474` | `PUT /api/tasks/{id}/llm` | Sends `{ llm_profile_ids, active_llm_profile_id, llm_rotate }`, expects `{ ..., reopened_intents, switch_event }`. | `handlers/tasks.rs:915-933`: reads only `llm_profile_ids`, returns plain `Task`. | **Backend Gap**: Persist `active_llm_profile_id`/`llm_rotate` and return transition metadata. |
| `web/src/lib/api.ts:531-543` | `POST /api/tasks/{id}/intents/{iid}/{messages,rerun}`, `/intents/rerun-blocked` | Expects `accepted` / `reopened` execution semantics. | `handlers/tasks.rs:1034-1057`: stub handlers returning `{ ok: true, task_id, ... }`. | **Backend Gap**: Wire intent messaging and rerun logic to `task_runtime`. |

### 2.5 Exploration, Findings, Retests, Activity, Audit

| Frontend Location | Method & Path | Frontend Expectation | Backend Status (`crates/apex-server/src/`) | Resolution |
| --- | --- | --- | --- | --- |
| `web/src/lib/api.ts:753-770` | `GET /api/exploration/findings` | Sends `task_id, report_state, verification_status, vulnclass, sort, asset_scope, page, limit`; expects `FindingsPage` with `vulnclass`. | `handlers/exploration.rs:87-96`: returns bare `DBFinding[]` with `vuln_class`; `TaskQuery` drops `task_id, report_state, verification_status, vulnclass, sort, asset_scope`. | **Mitigated (Frontend) + Backend Gap**: `normalizeFindingsPage` + `normalizeFinding` map bare array and `vuln_class` → `vulnclass`; backend should parse filter params and return paginated totals. |
| `web/src/lib/api.ts:771-784` | `GET /api/exploration/findings/groups`, `/asset-tree` | `{ items, total, finding_total, page, page_size }` and `{ nodes, finding_total, truncated }`. | `handlers/exploration.rs:98-122`: returns `{ groups, total, page_size }` (reads `page_size` not `limit`) and `{ items }`. | **Fixed (Frontend)**: Sends both `limit` & `page_size`; normalizes `groups` → `items` and `items` → `nodes`. |
| `web/src/lib/api.ts:905-920` | `PATCH /api/exploration/findings/{id}` | Sent `vulnclass`. | `handlers/exploration.rs:488`: expects `vuln_class`. | **Fixed (Frontend)**: Sends both `vulnclass` and `vuln_class` and normalizes returned finding. |
| `web/src/lib/api.ts:922-941` | `GET/POST /api/exploration/findings/{id}/retests`, `/retests/active`, `/deepen` | `{ retests }`; `POST /retests` sends `{ notes }` & reads `created`; `POST /deepen` sends `{ description }`. | `handlers/exploration.rs:414-477`: `GET` returns bare arrays; `POST /retests` reads `{ note }` & returns `{ reused }`; `POST /deepen` reads `{ goal }` & returns `{ ok, intent_id }`. | **Fixed (Frontend)**: Sends dual `{ notes, note }` and `{ description, goal }`; normalizes bare arrays, `created = !reused`, and `FindingDeepenResponse`. |
| `web/src/lib/api.ts:943-1020` | `GET /api/exploration/{tokens,nodes,activity,activity/history,intents,main-sessions}` | Wrapped objects `{ workers, sessions, total }`, `ExplorationNodePage`, `{ items, cursor }`, `{ items, snapshot_cursor, earliest_cursor, has_more }`, `{ items, has_more }`, `{ sessions, current }`. | `handlers/exploration.rs:855-986`: `tokens` returns `{ total, by_worker }`; others return bare arrays; `history` reads `before_id` not `before`. | **Mitigated (Frontend) + Backend Gap**: Frontend sends both `before` & `before_id` and normalizes all 6 shapes; backend should add session/pagination filtering on `nodes`/`activity`/`history`. |
| `web/src/lib/api.ts:1022,1277` | `GET /api/audit`, `POST /api/gc` | `{ entries, attributions }` and `{ removed }`. | `handlers/exploration.rs:1021-1028`: returns bare `[]` and `{ expired_sessions_deleted }`. | **Fixed (Frontend)**: `normalizeAudit` & `normalizeGC` bridge both shapes. |

### 2.6 LLM Profiles, Pool, Records

| Frontend Location | Method & Path | Frontend Expectation | Backend Status (`crates/apex-server/src/`) | Resolution |
| --- | --- | --- | --- | --- |
| `web/src/lib/api.ts:1694-1715` | `GET /api/llm/records`, `/records/tasks`, `/records/by-model` | Sends `model, session, task, page, size`; expects `{ records, total }`, `{ tasks }`, `{ models }`. | `handlers/llm.rs:12-21,263-317`: parses `task, q, limit, offset`; returns `{ items, total }` and bare arrays for `/tasks` and `/by-model`. | **Mitigated (Frontend) + Backend Gap**: Frontend sends `limit` & `offset` alongside `page`/`size` and normalizes `items` → `records` + bare arrays; backend should support `model` & `session` filters. |
| `web/src/lib/api.ts:1380-1393` | `GET /api/llm/pool`, `POST /api/llm/pool/reset`, `POST /api/llm/models`, `POST /api/llm/test` | Pool expects `{ enabled, bind_fallback, chain }`; reset sends `{ id }`; models expects `{ ok, models }`; test performs real probe. | `handlers/llm.rs:42-47,235-261`: `reset` reads `profile_id` and returns `{ ok: true }`; `pool` returns raw health map; `models` returns bare `[]`; `test` is stub `{ ok: true }`. | **Mitigated (Frontend) + Backend Gap**: `resetLLMPool` sends both `id` and `profile_id`; backend needs real `pool`, `models`, and `test` implementations. |
| `web/src/lib/api.ts:1345-1376` | `POST /api/llm/profiles` | Sends pricing (`price_*_per_m`), affinity (`session_header_mode`, `session_recovery_mode`, `prompt_cache_key_mode`), and `retry` override. | `handlers/llm.rs:120-173`: `profile_from_body` ignores pricing, affinity modes, and `retry`. | **Backend Gap**: Persist pricing, affinity modes, and retry overrides in `handlers/llm.rs`. |

### 2.7 Agents, Tools, MCP, Skills, Commands, Visibility

| Frontend Location | Method & Path | Frontend Expectation | Backend Status (`crates/apex-server/src/`) | Resolution |
| --- | --- | --- | --- | --- |
| `web/src/lib/api.ts:1396,1454,1474,1476,1484,1506-1510,1542,1571-1580,1677-1691` | `GET /api/agents`, `/triggers`, `/prompts`, `/variables`, `/tools`, `/mcp`, `/mcp/{id}/tools`, `POST /mcp/{id}/refresh`, `GET /skills`, `/files`, `/usage`, `/missing`, `/commands`, `/commands/stats` | Wrapped objects (`{ agents }`, `{ tools }`, `{ servers }`, `{ skills }`, `{ commands, total }`, `{ stats }`, etc.). | `handlers/agents.rs`: returns bare JSON arrays for all 14 endpoints. | **Fixed (Frontend)**: All 14 methods unwrap both bare arrays and wrapped objects cleanly. |
| `web/src/lib/api.ts:1436,1478` | `PUT /api/agents/{key}/prompt`, `POST /api/agents/{key}/prompt/preview` | Sent `{ template, note }` / `{ template, sample }`. | `handlers/agents.rs:138-155`: expects `{ prompt }` (422!). | **Fixed (Frontend)**: Sends `{ template, prompt: template, ... }`. |
| `web/src/lib/api.ts:1503` | `POST /api/settings/python/detect` | Expects `{ python_interpreter }`. | `handlers/agents.rs:355`: returns `{ available, python, version }`. | **Fixed (Frontend)**: `normalizeDetectPython` maps `python` → `python_interpreter`. |
| `web/src/lib/api.ts:1397` | `GET /api/agents/{key}` | Expects `AgentDetail` (`{ agent, prompt, variables, versions, visibility, ... }`). | `handlers/agents.rs`: returns flat `{ key, name, role, prompt, enabled }`. | **Backend Gap**: Return full `AgentDetail` aggregate. |
| `web/src/lib/api.ts:1485,1497` | `PUT /api/tools/{key}`, `POST /api/tools/custom/test` | Persists `schema` & `agents`; test returns `{ output, is_error }`. | `handlers/agents.rs:310`: drops `schema` & `agents` (`Value::Null`); `custom/test` returns `{ ok, input }`. | **Backend Gap**: Persist `schema`/`agents` and execute custom tool dry-run. |
| `web/src/lib/api.ts:1506-1510` | `GET/POST /api/mcp`, `POST /api/mcp/{id}/refresh` | Full `MCPServer` fields (`command/args/env/url/timeout_seconds/tools`); upsert by `id`. | `handlers/agents.rs`: `GET /mcp` omits config fields; `POST /mcp` inserts `(name, transport)` only; `refresh` returns `{ ok, id }`. | **Backend Gap**: Persist full MCP server config and wire live tool discovery refresh. |
| `web/src/lib/api.ts:1542-1564` | `GET/POST /api/skills`, `POST /api/skills/upload` | `SkillItem[]` metadata; `POST /skills` sends `{ name, description, license, compatibility, mcps, instructions }`; `upload` expects `{ name, files }`. | `handlers/agents.rs`: `GET /skills` returns `[{ name }]`; `POST /skills` expects `{ name, content }`; `upload` is stub `{ ok: true }`. | **Backend Gap**: Parse/write `SKILL.md` frontmatter and wire `skill_zip` upload handler. |
| `web/src/lib/api.ts:1583-1591` | `/api/visibility/*` | Sends `{ agent_id, kind, resource_id, visible }` / `{ agent_id, skill_name, visible }`; expects `{ agents: string[] }`. | `handlers/agents.rs:698-735`: reads `id` (not `resource_id`/`skill_name`) and stores raw body in settings. | **Backend Gap**: Normalize visibility storage/lookup to return `{ agents: string[] }`. |

### 2.8 Assets, Workspace, Traffic, Intercept, Notify, Logs

| Frontend Location | Method & Path | Frontend Expectation | Backend Status (`crates/apex-server/src/`) | Resolution |
| --- | --- | --- | --- | --- |
| `web/src/lib/api.ts:690-715` | `GET /api/assets` | `{ count, total, assets }` with `?dsl=`. | `handlers/assets.rs:12-41`: returns bare `Asset[]` and ignores `dsl`. | **Mitigated (Frontend) + Backend Gap**: `normalizeAssetsList` unwraps bare array; backend needs `dsl` query filtering and total count. |
| `web/src/lib/api.ts:624` | `GET /api/workspace/list` | `{ path, entries: [{ name, path, dir, size, mtime }] }`. | `handlers/workspace.rs:49-73`: returns bare `[{ name, is_dir, size }]`. | **Fixed (Frontend)**: `normalizeWorkspaceListing` wraps bare array, maps `is_dir` → `dir`, and reconstructs `entry.path`. |
| `web/src/lib/api.ts:630-640` | `POST /api/workspace/upload` | Multipart `FormData` upload to `?path=<dir>`. | `handlers/workspace.rs:179-199`: reads raw `Bytes` directly to `?path=<file>`. | **Backend Gap**: Parse multipart `FormData` file parts into target directory. |
| `web/src/lib/api.ts:1024-1055` | `GET /api/traffic` | Sends `page, size, q, body, path, rewritten, resp_min, resp_max, sort, order, company`; expects `{ enabled, exchanges, total, ... }`. | `handlers/traffic.rs:16-57`: parses `host, method, status, search, limit, offset`; returns `{ items, total }`. | **Mitigated (Frontend) + Backend Gap**: Frontend also passes `limit`, `offset`, `search` and maps `items` → `exchanges`; backend should add `body/path/rewritten/resp_min/resp_max/sort/order/company` filters. |
| `web/src/lib/api.ts:1058` | `GET /api/traffic/stream?exchange=&offset=&limit=&direction=` | JSON `TrafficStreamPage` (`{ items, total, message_total }`) for WS/SSE frames of one exchange. | `handlers/traffic.rs:145-150`: mounted as an SSE broadcast stream (wrong protocol!). | **Backend Gap**: Return paginated JSON `TrafficStreamPage` when `?exchange=` is present (or split live SSE to a separate route). |
| `web/src/lib/api.ts:1126-1155` | `GET /api/traffic/{hosts,hooks,hooks/{id}/versions}`, `POST /hooks/{id}/rollback`, `GET /export/har` | Wrapped lists; rollback sends `{ version }`; HAR headers. | `handlers/traffic.rs:59-69,344-410`, `traffic_har.rs:141-152`: bare arrays; rollback expects `{ version_id }` (422!); HAR uses `X-ARTEX-HAR-*`; `import/har`, `export/har`, `hooks/dry-run` simplified/stubs (also noted by `docker-http`). | **Mitigated (Frontend) + Backend Gap**: Frontend normalizes bare arrays, sends `{ version, version_id }`, reads both `X-APEX-HAR-*` & `X-ARTEX-HAR-*`, downloads `apex-traffic.har`; backend needs `traffic_har.rs`/`traffic_hooks.rs` wiring. |
| `web/src/lib/api.ts:1181,1212` | `GET /api/notify/channels`, `GET /api/notify/deliveries` | `{ channels }` and `{ deliveries, total, page, page_size }`. | `handlers/settings.rs:182-185,221-224`: bare array for channels; `{ items, total }` ignoring filter params for deliveries. | **Mitigated (Frontend) + Backend Gap**: Frontend normalizes both responses; backend should apply `channel_id`/`state`/`page`/`page_size` filters. |
| `web/src/lib/api.ts:1594,1604,1674` | `GET /api/intercept/rules`, `/api/asset-intercept/rules`, `/api/intercept/judge/usage?days=` | `{ rules }`; `?days=` window. | `handlers/intercept.rs:29-32,225-228,681-690`: bare arrays for rules; `judge/usage` reads `?limit=` instead of `?days=`. | **Mitigated (Frontend) + Backend Gap**: Frontend unwraps bare rule arrays; backend should accept `?days=` on `judge/usage`. |
| `web/src/app/(main)/system/logs/page.tsx:129-133` | `GET /api/logs/history?before=&limit=200` | Expects `{ items, has_more }` with `?before=` cursor. | `handlers/settings.rs:102-107`: returns bare array and parses `?since=`. | **Mitigated (Frontend) + Backend Gap**: `normalizeLogsHistory` handles bare array; backend should support `?before=` reverse pagination. |

---

## 3. ARTEX → APEX Branding Audit

### Updated to APEX (102 occurrences across 26 files)
- **Package & Dev Config**: `web/package.json` (`"name": "apex-web"`), `web/next.config.mjs` (proxy comment).
- **App Config & Metadata**: `web/src/config/app-config.ts` (`name`, `copyright`, `meta.title`), `web/src/hooks/use-current-user.ts` (fallback user), `web/src/lib/auth.ts` (JWT `sub` fallback `"APEX"`), `web/src/lib/types.ts` (header/field comments).
- **Auth & Shell UI**: `web/src/app/(auth)/login/page.tsx` (logo alt, welcome text, Terms of Use & AGPL disclaimer), `web/src/app/(auth)/setup/page.tsx` (logo alt, setup prompt), `web/src/app/(main)/_components/sidebar/app-sidebar.tsx` (logo alt), `web/src/app/(main)/_components/main-content.tsx` (`RELEASES_URL` → `https://github.com/dek1billiontoken/apex/releases`, update banner copy).
- **Feature & System Pages**: `function/browser/page.tsx`, `function/traffic/_components/tamper-hooks-panel.tsx` (`APEX_TAMPER_HOOKS_ENABLED`), `system/chat-bridge/page.tsx`, `system/logs/page.tsx` (mock startup banner), `system/notify/_components/channel-fields.ts` (`apex@example.com`), `system/notify/page.tsx` (`https://apex.example.com`), `system/settings/noise-profile-card.tsx` (`APEX_NOISE_PROFILE`), `system/settings/page.tsx` (`X-Keenable-Title: APEX`).
- **API & Mock Data**: `web/src/lib/api.ts` (mock report title `# APEX Penetration Test Report — Acme Corp`, HAR filename `apex-traffic.har`, `X-APEX-HAR-*` primary header with `X-ARTEX-HAR-*` fallback), `web/src/lib/mock/data.ts` (mock User-Agent & prompt strings).
- **All 5 i18n Catalogs**: `web/src/i18n/locales/{fr,pt-BR,tr,vi,zh-CN}.json` (14 keys + translated values updated per locale).

### Deliberately Preserved Compatibility Identifiers (63 occurrences)
- **`ARTEX` account username** (`login/page.tsx:71,125`, `change-password-dialog.tsx:80`): Matches `crates/apex-server/src/auth.rs:30` (`pub const ARTEX_USERNAME: &str = "ARTEX"`).
- **`artex_token` storage & cookie key** (`auth.ts`, `api-fetch.ts`, `proxy.ts`, `scripts/auth.test.mjs`) and **`artex.locale` i18n key** (`i18n/index.ts`, `scripts/i18n.test.mjs`): Preserves operator login sessions, locale choice, and existing unit tests across upgrades.
- **Browser `localStorage` preference keys & custom DOM events** (`artex-update-dismissed`, `artex-sidebar-closed-groups`, `artex.chat.*`, `artex_finding_list_preferences`, `artex_task_*`, `artex_chat_send_mode`, `artex-active-company`, `artex:navigation`, `artex:target-gate-posture-refresh`): Preserves saved UI state seamlessly.
- **`X-ARTEX-HAR-*` header fallback** (`api-compat.ts:553-556`): Required while `crates/apex-server/src/traffic_har.rs:141-152` still emits `X-ARTEX-HAR-*`.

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
- Confirmed alignment with `docker-http`'s update adding `APEX_TAMPER_HOOKS_ENABLED` alongside `ARTEX_TAMPER_HOOKS_ENABLED` in `traffic_hooks.rs` (frontend tamper-hooks banner updated to `APEX_TAMPER_HOOKS_ENABLED`).
- Confirmed `file-web-tools` is keeping `handlers/agents.rs` and `handlers/workspace.rs` untouched on its branch; frontend `api-compat.ts` adapters ensure `GET /api/tools`, `POST /api/settings/python/detect`, and `GET /api/workspace/list` already work cleanly against the current Rust handlers.
