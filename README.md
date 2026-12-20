<p align="center">
  <img src="docs/assets/apex-logo.png" width="160" alt="APEX logo">
</p>

<h1 align="center">APEX</h1>

<p align="center">
  Self-hosted multi-agent platform for <strong>authorized</strong> security assessments, with every finding traceable to its evidence.
</p>

<p align="center">
  <a href="https://github.com/dek1billiontoken/apex/actions/workflows/ci.yml"><img src="https://github.com/dek1billiontoken/apex/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0--only-blue" alt="License: AGPL-3.0-only"></a>
  <a href="CHANGELOG.md"><img src="https://img.shields.io/github/v/tag/dek1billiontoken/apex?label=release" alt="Latest release"></a>
</p>

<p align="center">
  <a href="README.th.md">ภาษาไทย</a> · <a href="docs/README.md">Documentation</a> · <a href="CHANGELOG.md">Changelog</a> · <a href="CONTRIBUTING.th.md">Contributing</a> · <a href="SECURITY.th.md">Security</a>
</p>

---

APEX runs a team of LLM agents against a target you are allowed to test. A planner breaks the goal into intents, workers execute them inside isolated sandboxes, and every request they send passes through a recording proxy. Findings link back to the captured traffic, files and reasoning that support them, so a reviewer can check a result instead of trusting it.

The backend is a Rust workspace (edition 2024) on PostgreSQL; the dashboard is Next.js 16 and React 19. APEX began as a Rust port of [ARTEX](https://github.com/BaaRai/ARTEX).

> [!IMPORTANT]
> Use APEX only on systems you own or have written permission to assess. Report vulnerabilities in APEX itself privately as described in the [security policy](SECURITY.th.md).

![APEX dashboard](docs/assets/dashboard.png)

## Features

**Agents and planning**
- Planner, worker, main-agent and reporter roles with per-task and per-intent token/turn budgets.
- Server-backed live role tools (`role_tools` in [`agent_tools.rs`](crates/apex-server/src/agent_tools.rs), [`agent_tools_extra.rs`](crates/apex-server/src/agent_tools_extra.rs), [`agent_builtin_tools.rs`](crates/apex-server/src/agent_builtin_tools.rs), and [`tool_registry.rs`](crates/apex-server/src/tool_registry.rs)) covering exploration graph/goals, assets/scope, task brief, mutation leases, credentials, coverage, `network_access`, `ask_operator`, traces/digests/knowledge, ingest/Ghidra, white-box/memory, skills, traffic, and MCP.
- A mentor that steers stalled workers (poll, failure and repeat loops) before a guard ends the run.
- Dual graphs: an **asset graph** shared across tasks and an **exploration graph** recording one task's history ([architecture](docs/architecture/ARCHITECTURE.th.md)).
- Embedded MITRE ATT&CK, OWASP WSTG, CWE and CAPEC knowledge; [skills](skills/) for recon, SAST, Nuclei, Ghidra, REA and more.

**Control and safety**
- Target gate and scope approval: out-of-scope hosts are refused before a tool runs.
- Intercept rules (`allow` / `ask` / `deny`) with operator approval, plus an audited **Turbo mode** for unattended runs.
- Docker or Kubernetes worker sandboxes with an egress policy, and an untrusted-output boundary around tool results.
- SSRF-safe LLM, embedding and proxy endpoints: private addresses need an explicit `APEX_LLM_PRIVATE_ENDPOINTS` allowlist.

**Traffic and evidence**
- Recording HTTP(S)/MITM and SOCKS5 proxy with replay, HAR export, rewrite rules and tamper hooks.
- Traffic surface map and cross-identity response diffing for access-control testing.
- Findings bound to evidence and captured exchanges; Markdown reports and **SARIF 2.1.0** export.

**Memory and white-box**
- Cross-task semantic memory of findings and lessons, with a local embedder by default.
- Source-route extraction (Express, Next.js, FastAPI/Flask, Axum/Actix, Gin/Echo/Fiber, Spring Boot) correlated with live traffic to reveal blind spots and shadow endpoints.

**Operations**
- `apex scan` and a GitHub Action for CI/CD gating on findings.
- Task archives to local disk or S3-compatible storage, verified by SHA-256 before use.
- Notifications (including Microsoft Teams), chat bridge, Dreamer task summaries and scheduled traffic retention.

## Quickstart

Requires Docker with Compose. Ports `8787` (dashboard/API) and `8788` (recording proxy) must be free.

```sh
scripts/quickstart.sh              # build and start the stack (first build takes a while)
scripts/quickstart.sh --ollama     # use an Ollama server on the host as the LLM
scripts/quickstart.sh --down       # stop the stack
```

1. Open <http://127.0.0.1:8787>.
2. Enter the one-time setup token: `grep '^APEX_SETUP_TOKEN=' .env.quickstart`
3. Set the operator password, then pick a model under **System → LLM** and create a task.

The quickstart binds to loopback only and writes its secrets to `.env.quickstart` (never commit it). For a production layout with `docker-compose.yml`, see the [install guide](docs/getting-started/INSTALL.th.md), [quickstart guide](docs/operations/quickstart.th.md) and [operations guide](docs/operations/OPS.th.md).

### Run from source

```sh
cargo run --bin apex -- -addr 127.0.0.1:8787 -proxy 127.0.0.1:8788   # backend
cd web && npm ci && npm run dev                                      # dashboard on :5173
```

`./dev.sh` starts both. The backend needs PostgreSQL; set `APEX_PG_DSN` or the `APEX_PG_*` variables (see "Configuration Precedence" in the [operations guide](docs/operations/OPS.th.md)).

## Repository layout

| Path | Contents |
| --- | --- |
| `crates/apex-cli` | `apex` binary and the `apex scan` CI command |
| `crates/apex-server` | Axum HTTP API, orchestration, agent sessions, tool registry |
| `crates/apex-agent` | Planner, worker, main agent, tools, mentor, semantic memory, source-route extraction |
| `crates/apex-db` | PostgreSQL persistence, `schema.sql` and append-only `migrations/` |
| `crates/apex-traffic` | Recording/MITM/SOCKS5 proxy, replay, raw TCP/UDP store |
| `crates/apex-sandbox`, `apex-runner`, `apex-egress-proxy` | Worker execution on Docker/Kubernetes and egress policy |
| `crates/apex-guard`, `apex-intercept` | Target gate and approval hooks |
| `crates/apex-report`, `apex-evidence` | Reports, SARIF export and evidence storage |
| `crates/apex-knowledge` | Embedded ATT&CK / WSTG / CWE / CAPEC packs |
| `web/` | Next.js dashboard, 7 locales |
| `skills/`, `docs/`, `deploy/`, `scripts/` | Agent skills, guides (mostly Thai), deployment assets, operational scripts |

## Development

Rust code contains Unix-only parts, so build and test on Linux or in a container:

```sh
scripts/verify.sh                 # what CI runs; --full adds workspace tests and the web build
cargo check --workspace --tests
cargo test -p apex-server --lib
cargo test --workspace            # set APEX_TEST_DATABASE_URL to include PostgreSQL tests
node scripts/verify-roadmap.mjs --mode repo
```

**Live sandbox & egress testing:** Under `APEX_SANDBOX=required`, `apex-egress-<id>` loads `APEX_NEVER_CIDRS` from `proxy_never_list` ([`docker.rs`](crates/apex-sandbox/src/docker.rs)), which blocks `egress-net`, `apex-task-<id>`, Docker bridge gateways, RFC 1918, loopback, link-local, and metadata ranges even when added to Task Scope. A local container attached to `egress-net` is therefore denied by design. Use a targetless task to verify live planner/worker dispatch and server-backed tool wiring (zero unknown tools), or an authorized target outside Docker networks and denied CIDRs in Task Scope to test real HTTP/banner responses; never weaken `APEX_NEVER_CIDRS` or the egress policy for local demos (see [Sandbox](docs/security/SANDBOX.th.md) and [Operations](docs/operations/OPS.th.md)).

Web checks need Node.js 20 or newer:

```sh
cd web
npm ci
npm run test:i18n
npx next typegen && npx tsc --noEmit
npm run test:e2e                  # Playwright with synthetic API responses
```

Contribution rules (append-only migrations, i18n keys, release flow) are in [AGENTS.md](AGENTS.md) and [CONTRIBUTING.th.md](CONTRIBUTING.th.md).

## Documentation

| Topic | Guides |
| --- | --- |
| Getting started | [Install](docs/getting-started/INSTALL.th.md) · [Quickstart](docs/operations/quickstart.th.md) · [Operations](docs/operations/OPS.th.md) |
| Architecture | [Architecture](docs/architecture/ARCHITECTURE.th.md) · [Semantic memory and white-box](docs/architecture/SEMANTIC_MEMORY_AND_WHITEBOX.th.md) |
| Safety | [Sandbox](docs/security/SANDBOX.th.md) · [Network access](docs/security/network-access.th.md) · [Turbo mode and Dreamer](docs/operations/turbo-and-dreamer.th.md) |
| Traffic | [Evidence binding](docs/traffic/vulnerability-traffic-evidence.th.md) · [Surface and identity diff](docs/traffic/traffic-surface-and-identity-diff.th.md) · [HAR](docs/traffic/traffic-har.th.md) |
| Integrations | [CI/CD and SARIF](docs/integrations/ci-cd-sarif.md) · [Ghidra](docs/integrations/ghidra.th.md) · [Chat bridge](docs/integrations/chat-bridge.th.md) |
| Lite & Ecosystem | [Lite Mode, CLI, Red↔Blue Bridge, LLM Tiering & AST Benchmark](docs/LITE_MODE_AND_ECOSYSTEM.md) |
| Archives | [Task archive storage](docs/operations/task-archive-storage.th.md) |

The full index is in [docs/README.md](docs/README.md).

<details>
<summary>Report UI benchmark against ARTEX</summary>

Chromium opened the task list, selected a sample task, opened Report and copied it; the clipboard SHA-256 was checked against reference Markdown. Medians of ten alternating pairs on one machine (Next.js dev servers, mock data, HTTP cache off):

| Step (ms) | [APEX `31e17e5`](https://github.com/dek1billiontoken/apex/commit/31e17e549f9d9ff4d40decc4cee69a599ef11966) | [ARTEX `ad8d12f`](https://github.com/BaaRai/ARTEX/commit/ad8d12f8b18c9621a5ba92374dc6d07366f5af85) |
| --- | ---: | ---: |
| Load task list | 2,022.5 | 2,185.5 |
| Open task details | 1,261 | 1,377 |
| Open report | 377 | 392.5 |
| Copy and read clipboard | 122 | 124 |
| **Full flow** | **3,790** | **4,166** |

Both apps passed 10/10 in the [first run](scripts/benchmark/report-ui/baseline.json) and the [repeat run](scripts/benchmark/report-ui/repeat.json). This covers the report UI only, not backend, model or production performance. Reproduce it with [`compare.py`](scripts/benchmark/report-ui/compare.py) ([instructions](scripts/benchmark/README.th.md)).

</details>

## License

APEX is licensed under the [GNU Affero General Public License v3.0 only](LICENSE) (`AGPL-3.0-only`). Knowledge packs keep their upstream terms; see [`knowledge/NOTICE`](knowledge/NOTICE). Project history: [original port discussion](https://github.com/dek1billiontoken/apex/pull/1).
