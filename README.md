<div align="center">

<img src="web/public/logo.svg" width="84" alt="apex logo" />

# `apex`

**Autonomous, evidence-backed offensive security platform written in Rust & Next.js**

[English](README.md) · [ภาษาไทย](README.th.md)

[Quick Start](#quick-start) · [Architecture](#architecture) · [Workspace Crates](#workspace-crates) · [Documentation](#documentation-index) · [Security](SECURITY.th.md)

</div>

---

`apex` is a self-hosted, LLM-driven multi-agent offensive security platform implemented as a **35-crate Rust workspace** paired with a **Next.js 16 / React 19** web interface. Rather than wrapping a scanner in a chatbot, `apex` runs a closed-loop execution engine where a **Planner** decomposes objectives into intents, **Workers** execute real tools through a recording MITM proxy and isolated sandboxes, and every finding is anchored to verifiable assets and captured HTTP traffic.

<div align="center">
  <img src="web/media/dashboard.png" alt="apex dashboard" width="860" />
</div>

## Highlights

- **Dual-Graph Architecture:** Separates *what exists* (a shared **Asset Graph** across tasks: `root_domain → subdomain → ip → service → app → endpoint`) from *what was tested* (a per-task **Exploration Graph**: `goal → intent → fact → finding`), connected via `exploration_anchors`.
- **Evidence-Backed Findings:** Built-in recording MITM proxy (`:8788`), HAR export, traffic tamper/rewrite hooks, and automated vulnerability retesting tie every finding and evidence quote to raw captured requests and responses.
- **Guardrails & Human-in-the-Loop:** Tool-call interception (`string`, `regex`, and `argv` prefix rules), target/scope gates, egress proxy isolation, per-task/per-intent token and turn budgets, noise governor (`quiet | balanced | aggressive`), and nonce-tagged untrusted-output boundaries against prompt injection.
- **Multi-Provider LLM Pool & Failover:** Supports Anthropic, OpenAI, OpenAI-compatible gateways, AWS Bedrock gateways, and local Ollama with multi-LLM worker rotation and cache affinity.
- **Extensible Tooling & Integrations:** Built-in Ghidra sidecar integration, Nmap wrapper, MCP HTTP/SSE/Stdio bridge, Chat Bridge (Telegram), and multi-channel notifications (Slack, Email, Telegram, Feishu, DingTalk, WeCom, Webhook).

---

## Architecture

```mermaid
flowchart LR
  subgraph EG["Exploration Graph (per-task)"]
    direction TB
    G["goal"] -->|"spawns"| I1["intent A"]
    I1 -->|"yields"| F1["fact"]
    F1 -->|"derived_from"| I2["intent B"]
    I2 -->|"proves"| FD["finding"]
  end
  subgraph AG["Asset Graph (shared source of truth)"]
    direction TB
    RD["root_domain"] --> SD["subdomain"] --> SV["service"] --> EP["endpoint"]
  end
  I1 -. "anchor" .-> SD
  F1 -. "anchor" .-> SV
  I2 -. "anchor" .-> EP
  FD -. "anchor" .-> EP
```

---

## Quick Start

### Prerequisites

- **Rust toolchain** (edition `2024`)
- **Node.js 20+** and `npm` (for the Next.js Web UI in `web/`)
- **PostgreSQL 15+** (for persistent state and dual-graph storage)

### 1. Clone the repository

```bash
git clone https://github.com/dek1billiontoken/apex.git
cd apex
```

### 2. Build the Rust workspace

```bash
cargo build --workspace
```

### 3. Run the `apex` server & recording proxy

```bash
cargo run -p apex-cli -- \
  --addr 127.0.0.1:8787 \
  --proxy 127.0.0.1:8788 \
  --data ./data
```

Common CLI options (`cargo run -p apex-cli -- --help`):
- `--addr <HOST:PORT>` — Web/API listen address (default `127.0.0.1:8787`)
- `--proxy <HOST:PORT>` — Recording MITM proxy address (default `127.0.0.1:8788`)
- `--data <DIR>` — Persistent data directory
- `--exec-uid <UID>` / `--exec-gid <GID>` — Unprivileged execution identity for isolation
- `--shared-browser` — Enable live-view shared browser with operator take-over
- `--dev-insecure-no-isolation` — Disable execution isolation for local development only
- `--rotate-secrets` — Rotate stored encryption keys
- `--export-egress-guard-scope` — Export egress-guard scope rules

### 4. Run the Web UI (development)

```bash
cd web
npm install
npm run dev
```

Open `http://localhost:3000` (or `http://127.0.0.1:8787` when served from the backend).

### 5. Run tests

```bash
# Rust workspace tests
cargo test --workspace

# Web UI lint & tests
cd web
npm run check
npm run test:reducers
```

---

## Workspace Crates

`apex` is organized into **35 Rust crates** (including **8 binaries**):

| Category | Crates |
| :--- | :--- |
| **Binaries (8)** | `apex-cli`, `apex-runner`, `apex-egress-proxy`, `apex-exec-wrap`, `apex-mcp-bridge`, `apex-nmap`, `apex-archive-check`, `apex-evidence-verify` |
| **Core Server & DB** | `apex-server`, `apex-db` (29 PostgreSQL migrations), `apex-config`, `apex-support` |
| **Agent Engine** | `apex-agent`, `apex-agent-core`, `apex-agent-exec`, `apex-sidequestion`, `apex-llmpolicy`, `apex-llmpool`, `apex-llmrec` |
| **Safety & Isolation** | `apex-intercept`, `apex-guard`, `apex-hardening`, `apex-sandbox`, `apex-egress` |
| **Traffic & Evidence** | `apex-traffic` (MITM, HAR, SOCKS5/UDP, rewrite & tamper HookVM), `apex-evidence`, `apex-archivestore`, `apex-report` |
| **Knowledge & Integrations** | `apex-knowledge` (ATT&CK, CWE, WSTG), `apex-enrich`, `apex-norma`, `apex-ghidra`, `apex-mcphttp`, `apex-chatbridge`, `apex-notify` |

---

## Documentation Index

Full documentation is maintained in Thai (`.th.md`). See [`docs/README.md`](docs/README.md) for the complete categorized index.

### Core Guides
- **[README (ภาษาไทย)](README.th.md)** — Full Thai project overview & engine walkthrough
- **[Installation Guide](INSTALL.th.md)** — Setup, configuration, and troubleshooting
- **[Architecture](docs/ARCHITECTURE.th.md)** — Code-level architecture and trust boundaries
- **[Operations](docs/OPS.th.md)** — Configuration precedence, backups, and secret rotation
- **[Security](SECURITY.th.md)** — Security model, threat boundaries, and reporting
- **[Contributing](CONTRIBUTING.th.md)** — Contribution workflow and coding standards
- **[RSI Lessons](RSI.th.md)** — Recursive self-improvement and lesson lifecycle

### Module Guides
- **[`egress-guard/`](egress-guard/README.th.md)** · **[`hardening/`](hardening/README.th.md)** · **[`knowledge/`](knowledge/README.th.md)** · **[`sidequestion/`](sidequestion/README.th.md)** · **[`wordlists/`](wordlists/README.th.md)**
- **[`scripts/benchmark/`](scripts/benchmark/README.th.md)** · **[`scripts/sql/`](scripts/sql/README.th.md)** · **[`scripts/submission_review/`](scripts/submission_review/README.th.md)**

---

## License & Legal Notice

Licensed under the **Apache License 2.0** (as declared in [`Cargo.toml`](Cargo.toml)).

**Disclaimer:** `apex` is an offensive security tool intended strictly for authorized security testing on systems you own or have explicit written permission to test. Unauthorized scanning, exploitation, or access is illegal. All legal responsibility rests solely with the operator.