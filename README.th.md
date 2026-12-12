<div align="center">

<img src="docs/assets/apex-logo.png" width="128" alt="โลโก้ apex" />

# `apex`

**ระบบทดสอบเจาะระบบอัตโนมัติที่เก็บหลักฐานครบถ้วนทุกขั้นตอน (Rust + Next.js)**

[![CI](https://github.com/dek1billiontoken/apex/actions/workflows/ci.yml/badge.svg)](https://github.com/dek1billiontoken/apex/actions/workflows/ci.yml)

[English](README.md) · [ภาษาไทย](README.th.md)

[เริ่มต้นใช้งานอย่างรวดเร็ว](#เริ่มต้นใช้งานอย่างรวดเร็ว-quick-start) · [ภาพหน้าจอ](#ภาพหน้าจอ) · [หลักการทำงาน](#หลักการทำงาน) · [โครงสร้าง Crates](#โครงสร้าง-rust-workspace) · [สารบัญเอกสาร](docs/README.md) · [ความปลอดภัย](SECURITY.th.md)

</div>

---

`apex` เป็นแพลตฟอร์มทดสอบเจาะระบบอัตโนมัติที่ขับเคลื่อนด้วย LLM แบบ Self-hosted พัฒนาเป็น **Rust Workspace 35 Crates** คู่กับหน้าเว็บ **Next.js 16 / React 19** (`web/`) ตัว Planner จะแตกเป้าหมายออกเป็น Intents, Workers ลงมือปฏิบัติจริงด้วยเครื่องมือจริงผ่าน Recording MITM Proxy และ Sandbox ที่แยกสิทธิ์ และผลลัพธ์ทั้งหมดจะถูกเขียนกลับเข้าสู่ **กราฟที่เชื่อมโยงกันสองชุด** ทุก Finding ผูกกับ Request และ Response ที่ดักจับได้จริงเป็นหลักฐาน และทุกการกระทำอัตโนมัติต้องผ่านกฎขอบเขต (Scope rules), ประตูอนุมัติ (Approval gates) และงบประมาณ (Budgets)

- **สำรวจจริง ไม่ใช่แค่แชต:** การแตกเป้าหมาย การส่งต่อ Intent การทำงานของ Worker และการเขียนผลกลับ ก่อตัวเป็นวงจรปิด (Closed loop) ที่เดินหน้าต่อไปจนกว่าเป้าหมายจะได้รับการพิสูจน์
- **สองกราฟ หนึ่ง Audit Trail:** **Asset graph** ที่ใช้ร่วมกันบอก *ว่ามีอะไรอยู่บ้าง*; **Exploration graph** ประจำแต่ละ Task บอก *ว่าลองอะไรไปแล้ว ได้ผลอะไร และทำไม* โดยมี Anchors เชื่อมทั้งสองเข้าด้วยกัน
- **Finding พร้อมหลักฐาน:** Live HTTP/HTTPS Recording MITM Proxy (`:8788` ออกใบรับรอง EC P-256 อัตโนมัติพร้อม fallback เป็น TCP tunnel), HAR import/export, Tamper/Rewrite HookVM และการทดสอบซ้ำ (Retests) ผูกติดกับ Request/Response ที่แน่นอน
- **ทำงานอัตโนมัติอย่างมีเบรก:** รองรับการอนุมัติโดยมนุษย์ (Human-in-the-loop), กฎระดับ `argv` prefix, Scope/Deny gates, งบประมาณ Token และ Turn, ตัวควบคุมความดังต่อเป้าหมาย (Noise governor) และการกั้นขอบเขตผลลัพธ์จากเครื่องมือเพื่อป้องกัน Prompt Injection
- **Self-hosted และไม่ผูกติดกับโมเดล:** ใช้ PostgreSQL ร่วมกับ Endpoint ที่รองรับ Anthropic Messages, OpenAI Chat Completions, **OpenAI Responses API (`/v1/responses`)**, OpenAI-compatible gateways, Bedrock gateway หรือ Ollama ในเครื่อง พร้อมบันทึก `llm_usage` / `llm_records` และทดสอบเชื่อมต่อจริง (`POST /api/llm/test`)

---

> **ติดตั้งเป็นครั้งแรกใช่ไหม?** ดูรายละเอียดเพิ่มเติมได้ใน [INSTALL.th.md](INSTALL.th.md) และ [สารบัญเอกสารทั้งหมด](docs/README.md)

## เริ่มต้นใช้งานอย่างรวดเร็ว (Quick start)

### ความต้องการเบื้องต้น
- **Rust toolchain** (Edition `2024`)
- **Node.js 20+** และ `npm` (สำหรับ Web UI ในโฟลเดอร์ `web/`)
- **PostgreSQL 15+** (สำหรับเก็บข้อมูลและ Dual-graph)

### 1. โคลนรีโพซิทอรีและ Build ฝั่ง Rust

```bash
git clone https://github.com/dek1billiontoken/apex.git
cd apex
cargo build --workspace
```

### 2. รันเซิร์ฟเวอร์ `apex` และ Recording Proxy

```bash
cargo run -p apex-cli -- \
  --addr 127.0.0.1:8787 \
  --proxy 127.0.0.1:8788 \
  --data ./data
```

ตัวเลือก CLI ที่ใช้บ่อย (`cargo run -p apex-cli -- --help`):
- `--addr <HOST:PORT>` — ที่อยู่ Web/API (ค่าเริ่มต้น `127.0.0.1:8787`; รองรับรูปย่อ `:8787` เป็น `0.0.0.0:8787`)
- `--proxy <HOST:PORT>` — ที่อยู่ Recording MITM Proxy (ค่าเริ่มต้น `127.0.0.1:8788`; รองรับรูปย่อ `:8788` เป็น `0.0.0.0:8788`)
- `--data <DIR>` — โฟลเดอร์เก็บข้อมูล
- `--exec-uid <UID>` / `--exec-gid <GID>` — ระบุ UID/GID สำหรับแยกสิทธิ์การรัน
- `--shared-browser` — เปิดใช้งานเบราว์เซอร์กลางพร้อม Live View และ Take-over
- `--dev-insecure-no-isolation` — ปิดการแยกสิทธิ์เฉพาะตอนพัฒนาบนเครื่อง
- `--rotate-secrets` — หมุนเวียนกุญแจเข้ารหัสที่จัดเก็บไว้

### 3. รัน Web UI (โหมดพัฒนา)

```bash
cd web
npm install
npm run dev
```

เปิดเบราว์เซอร์ไปที่ `http://localhost:3000` (หรือ `http://127.0.0.1:8787` เมื่อเปิดผ่านเซิร์ฟเวอร์หลัก)

### 4. รันด้วย Docker Compose และทดสอบปิด Goal แบบ HTTP E2E

```bash
docker compose up -d --build

# ตรวจสอบเส้นทาง HTTP bound-traffic -> prove_goal บนชุดคอนเทนเนอร์จริง
./scripts/verify-http-goal.sh
```

### 5. รันชุดทดสอบ (Tests)

โปรเจกต์มี GitHub Actions CI (`.github/workflows/ci.yml`) ตรวจทั้ง Rust workspace, HTTP goal integration harness, ชุดเทสต์ฝั่ง `web/` และ `docker-compose.yml` อัตโนมัติทุก push และ PR:

```bash
# ทดสอบ Rust workspace และ HTTP goal E2E harness
cargo test --workspace
cargo test -p apex-server --test http_goal_flow

# ตรวจสอบโค้ด i18n และทดสอบฝั่ง Web UI
cd web
npm run check
npm run test:i18n
npm run test:auth
npm run test:reducers
```

---

## การหมุนเวียน Worker ข้ามหลาย Provider (Multi-provider workers)

ใน **System → LLM** ให้ตั้งค่าโปรไฟล์ที่ต้องการใช้ จากนั้นใน **System → Settings** ตั้งจำนวน Worker ที่ทำงานพร้อมกันอย่างน้อย **2** ก่อนเริ่ม Task และใน **System → Agents → Worker** ให้ตั้งค่าโมเดลเป็น "ตาม Task" (Follow the task)

เมื่อสร้าง Task ให้เลือกโปรไฟล์ใน **LLM config chain** จัดลำดับ และเปิดใช้งาน **Enable multi-LLM worker rotation** การหมุนเวียนจะสลับจ่าย Worker intents เป็น A, B, A, B ตามลำดับโดยไม่ขึ้นกับลำดับการเสร็จสิ้น หาก Provider ใดถูกคัดออกหรือโควตาหมด ระบบจะข้ามไปยังโปรไฟล์หลักของ Task และสามารถอัปเดตผ่าน API `PUT /api/tasks/{id}/llm` ด้วย `llm_rotate: true` พร้อมรายการ `llm_profile_ids` ได้

---

## ภาพหน้าจอ

<div align="center">
  <img src="web/media/dashboard.png" alt="apex dashboard" width="860" />
</div>

---

## หลักการทำงาน

### สถาปัตยกรรมกราฟคู่: Exploration Graph + Asset Graph

ระบบแยก *เป้าหมายคืออะไร* ออกจาก *การทดสอบคืบหน้าไปแค่ไหนแล้ว* ออกเป็นสองกราฟที่เป็นอิสระต่อกันและเชื่อมโยงด้วย Anchors:

- **Asset graph (ใช้ร่วมกันข้าม Task):** แหล่งความจริงเดียวสำหรับ `root_domain / subdomain / ip / service / app / endpoint` ภายใต้การดูแลของ Company โดยโปรแกรมเป็นผู้คำนวณความสัมพันธ์แม่-ลูกและ Deduplication key ส่วน Agent ทำหน้าที่ส่ง Raw observations เท่านั้น
- **Exploration graph (แยกตาม Task):** เส้นทางการให้เหตุผลและความคืบหน้าของ Task: โหนด `goal / intent / fact / finding / hint` เชื่อมต่อกันด้วย Edge `spawns / derived_from / yields / proves`
- **Anchors เชื่อมทั้งสองเข้าด้วยกัน:** `exploration_anchors(node_id, asset_id)` ผูก Intents, Facts และ Findings เข้ากับ Asset จริง ซึ่งเป็นรากฐานของ **Asset test coverage** และ Coverage graph

<div align="center">
  <img src="docs/assets/dual-graph-architecture.jpg" alt="apex Dual-Graph Architecture" width="860" />
</div>

### วงจรการทำงานของ Engine (The engine loop)

Engine ทำงานแบบ Event-driven: ทุกการเปลี่ยนแปลงบนกราฟจะปลุก Planner, Workers จองและรัน Intents, และการเขียนผลกลับจะกระตุ้นรอบถัดไปจนกว่า `prove_goal` จะปิด Task:

```mermaid
sequenceDiagram
  autonumber
  participant EV as graph-change debounce
  participant P as planner
  participant FR as frontier intent queue
  participant W as worker
  participant PX as recording proxy
  participant DB as dual graphs + activity

  EV-->>P: wake up
  P->>DB: read situation (graph_overview prefetch + coverage/scope)
  P->>FR: dispatch 0..N intents (with asset_ids)
  Note over P,FR: most wake-ups dispatch 0 (no new direction means done)
  W->>FR: claimNext claims one intent
  W->>DB: fetch the raw assets of the intent's asset_ids
  W->>PX: real tool execution (Kali / Bash / HTTP)
  PX-->>W: response (fully traced + CA verified)
  W->>DB: write back fact / asset / finding + per-step activity
  DB-->>EV: graph change
  EV-->>P: wake again (closed loop)
```

---

## ความสามารถหลัก (Features)

### หลักฐานที่ตรวจสอบได้ ไม่ใช่แค่ Chat Log
- **Recording MITM proxy (`:8788`)** พร้อม CA ที่สร้างขึ้นเอง: ดักจับคำสั่ง Bash/HTTP และผูกหลักฐานเข้ากับ Finding
- **Opt-in shared browser พร้อม Live View และ Take-over:** เปิดใช้งานด้วย `--shared-browser` เพื่อให้ Operator กด **Take over** ผ่านหน้าเว็บเมื่อเจอการยืนยันตัวตน แล้ว **Hand back** ให้ Agent ทำงานต่อในแท็บเดิม
- **Verified findings:** Finding จะเป็น `verified` ได้เมื่อมี Proof/Response ที่ผูกไว้และข้อความอ้างอิงตรงตามจริง (ถอดรหัส gzip/deflate ก่อนตรวจ)
- **Traffic replay & Vulnerability retest loop:** เล่นคำขอซ้ำได้จากหน้ารายละเอียดทราฟฟิก และมี `retester` agent คอยทดสอบซ้ำเพื่อปรับสถานะเป็น `Still reproducible / Fixed / Cannot confirm`
- **Reports and exports:** ส่งออกรายงาน Markdown, CSV, JSON และ Task archives โดยเก็บ Snapshot ทราฟฟิกแบบเข้ารหัส

### การควบคุมที่แม่นยำโดยไม่ทำให้ช้าลง
- **Interception gate:** ตรวจสอบ Tool Call ด้วยกฎ `string`, `regex` หรือ **argv prefix** (JSON array 1–8 tokens สำหรับ Bash เช่น `["git","push"]`) พร้อมบันทึกผู้ตัดสินใจ (`human`, `rule`, `model`, `system`)
- **Scope และ Target gate:** ปฏิเสธเป้าหมายที่ไม่ได้รับอนุญาต และแยกสิทธิ์ออกจาก Sandbox Egress List
- **Budgets & Noise governor:** จำกัดงบ Token/Turn และควบคุมอัตราคำขอต่อโฮสต์ (`quiet | balanced | aggressive`) พร้อม Jitter, Backoff บน 429/503 และ GET caching
- **Untrusted-output boundary:** เปิดใช้งานเป็นค่าเริ่มต้น ป้องกัน Prompt Injection ด้วย Nonce-tagged markers

### แพลตฟอร์มและส่วนขยาย
- **LLM profiles with failover & usage telemetry:** รองรับ Anthropic Messages, OpenAI Chat Completions, **OpenAI Responses API (`/v1/responses`)**, OpenAI-compatible gateways, Bedrock gateway และ Ollama พร้อมบันทึก `llm_usage`/`llm_records` ลง PostgreSQL และยิง probe ทดสอบเชื่อมต่อจริง
- **Optional Ghidra static analysis:** Sidecar วิเคราะห์ไบนารีผ่านเครื่องมือ `ghidra_*` (ดู [`docs/ghidra.th.md`](docs/ghidra.th.md))
- **Chat Bridge & Notifications:** รองรับ Telegram bridge และการแจ้งเตือนผ่าน Slack, Email, Telegram, Feishu, DingTalk, WeCom และ Webhook
- **Built-in Tools, Skills & MCP:** เครื่องมือไฟล์/เว็บในกรอบ workspace (`Read`, `Write`, `Edit`, `Glob`, `Grep`, `WebFetch`, `web_search`), ระบบ `Skill`/`list_skills` (อัปโหลด zip ได้), Live MCP (`mcp__*` ผ่าน HTTP/SSE/Stdio/Sandbox), Custom tools (`command`/`script`/`http`) และฐานความรู้ ATT&CK, CWE, WSTG

---

## โครงสร้าง Rust Workspace

โปรเจกต์ประกอบด้วย **35 Crates** (รวม **8 ไบนารี**):

| หมวดหมู่ | Crates |
| :--- | :--- |
| **ไบนารี (8)** | `apex-cli`, `apex-runner`, `apex-egress-proxy`, `apex-exec-wrap`, `apex-mcp-bridge`, `apex-nmap`, `apex-archive-check`, `apex-evidence-verify` |
| **เซิร์ฟเวอร์และฐานข้อมูล** | `apex-server`, `apex-db` (29 PostgreSQL migrations), `apex-config`, `apex-support` |
| **Agent Engine** | `apex-agent`, `apex-agent-core`, `apex-agent-exec`, `apex-sidequestion`, `apex-llmpolicy`, `apex-llmpool`, `apex-llmrec` |
| **ความปลอดภัยและ Sandbox** | `apex-intercept`, `apex-guard`, `apex-hardening`, `apex-sandbox`, `apex-egress` |
| **ทราฟฟิกและหลักฐาน** | `apex-traffic` (MITM, HAR, SOCKS5/UDP, HookVM), `apex-evidence`, `apex-archivestore`, `apex-report` |
| **ฐานความรู้และการเชื่อมต่อ** | `apex-knowledge`, `apex-enrich`, `apex-norma`, `apex-ghidra`, `apex-mcphttp`, `apex-chatbridge`, `apex-notify` |

---

## เอกสารเพิ่มเติม

ดูสารบัญเอกสารทั้งหมดกว่า 40 ไฟล์ได้ที่ **[`docs/README.md`](docs/README.md)** หรือเลือกอ่านเอกสารหลัก:
- **[`INSTALL.th.md`](INSTALL.th.md)** — คู่มือการติดตั้งและการแก้ปัญหาที่พบบ่อย
- **[`docs/ARCHITECTURE.th.md`](docs/ARCHITECTURE.th.md)** — แผนผังระดับโค้ดและ Trust boundaries
- **[`docs/OPS.th.md`](docs/OPS.th.md)** — ลำดับความสำคัญของการตั้งค่า การสำรองข้อมูล และการหมุนเวียนกุญแจ
- **[`docs/SANDBOX.th.md`](docs/SANDBOX.th.md)** — สถาปัตยกรรม Container Sandbox
- **[`SECURITY.th.md`](SECURITY.th.md)** — นโยบายและโมเดลความปลอดภัย
- **[`CONTRIBUTING.th.md`](CONTRIBUTING.th.md)** — แนวทางการร่วมพัฒนา
- **[`RSI.th.md`](RSI.th.md)** — ระบบการเรียนรู้และปรับปรุงตนเอง (RSI)
- **[`docs/FRONTEND_PARITY_REPORT.md`](docs/FRONTEND_PARITY_REPORT.md)** — รายงานเทียบความสอดคล้อง API/SSE ระหว่าง `web/` กับ `apex-server`

---

## สัญญาอนุญาตและข้อจำกัดความรับผิดชอบ

เผยแพร่ภายใต้สัญญาอนุญาต **Apache License 2.0** (ตามที่ระบุใน [`Cargo.toml`](Cargo.toml))

**`apex` เป็นเครื่องมือด้าน Offensive Security ใช้ทดสอบเฉพาะกับระบบที่คุณเป็นเจ้าของ หรือระบบที่ได้รับอนุญาตเป็นลายลักษณ์อักษรเท่านั้น ห้ามนำไปใช้สแกน โจมตี หรือเจาะระบบของผู้อื่นโดยไม่ได้รับอนุญาต ความรับผิดชอบทางกฎหมายทั้งหมดที่เกิดจากการใช้งานเครื่องมือนี้ตกเป็นของผู้ใช้งานแต่เพียงผู้เดียว**
