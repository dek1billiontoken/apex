<div align="center">

<img src="web/public/logo.svg" width="84" alt="โลโก้ apex / ARTEX" />

# `apex` (ARTEX)

**ระบบทดสอบเจาะระบบอัตโนมัติที่เก็บหลักฐานครบถ้วนทุกขั้นตอน**

แพลตฟอร์ม Offensive Security แบบ Multi-agent ที่โฮสต์ด้วยตนเอง (Self-hosted) ตัว Planner ทำหน้าที่สำรวจและวางแผน ส่วน Worker รันเครื่องมือจริง และทุกช่องโหว่ที่พบจะถูกผูกไว้กับ Asset และทราฟฟิก HTTP ที่ใช้พิสูจน์อย่างชัดเจน

[เริ่มต้นใช้งานอย่างรวดเร็ว](#เริ่มต้นใช้งานอย่างรวดเร็ว-quick-start) · [คู่มือการติดตั้ง](INSTALL.th.md) · [ภาพหน้าจอ](#ภาพหน้าจอ) · [หลักการทำงาน](#หลักการทำงาน) · [การติดตั้ง](#การติดตั้ง) · [การตั้งค่า](#การตั้งค่า) · [ความปลอดภัย](SECURITY.th.md)

</div>

---

`apex` / ARTEX เป็นแพลตฟอร์มทดสอบเจาะระบบอัตโนมัติที่ขับเคลื่อนด้วย LLM แบบ Self-hosted มันไม่ใช่แค่แชตบอทที่ครอบ Scanner ไว้เฉยๆ: ตัว Planner จะแตกเป้าหมายออกเป็น Intents, Workers จะลงมือปฏิบัติจริงด้วยเครื่องมือจริง และผลลัพธ์ทั้งหมดจะถูกเขียนกลับเข้าสู่ **กราฟที่เชื่อมโยงกันสองชุด**: ชุดแรกเก็บสิ่งที่รู้เกี่ยวกับเป้าหมาย และอีกชุดเก็บความคืบหน้าของการทดสอบ ทุก Finding สามารถแนบ Request และ Response ที่ดักจับได้จริงเป็นหลักฐาน และการกระทำอัตโนมัติทุกอย่างต้องผ่านกฎขอบเขต (Scope rules), ประตูอนุมัติ (Approval gates) และงบประมาณ (Budgets)

- **สำรวจจริง ไม่ใช่แค่แชต:** การแตกเป้าหมาย การส่งต่อ Intent การทำงานของ Worker และการเขียนผลกลับ ก่อตัวเป็นวงจรปิด (Closed loop) ที่เดินหน้าต่อไปจนกว่าเป้าหมายจะได้รับการพิสูจน์
- **สองกราฟ หนึ่ง Audit Trail:** **Asset graph** ที่ใช้ร่วมกันบอก *ว่ามีอะไรอยู่บ้าง*; **Exploration graph** ประจำแต่ละ Task บอก *ว่าลองอะไรไปแล้ว ได้ผลอะไร และทำไม* โดยมี Anchors เชื่อมทั้งสองเข้าด้วยกัน
- **Finding พร้อมหลักฐาน:** Recording MITM Proxy และ Browser Extension ช่วยดักจับทราฟฟิกจริง; Findings, ข้อความอ้างอิงหลักฐาน (Evidence quotes) และการทดสอบซ้ำ (Retests) ถูกผูกติดกับ Request/Response ที่แน่นอน
- **ทำงานอัตโนมัติอย่างมีเบรก:** รองรับการอนุมัติโดยมนุษย์ (Human-in-the-loop), กฎระดับ `argv` prefix, Scope/Deny gates, งบประมาณ Token และ Turn, ตัวควบคุมความดังต่อเป้าหมาย (Noise governor) และการกั้นขอบเขตผลลัพธ์จากเครื่องมือเพื่อป้องกัน Prompt Injection
- **Self-hosted และไม่ผูกติดกับโมเดล:** ไบนารีเดี่ยวที่ฝัง Next.js UI มาในตัว ใช้ PostgreSQL ร่วมกับ Endpoint ที่รองรับ Anthropic/OpenAI ของคุณเอง หรือ Ollama ในเครื่อง

---

> **ติดตั้งเป็นครั้งแรกใช่ไหม?** ดู [INSTALL.th.md](INSTALL.th.md) สำหรับการติดตั้งด้วย Docker เพียง 3 คำสั่ง การล็อกอินครั้งแรกด้วย Setup Token และวิธีแก้ปัญหาการติดตั้งที่พบบ่อย

## เริ่มต้นใช้งานอย่างรวดเร็ว (Quick start)

```bash
git clone https://github.com/BaaRai/ARTEX.git
cd ARTEX
cp .env.example .env            # ตั้งค่า POSTGRES_PASSWORD, ARTEX_RUNNER_TOKEN (และ LLM key ถ้ามี)
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d            # เริ่มทำงาน PostgreSQL, หน้า Panel และ Runner
```

ภาพ `artex-worker` และ `artex-egress-proxy` เป็นบริการแบบ `build-only` ซึ่ง Runner จะสร้างขึ้นใหม่สำหรับแต่ละ Task จาก Docker socket ดังนั้นการใช้ `docker compose up -d --build` เพียงอย่างเดียวจะไม่ Build ภาพทั้งสองนี้ และทำให้ Task แรกของระบบใหม่ล้มเหลวด้วยข้อผิดพลาด `No such image: artex-egress-proxy:local` (#900)

เปิดเบราว์เซอร์ไปที่ **http://localhost:8787** ในการเข้าใช้งานครั้งแรก หน้า `/setup` จะขอ One-time Setup Token ที่พิมพ์ออกมาตอนเริ่มระบบ:

```bash
docker compose logs artex | grep "Setup token"
```

> **สำหรับ Docker Desktop บน Windows และ macOS** ให้ซ้อนไฟล์ Desktop overlay เพื่อให้การแยกสิทธิ์ของ Agent ทำงานได้: รันคำสั่ง Build สองบรรทัดด้านบน แล้วเริ่มทำงานด้วย `docker compose -f docker-compose.yml -f docker-compose.desktop.yml up -d` มิฉะนั้นคอนเทนเนอร์หลักจะรีสตาร์ตวนลูปจากการทดสอบ Isolation self-test ไม่ผ่าน

> Multi-arch release images (`linux/amd64`, `linux/arm64`) เผยแพร่อยู่บน GitHub Container Registry ที่ `ghcr.io/baarai/artex` (ตั้งแต่ `0.7.1` สามารถ Pull ได้โดยไม่ต้องล็อกอิน)

---

## การหมุนเวียน Worker ข้ามหลาย Provider (Multi-provider workers)

ใน **System → LLM** ให้ตั้งค่าโปรไฟล์ที่ต้องการใช้ จากนั้นใน **System → Settings** ตั้งจำนวน Worker ที่ทำงานพร้อมกันอย่างน้อย **2** ก่อนเริ่ม Task และใน **System → Agents → Worker** ให้ตั้งค่าโมเดลเป็น "ตาม Task" (Follow the task)

เมื่อสร้าง Task ให้เลือกทั้งสองโปรไฟล์ใน **LLM config chain** จัดลำดับ และเปิดใช้งาน **Enable multi-LLM worker rotation** การหมุนเวียนจะสลับจ่าย Worker intents เป็น A, B, A, B ตามลำดับโดยไม่ขึ้นกับลำดับการเสร็จสิ้น หาก Provider ใดถูกคัดออกหรือโควตาหมด ระบบจะข้ามไปยังโปรไฟล์หลักของ Task และสามารถอัปเดตผ่าน API `PUT /api/tasks/{id}/llm` ด้วย `llm_rotate: true` พร้อมรายการ `llm_profile_ids` ได้

---

## ภาพหน้าจอ

| Tasks | Findings |
| :---: | :---: |
| ![Tasks](screenshots/tasks.png) | ![Findings](screenshots/findings.png) |

| Task execution: sessions and tool calls | Exploration graph |
| :---: | :---: |
| ![Execution](screenshots/sessions.png) | ![Exploration graph](screenshots/graph.png) |

| Asset coverage graph | Traffic recording |
| :---: | :---: |
| ![Asset coverage graph](screenshots/assets_test.png) | ![Traffic](screenshots/traffic.png) |

| Human-in-the-loop chat | Interception approvals |
| :---: | :---: |
| ![Chat](screenshots/chat.png) | ![Interception](screenshots/intercept.png) |

---

## หลักการทำงาน

### สถาปัตยกรรมกราฟคู่: Exploration Graph + Asset Graph

ระบบแยก *เป้าหมายคืออะไร* ออกจาก *การทดสอบคืบหน้าไปแค่ไหนแล้ว* ออกเป็นสองกราฟที่เป็นอิสระต่อกันและเชื่อมโยงด้วย Anchors:

- **Asset graph (ใช้ร่วมกันข้าม Task):** แหล่งความจริงเดียวสำหรับ `root_domain / subdomain / ip / service / app / endpoint` ภายใต้การดูแลของ Company โดยโปรแกรมเป็นผู้คำนวณความสัมพันธ์แม่-ลูกและ Deduplication key ส่วน Agent ทำหน้าที่ส่ง Raw observations เท่านั้น
- **Exploration graph (แยกตาม Task):** เส้นทางการให้เหตุผลและความคืบหน้าของ Task: โหนด `goal / intent / fact / finding / hint` เชื่อมต่อกันด้วย Edge `spawns / derived_from / yields / proves`
- **Anchors เชื่อมทั้งสองเข้าด้วยกัน:** `exploration_anchors(node_id, asset_id)` ผูก Intents, Facts และ Findings เข้ากับ Asset จริง ซึ่งเป็นรากฐานของ **Asset test coverage** และ Coverage graph

```mermaid
flowchart LR
  subgraph EG["Exploration graph (per-task · advance chain)"]
    direction TB
    G["goal"]
    I1["intent A"]
    F1["fact"]
    I2["intent B"]
    FD["finding (vulnerability)"]
    G -->|spawns| I1
    I1 -->|yields| F1
    F1 -->|derived_from| I2
    I2 -->|proves| FD
  end
  subgraph AG["Asset graph (globally shared · source of truth)"]
    direction TB
    RD["root_domain"]
    SD["subdomain"]
    SV["service"]
    EP["endpoint"]
    RD --> SD --> SV --> EP
  end
  I1 -. anchor .-> SD
  F1 -. anchor .-> SV
  I2 -. anchor .-> EP
  FD -. anchor .-> EP
```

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

### Attack Chains และหน่วยความจำร่วมของ Workers

Planner เก็บ **Todolist ประจำ Task ข้ามรอบการปลุก** เพื่อบันทึก Attack Chain แบบหลายขั้นตอนและจ่ายงานขั้นถัดไปเมื่อ Fact ที่เป็นเงื่อนไขเบื้องต้นครบถ้วนแล้ว นอกจากนี้ Workers ยังสามารถค้นหา Execution traces ของกันและกันผ่าน `search_all_worker_traces`, `list_worker_traces` และ `get_worker_trace` ได้

---

## ความสามารถหลัก (Features)

### หลักฐานที่ตรวจสอบได้ ไม่ใช่แค่ Chat Log
- **Recording MITM proxy (`:8788`)** พร้อม CA ที่สร้างขึ้นเอง: ดักจับคำสั่ง Bash/HTTP และผูกหลักฐานเข้ากับ Finding
- **Browser extension (`extension/`):** ใช้สำหรับเป้าหมายที่ต้องล็อกอิน (รองรับ CAPTCHA, Email OTP, 2FA) เพื่อส่งทราฟฟิกเข้า `POST /api/traffic/ingest`
- **Opt-in shared browser พร้อม Live View และ Take-over:** เปิดใช้งานด้วย `-shared-browser` หรือ `ARTEX_SHARED_BROWSER=true` เพื่อให้ Operator กด **Take over** ผ่านหน้าเว็บเมื่อเจอการยืนยันตัวตน แล้ว **Hand back** ให้ Agent ทำงานต่อในแท็บเดิม
- **Verified findings:** Finding จะเป็น `verified` ได้เมื่อมี Proof/Response ที่ผูกไว้และข้อความอ้างอิงตรงตามจริง (ถอดรหัส gzip/deflate ก่อนตรวจ)
- **Traffic replay & Vulnerability retest loop:** เล่นคำขอซ้ำได้จากหน้ารายละเอียดทราฟฟิก และมี `retester` agent คอยทดสอบซ้ำเพื่อปรับสถานะเป็น `Still reproducible / Fixed / Cannot confirm`
- **Reports and exports:** ส่งออกรายงาน Markdown, CSV, JSON และ Task archives โดยเก็บ Snapshot ทราฟฟิกแบบเข้ารหัส

### การควบคุมที่แม่นยำโดยไม่ทำให้ช้าลง
- **Interception gate:** ตรวจสอบ Tool Call ด้วยกฎ `string`, `regex` หรือ **argv prefix** (JSON array 1–8 tokens สำหรับ Bash เช่น `["git","push"]`) พร้อมบันทึกผู้ตัดสินใจ (`human`, `rule`, `model`, `system`)
- **Scope และ Target gate:** ปฏิเสธเป้าหมายที่ไม่ได้รับอนุญาต และแยกสิทธิ์ออกจาก Sandbox Egress List
- **Budgets:** จำกัดงบ Token/Turn ด้วย `ARTEX_TASK_BUDGET_TOKENS`, `ARTEX_TASK_BUDGET_TURNS`, `ARTEX_INTENT_BUDGET_TOKENS` และ `ARTEX_INTENT_BUDGET_TURNS` พร้อมโหมด Forced wrap-up
- **Noise governor:** `ARTEX_NOISE_PROFILE=quiet|balanced|aggressive` ควบคุมอัตราคำขอต่อโฮสต์ Jitter, Backoff บน 429/503 และ GET caching
- **Untrusted-output boundary:** เปิดใช้งานเป็นค่าเริ่มต้น ป้องกัน Prompt Injection ด้วย Nonce-tagged markers (ปิดได้ด้วย `ARTEX_UNTRUSTED_BOUNDARY=0`)

### แพลตฟอร์มและส่วนขยาย
- **Asset graph & ScopeSentry sync:** รองรับการนำเข้า Asset จาก ScopeSentry และแสดงผล Coverage graph
- **LLM profiles with failover:** รองรับ Anthropic, OpenAI, OpenAI-compatible gateways, Bedrock gateway และ Ollama
- **Optional Ghidra static analysis:** Sidecar วิเคราะห์ไบนารีผ่านเครื่องมือ `ghidra_*` (ดู [`docs/ghidra.th.md`](docs/ghidra.th.md))
- **Web search, MCP servers, Skills, Memory & Workspace:** รองรับ Brave, Tavily, Keenable และ MCP แบบ HTTP/SSE/Stdio

---

## การติดตั้งและการตั้งค่า

ดูขั้นตอนการติดตั้งทั้งหมดได้ใน [INSTALL.th.md](INSTALL.th.md) และรายละเอียดการตั้งค่าขั้นสูงใน:
- **[`docs/OPS.th.md`](docs/OPS.th.md)** — ลำดับความสำคัญของการตั้งค่า การสำรองข้อมูล และการหมุนเวียนกุญแจ
- **[`docs/SANDBOX.th.md`](docs/SANDBOX.th.md)** — สถาปัตยกรรม Container Sandbox (`ARTEX_SANDBOX=required`)
- **[`docs/ARCHITECTURE.th.md`](docs/ARCHITECTURE.th.md)** — แผนผังระดับโค้ดและ Trust boundaries
- **[`docs/task-archive-storage.th.md`](docs/task-archive-storage.th.md)** — การเก็บ Task archive บน S3

### การพัฒนาและทดสอบ (Development)

```bash
./dev.sh    # backend(:8787) + traffic proxy(:8788) + frontend next dev(:5173) → http://localhost:5173
```

- ตรวจสอบ CI ในเครื่อง: `./scripts/verify.sh` (เพิ่ม `--full` สำหรับ `-race` และ static web build; เพิ่ม `--security` สำหรับ `govulncheck`)

---

## สัญญาอนุญาตและข้อจำกัดความรับผิดชอบ (AGPL-3.0)

โปรเจกต์นี้เผยแพร่ภายใต้สัญญาอนุญาต **GNU Affero General Public License v3.0 (AGPL-3.0)** ดูรายละเอียดในไฟล์ [LICENSE](LICENSE)

**`apex` / ARTEX เป็นเครื่องมือด้าน Offensive Security ใช้ทดสอบเฉพาะกับระบบที่คุณเป็นเจ้าของ หรือระบบที่ได้รับอนุญาตเป็นลายลักษณ์อักษรเท่านั้น ห้ามนำไปใช้สแกน โจมตี หรือเจาะระบบของผู้อื่นโดยไม่ได้รับอนุญาต ความรับผิดชอบทางกฎหมายทั้งหมดที่เกิดจากการใช้งานเครื่องมือนี้ตกเป็นของผู้ใช้งานแต่เพียงผู้เดียว**
