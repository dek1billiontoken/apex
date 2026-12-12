# สารบัญเอกสารโปรเจกต์ `apex` (Documentation Index)

รวมเอกสารทางเทคนิค คู่มือการติดตั้ง สถาปัตยกรรม และแนวทางปฏิบัติทั้งหมดของโปรเจกต์ `apex`

[กลับหน้าหลัก (EN)](../README.md) · [กลับหน้าหลัก (TH)](../README.th.md)

---

## 1. เริ่มต้นใช้งานและภาพรวม (Getting Started)

| เอกสาร | รายละเอียด |
| :--- | :--- |
| [`README.th.md`](../README.th.md) | ภาพรวมโปรเจกต์ สถาปัตยกรรมกราฟคู่ และความสามารถหลัก |
| [`INSTALL.th.md`](../INSTALL.th.md) | คู่มือการติดตั้ง การตั้งค่าเริ่มต้น และการแก้ปัญหาที่พบบ่อย |
| [`CONTRIBUTING.th.md`](../CONTRIBUTING.th.md) | แนวทางการร่วมพัฒนาและมาตรฐานโค้ด |
| [`SECURITY.th.md`](../SECURITY.th.md) | โมเดลความปลอดภัยและการรายงานช่องโหว่ |
| [`RSI.th.md`](../RSI.th.md) | ระบบการเรียนรู้และปรับปรุงตนเอง (Recursive Self-Improvement) |
| [`install-video-script.th.md`](install-video-script.th.md) | สคริปต์วิดีโอแนะนำการติดตั้ง |

---

## 2. สถาปัตยกรรมและการปฏิบัติการ (Architecture & Operations)

| เอกสาร | รายละเอียด |
| :--- | :--- |
| [`ARCHITECTURE.th.md`](ARCHITECTURE.th.md) | แผนผังสถาปัตยกรรมระดับโค้ดและ Trust boundaries |
| [`FRONTEND_PARITY_REPORT.md`](FRONTEND_PARITY_REPORT.md) | รายงานตรวจความสอดคล้อง API/SSE/Branding ระหว่าง `web/` กับ `apex-server` |
| [`OPS.th.md`](OPS.th.md) | การปฏิบัติการ ลำดับความสำคัญของการตั้งค่า การสำรองข้อมูล และการหมุนเวียนกุญแจ |
| [`local-systemd-deployment.th.md`](local-systemd-deployment.th.md) | การติดตั้งและรันด้วย systemd บนเครื่องเซิร์ฟเวอร์ |
| [`task-archive-storage.th.md`](task-archive-storage.th.md) | การจัดเก็บและกู้คืน Task archive |
| [`context-telemetry.th.md`](context-telemetry.th.md) | ระบบเก็บข้อมูล Telemetry ของบริบท LLM |
| [`maas-cache-affinity.th.md`](maas-cache-affinity.th.md) | การจัดการ Cache affinity สำหรับ MaaS / LLM Providers |

---

## 3. Sandbox, ความปลอดภัย และการควบคุมขอบเขต (Isolation & Guardrails)

| เอกสาร | รายละเอียด |
| :--- | :--- |
| [`SANDBOX.th.md`](SANDBOX.th.md) | สถาปัตยกรรม Container Sandbox |
| [`sandbox-runtime-evaluation.th.md`](sandbox-runtime-evaluation.th.md) | การประเมิน Sandbox Runtime แบบต่างๆ |
| [`bubblewrap-backend-plan.th.md`](bubblewrap-backend-plan.th.md) | แผนการรองรับ Bubblewrap backend |
| [`MCP-CONTAINERS.th.md`](MCP-CONTAINERS.th.md) | การรัน MCP servers ภายในคอนเทนเนอร์ |
| [`network-access.th.md`](network-access.th.md) | การควบคุมการเข้าถึงเครือข่ายและ Egress |
| [`managed-execution-scope-and-audit.th.md`](managed-execution-scope-and-audit.th.md) | ขอบเขตการรันแบบควบคุมและการตรวจสอบย้อนหลัง (Audit) |
| [`runtime-script-targets.th.md`](runtime-script-targets.th.md) | การตรวจสอบเป้าหมายในสคริปต์ขณะรัน |
| [`operator-advisory-review.th.md`](operator-advisory-review.th.md) | ระบบรีวิวและอนุมัติคำแนะนำโดย Operator |

---

## 4. ระบบทราฟฟิกและหลักฐาน (Traffic Proxy & Evidence)

| เอกสาร | รายละเอียด |
| :--- | :--- |
| [`vulnerability-traffic-evidence.th.md`](vulnerability-traffic-evidence.th.md) | การผูกหลักฐานทราฟฟิกเข้ากับช่องโหว่ (Findings) |
| [`traffic-har.th.md`](traffic-har.th.md) | การบันทึกและส่งออกทราฟฟิกในรูปแบบ HAR |
| [`traffic-rewrite-rules.th.md`](traffic-rewrite-rules.th.md) | กฎการแก้ไขทราฟฟิกอัตโนมัติ (Rewrite rules) |
| [`traffic-tamper-hooks.th.md`](traffic-tamper-hooks.th.md) | การเขียน Tamper hooks ด้วย HookVM |
| [`traffic-socks5.th.md`](traffic-socks5.th.md) | การใช้งาน SOCKS5 proxy |
| [`traffic-socks5-udp.th.md`](traffic-socks5-udp.th.md) | การรองรับ SOCKS5 UDP relay |
| [`traffic-transparent.th.md`](traffic-transparent.th.md) | โหมด Transparent proxy |
| [`scanner-user-agent.th.md`](scanner-user-agent.th.md) | การกำหนด User-Agent สำหรับเครื่องมือสแกน |

---

## 5. เอเจนต์ เครื่องมือเสริม และการเชื่อมต่อ (Agents & Integrations)

| เอกสาร | รายละเอียด |
| :--- | :--- |
| [`browser-navigation.th.md`](browser-navigation.th.md) | การควบคุมเบราว์เซอร์และการสลับมือกับ Operator |
| [`chat-bridge.th.md`](chat-bridge.th.md) | การเชื่อมต่อ Chat Bridge (เช่น Telegram) |
| [`ghidra.th.md`](ghidra.th.md) | การวิเคราะห์ไบนารีด้วย Ghidra sidecar |
| [`rsi-lessons.th.md`](rsi-lessons.th.md) | การจัดการบทเรียน (Lessons) จากการทำงานของ Agent |
| [`ai-pr-review-technology.th.md`](ai-pr-review-technology.th.md) | แนวคิดและเทคโนโลยี AI PR Review |

---

## 6. เอกสารประจำโมดูลย่อย (Module Docs)

- **Egress Guard:** [`egress-guard/README.th.md`](../egress-guard/README.th.md)
- **Hardening:** [`hardening/README.th.md`](../hardening/README.th.md)
- **Knowledge Base (ATT&CK / CWE / WSTG):** [`knowledge/README.th.md`](../knowledge/README.th.md)
- **Side Question:** [`sidequestion/README.th.md`](../sidequestion/README.th.md) · [`CONTEXT_BUDGET.th.md`](../sidequestion/CONTEXT_BUDGET.th.md) · [`VALIDATION.th.md`](../sidequestion/VALIDATION.th.md)
- **Wordlists:** [`wordlists/README.th.md`](../wordlists/README.th.md)
- **Scripts:** [`benchmark`](../scripts/benchmark/README.th.md) · [`sql`](../scripts/sql/README.th.md) · [`submission_review`](../scripts/submission_review/README.th.md)
