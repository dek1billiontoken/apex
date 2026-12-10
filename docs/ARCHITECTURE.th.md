# สถาปัตยกรรม `apex` / ARTEX (คู่มือระดับโค้ด)

ส่วน [Architecture](https://github.com/BaaRai/ARTEX#architecture) ใน README แสดงแผนภาพคอมโพเนนต์และภาพรวมระดับสูง เอกสารนี้บันทึกแผนผังระดับโค้ด การไหลของการทำงาน และขอบเขตความน่าเชื่อถือ (Trust boundaries) ที่อาจมองข้ามได้ง่ายเมื่ออ่านแต่ละแพ็กเกจแยกกัน

## 1. กราฟทั้งสอง (The two graphs)

ระบบเก็บกราฟที่เชื่อมโยงกันสองชุดไว้ใน PostgreSQL (`db/schema.sql`):

| กราฟ | ตอบคำถามว่า | ตารางหลัก | โค้ด |
| :--- | :--- | :--- | :--- |
| **Asset graph** | *มีอะไรอยู่บ้าง?* | `companies`, `company_scope`, `assets`, `task_scope` | `db/assets.go`, `db/companies.go`, `db/company_scope.go`, `db/task_assets.go` |
| **Exploration graph** | *ลองทำอะไรไปแล้ว ได้ผลอย่างไร และทำไม?* | `explorations`, `exploration_nodes`, `activity`, `intent_*`, `coverage_*` | `db/exploration.go`, `db/coverage_ledger.go`, `db/finding_assets.go` |

Anchors ผูก Finding เข้ากับ Assets ที่ใช้พิสูจน์ (`db/finding_assets.go`) ส่วน Snapshot ของทราฟฟิกถูกจัดเก็บแยกและอ้างอิงจาก Findings (`db/finding_traffic.go`, `db/finding_traffic_archive.go`, `traffic/archive.go`)

`db.Open` จะรัน `schema.sql` แบบ idempotent ทุกครั้งที่เริ่มทำงาน จากนั้นจึงรัน Migration แบบมีเลขลำดับจาก `db/migrations/*.sql` โดยบันทึกชื่อและ SHA-256 ลงใน `schema_migrations` ทั้งนี้ Migration ที่เผยแพร่แล้วจะไม่ถูกแก้ไขย้อนหลัง แต่จะแก้ไปข้างหน้าด้วยไฟล์ใหม่เสมอ

## 2. แผนผังแพ็กเกจ (Package map)

| แพ็กเกจ / Crate | ความรับผิดชอบ | หมายเหตุ |
| :--- | :--- | :--- |
| `cmd/artex` (`apex`) | จุดเริ่มต้นของ Process | Flags (`-addr`, `-data`, `-proxy`), Startup config snapshot, Signal handling, Graceful drain |
| `config` (`apex-config`) | อ่านไฟล์ Config + Env | `Path`, `Load`, `PostgresDSN`, `SkillDir`, `KeyDir`, `Redact` (Env ชนะไฟล์) |
| `db` (`apex-db`) | Persistence ทั้งหมด | `DB`, Stores ที่เป็นอิสระจาก Manager; คอลัมน์ลับเข้ารหัส AES-256-GCM ใน `secrets.go` |
| `agent` (`apex-agent`) | บทบาท LLM และเครื่องมือ | `goals`, `planner`, `worker`, `mainagent`, `retester`; `ToolSet` ใน `tools.go`; `toolcatalog.go` |
| `server` (`apex-server`) | HTTP API + Orchestration | Router (~270 routes), `Manager`, `Engine`, JWT auth, SSE broadcaster |
| `traffic` (`apex-traffic`) | Recording proxy | MITM proxy, Replay, Rewrite rules, Body archive (SQLite FTS5) |
| `evidence` (`apex-evidence`) | คลังหลักฐาน | Snapshot Request/Response ที่ผูกกับ Findings |
| `intercept` (`apex-intercept`) | ประตูอนุมัติ (Approval gate) | Judge, Argv grammar, Target gate, Pins, Risk scoring (`PreToolUse` hook) |
| `guard` (`apex-guard`) | การเชื่อม Hook | ผูกการตัดสินใจของ `intercept` เข้ากับ Hook registry; `NewTargetOnly` สำหรับ Planner/MainAgent |
| `egress` (`apex-egress`) | ตัวคุมความดัง (Noise governor) | Token bucket ต่อโฮสต์, Jitter, Concurrency caps, Backoff 429/503 (ค่าเริ่มต้นเป็น Passthrough) |
| `llmpool` / `llmrec` | Provider pool / Recorder | การหมุนเวียน (Rotation), Health, Usage + การบันทึก Wire ดิบ |
| `mcphttp` (`apex-mcphttp`) | MCP client | HTTP/SSE transport สำหรับ Remote MCP servers |
| `notify` (`apex-notify`) | การแจ้งเตือนขาออก | Email, Webhook, Telegram, Slack, Feishu, DingTalk, WeCom พร้อม Masking และ SSRF guards |
| `report` (`apex-report`) | สร้างรายงาน | ส่งออก Findings เป็น Markdown, CSV และ JSON |
| `sidequestion` | ระบบถามแทรก `/btw` | ถาม Operator ระหว่างรันหรือถามแทรกจาก Context Snapshot |
| `skills/` | นิยามสกิล | หนึ่ง `SKILL.md` ต่อหนึ่งโฟลเดอร์ย่อย โหลดจาก `SkillDir()` |

Frontend อยู่ใน `web/` (Next.js 16, React 19) และถูกฝังลงในไบนารีเมื่อคอมไพล์

## 3. การทำงานแบบ End-to-End: Goal → Finding พร้อมหลักฐาน

1. **การสร้าง Task:** `server.createTask` → `Manager.CreateTaskWithOptions` บันทึก Task, ขอบเขต และเป้าหมายตั้งต้น พร้อมสร้าง Exploration graph (`db/tasks.go`)
2. **การเริ่ม Loop:** `Engine.Run` (`server/engine.go`) เริ่ม Planner loop และ Worker goroutines/tasks จำนวน $N$ ตัวภายใต้ Context ของ Task
3. **การแตกเป้าหมาย:** บทบาท `goals` เขียน Goals และ Operation constraints ผ่าน `set_goals` / `set_constraints`
4. **การวางแผน:** `Planner.Plan` (`agent/planner.go`) อ่านสถานะ คิวรี Asset graph ตัดสิน Goal และสร้าง Intents (`addOneIntent`) โดยทุก Intent เป็นโหนดใน Exploration graph
5. **การปฏิบัติการ:** `Worker.Execute` (`agent/worker.go`) จอง Intent รันเครื่องมือผ่าน Guard hooks และเขียน Facts กลับเข้ากราฟ
6. **เครื่องมือและทราฟฟิก:** Shell และ HTTP/WebFetch วิ่งผ่าน Recording proxy และ Egress governor โดย HTTP client ของแพลตฟอร์มใช้ `intercept.PinnedDialer` และ `intercept.RedirectCheck` เพื่อตรวจซ้ำเมื่อมีการ Redirect หรือตอน Dial จริง (หากวิ่งผ่าน Proxy จะตรวจ Pin ด้วยชื่อเท่านั้นเพราะ Proxy เป็นผู้เปิด Socket เอง)
7. **Findings:** `addFinding` บันทึก Severity, Class, Confidence และ Asset references; `db/findings.go` ทำ Deduplication และผูกหลักฐานจากทราฟฟิก (`traffic/evidence.go`, `db/finding_traffic.go`)
8. **การปิดงาน:** `prove_goal` ทำเครื่องหมายว่า Goal บรรลุแล้ว เมื่อครบทุก Goal Task จะปิดตัวลง (`goal_met` ถูกปิดไว้โดยค่าเริ่มต้นเพื่อป้องกันการข้ามการพิสูจน์)

## 4. การควบคุมการทำงาน (Execution Control)

- **Per-task context:** การ Pause/Cancel/Kill แนบสาเหตุผ่าน `context.WithCancelCause` เพื่อให้ Activity trace บันทึกได้ว่าใครเป็นผู้สั่งหยุด
- **Per-intent control:** UI สามารถ Pause/Cancel เฉพาะ Intent ได้; `steerBox` เข้าคิวคำสั่งปรับทิศทางจาก Planner ที่ Worker `PreToolUse` hook จะอ่านก่อนเรียกเครื่องมือถัดไป
- **Delete barrier:** `Engine.BeginDelete` ติดตั้ง Barrier แบบ Atomic เพื่อปฏิเสธการเขียนใหม่หลังเริ่มลบ และรอให้ Writer ที่ค้างอยู่ทำงานเสร็จ
- **Quiet mode:** เมื่อ Open-goal fingerprint ไม่เปลี่ยน ระบบจะระงับรอบ Planner ที่ซ้ำซ้อนระหว่างที่ยังมีงานค้าง

## 5. ขอบเขตความน่าเชื่อถือ (Trust Boundaries)

| ขอบเขต | การอิมพลีเมนต์ |
| :--- | :--- |
| **Tool output → model** | Nonce-tagged markers รอบผลลัพธ์เครื่องมือ (เปิดเป็นค่าเริ่มต้น; ปิดด้วย `ARTEX_UNTRUSTED_BOUNDARY=0`) ดู `agent/untrusted_boundary.go` |
| **Command → host** | กฎ Allow จับคู่ Simple command ของ Bash ที่มี Prefix ตรงตามลำดับเท่านั้น (Pipeline, Redirection, Wrapper เช่น `env`, `sudo`, `xargs`, `find -exec`, `sh -c` จะไม่ได้รับ Allow ต่อ) ส่วน Deny และ Ask ตรวจลึกเข้าไปใน Wrapper และ Pipeline ด้วย |
| **URL → network** | Target gate + `PinnedDialer` + `RedirectCheck`: ตรวจ Scope กับ DNS ที่ Resolve ใหม่ ณ เวลา Dial |
| **Secrets → disk/log** | `db/secrets.go` เข้ารหัสคอลัมน์ลับด้วย AES-256-GCM แยก Nonce ต่อค่า และ AAD `table.column`; `jwt.key` อยู่ใน `KeyDir()` เท่านั้น และ Log พิมพ์เฉพาะ `config.Redact(dsn)` |
| **Approval → audit** | ทุกการตัดสินใจบันทึกผู้ทำ (`jwtSubject`), แหล่งที่มา และคำตัดสิน ตรวจสอบได้ที่ `/api/intercept/history` |

## 6. การตัดสินใจเชิงสถาปัตยกรรม (ADRs)

- **ADR-001 — Nonce-tagged untrusted output:** ครอบผลลัพธ์เครื่องมือด้วย Nonce ประจำรอบ แทนการไว้ใจให้โมเดลแยกแยะคำสั่งกับข้อมูลเอง
- **ADR-002 — Pin at dial time:** การตรวจ URL อย่างเดียวไม่พอเพราะ DNS อาจเปลี่ยนระหว่าง Hook กับการเชื่อมต่อจริง จึงต้อง Resolve ใหม่และเชื่อมต่อเฉพาะ IP ที่เทียบแล้ว
- **ADR-003 — AES-GCM with per-column AAD:** ผูก Ciphertext เข้ากับชื่อตารางและคอลัมน์ เพื่อไม่ให้ย้ายค่าเข้ารหัสข้ามฟิลด์ได้
