# Telemetry ขนาดของ LLM Context (P3.5 Phase A)

Telemetry แบบวัดเฉพาะขนาดต่อการเรียกจะทำงานในทุกการเรียก `Stream` และ `Complete` ของ `llmrec` โดย **เปิดใช้งานเป็นค่าเริ่มต้น**; สามารถปิดอย่างชัดเจนด้วย `ARTEX_CONTEXT_TELEMETRY=0|false|off|no` ซึ่งจะไม่มีการวัดขนาดคำขอและไม่มีการเขียนแถวลง PostgreSQL

เฟสนี้วัดองค์ประกอบของ context โดยไม่เปลี่ยนแปลง prompt, นโยบายการบีบอัด (compaction policy) หรือพฤติกรรมของโมเดล เพื่อให้สามารถประเมินเฟส B (`ARTEX_BOUNDED_CONTEXT`) และเฟส C (`ARTEX_CACHE_PREFIX` / `ARTEX_COMPACTION_MEMO`) เทียบกับตัวเลขจริงก่อน

## การตั้งค่า

| ตัวแปรสภาพแวดล้อม | ค่าที่ใช้ได้ | ค่าเริ่มต้น |
|---|---|---|
| `ARTEX_CONTEXT_TELEMETRY` | `0`, `false`, `off`, `no` เพื่อปิดใช้งาน (ไม่สนตัวพิมพ์เล็ก-ใหญ่); ค่าอื่นใด หรือไม่ตั้งค่า จะเปิดใช้งานไว้ | on |

Telemetry ทำงานแยกจาก `llm_record` (`recordBodies`): มันยังคงทำงานแม้ว่าการบันทึก request/response body แบบเต็มจะถูกปิดอยู่ และ **ไม่เก็บเนื้อหาของ prompt, tool หรือ message** — เก็บเฉพาะความยาวเป็นไบต์, จำนวนนับ, การใช้ token และ metadata เท่านั้น

### การหยุด, การเก็บรักษา และต้นทุนการเขียน

ขณะที่ telemetry เปิดอยู่ (ค่าเริ่มต้น) การเรียก LLM แต่ละครั้งจะเพิ่มการ `INSERT` ขนาดเบา 1 ครั้งลงใน `llm_context` (~200 ไบต์/แถว รวม index entries ไม่มี body) ดังนั้นตารางจะโตขึ้นหนึ่งแถวต่อการเรียก completion หนึ่งครั้ง ตั้งค่า `ARTEX_CONTEXT_TELEMETRY=0` (แล้วรีสตาร์ท) เมื่อเสร็จสิ้นการเก็บข้อมูลเพื่อหยุดการเขียนและการวัดขนาดทั้งหมด หรือล้างแถวเก่าเป็นระยะ:

```sql
DELETE FROM llm_context WHERE ts < now() - interval '30 days';
```

## ความหมายของการวัดผล (`llmrec.MeasureContext`)

ทุกการเรียก `Stream` และ `Complete` ที่เปิดใช้งานจะวัด `llm.CompletionRequest` ที่ประกอบเสร็จแล้วทันทีก่อนส่งให้ inner provider และบันทึกหนึ่งแถวลงใน `llm_context` (migration `0009_llm_context.sql`) เมื่อเสร็จสิ้นหรือเกิดข้อผิดพลาด:

- **`system_static_bytes` และ `system_dynamic_bytes`**:
  - `CompletionRequest.System` ของ `norma` เป็น slice ของ segment ที่ `llm.joinSystem` จะ trim (`strings.TrimSpace`), ตัดอันที่ว่างทิ้ง และเชื่อมด้วยบรรทัดว่าง (`"\n\n"`) `MeasureContext` ใช้กฎ trim, drop-empty และ join ด้วย `"\n\n"` แบบเดียวกันทุกประการต่อแต่ละ slice
  - เมื่อ `DynamicBoundary > 0`, `System` จะถูกแบ่งที่ `b = min(DynamicBoundary, len(System))`: `System[:b]` วัดลงใน `system_static_bytes` และ `System[b:]` วัดลงใน `system_dynamic_bytes`
  - เมื่อ `DynamicBoundary <= 0` จะไม่มีการแบ่ง cache ที่ provider มองเห็นได้ ดังนั้น `System` ทั้ง slice จะถูกวัดเป็นบล็อกเดียวใน `system_static_bytes` และ `system_dynamic_bytes` จะเป็น `0`
  - **เหตุผลของการเลือกนี้**: การวางบล็อกเดี่ยวที่ไม่ได้แบ่งไว้ใน `system_static_bytes` ทำให้มั่นใจได้ว่า `system_static_bytes + system_dynamic_bytes` จะเท่ากับขนาดไบต์ของ system ทั้งหมดเสมอ และ `system_dynamic_bytes` จะวัดเฉพาะส่วนที่อยู่หลัง cache breakpoint เท่านั้น Boundary นี้ครอบคลุมทุก segment ของ agent (`agent/deferred.go` ตั้งค่าเป็น `len(system)`; goal decomposer ตั้งเป็น 1 สำหรับ segment เดียวของมัน) โดย planner, worker, chat และ main agent จะเปิดใช้ untrusted-output boundary (เปิดเป็นค่าเริ่มต้น) ดังนั้น 1 segment ที่อยู่หลัง boundary คือหมายเหตุคงที่ที่ `norma` ต่อท้ายให้ (ประมาณ 270 ไบต์) ส่วน goal decomposer ไม่ได้เปิดใช้ `system_dynamic_bytes` จึงเป็น 0 และการแยก worker แบบ opt-in ของ `ARTEX_CACHE_PREFIX` ก็จะย้ายส่วนท้ายต่อ intent ไปไว้หลัง boundary ด้วยเช่นกัน
- **`tool_count` และ `tools_bytes`**: `len(req.Tools)` และ `len(json.Marshal(req.Tools))` (`0` เมื่อไม่มี tools) โดย `encoding/json` ของ Go จะเรียงลำดับ key ของ map อย่างแน่นอน
- **`message_count`, `messages_user_bytes`, `messages_assistant_bytes`, `messages_other_bytes`, `last_message_bytes`**: `llm.Message` แต่ละอันถูกวัดด้วย `len(json.Marshal(msg))` และรวมสะสมตาม role (`user`, `assistant` หรืออื่นๆ); `last_message_bytes` คือขนาดไบต์หลัง serialize ของข้อความสุดท้าย
- **`tool_result_bytes`**: ความยาวไบต์หลัง serialize ของบล็อกเนื้อหา `tool_result` ภายในข้อความ รายงานเป็น **ส่วนย่อยเชิงข้อมูล** ของ `messages_user_bytes` (ไม่นำไปบวกเพิ่มในตัวหารของการแบ่งส่วน เพื่อเลี่ยงการนับซ้ำ)

### การคำนวณสัดส่วน Token ตามสัดส่วนไบต์ (Pro-rata token attribution)

แทนที่จะต้องใส่ tokenizer ของทุก provider ระบบจะคำนวณสัดส่วนของ `input_tokens` จริงของแต่ละส่วนต่อการเรียกตามสัดส่วนขนาดไบต์:

```text
total_bytes(call) = system_static_bytes + system_dynamic_bytes + tools_bytes
                  + messages_user_bytes + messages_assistant_bytes + messages_other_bytes

share(section) = SUM(input_tokens * (section_bytes / total_bytes))
               / SUM(input_tokens)          -- over calls with total_bytes > 0 and input_tokens > 0
```

สัดส่วนทั้ง 6 ส่วนจะรวมกันได้ `1.0` และ `cache_read_ratio = SUM(cache_read) / NULLIF(SUM(input_tokens), 0)` (ใน ARTEX/Norma ค่า `input_tokens` ได้รวม cached tokens เข้าไว้แล้ว)

## การสืบค้นและการรวมผล (Querying & Aggregation)

### HTTP endpoint (ต้องใช้ admin JWT, ยังไม่มี UI ในเฟส A)

```text
GET /api/llm/context/summary?days=30&top=20&task=<optional-task-id>
```

คืนค่า `enabled`, `by_worker_model` (จำนวนครั้งที่เรียก, ผลรวม, `cache_read_ratio`, `input_p50`/`p90`/`p99`/`max`, ขนาดเฉลี่ยของ tool/message/last-message และ `shares` ตามสัดส่วน) และ `top_tasks` เรียงตาม `input_tokens` รวม

### คำสั่ง SQL แบบ Standalone (`psql`)

```sql
WITH base AS (
    SELECT *,
           (system_static_bytes + system_dynamic_bytes + tools_bytes
            + messages_user_bytes + messages_assistant_bytes + messages_other_bytes) AS total_bytes
    FROM llm_context
    WHERE ts >= now() - interval '30 days'
)
SELECT COALESCE(NULLIF(worker,''), '(unknown)') AS worker,
       COALESCE(NULLIF(model,''), '(unknown)')  AS model,
       COUNT(*)                                  AS calls,
       SUM(input_tokens)                         AS input_tokens,
       ROUND((SUM(cache_read)::numeric / NULLIF(SUM(input_tokens), 0))::numeric, 3) AS cache_read_ratio,
       PERCENTILE_CONT(0.50) WITHIN GROUP (ORDER BY input_tokens) AS p50_input,
       PERCENTILE_CONT(0.90) WITHIN GROUP (ORDER BY input_tokens) AS p90_input,
       PERCENTILE_CONT(0.99) WITHIN GROUP (ORDER BY input_tokens) AS p99_input,
       ROUND((SUM(CASE WHEN total_bytes > 0 AND input_tokens > 0 THEN input_tokens * (system_static_bytes::double precision / total_bytes) ELSE 0 END)
             / NULLIF(SUM(CASE WHEN total_bytes > 0 AND input_tokens > 0 THEN input_tokens::double precision ELSE 0 END), 0))::numeric, 3) AS share_sys_static,
       ROUND((SUM(CASE WHEN total_bytes > 0 AND input_tokens > 0 THEN input_tokens * (system_dynamic_bytes::double precision / total_bytes) ELSE 0 END)
             / NULLIF(SUM(CASE WHEN total_bytes > 0 AND input_tokens > 0 THEN input_tokens::double precision ELSE 0 END), 0))::numeric, 3) AS share_sys_dynamic,
       ROUND((SUM(CASE WHEN total_bytes > 0 AND input_tokens > 0 THEN input_tokens * (tools_bytes::double precision / total_bytes) ELSE 0 END)
             / NULLIF(SUM(CASE WHEN total_bytes > 0 AND input_tokens > 0 THEN input_tokens::double precision ELSE 0 END), 0))::numeric, 3) AS share_tools,
       ROUND((SUM(CASE WHEN total_bytes > 0 AND input_tokens > 0 THEN input_tokens * (messages_user_bytes::double precision / total_bytes) ELSE 0 END)
             / NULLIF(SUM(CASE WHEN total_bytes > 0 AND input_tokens > 0 THEN input_tokens::double precision ELSE 0 END), 0))::numeric, 3) AS share_user,
       ROUND((SUM(CASE WHEN total_bytes > 0 AND input_tokens > 0 THEN input_tokens * (tool_result_bytes::double precision / total_bytes) ELSE 0 END)
             / NULLIF(SUM(CASE WHEN total_bytes > 0 AND input_tokens > 0 THEN input_tokens::double precision ELSE 0 END), 0))::numeric, 3) AS share_tool_result_subset,
       ROUND((SUM(CASE WHEN total_bytes > 0 AND input_tokens > 0 THEN input_tokens * (messages_assistant_bytes::double precision / total_bytes) ELSE 0 END)
             / NULLIF(SUM(CASE WHEN total_bytes > 0 AND input_tokens > 0 THEN input_tokens::double precision ELSE 0 END), 0))::numeric, 3) AS share_assistant
FROM base
GROUP BY 1, 2
ORDER BY input_tokens DESC;
```

## รายงานพื้นฐานเฟส A และคำแนะนำสำหรับเฟส B และ C

> **หมายเหตุขอบเขตการวัดผล**: ไม่มีการรัน LLM จริงบน production ในสภาพแวดล้อมทดสอบนี้ ตัวเลขด้านล่างมาจาก fixture ตัวอย่างที่ทำซ้ำได้ใน `db/llm_context_test.go` (`TestLLMContextRepresentativeFixtureReport`) ซึ่งกำหนดพารามิเตอร์จาก `plannerSystem` (~12.5 KiB), `workerSystem` (~11 KiB), ชุด schema ของเครื่องมือ (14–16 เครื่องมือ, ~9–10.5 KiB), 5 รอบ planner (รอบละ 2 turn) และ 2 worker intents (intent ละ 10 turn พร้อมผลลัพธ์ Bash/tool 3.5–8.5 KiB) ของ ARTEX จริง ร่วมกับการตรวจสอบโค้ดแบบสถิตของ `agent/planner.go`, `agent/worker.go`, `agent/prompt.go` และ `agent/deferred.go` ผู้ปฏิบัติงานควรเก็บข้อมูลงานจริง 3–5 งานด้วย `ARTEX_CONTEXT_TELEMETRY=1` ก่อนเปิดเฟส B หรือ C เป็นค่าเริ่มต้น

### สรุปผลจาก Representative Fixture

| เลน / โมเดล | จำนวนเรียก | Input รวม | p50 / p90 / Max | อัตรา Cache Read | `sys_static` | `sys_dynamic` | `tools` | `user` (`tool_result` ย่อย) | `assistant` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `worker` / `claude-sonnet-4` | 20 | 299,000 | 15,075 / 21,535 / 22,525 | 84.9% | 18.4% | 0.0% | 17.6% | 57.3% (`46.4%`) | 6.8% |
| `planner` / `claude-sonnet-4` | 10 | 79,060 | 7,906 / 8,971 / 9,387 | 48.5% | 39.5% | 0.0% | 29.1% | 29.2% (`0.7%`) | 2.2% |

### คำแนะนำที่ชัดเจน

#### เฟส B — Bounded Context (`ARTEX_BOUNDED_CONTEXT`)
- **คำแนะนำ: ดำเนินการต่อ (เริ่มแบบ opt-in ก่อน), ให้ผลตอบแทน (ROI) สูงสุดในการรัน `worker` ที่ลึก**
- **ผลลัพธ์ที่คาดหวัง**: ในเส้นทางของ worker ที่เป็นตัวแทน `messages_user` คิดเป็น **57.3%** ของ input tokens ทั้งหมด โดย **`tool_result` outputs เพียงอย่างเดียวคิดเป็น 46.4%** (และโตแบบกำลังสองตามจำนวน turn ในเซสชัน Bash/scanner ที่ยาว) การจำกัดขอบเขต/บีบอัดผลลัพธ์เครื่องมือเก่าบน worker (คง turn ล่าสุดไว้ตามจริง และสรุป/ตัดทอน payload ของ `tool_result` ที่เก่า) จะแก้ปัญหาจุดที่ใช้ token มากที่สุดโดยตรง (ลด input token ได้จริง 25–45% บน worker 10–30 turn และลด latency ที่ p90/p99)
- **ความเสี่ยง**: การตัดทอนผลลัพธ์เครื่องมือก่อนหน้าอย่างรุนแรงอาจทำให้ข้อมูลรับรอง, endpoint หรือบรรทัด error ที่จำเป็นต่อการเชื่อมโยงช่องโหว่หรือการผูกหลักฐานหายไป และการแก้ไขข้อความก่อนหน้าในเซสชันแบบหลาย turn ที่กำลังทำงานอยู่ **จะทำให้ prompt cache prefix ใช้ไม่ได้** (เปลี่ยน turn ที่ใช้ `cache_read` ราคาถูกให้กลายเป็น uncached re-prefills หากทำบ่อยเกินไป) ให้จำกัดขอบเขตเฉพาะที่จุด compaction boundary ที่ชัดเจน หรือคัดแยก `tool_result` ขนาดใหญ่ออกตั้งแต่ตอนแทรกก่อนที่จะเข้าสู่ cached prefix

#### เฟส C — การทำให้ Cache Prefix เสถียร (`ARTEX_CACHE_PREFIX` / `ARTEX_COMPACTION_MEMO`)
- **คำแนะนำ: ดำเนินการแยก prefix ของ `worker` แบบเฉพาะจุด (`ARTEX_CACHE_PREFIX`); ตรวจสอบพฤติกรรม cache ข้ามรอบของ `planner` และ `ARTEX_COMPACTION_MEMO` ด้วยข้อมูล `ARTEX_CONTEXT_TELEMETRY=1` จริงก่อนเปลี่ยนแปลง**
- **ความผันผวนของ system-prompt จริงแยกตามเลน (built-in prompts)**:

  ใน production ตัว `system_dynamic` จะเก็บเฉพาะหมายเหตุ untrusted-output ที่คงที่ (ประมาณ 270 ไบต์ ในเลนที่เปิด boundary นั้น) เพราะ `agent/deferred.go` ตั้งค่า `DynamicBoundary = len(system)` เสมอ ส่วนการแยก worker แบบ opt-in ของ `ARTEX_CACHE_PREFIX` จะตั้งเป็น 1 และย้ายส่วนท้ายต่อ intent ไปไว้ข้างหลัง ค่า 0.0% ในตารางมาจาก representative fixture (`TestLLMContextRepresentativeFixtureReport`) ซึ่งไม่ได้จำลอง `system_dynamic` การตรวจสอบ template ในตัวและการประกอบใน `agent/worker.go` และ `agent/planner.go` แสดงให้เห็นสิ่งที่เปลี่ยนแปลงจริง:

  | เลน | คงที่ต่อ task | เปลี่ยนแปลงต่อ intent / รอบ |
  |---|---|---|
  | `worker` | พื้นฐาน `workerDefaultTmpl` (`ProxyAddr`, `DataDir`), `untrustedContentTail`, `workerTrafficBlock`, `noiseProfileBlock`, `frameLessonsBlock` (ระดับงาน), `constraintBlock` (ระดับงาน, คงที่เว้นแต่ผู้ปฏิบัติงานแก้ไขข้อจำกัด), `def.FindingGuidance`, `<available-deferred-tools>` | `workerArtifactSpec(runDir)` (`tasks/<id>/i<intentID>`), `renderIntentTask(intent)`, บล็อก JSON ของ target-assets ประจำ intent, คำสั่งปิดท้ายการเริ่มงาน |
  | `planner` | `plannerSystem` (`goal`, `dataDir`, `workDir`/`taskDir`, `untrustedDataRules`, `artifactSpec(taskDir)`, `noiseProfileBlock`), `frameLessonsBlock`, `def.FindingGuidance`, `<available-deferred-tools>` | `constraintBlock(ts)` ถูกคำนวณใหม่ทุกรอบ (คงที่เว้นแต่ผู้ปฏิบัติงานเปลี่ยนข้อจำกัด; ภาพรวมกราฟสถานการณ์อยู่ใน user turn อยู่แล้ว) |
  | Custom prompts เท่านั้น | — | `{{.Now}}` (`agent/prompt.go:46`, ความละเอียด 1 วินาที) template ในตัว **ไม่ได้** อ้างอิง `{{.Now}}` (`text/template` ของ Go จะเพิกเฉยต่อฟิลด์ `Now` ที่ไม่ได้ใช้); จะมีผลเฉพาะกับ prompt ที่ผู้ปฏิบัติงานปรับแต่งเองและเรียกใช้ `{{.Now}}` อย่างชัดเจนเท่านั้น |

- **ผลลัพธ์ที่คาดหวัง**:
  - **การใช้ cache ซ้ำใน turn-1 ของ `worker` (มีผลจริง อ้างอิงจากโค้ด)**: ปัจจุบัน `workerArtifactSpec(runDir)` ถูกต่อเข้ากับ `sysBody` เดียวก่อน `noiseProfileBlock`, lessons, constraints, `renderIntentTask(intent)` และบล็อก target-assets ดังนั้นการเกิด sibling worker ใหม่ทุกครั้งจะทำให้ prompt cache พังตั้งแต่ `runDir` เป็นต้นไป การแยกแบบน้อยที่สุด `ARTEX_CACHE_PREFIX=1` ที่ส่งมอบในเฟส C จะวาง prefix ก่อน `workerArtifactSpec(runDir)` (`body` + `untrustedContentTail` + `workerTrafficBlock`) ไว้ **ก่อน** `DynamicBoundary = 1` (`system_static`) และปล่อยทุกอย่างตั้งแต่ `workerArtifactSpec(runDir)` เป็นต้นไป (`workerArtifactSpec(runDir)` + `noiseProfileBlock` + lessons + constraints + `renderIntentTask(intent)` + target assets JSON + closing launch line + `def.FindingGuidance` + `<available-deferred-tools>`) ไว้ **หลัง** `DynamicBoundary = 1` (`system_dynamic`) ตามลำดับเดิมทุกประการ วิธีนี้ทำให้ prompt ที่เชื่อมต่อแล้วเหมือนกันทุกไบต์และยังคงปกป้อง intent จากการถูกบีบอัดภายใน `System` ขณะที่ช่วยให้ sibling workers ในงานเดียวกันแชร์ `system_static + tools` prefix ที่แคชไว้ใน turn 1 ได้ (ใน fixture ตัว `system + tools` คิดเป็น 36.0% ของ worker input รวม และ ~76.8% ของ turn-1 input, 21.5 KiB / 28.0 KiB แม้ว่า fixture จะไม่ได้แยกส่วนต่อ intent ไว้; ให้วัด prefix ที่แชร์ได้จริงบนระบบจริง) การย้ายบล็อกที่คงที่ต่อ task ที่เหลือ (`noiseProfileBlock`, lessons, constraints, `def.FindingGuidance`, `<available-deferred-tools>`) มาไว้ก่อน boundary ต้องสลับลำดับส่วนเทียบกับ `workerArtifactSpec(runDir)` จึงเก็บไว้เป็นการปรับปรุงในอนาคตนอก PR นี้
  - **อัตรา cache ข้ามรอบของ `planner` (สมมติฐานที่ยังไม่ได้พิสูจน์)**: fixture ด้านบนสมมติให้เกิด turn-1 cache miss ในทุกรอบของ planner (ได้ผล 48.5%) ซึ่ง **ไม่ได้** เกิดจากโค้ดในตัวเพราะ `plannerSystem` คงที่ต่อ task การ miss ข้ามรอบจริงอาจยังเกิดขึ้นได้จากการหมดอายุ TTL ของ provider cache ระหว่างรอบ, การแก้ไขข้อจำกัด หรือการเปลี่ยนแปลงรายการ tool จาก tool-RAG — ให้ถือว่าผลประหยัดจาก planner cache เป็นสมมติฐานที่ต้องวัดด้วย `ARTEX_CONTEXT_TELEMETRY=1` บนงานจริงแทนที่จะถือว่าประหยัดได้แน่นอน
- **ความเสี่ยง**: ต่ำสำหรับการแยก `ARTEX_CACHE_PREFIX` ของ `worker` (เป็นการแบ่ง boundary ล้วนๆ โดยใช้สัญญา `DynamicBoundary` ที่มีอยู่ของ `norma` โดยไม่มีการสลับลำดับข้อความ; custom prompts ที่ใช้ `{{.Now}}` ยังคงเป็นกรณีพิเศษที่ต้องระวัง) ปานกลางสำหรับ `ARTEX_COMPACTION_MEMO` (การแทรกบันทึกการบีบอัดเปลี่ยนความต่อเนื่องในการให้เหตุผลของโมเดล และคุ้มค่าเฉพาะกับงานที่เกิดการบีบอัดซ้ำๆ เท่านั้น — ให้ตรวจสอบด้วยข้อมูล `ARTEX_CONTEXT_TELEMETRY=1` จริงก่อน)

## เฟส C: การแยก Cache Prefix ของ Worker (`ARTEX_CACHE_PREFIX=1`)

`ARTEX_CACHE_PREFIX=1` (รับค่า `1`, `true`, `on`, `yes` ไม่สนตัวพิมพ์เล็ก-ใหญ่; **ปิดเป็นค่าเริ่มต้น**) เปิดใช้งานการแยก system-prompt แบบน้อยที่สุดโดยไม่สลับลำดับสำหรับเลน **`worker`** เท่านั้น เพื่อให้ sibling workers ในงานเดียวกันแชร์ static prefix ที่แคชได้โดยไม่เปลี่ยนข้อความที่โมเดลมองเห็น:

- **Static segment (`System[0]`, ก่อน `DynamicBoundary = 1`)**: `body + untrustedContentTail + workerTrafficBlock`
- **Dynamic segment (`System[1]`, หลัง `DynamicBoundary = 1`)**: `workerArtifactSpec(runDir) + noiseProfileBlock + lessons + constraints + renderIntentTask(intent) + target assets + launch instruction + FindingGuidance + <available-deferred-tools>` (ตามลำดับเดิมทุกประการ) `"\n\n"` นำหน้าจาก `workerArtifactSpec` จะถูกดูดซับเพราะ provider เชื่อม segment ด้วย `"\n\n"` ทำให้ `strings.Join(System, "\n\n")` เหมือนกับ prompt แบบเดิมที่ไม่ได้แยกทุกไบต์
- **ส่วนที่ไม่เปลี่ยนแปลง**: เมื่อ `ARTEX_CACHE_PREFIX` ไม่ได้ตั้งค่าหรือเป็น false ตัว segment ของ worker และ `DynamicBoundary` จะเหมือนรูปแบบเดิมทุกไบต์ ส่วน `planner`, `mainagent`, `chat` และ `goals` ไม่เปลี่ยนแปลงเลยไม่ว่าจะตั้งค่า flag ใด
- **ข้อควรระวังสำหรับ Custom prompts**: การแยกครอบคลุมเฉพาะส่วนท้ายในตัวที่เริ่มจาก `workerArtifactSpec(runDir)` หากผู้ปฏิบัติงานปรับแต่ง `worker` prompt ในฐานข้อมูลให้มี `{{.Now}}` (ความละเอียด 1 วินาที) timestamp นั้นจะยังคงอยู่ใน `System[0]` และทำให้ static prefix เปลี่ยนไปทุกครั้งที่ spawn
- **การวัดผลกระทบจริง**: เปิดทั้ง `ARTEX_CONTEXT_TELEMETRY=1` และ `ARTEX_CACHE_PREFIX=1` บนงานจริง แล้วเปรียบเทียบสัดส่วน `system_static` / `system_dynamic` และ `cache_read_ratio` ผ่าน `GET /api/llm/context/summary`
