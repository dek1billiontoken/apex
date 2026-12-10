# ระบบถามแทรก `/btw` (`sidequestion`)

การแชตทั่วไป, Task MainAgents และ Workers ของ Task ปัจจุบันรองรับการถามคำถามแทรก (Side questions) ที่เป็นอิสระจากกระแสหลัก พิมพ์ `/btw <คำถาม>` ในช่องข้อความหลักเพื่อส่งคำถาม; การพิมพ์ `/btw` เปล่าๆ หรือกดปุ่ม "Side questions" จะเปิดประวัติการถามแทรก (Desktop ใช้ Sidebar ที่ปรับขนาดได้; มือถือใช้ Drawer)

คำตอบของคำถามแทรกจะถูกสร้างจาก **Snapshot บริบทของ Agent ณ เวลาที่ส่งคำถาม** รองรับการแสดงผลแบบ Streaming, การถามต่อ (Follow-ups), ปุ่ม Stop และ Clear การปิดหน้าต่าง รีเฟรชหน้าเว็บ หรือตัดการเชื่อมต่อ SSE จะไม่ยกเลิกคำขอไปยังโมเดล ปุ่ม Stop มีผลเฉพาะคำถามแทรกปัจจุบันเท่านั้น ส่วน Clear จะยกเลิกคำถามแทรกและลบประวัติฝั่ง Side โดยยังคง Context Snapshot ของกระแสหลักไว้

## ขอบเขตการอิมพลีเมนต์

สร้างบน Go / `norma` v0.3.7 (และพอร์ตสู่ `apex-sidequestion` ใน Rust), Next.js และคอมโพเนนต์ Markdown / ResizablePanel / Drawer / AlertDialog โดยไม่แก้ไขซอร์สโค้ดของ `norma` และไม่เพิ่ม Dependency ใหม่ ทั้งนี้ Planner, Workers ที่สืบทอดมาจาก Task อื่น และ Subtask ประเภท Tool ไม่อยู่ในขอบเขตนี้

```mermaid
flowchart LR
    A[main agent QueryDeps] --> B[actual provider binding]
    B --> C[immutable structured snapshot]
    B --> D[main agent normal tool loop]
    C --> E[(PostgreSQL latest snapshot)]
    E --> F[snapshot + recent successful side Q&A + question]
    F --> G[SideQuestionService single provider request]
    G --> H[(independent side history and usage)]
    H --> I[cumulative answer SSE / side panel]
```

- `capture.go` จะบันทึกเฉพาะคำขอใน Main loop (`Options.Deps.CallModel / CallModelSync`) โดย Provider decorator อยู่หลังการเลือก Route-pool จึงบันทึกโมเดลที่ถูกเลือกจริง การทำ Compaction และ Summary จะไม่เขียนทับ Snapshot
- Snapshot จะถูกเผยแพร่เมื่อเริ่มคำขอ, เมื่อโมเดลตอบกลับสมบูรณ์ และเมื่อ Run จบสถานะ ไม่มีการเผยแพร่คำตอบที่ยังสตรีมไม่จบ; Tool calls จะถูกจับคู่ผ่าน `MessagesForAPI` และผลลัพธ์ของ Tool จะเข้าสู่ Snapshot ในรอบคำขอถัดไป
- Snapshot เก็บรักษา Structured messages, System prompts, Tool definitions และพารามิเตอร์การสร้างด้วย JSON deep copy โดยการ Inference ไม่ถือ Lock ของ Snapshot หรือ Transaction ของฐานข้อมูล
- `SideQuestionService` เรียกใช้ Concrete provider โดยตรง หากจำเป็นจะสร้าง Side summary ก่อน และอาจลองใหม่ได้สูงสุด 1 ครั้งหลังลดขนาดบริบทเมื่อเกิด Context overflow ก่อนที่จะมี Text/Tool-call output ใดๆ โดยไม่สร้าง Agent session, ไม่เรียก Tool executor และไม่เขียนลง Main transcript หรือ Activity stream
- อนุญาตให้รันพร้อมกันได้ **1 คำขอต่อ Parent session** และ **สูงสุด 4 คำขอต่อ Process** โดยมี Timeout 120 วินาทีต่อคำขอ

## การจัดเก็บและการกู้คืน (Persistence & Recovery)

`db/schema.sql` สร้างตาราง `side_question_sessions` (เก็บ Parent resource, Snapshot ล่าสุด, Run number, Version และ Cleanup generation) และ `side_question_requests` (เก็บคำถาม คำตอบสะสม สถานะ โมเดล เวลา Snapshot, Usage, Event sequence และ Pagination ordinal)

- **คีย์ของ Parent session:** ใช้ Conversation ID หรือ `task_id + exploration_id + intent_id`
- **การ Flush Snapshot:** รวมและเขียนต่อ Parent session ทุกๆ 250 ms โดยเปรียบเทียบ `(run_id, version)` เพื่อป้องกันเวอร์ชันเก่าเขียนทับของใหม่ คำตอบสะสมจากสตรีมจะถูกบันทึกไม่ถี่กว่าทุก 250 ms และบันทึกทันทีเมื่อจบสถานะ
- **เมื่อเริ่มบริการใหม่:** คำขอที่ค้างอยู่ในสถานะ `running` จะถูกเปลี่ยนเป็น `interrupted` โดยคงคำตอบบางส่วนและ Usage ไว้โดยไม่เล่นซ้ำอัตโนมัติ
- **การล้างข้อมูลและการ Archive:** การ Clear จะเพิ่ม Cleanup generation และลบคำขอ การ Archive Task เป็นรูปแบบ v3 และยังคงเข้ากันได้กับ Archive v1/v2
- **ประวัติและ Token Budget:** ประวัติทั้งหมดถูกเก็บรักษาไว้ (แบ่งหน้าละ 20 รายการ) แต่ในการส่งให้โมเดลจะเล่นซ้ำเฉพาะ Q&A ที่สำเร็จล่าสุดไม่เกิน 20 รายการภายใน Token budget ส่วนที่เก่ากว่าจะถูกสรุปเป็น Rolling summary ดูรายละเอียดใน [CONTEXT_BUDGET.th.md](CONTEXT_BUDGET.th.md)

## สัญญา HTTP (HTTP Contract)

พาธ `{parent}` ที่รองรับ ได้แก่ `/api/conversations/{id}`, `/api/tasks/{id}/chat` และ `/api/tasks/{id}/intents/{iid}`:

| คำขอ | พฤติกรรมและการตอบกลับ |
| :--- | :--- |
| `GET {parent}/side-questions?before={ordinal}` | คืนค่า `items` เรียงจากใหม่ไปเก่า, `current`, `snapshot` metadata และ `next_cursor` (`0` = หน้าล่าสุด) |
| `POST {parent}/side-questions` | JSON `{ "question": "…", "client_request_id": "UUID" }`; คำขอใหม่คืน `202`, คำขอซ้ำ (ID และคำถามเดิม) คืน `200` |
| `DELETE {parent}/side-questions` | ยกเลิกและล้างประวัติ Side Q&A ของ Parent session ปัจจุบัน |
| `GET /api/side-questions/{requestID}/events` | SSE `snapshot` events (`id` เป็นลำดับเพิ่มขึ้น, `data` เป็นออบเจกต์คำขอสะสมเต็ม, ส่ง `cleared` เมื่อถูกล้าง) |
| `POST /api/side-questions/{requestID}/cancel` | สั่งยกเลิกคำขออย่างชัดเจน |

จำกัดความยาวคำถามไม่เกิน 4,000 ตัวอักษร หากไม่มี Snapshot, มีการเปลี่ยน Model config, Parent session กำลังติดคิว หรือ `client_request_id` ขัดแย้ง จะคืนค่า `409`; หากเกิน Global concurrency limit จะคืนค่า `429`

## การตรวจสอบและอ้างอิง

ดูผลการทดสอบอัตโนมัติ การใช้งานโมเดลจริง และข้อจำกัดที่ทราบได้ใน [VALIDATION.th.md](VALIDATION.th.md)
