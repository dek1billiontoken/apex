# บทสนทนาแทรกและงบประมาณบริบท (Side Conversations and Context Budget)

แก้ไขเมื่อ 2026-09-11: การอิมพลีเมนต์เดิมนับจำนวนตัวอักษรของ Request JSON เป็น Token โดยตรงและสืบทอดการจอง Output 32K จาก Task หลัก ทำให้ Snapshot ที่มี HTML, JS และผลลัพธ์ของ Tool จำนวนมากปฏิเสธคำถามแทรกปกติเร็วเกินไป

## การทบทวนแนวทางจากโอเพนซอร์ส

- [Grok CLI side context](https://github.com/superagent-ai/grok-cli/blob/fb97af83f06dca873281d60168430f06c8de6324/src/agent/agent.ts#L739): ตัดตอนข้อความล่าสุดจาก User/Assistant โดยมีงบประมาณราว 2,000 ตัวอักษรและไม่เกิน 400 ตัวอักษรต่อรายการ
- [Grok CLI independent request](https://github.com/superagent-ai/grok-cli/blob/fb97af83f06dca873281d60168430f06c8de6324/src/utils/side-question.ts): ใช้ Cancellation signal แยกต่างหาก จำกัด Output ที่ 2,048 tokens และไม่ส่งเครื่องมือให้โมเดล
- [Grok CLI main session compaction](https://github.com/superagent-ai/grok-cli/blob/fb97af83f06dca873281d60168430f06c8de6324/src/agent/compaction.ts) และ [OpenCode session compaction](https://github.com/anomalyco/opencode/blob/b3f1a96c6dd7adeb28b36dd11add1998fc84d67b/packages/core/src/session/compaction.ts): ประมาณการทั้งคำขอ จอง Output/Buffer เก็บเนื้อหาล่าสุดควบคู่กับ Rolling summary (ค่าเริ่มต้นเนื้อหาล่าสุด 8,000 และ Summary cap 4,096 tokens)
- [OpenCode overflow recovery](https://github.com/anomalyco/opencode/blob/b3f1a96c6dd7adeb28b36dd11add1998fc84d67b/packages/core/src/session/runner/llm.ts): พยายามกู้คืนเมื่อ Overflow เฉพาะตอนที่ยังไม่มี Assistant output เท่านั้น

ระบบนำแนวคิด Output budget อิสระ, เนื้อหาล่าสุด + Rolling summary และ Bounded recovery มาปรับใช้ โดยยังคงโครงสร้างข้อความและ Tool pairing ของ `norma` v0.3.6 ไว้ครบถ้วน และไม่เขียนเหตุการณ์ Compaction ลงใน Main transcript

## งบประมาณคำขอและการประมวลผล (Request Budget and Execution)

- **การประมาณการ Token:** ใช้การประมาณจากขนาด UTF-8 bytes ต่อ Content block ของ `norma` คูณ Margin `4/3` รวม System prompts, Tool schemas และ Message framing overhead
- **Output Cap:** Side output มีค่าเริ่มต้นสูงสุด **8,192 tokens** และไม่เกิน Output cap ของการตั้งค่าหลัก ตัวแปร `ARTEX_BTW_MAX_OUTPUT_TOKENS` สามารถปรับเพดานได้ในช่วง `256–32768`
- **Input Budget:** เท่ากับ Context window ลบ Output cap และ Safety margin (หากไม่ทราบขนาด Window จะใช้ค่าเริ่มต้น 200K) โดย Safety margin คือ 5% ของ Window (ขั้นต่ำ 128 และสูงสุด 8,192 tokens)
- **ประวัติ Q&A:** โหลดรายการที่สำเร็จเรียงตามลำดับสูงสุด 20 รายการต่อชุด เก็บแบบคำต่อคำ (Verbatim) ไม่เกิน 20 รายการ ภายในงบไม่เกิน 1/4 ของ Input budget และไม่เกิน 16K tokens ส่วนที่เกินจะถูกรวมเข้า Rolling summary (หากขัดแย้งกัน ให้ถือ Snapshot หลักล่าสุดเป็นใหญ่กว่าคำตอบย้อนหลัง)
- **การย่อบริบทหลัก:** เมื่อบริบทหลักยาวเกินไป จะสรุปเฉพาะข้อความเก่าในสำเนา โดยเก็บเนื้อหาล่าสุดไว้ไม่เกิน 8K tokens และจุดตัดจะไม่แยก Tool call ออกจากผลลัพธ์ของมัน
- **การสรุป (Summary):** แบ่งก้อนอย่างปลอดภัยตาม UTF-8 โดยมี Output cap 2,048 tokens; หนึ่งคำถามแทรกเรียกสรุปได้สูงสุด 12 ครั้งภายใต้ Timeout 120 วินาที และไม่บันทึก Summary ที่ว่างเปล่า ถูกตัดตอน หรือมี Tool call ลง Cache
- **การกู้คืน Overflow:** หากโมเดลคืน Error context overflow โดยที่ยังไม่ได้ส่ง Text หรือ Tool call ออกมา ระบบจะลองลดขนาดบริบทเพิ่มเติมและส่งใหม่ได้ 1 ครั้ง
- **การเก็บ Usage:** Usage ทั้งหมด (รวมถึงการสรุป ความพยายามที่ล้มเหลว และตอนถูกยกเลิก) จะสะสมลงบน Side request เดียวกัน หาก Provider ไม่คืน Usage ให้บันทึกเป็น `0` เท่านั้น

## การจัดเก็บและ UI (Persistence and UI)

`side_question_sessions.memory` เก็บ Summary ของ Q&A เก่า, Ordinal ที่ครอบคลุม และ Summary ของ Main-context ที่แคชตาม Snapshot identity ส่วน `side_question_requests.context_info` เก็บสถานะการเตรียมการ จำนวนการ Replay จริง Usage ของ Summary และค่าประมาณ Budget

`POST` จะรับคำขอและตอบกลับก่อน จากนั้นการเตรียมบริบทและการบีบอัดจะรันในเบื้องหลังโดยไม่ถือ Admission lock หรือ Database transaction; SSE/History จะแสดงสถานะ `preparing`, `organizing Q&A`, `compressing copy` และ `answering`

## บันทึกการตรวจสอบ (Validation Record)

การทดสอบอัตโนมัติครอบคลุม: การ Replay 19/20/21/50 รอบ, การเก็บข้อสรุปเก่าและ Reuse cache ข้ามการรีสตาร์ต, เนื้อหาภาษาจีนและโค้ดขนาดยาว, การจับคู่ Tool pairing, การกู้คืน Overflow 1 ครั้ง, PostgreSQL pagination, Archive v1/v2/v3, 20 Parent sessions แชร์ 4 Concurrency slots, และการตรวจสอบ UI บนขนาด 1280×720 และ 390×844 ผ่านทั้งหมด

คำสั่งตรวจสอบ (ใช้กับฐานข้อมูลทดสอบแยกต่างหากเท่านั้น):

```sh
go test -race ./sidequestion ./db ./server -run 'TestSide|TestCheckpoint|TestSnapshot|TestBuildRequest|TestService|TestMainSide|TestTaskArchive' -count=1
go build ./cmd/artex
npx tsc --noEmit
npm run build -- --webpack
```
