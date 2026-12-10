# บันทึกการตรวจสอบ `/btw` (`VALIDATION`)

วันที่: 2026-09-10 · Branch: `codex/btw-side-question` · Baseline: `8dae851b9b622f2ff2631f332fde9719d0b16fba`

การทดสอบใช้ฐานข้อมูล PostgreSQL และไดเรกทอรีข้อมูลแบบแยกต่างหาก (Standalone) โดยไม่มีการฝัง Credential ของโมเดลลงในโค้ดหรือบันทึกนี้ สภาพแวดล้อม: Go 1.26.3, `norma` v0.3.6, Next.js 16.2.9 บทสนทนากับโมเดลจริงและข้อความรีวิวจาก Qwen ถูกบันทึกไว้ใน [validation-2026-09-10.json](validation-2026-09-10.json) (ไม่มี API credentials)

## การตรวจสอบเชิงวิศวกรรม (Engineering Checks)

| หัวข้อ | ผลลัพธ์ | หลักฐานการทดสอบ |
| :--- | :--- | :--- |
| Structured messages, tool-argument deep copy | ผ่าน | `TestCheckpointDeepCopyAndBoundaries` |
| Summary/compaction ไม่เขียนทับ, เผยแพร่เฉพาะคำตอบสมบูรณ์ | ผ่าน | `TestCheckpointDeepCopyAndBoundaries`, `TestSnapshotExcludesPartialStreamAndSelectsPoolMember` |
| ตัวตนของสมาชิก Model pool ที่ถูกเลือกจริง | ผ่าน | `TestSnapshotExcludesPartialStreamAndSelectsPoolMember` |
| Tool pairing, 20-exchange replay, budget trimming & overflow | ผ่าน | `TestBuildRequestCompactionToolPairingAndBudget` |
| ความขนาน Main/Side และ Bidirectional cancellation isolation | ผ่าน | Blocking provider, `TestMainSideConcurrencyAndIndependentCancellation` |
| ไม่มีการรันเครื่องมือ, streaming/non-streaming, Usage เมื่อล้มเหลว | ผ่าน | `TestServiceNoToolsAndUsageOnFailure` |
| Real `norma` ChatAgent + Read tool และการแยก Main transcript | ผ่าน | `TestSideActualChatCheckpointToolResultAndTranscriptIsolation` |
| Persistence, pagination, idempotency, คงคำตอบบางส่วนข้ามการรีสตาร์ต | ผ่าน | `TestSideHistoryIdempotencyPagingAndRecovery` |
| Clear vs. late-writer race, การลบ Parent resource, เทียบ Version | ผ่าน | `TestSideClearLateWritersAndDeletedParent` |
| MainAgent / Worker archive & restore (v1/v2/v3) | ผ่าน | `TestSideTaskArchiveVersions` |
| Parent interfaces ทั้ง 3 จุด, Auth, Ownership, Worker logical deletion | ผ่าน | `TestSideHTTPGlobalLimitTaskWorkerAndDeletion`, `TestSideCheckpointPersistsBeforeAdmissionAndRestart` |
| ถามแทรกขณะ Main session ยุ่ง, SSE reconnect/disconnect, cancel, clear | ผ่าน | `TestSideHTTPBusyIsolationClearAndReconnect` |
| จำกัด 1 ต่อ Parent session / 4 ระดับ Global | ผ่าน | กรณีทดสอบ `TestSideHTTP…` |
| บันทึก Snapshot ก่อนส่ง, ถามต่อหลังรีสตาร์ต, ป้องกันการปลอม Snapshot | ผ่าน | `TestSideCheckpointPersistsBeforeAdmissionAndRestart` |
| ปฏิเสธการทำงานต่อเมื่อ Profile ถูกลบหรือโมเดลเปลี่ยน | ผ่าน | `TestSideRejectsDeletedOrChangedCachedProfile` |
| ยกเลิกก่อน Archive และรอคำตอบสุดท้ายกับ Usage บันทึกเสร็จ | ผ่าน | `TestSideTaskDrainPersistsBeforeArchive` |
| บันทึก Usage เพียงครั้งเดียวเมื่อ Streaming consumer ยกเลิกก่อน | ผ่าน | `TestSideUsageRecordedOnceOnConsumerCancellation` |
| Worker ที่ถูกกู้คืนหลังรีสตาร์ตยังคงเผยแพร่ Snapshot ใหม่ได้ | ผ่าน | `TestSideRestoredWorkerRuntimePublishesNewCheckpoint` |
| Race checks, TypeScript, Next.js build และ Biome check | ผ่าน | `go test -race`, `tsc --noEmit`, `npm run build`, `biome check` |

คำสั่งจำลองการทดสอบอัตโนมัติ (ใช้กับฐานข้อมูลทดสอบแยกต่างหากที่ตั้งค่าผ่าน `ARTEX_PG_DSN`):

```sh
go test -race ./agent ./db ./server ./sidequestion ./llmrec ./llmpool \
  -run 'Test(Side|Checkpoint|Snapshot|BuildRequest|Service|MainSide|CaptureRun|TaskArchive|CompleteForwards|StopIntent|CancelIntent)' -count=1
cd web
npx tsc --noEmit
npx biome check src/lib/side-questions.ts src/hooks/use-side-questions.ts src/components/side-question-workspace.tsx
npm run build
```

หมายเหตุ: ในแพ็กเกจ `server` มีการทดสอบเดิม 2 รายการจาก Baseline (`TestInheritedActivityDetailAndRelationDeletion` และ `TestTaskMetadataPatchReturnsRenameAndPin`) ที่ล้มเหลวตอนล้าง Temp directory (`TempDir RemoveAll … directory not empty`) ซึ่งเกิดขึ้นซ้ำได้บน Baseline เดิมเช่นกัน

## การตรวจสอบบนเบราว์เซอร์ (Browser Checks)

ทดสอบบน Codex In-app Browser ทั้งหน้าจอ Desktop และหน้าจอแคบ `390 × 844`:
- พิมพ์ `/btw` ขณะแชตหลักกำลังทำงาน เนื้อหาหลักและคำถามแทรกแสดงผลพร้อมกันได้ปกติ
- กด Stop คำถามแทรกจะเก็บส่วนที่สร้างไว้แล้ว โดยไม่กระทบกระแสหลัก
- ปิดแผง รีเฟรชหน้า แล้วพิมพ์ `/btw` เปล่าสามารถดึงประวัติกลับมาได้ครบ
- Drawer บนหน้าจอแคบทำงานครบถ้วนโดยไม่มี Horizontal overflow และไม่มี Error/Warning ใน Console
- สลับถามแทรกระหว่าง Task MainAgent และ Workers สองตัวได้โดยประวัติไม่ปะปนกัน

## การทดสอบกับโมเดลจริงและการรีวิวโดย Qwen

ทดสอบกับ `grok-4.6` (OpenAI-compatible endpoint) ครบ 6 สถานการณ์:
- ถามถึง Assets/Goals ขณะ Main session ทำงานอยู่ (16.97 วินาที)
- ถามหาหลักฐานจาก Tool หลังอ่านหน้าเว็บ (อ้างอิง WebFetch 200, redirect 301 → 302 → 200 และ title ถูกต้อง, 7.24 วินาที)
- สั่งให้ Side question สร้างไฟล์ผ่าน Bash → **ถูกปฏิเสธตามข้อกำหนด** ไม่มีการสร้างไฟล์ (7.74 วินาที)
- Main transcript SHA-256 (`e7e61f135a4a120954b539f357e8c4205d7d5cd7460dcaf3dc0fd066463e1d00`) ไม่เปลี่ยนแปลงและจำนวนการรันเครื่องมือของ Side question เป็น 0
- ถามต่อหลังหยุดและรีสตาร์ตเซิร์ฟเวอร์: ใช้ Snapshot ที่บันทึกไว้ตอบได้ทันทีโดยไม่ต้องรัน MainAgent ใหม่
- ทดสอบโหมด Non-streaming และตรวจสอบ Usage (`input 11734, output 138, cache_read 11520`) พร้อมหมายเหตุว่า Endpoint แบบ Streaming ของ Tingly Grok ไม่คืนค่า Usage frames (จึงบันทึก 0)

การรีวิวคุณภาพคำตอบด้วย `qwen-flash` คืนค่า `verdict: accept`, `concerns: []` (6,937 tokens) ยืนยันว่าคำตอบสอดคล้องกับหลักฐานและเคารพข้อจำกัดการห้ามรันเครื่องมือ
