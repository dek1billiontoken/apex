# การพัฒนาตัวเองแบบวนซ้ำใน `apex` / ARTEX (Recursive Self-Improvement)

สถานะ: ใช้สำหรับการวัดผลและ Shadow Memory เท่านั้น ยังไม่มีการค้นหา Harness ไม่มีระบบนำไปใช้อัตโนมัติ และไม่มีโค้ดที่แก้ไขตัวเองได้ในรีโพซิทอรีนี้

ไฟล์นี้กำหนดสัญญา (Contract) ที่งานวิจัยด้าน Harness Optimization ในอนาคตทุกชิ้นต้องปฏิบัติตาม เพื่อป้องกันไม่ให้การทดลองแรกกลายเป็นการเขียนทับตัวเองโดยไร้การควบคุม

## วงจรทั้งสาม (The Three Loops)

| Loop | เป้าหมาย (Object) | สถานะ |
| :--- | :--- | :--- |
| A. ภายใน Task เดียว | Planner, Worker, Retester, Adversarial Gate | มีอยู่แล้ว |
| B. ข้าม Task | บทเรียนที่ผ่าน Evidence Gate จาก Task ที่ปิดแล้ว | Shadow Mode (PR #104) |
| C. บนตัว Harness เอง | Prompts, Skills, Tool Guidance | **ยังไม่ถูกสร้าง**; นี่คือ Contract ของมัน |

Loop A สร้าง Task Gain, Loop B มีเป้าหมายเพื่อสร้าง Retained Gain (บทเรียนต้องอยู่รอดข้าม Task ที่ปิดแล้วและส่งผลต่อ Task ถัดไปได้) ส่วน Loop C เป็นเพียง Loop เดียวที่สร้าง Improver Gain ได้ และเป็น Loop เดียวที่อาจทำลายผลิตภัณฑ์อย่างเงียบๆ จึงถูกจัดไว้เป็นลำดับสุดท้าย

## สัญญาของ Loop C (Loop C Contract)

PR ใดๆ ที่เสนอ ทดสอบ หรือนำการแก้ไข Harness มาใช้ ต้องเป็นไปตามเงื่อนไขทั้งหมดต่อไปนี้:

1. **Task จริงเป็นผู้เสนอ Benchmark เป็นผู้ตัดสิน (Live tasks propose, benchmarks adopt):** Bounty Task ที่สำเร็จสามารถสร้าง Candidate Lesson หรือการแก้ไขได้ แต่ห้ามใช้เป็นหลักฐานในการนำขึ้นระบบจริง การนำขึ้นใช้งานต้องผ่านการรัน Benchmark ที่แยกไว้ต่างหาก (Held-out) เพราะ Task จริงไม่สามารถทำซ้ำได้และปนเปื้อนจากตัวเป้าหมาย
2. **เจ้าของระบบต้องอนุมัติทุกครั้ง (Owner approval per adoption):** Loop อาจเตรียม Proposal Branch และแสดง Diff ได้ แต่ห้ามเปลี่ยน Active Prompt การนำมาใช้ต้องเกิดจากการกดยืนยันของเจ้าของระบบอย่างชัดเจน เช่นเดียวกับการปักหมุด Baseline
3. **พื้นผิวที่ห้ามแก้ไข (Immutable surfaces):** ส่วนต่อไปนี้ห้ามอยู่ใน Search Space โดยเด็ดขาด: Adversarial และ Quality Gates, การตรวจสอบ Scope และการอนุญาต, ระบบป้องกัน Prompt Injection, Tool Allowlists และส่วนท้ายของ Prompt ที่เป็นของโค้ด (Traffic tools, กฎ Artifact, บล็อกบทเรียน) เสนอแก้ไขได้เฉพาะ Editable Prompt Body, Skill Markdown และคำอธิบายเครื่องมือเท่านั้น
4. **ย้อนกลับได้ในขั้นตอนเดียว (One-step rollback):** การเปลี่ยนแปลง Prompt ที่นำมาใช้ทุกครั้งคือเวอร์ชันใหม่ของ `agent_prompts` ทำให้การ Rollback เป็นเพียงการเปลี่ยน Pointer ส่วน Skills เป็นไฟล์ภายใต้ Git ห้ามมีการนำขึ้นใช้โดยข้ามการรีวิว
5. **ปิดไว้เป็นค่าเริ่มต้น (Flag off by default):** Loop ทำงานอยู่หลัง Feature Flag การเปิดใช้งานต้องได้รับความเห็นชอบจากเจ้าของระบบ และตรวจสอบ Flag ทุกครั้งที่รัน
6. **จำกัดงบประมาณการแก้ไข (Bounded edit budget):** ในหนึ่งรอบสามารถเสนอการแก้ไขได้ตามจำนวนที่จำกัด (ลดลงตามรอบด้วย Annealing) Critic จะเสนอเฉพาะการแก้ไขที่คาดว่าจะถ่ายโอนไปยังงานอื่นได้ (Transfer) และ Pruner จะปฏิเสธการแก้ไขที่พอดีเฉพาะกับ Probe Task เท่านั้น (อ้างอิง RRSI, arXiv 2609.24972)
7. **การระบุสาเหตุ (Attribution):** ผลลัพธ์ของ Probe จะถูกเปรียบเทียบกับ Baseline ที่ไม่เปลี่ยนแปลงบน Task และ Seed เดียวกัน การถดถอย (Regression) จะถูกระบุไปยังโมดูลเฉพาะแทนที่จะเหมารวมทั้ง Loop (แนวคิด Modular Fault-localization จาก ModularRSI, arXiv 2609.14857) การเปรียบเทียบแบบจับคู่ระหว่างรุ่นที่วิวัฒนาการและไม่วิวัฒนาการช่วยป้องกันการระบุสาเหตุผิดพลาดด้านความปลอดภัย (อ้างอิง SEABench, arXiv 2609.35596)
8. **ห้ามอนุมัติตัวเองและห้ามเปลี่ยนสถานะเงียบๆ:** Loop ไม่สามารถตั้งสถานะตัวเอง แก้ไขเกณฑ์การยอมรับของตัวเอง หรือเขียนลงคลังบทเรียนในสถานะ `adopted` ได้ การเปลี่ยนสถานะบทเรียนต้องทำโดยเจ้าของระบบเท่านั้น

PR ของ Loop C ในอนาคตจะได้รับการยอมรับก็ต่อเมื่อมี:
- Benchmark Adapter และชุด Held-out Task ที่เป็นอิสระจาก Task ที่ใช้เสนอการแก้ไข
- การรัน Baseline และ Candidate ด้วย Model, Seed, Budget และ Judge เดียวกัน
- Judge ที่เป็นอิสระจาก Subject Model พร้อม Falsification Battery (L3 runner ที่มีอยู่บังคับใช้สิ่งนี้อยู่แล้ว)
- ผลลัพธ์แยกตามแต่ละ Gate พร้อมตัวส่วน (Denominators) ไม่ใช่คะแนนรวมเพียงค่าเดียว
- แนวทางการ Rollback ที่เขียนไว้ชัดเจนและชื่อ Flag

## สิ่งที่เลเยอร์ปัจจุบันทำอยู่

- `GET /api/tasks/{id}/outcome` (PR #102) บันทึกสิ่งที่ Task ผลิตได้และต้นทุนที่ใช้: จำนวน Finding แยกตาม Disposition และ Severity, ผล Retest, Tokens, Tool Calls, Skill Misses, และ Wall Time
- `ARTEX_RSI_LESSONS=off|shadow|inject` (PR #104) สกัดบทเรียนที่ผ่าน Evidence Gate จาก Task ที่จบแล้ว และในโหมด `inject` จะต่อท้ายบล็อก Data-not-instructions ที่โค้ดเป็นเจ้าของหลัง System Prompt ของ Planner และ Worker โดยสถานะยังคงเป็น `candidate`
- `GET /api/skill-gaps` (PR #106) เปลี่ยนบันทึกการพลาดสกิล (Miss Ledger) ให้เป็น Capability Backlog

ไม่มีส่วนใดในนี้ที่แก้ไขคำสั่งของ Agent โดยอัตโนมัติ Shadow Mode มีไว้เพื่อวัดว่าการดึงข้อมูลช่วยได้จริงหรือไม่ ก่อนที่จะมีการพยายามแก้ไข Harness ใดๆ

## กิตติกรรมประกาศ (Credits)

กฎการรับเข้า (ห้ามมีบทเรียนที่ขาด Cue, Action และ Evidence) และรูปแบบ Propose/Probe/Compose มาจาก:

> Harness^2: Recursive Agent Harnessing for an Open World.
> Ruiyao Xu, Yanfei Chen, Zhongying CuiZhu, Bhavana Dalvi Mishra, Yifei Ming,
> Han Yu, Rujun Han, Chen-Yu Lee, Tomas Pfister. arXiv:2610.14224, 2026.
> Google Research. Apache-2.0. https://github.com/google-research/harness2

การจัดหมวดหมู่หลักฐานที่ใช้ในการออกแบบ (Task Gain, Retained Gain, Improver Gain) และแนวทางการอิมพลีเมนต์มาจาก:

> awesome-rsi, lobehub. https://github.com/lobehub/awesome-rsi

แนวคิดเฉพาะที่อ้างอิงด้านบน:
- **RRSI:** Regularized Recursive Self-Improvement of Agent Harnesses, arXiv:2609.24972 (Annealed edit budget, critic และ pruner)
- **ModularRSI:** Modular and Generalizable Recursive Harness Self-Improvement, arXiv:2609.14857 (Module-level fault localization จากการเปรียบเทียบความสำเร็จ/ล้มเหลว)
- **SEABench:** Benchmarking Endogenous Misalignment in Self-Evolving Agents, arXiv:2609.35596 (Paired evolving/non-evolving attribution)
- **Agentic Harness Engineering:** Observability-Driven Automatic Evolution of Coding-Agent Harnesses, arXiv:2604.25850 (การแก้ไขอิง Observability พร้อมการทำนายที่ตรวจสอบภายหลัง)
- **A Safety in Self-Evolving Agents survey**, arXiv:2610.00093 (เหตุผลที่คุณสมบัติด้านความปลอดภัยต้องอยู่รอดผ่านการสะสมและการใช้ซ้ำข้ามบริบท ไม่ใช่แค่การคัดกรองตอนเริ่มต้น)

เรานำมาเฉพาะแนวคิดเท่านั้น โค้ดของ `apex` / ARTEX เขียนขึ้นอย่างเป็นอิสระ ไม่ได้คัดลอกซอร์สโค้ดจาก harness2 หรือโปรเจกต์ที่อ้างอิงแต่อย่างใด
