# นโยบายความปลอดภัย (Security Policy)

## เวอร์ชันที่รองรับ

`apex` / ARTEX เป็นเครื่องมือทดสอบเจาะระบบอัตโนมัติ การแก้ไขช่องโหว่ด้านความปลอดภัยจะจัดทำให้เฉพาะเวอร์ชันล่าสุดที่เผยแพร่อย่างเป็นทางการเท่านั้น สาขา `main` ไม่ถือเป็นรุ่นเสถียรและอาจเปลี่ยนแปลงได้ตลอดเวลา

หมายเหตุ:
- โปรดอัปเกรดเป็นเวอร์ชันล่าสุดก่อนรายงานช่องโหว่
- Fork, Custom build จาก Commit อื่น และเวอร์ชันที่ดัดแปลง ไม่อยู่ภายใต้การสนับสนุนอย่างเป็นทางการ

## การรายงานช่องโหว่

**ห้ามเปิด Public Issue สำหรับช่องโหว่ด้านความปลอดภัย**

ลงชื่อเข้าใช้ GitHub และใช้ [แบบฟอร์มรายงานช่องโหว่แบบส่วนตัว](https://github.com/BaaRai/ARTEX/security/advisories/new) หรือเข้าไปที่แท็บ **Security and quality** → **Advisories** → **Report a vulnerability** นี่คือช่องทางการรายงานเพียงช่องทางเดียว

โปรดระบุข้อมูลต่อไปนี้:
- คำอธิบายช่องโหว่และผลกระทบที่คาดว่าจะเกิดขึ้น
- เวอร์ชันของ `apex` / ARTEX และ/หรือ Commit hash
- สภาพแวดล้อมการทำงาน (OS, Docker/Local, PostgreSQL, LLM provider ฯลฯ)
- ขั้นตอนการทำซ้ำขั้นต่ำ (PoC)
- Logs, ภาพหน้าจอ หรือตัวอย่างทราฟฟิกที่ **ลบข้อมูลละเอียดอ่อนออกแล้ว**
- แนวทางแก้ไขที่แนะนำ (ถ้ามี)

**ห้ามส่ง** ข้อมูลบุคคลที่สามจริง, Credentials, Tokens, ข้อมูลลูกค้า หรือเนื้อหาที่ไม่ได้ปกปิดข้อมูลลับ

## ขอบเขตและการทดสอบที่ได้รับอนุญาต

`apex` / ARTEX เป็นเครื่องมือด้าน Offensive Security ให้ใช้ทดสอบเฉพาะกับ:
- การติดตั้งของคุณเองในสภาพแวดล้อม Lab หรือ Local
- ระบบที่คุณเป็นเจ้าของ
- เป้าหมายที่ได้รับอนุญาตเป็นลายลักษณ์อักษรอย่างชัดเจน (Bug bounty, สัญญา Pentest ฯลฯ)

การทดสอบ สแกน หรือโจมตีระบบของบุคคลที่สามโดยไม่ได้รับอนุญาตเป็นสิ่งต้องห้ามอย่างเด็ดขาด

## อินพุตที่เชื่อถือได้และการบังคับใช้ขอบเขต (Trusted Inputs and Scope Enforcement)

ระบบเชื่อถือไฟล์ผลลัพธ์ของ Scanner (`output.json`) ที่ `ingest_bbot` อ่านเข้ามา ฟิลด์ `scope_distance` ใน Event ที่เกี่ยวข้องกับขอบเขตถือเป็นคำตัดสินของ Scanner เองและจะถูกนำเข้าตามนั้น โดย Event ที่ Scanner ระบุว่าอยู่ในขอบเขตจะถือว่า In-scope โดยไม่ถูกตรวจสอบซ้ำกับชุดกฎของระบบ

จุดบังคับใช้ขอบเขตความน่าเชื่อถือ (Trust Boundary) สำหรับการเพิ่ม Asset คือ `insert_assets` ซึ่งจะนำทุก Candidate ผ่านฟังก์ชัน `EvaluateAssetGate`: กฎ Block จะถูกใช้เสมอ และ Allow-list ของ Task จะถูกบังคับใช้เมื่อมีการตั้งค่าไว้ Candidate ที่ถูกปฏิเสธจะคืนค่าข้อผิดพลาด `insertion forbidden` และจะไม่ถูกบันทึกลงฐานข้อมูล ทำให้ไม่สามารถเข้าสู่ขั้นตอนการรัน Task ได้

ช่องว่างที่ยอมรับได้: เมื่อ Task ไม่มี Allow-list จะไม่มีกฎ Allow ให้บังคับใช้ (กฎ Block ยังคงทำงาน) และ Host ใดๆ ที่มากับ In-scope Event ที่ไม่ถูก Block จะเข้าสู่ Graph ในฐานะ Asset ผู้ดูแลระบบที่พึ่งพาเฉพาะกฎของ Scanner ควรกำหนด Allow-list ต่อ Task หรือตรวจสอบ `output.json` ก่อนนำเข้า

## การดึงรายชื่อโมเดลขาออก (`POST /api/llm/models`)

`POST /api/llm/models` จะดึงรายชื่อโมเดลจาก Provider Endpoint และ HTTP Proxy (ถ้ามี) ที่ระบุในคำขอ โดยค่าเริ่มต้น ระบบอนุญาตเฉพาะ URL แบบ `http` และ `https` ที่ Host ถูก Resolve เป็น IP สาธารณะเท่านั้น (บล็อก Loopback, เครือข่ายส่วนตัว RFC1918, IPv6 unique-local `fc00::/7`, Link-local/Cloud metadata เช่น `169.254.169.254`, Unspecified, Multicast, Carrier-grade NAT `100.64.0.0/10`, ช่วง Benchmarking `198.18.0.0/15`, `192.0.0.0/24` และบล็อกสำรอง `240.0.0.0/4`; รวมถึงตรวจสอบ IPv4 ที่ฝังอยู่ใน NAT64 `64:ff9b::/96` หรือ 6to4 `2002::/16`) โดยบังคับใช้การตรวจสอบเดียวกันนี้ทั้งตอน Redirect และตอน Dial เชื่อมต่อจริง ค่าเริ่มต้นของ Ollama ในเครื่อง (`http://127.0.0.1:11434/v1`) จะได้รับอนุญาตเฉพาะเมื่อคำขอเว้น `base_url` ว่างไว้สำหรับ Provider `ollama`

ผู้ดูแลระบบที่รัน Self-hosted LLM Gateway หรือ Ollama บน LAN หรือ Docker bridge สามารถอนุญาต Endpoint เฉพาะได้ด้วย `ARTEX_LLM_PRIVATE_ENDPOINTS` ซึ่งเป็นรายการ `host:port` คั่นด้วยจุลภาค (เช่น `127.0.0.1:11434,host.docker.internal:11434,192.168.1.10:11434`) URL ที่มี `host:port` ตรงกับรายการนี้จะสามารถ Resolve ไปยัง Loopback, Private address, `100.64.0.0/10` หรือ `198.18.0.0/15` ได้ ขณะที่ข้อจำกัดเรื่อง Scheme, การบล็อก Link-local/Cloud-metadata, ช่วง IP สำรองอื่นๆ และการตรวจสอบ Redirect ยังคงมีผลบังคับใช้อยู่

## การแยกสิทธิ์ Process ของ Agent (Agent Process Isolation)

แม้ตัวเซิร์ฟเวอร์จะรันด้วยสิทธิ์ Root แต่ Process ที่ Agent สร้างขึ้น (Bash, Interactive shell, Custom tools และ Stdio MCP servers) จะรันภายใต้ UID และ GID ที่ไม่มีสิทธิ์พิเศษซึ่งกำหนดโดย `-exec-uid` และ `-exec-gid` (ค่าเริ่มต้น `10001`) โดยสามารถเขียนได้เฉพาะไดเรกทอรีของรอบการรัน (Run directories) และ Home ของตนเอง (`<data>/exec-home`) เท่านั้น:

- **โครงสร้างไดเรกทอรีที่แยกขาด:** Main agent และ Planner ทำงานใน `tasks/<id>/main`, Worker ทำงานใน `tasks/<id>/i<N>`, และ Chat ทำงานใน `sessions/<id>` ไดเรกทอรีแม่ (`tasks/`, `sessions/`, `tasks/<id>`) มีสิทธิ์ `root:root 0755` ทำให้ Executor ไม่สามารถสร้าง เปลี่ยนชื่อ หรือลบรายการในระดับแม่ได้
- **การป้องกันไฟล์สำคัญ:** `keys/` (`jwt.key`, `secret.key`), ไฟล์ Config และกุญแจ MITM CA ถูกจำกัดสิทธิ์เฉพาะ Root และ Environment block ของเซิร์ฟเวอร์บน Linux จะถูก Scrub เพื่อไม่ให้มี `ARTEX_PG_DSN`, `ARTEX_SECRET_KEY`, LLM API keys หรือ Proxy/Base URLs หลุดเข้าไปใน `/proc/<pid>/environ`
- **File Tools Confinement:** เครื่องมือจัดการไฟล์ของ Agent (`Read`, `Write`, `Edit`, `MultiEdit`, `LS`, `Glob`, `Grep`) รันภายในเซิร์ฟเวอร์แต่ถูกจำกัดอยู่เฉพาะ Working directory ของรอบนั้นผ่าน `os.Root` (ใน Rust เทียบเท่า `cap_std::fs::Dir`) ปฏิเสธ Absolute path ภายนอก, `..` และ Symlink ที่ชี้ออกนอกขอบเขต
- **Spills และ Custom-tool Scripts:** เมื่อเปิดใช้ Privilege drop สคริปต์ Custom tool จะถูกเขียนไว้ที่ `<data>/exec-scripts` (Root เป็นเจ้าของ Executor อ่านได้แต่แก้ไม่ได้) และผลลัพธ์คำสั่งที่เกินขนาด (Spills) จะถูกเขียนไว้ที่ `<data>/spill/tasks/<id>` หรือ `<data>/spill/sessions/<id>` (สิทธิ์ `0750` โดย Root และ Executor group)
- **Persistence Tools:** การเพิ่ม Custom tools, MCP servers และ Skills ต้องได้รับการอนุมัติจาก Operator โดยค่าเริ่มต้น

## สิ่งที่คาดหวังได้และนโยบายการเปิดเผยข้อมูล

- เราตั้งเป้าตอบรับรายงานช่องโหว่ภายในประมาณ 1 สัปดาห์ และอัปเดตความคืบหน้าให้อย่างต่อเนื่อง
- ช่องโหว่ที่ได้รับการยอมรับจะเปิดเป็น **GitHub Security Advisory** แบบส่วนตัว อาจขอหมายเลข **CVE** และมีระยะเวลาเปิดเผยข้อมูลเริ่มต้น **90 วัน** หลังมีแพตช์แก้ไข
- ช่องโหว่ที่อยู่นอกขอบเขต ได้แก่ การโจมตีระบบที่ไม่ได้รับอนุญาต, Self-XSS, DoS/DDoS ขนาดใหญ่, Social engineering, ปัญหาที่อยู่ใน Third-party dependencies โดยไม่กระทบตัวระบบ หรือรายงานเพียงว่า "เครื่องมือนี้สามารถนำไปใช้โจมตีระบบได้"

## การหมุนเวียนกุญแจและการเริ่มระบบแบบ Fail-Closed

- **Fail-closed startup:** ระบบจะปรับสิทธิ์ของไดเรกทอรี Key เป็น `0700` ทุกครั้งที่เริ่มทำงาน จากนั้นตรวจสอบผ่าน `IsolationSelfTest` ว่า `keys/`, `jwt.key`, `secret.key` และ `config.json` ไม่สามารถถูกอ่านได้โดย Executor UID หากการตรวจสอบไม่ผ่าน เซิร์ฟเวอร์จะปฏิเสธการเริ่มทำงานทันที เว้นแต่จะตั้งค่า `ARTEX_ALLOW_UNISOLATED=1` อย่างชัดเจน
- **Secret rotation:** ใช้สคริปต์ `scripts/rotate-secrets.sh` (ดูรายละเอียดใน [docs/OPS.th.md](docs/OPS.th.md)) เพื่อหมุนเวียน `jwt.key` และ `secret.key` แบบ Atomic เข้ารหัสความลับทั้งหมดในฐานข้อมูลใหม่ภายใน Transaction เดียว และยกเลิก JWT Sessions ที่ใช้งานอยู่ทั้งหมด
