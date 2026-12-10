# การวิเคราะห์ไบนารีแบบ Static ด้วย Ghidra

`apex` / ARTEX สามารถวิเคราะห์ Native binaries ผ่าน Ghidra Sidecar แบบ Self-hosted ได้: Agent จะอัปโหลดไฟล์จาก Run directory รอ `analyzeHeadless` ทำงานเสร็จ แล้วจึง Decompile ฟังก์ชัน อ่าน Strings/Imports และจัดอันดับ Attack surface โดย Sidecar จะวิเคราะห์ไฟล์แบบ Static เท่านั้น **ไม่มีการรันไฟล์ไบนารี**

บริการนี้เป็นส่วนเสริม (Optional) หากไม่ตั้งค่า เครื่องมือ `ghidra_*` จะตอบกลับว่า "Ghidra is not configured" และระบบส่วนอื่นทำงานตามปกติ

## การเปิดใช้งาน

ใช้ Overlay ที่เตรียมไว้ซึ่งรันภาพ `biniamfd/ghidra-headless-rest` ที่ปักหมุด Digest ไว้แล้ว:

```bash
docker compose -f docker-compose.yml -f docker-compose.ghidra.yml up -d
```

Sidecar เข้าถึงได้เฉพาะภายในเครือข่าย Compose (`http://ghidra:9090`) และไม่เปิดพอร์ตบนโฮสต์โดยเจตนา (เพราะตัว Image ไม่มี Authentication ในตัว) หากต้องการใช้ Sidecar ภายนอก ให้ตั้ง `ARTEX_GHIDRA_URL` (และ `ARTEX_GHIDRA_API_KEY` หากอยู่หลัง Auth Proxy) ใน `.env`

| ตัวแปร | ความหมาย |
| :--- | :--- |
| `ARTEX_GHIDRA_URL` | Base URL ของ Sidecar (ค่าว่าง = ปิดการใช้งาน) |
| `ARTEX_GHIDRA_API_KEY` | ส่งเป็น `Authorization: Bearer …` เมื่อไม่ว่าง |

> หมายเหตุ: ภาพ Sidecar เผยแพร่เฉพาะสถาปัตยกรรม `linux/amd64` บนโฮสต์ ARM64 จะรันผ่าน Emulation ซึ่งช้ากว่าปกติหลายเท่า

## เครื่องมือในตัวสำหรับ Worker (7 เครื่องมือ)

| เครื่องมือ | ประเภท | หน้าที่ |
| :--- | :--- | :--- |
| `ghidra_status` | read | ตรวจสอบสุขภาพ เวอร์ชัน และความสามารถ (เรียกครั้งเดียวก่อนใช้งาน) |
| `ghidra_analyze` | write | อัปโหลดไฟล์จาก Run directory และเริ่มการวิเคราะห์ |
| `ghidra_job` | read | ตรวจสอบสถานะงาน (`queued`, `running`, `done`, `failed`, `cancelled`, `interrupted`) |
| `ghidra_functions` | read | แสดงรายชื่อฟังก์ชัน กรองตามชื่อหรือ Address |
| `ghidra_decompile` | read | แสดง Pseudocode ภาษา C ของฟังก์ชันตาม Address |
| `ghidra_strings` | read | ดึง Printable strings ตามความยาวขั้นต่ำ |
| `ghidra_attack_surface` | read | จัดอันดับฟังก์ชันตามคะแนนความเสี่ยงของ Sidecar |

เครื่องมืออ่านทุกตัวจะตัดทอน JSON ที่ **96 KB** พร้อมแนบหมายเหตุแจ้งเตือน และ `ghidra_analyze` บังคับ File confinement ให้อยู่ภายใน Run directory ของ Worker เท่านั้น (อ้างอิงซ้ำด้วย SHA-256 ผ่าน `cache_hit` / `reused_job_id`)

## ขอบเขตความน่าเชื่อถือและความปลอดภัย

- **No egress (`internal: true`):** เครือข่าย `ghidra-internal` ไม่มีการเชื่อมต่ออินเทอร์เน็ตขาออก
- **Container hardening:** รันด้วย `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, `pids_limit: 256`, `mem_limit: 4g`, `cpus: 2.0` และมีเฉพาะ Volume `ghidra-data` สำหรับโปรเจกต์
- **Client guards:** บังคับใช้เฉพาะ `http`/`https`, ปิด Proxy แวดล้อม, ปฏิเสธ Cross-host redirects, จำกัดอัปโหลด 512 MiB และตอบกลับ 8 MiB, ตรวจ Path traversal บน `job_id`/`addr` และไม่เรียก Shell
- **การทดสอบ:** `go test ./ghidra/ ./agent/ -run 'TestClient|TestGhidra'`
