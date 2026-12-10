# Constrained Go Tampering Hooks (`traffic-tamper-hooks`)

`apex` / ARTEX รองรับ HTTP Tampering Hooks แบบ Opt-in สำหรับ **Operator เท่านั้น** เขียนด้วย Subset ที่ถูกจำกัดและกำหนดผลลัพธ์ได้แน่นอน (Deterministic) ของภาษา Go (ไม่ต้องใช้ Python runtime หรือ Interpreter ภายนอก) ทำงานภายใน Capture Proxy หลัง Declarative Rewrite Rules

## สวิตช์ควบคุมและสิทธิ์การใช้งาน
- **Kill switch (`ARTEX_TAMPER_HOOKS_ENABLED=1`, ปิดเป็นค่าเริ่มต้น):** เมื่อไม่ตั้งค่า จะไม่มีการโหลด Hook ใดๆ
- **Operator-only & Created disabled:** จัดการผ่าน `/api/traffic/hooks*` เท่านั้น ไม่เปิดให้ Agent ใช้เป็นเครื่องมือ และสร้างในสถานะ `enabled: false` เสมอ
- **Sealed at rest:** `source` และ `matchers` ในตาราง `traffic_tamper_hooks` และ `traffic_tamper_hook_versions` ถูกเข้ารหัสด้วย AES-256-GCM

## ลำดับการทำงานและขีดจำกัด (Fail-Open)
1. **Declarative rewrite rules** รันก่อนในแต่ละเฟส (`request` / `response`) จากนั้น **Tampering hooks** จึงรับข้อความที่ผ่านกฎแล้ว
2. หากเกิด Error, Panic, Timeout หรือเกินงบประมาณ ระบบจะ **Rollback การเปลี่ยนแปลงของ Hook นั้นแบบ Atomic** แล้วส่งข้อความเดิมผ่านไปตามปกติ พร้อมบันทึก `outcome='error'` ลงใน SQLite `exchange_rewrites`
3. ข้าม Binary bodies, Bodies ที่ใหญ่กว่า `1 MiB`, Compressed bodies, WebSocket และ SSE bodies

| ขีดจำกัด | ค่าเริ่มต้น |
| :--- | :--- |
| Wall-clock timeout ต่อ Hook / ต่อเฟส | `25 ms` / `100 ms` |
| CPU step budget / Memory budget | `100,000` steps / `4 MiB` |
| Call depth / Source size | `32` / `64 KiB` |
| จำนวน Hook ทั้งหมด / ที่เปิดใช้ / ประวัติเวอร์ชัน | `50` / `20` / `20` เวอร์ชันล่าสุด |

## ข้อกำหนด Go Subset และ API
ต้องประกาศ `package hook` โดยมี Entrypoint `func OnRequest(req *Request) error` หรือ `func OnResponse(req *Request, resp *Response) error`
- **ห้ามใช้:** `os`, `io`, `net`, `os/exec`, `syscall`, `unsafe`, `reflect`, `time`, `math/rand`, `go`, `chan`, `select`, `defer`, `switch`, `goto`, `init()`, `type`, anonymous `func`, `&`
- **Virtual Stdlib ที่อนุญาต:** `strings`, `bytes`, `encoding/json`, `encoding/base64`, `encoding/hex`, `net/url`, `regexp` (RE2), `crypto/sha256`, `crypto/hmac`, `strconv`, `errors`
- **Admin API:** `GET/POST/PUT/DELETE /api/traffic/hooks*`, `/toggle`, `/versions`, `/rollback`, และ `POST /api/traffic/hooks/dry-run` สำหรับทดสอบแบบ Dry-run
