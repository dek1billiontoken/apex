# กฎการเขียนทับทราฟฟิกใน Capture Proxy (`traffic-rewrite-rules`)

กฎ Rewrite ใช้จับคู่ Request หรือ Response ที่วิ่งผ่าน Capture Proxy เพื่อแก้ไข Method, Path/Query, Headers, Body หรือ Status code กฎนี้เป็นเครื่องมืออำนวยความสะดวกสำหรับ Operator ไม่ใช่ตัวควบคุมความปลอดภัย (หากกฎล้มเหลว ข้อความจะผ่านไปตามเดิมแบบ Fail-open)

## โครงสร้างกฎ (Rule)

| ฟิลด์ | ความหมาย |
| :--- | :--- |
| `name` | ชื่อกฎ (จำเป็น) |
| `enabled` | สร้างในสถานะปิดเสมอ ต้องเปิดใช้งานผ่าน Toggle หรือ Update |
| `phase` | `request` หรือ `response` |
| `priority` | รันเรียงตาม Priority จากน้อยไปมาก แล้วตามด้วย ID (ตัวที่รันทีหลังสุดชนะ) |
| `matchers` | เงื่อนไขจับคู่ (ต้องเป็นจริงทุกข้อที่ใช้) |
| `actions` | อาร์เรย์ของ Action (อย่างน้อย 1 รายการ) |
| `note` | ข้อความบันทึกเพิ่มเติม |

### Matchers (รองรับ RE2 Regexp)
- **ทั้งสองเฟส:** `methods`, `host` (ชื่อตรงตัวหรือ `*.example.com`), `url_regex`, `headers` (`{name, value_regex}`), `body_regex`
- **เฉพาะเฟส Response:** `status` (เช่น `404` หรือ `4xx`), `resp_headers`, `resp_body_regex`

### Actions (ทำงานแบบ Atomic ต่อกฎ)
- **Request:** `set_method` (ห้าม `CONNECT`), `set_path_query` (ขึ้นต้นด้วย `/`), `replace_url`
- **ทั้งสองเฟส:** `delete_header`, `set_header`, `replace_header`, `set_body`, `replace_body`
- **Response:** `set_status` (200–599 ยกเว้น 204, 304)

ข้อจำกัดความปลอดภัย: ห้ามเปลี่ยน Scheme/Host/Port, ห้ามแก้ Hop-by-hop headers (`Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Keep-Alive`, `TE`, `Trailer`, `Expect`, `Upgrade`, `Proxy-*`), และกฎที่อ่าน/แก้ Body จะถูกข้ามทั้งหมดหาก Body เป็น Binary, ใหญ่กว่า 1 MiB, ถูกบีบอัด หรือเป็น Stream

### Sensitive Actions
Action ที่ตั้ง `"sensitive": true` จะไม่ส่งคืน `value` ใน API response (คืน `"value_set": true` แทน) และการแก้ไขกฎที่คงค่า Sensitive เดิมไว้ห้ามเปลี่ยน `host` matcher

## ขีดจำกัดและ API

จำกัดสูงสุด **100 กฎ** (เปิดใช้งานได้พร้อมกัน **50 กฎ**), Regex ไม่เกิน **1 KiB**, Value/Template ไม่เกิน **1 MiB** กฎทั้งหมดเก็บใน PostgreSQL ตาราง `traffic_rewrite_rules` โดยเข้ารหัส `matchers` และ `actions` ด้วย `secret.key` และไม่เปิดให้ Agent เข้าถึงผ่าน Tool

- `GET /api/traffic/rewrite-rules`, `POST /api/traffic/rewrite-rules`, `PUT /api/traffic/rewrite-rules/{id}`, `DELETE /api/traffic/rewrite-rules/{id}`, `POST /api/traffic/rewrite-rules/{id}/toggle`

## การบันทึก Trace ใน SQLite และ Replay

- ข้อมูลดั้งเดิมใน `exchanges` จะยังคงเป็นค่าที่ Client ส่งและ Target ตอบกลับมาจริง ส่วนผลการแก้ไขทุก Action จะถูกบันทึกลงตาราง `exchange_rewrites` ใน SQLite (สำหรับ Sensitive action จะเก็บเฉพาะ HMAC fingerprint แทน Plaintext)
- `traffic_search` ค้นหาเฉพาะข้อมูลดั้งเดิมเท่านั้น; `GET /api/traffic?rewritten=all|rewritten|original` กรองรายการที่ถูกแก้ไขได้
- ใน **Replay** (`POST /api/traffic/replay`) ค่าเริ่มต้นจะข้าม Rewrite rules (`apply_rules: false`) โดยแนบ Single-use nonce `X-ARTEX-Replay-Nonce` (Proxy จะลบทิ้งก่อนส่งถึง Target) เว้นแต่จะส่ง `"apply_rules": true`
- Task archives v2 เก็บ Provenance `rewritten` และ `rewrite_rule_ids` ไว้ใน `traffic/traffic.json` อย่างครบถ้วน
