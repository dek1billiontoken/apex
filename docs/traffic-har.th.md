# การนำเข้าและส่งออกทราฟฟิกด้วย HAR 1.2 (`traffic-har`)

`apex` / ARTEX รองรับการนำเข้าและส่งออกทราฟฟิก HTTP ที่ดักจับไว้ในรูปแบบ JSON **HAR 1.2** เพื่อให้ Operator สามารถนำไฟล์ Capture จาก DevTools ของเบราว์เซอร์หรือ Proxy ภายนอกเข้ามาใน Traffic store และส่งออกเฉพาะส่วนที่กรองไว้ได้

ทั้งสอง Route ต้องใช้ Administrator JWT (`Authorization: Bearer <token>`) และจะคืนค่า `503` เมื่อ Traffic store ไม่พร้อมใช้งาน

---

## การนำเข้า: `POST /api/traffic/import/har`

### รูปแบบคำขอ
ส่งเอกสาร JSON HAR 1.2 ดิบใน HTTP Request body (`Content-Type: application/json`) จำกัดขนาดไม่เกิน **32 MiB** (หากเกินจะคืนค่า `413 Request Entity Too Large`):

```bash
curl -X POST \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  --data-binary @capture.har \
  http://127.0.0.1:8787/api/traffic/import/har
```

### การตรวจสอบและความผิดพลาด
คำขอจะถูกปฏิเสธด้วย `400 Bad Request` เมื่อ Body ว่าง/ไม่ใช่ JSON ที่ถูกต้อง, ไม่มีออบเจกต์ `log`, `log.version` ไม่ใช่ `"1.2"`, `log.entries` หายไป หรือมีรายการเกิน `2,000` รายการ

รายการย่อยที่ผิดรูปแบบ (เช่น `startedDateTime` ไม่ถูกต้อง, URL ไม่ใช่ HTTP(S), Base64 ผิดพลาด) จะไม่ทำให้การนำเข้าทั้งหมดล้มเหลว แต่จะถูกนับใน `failed` และรายงานใน `errors` (สูงสุด 50 รายการ) ส่วน HTTP/2 pseudo-headers ที่ขึ้นต้นด้วย `:` จะถูกข้ามอย่างสะอาด

### Deterministic IDs และ Idempotence
- **ไฟล์ที่ส่งออกจากระบบ (`_artexExchangeId`):** คง ID เดิมไว้เพื่อไม่ให้สอง Exchange ที่เกิดในวินาทีเดียวกันชนกัน และทำให้การนำเข้าซ้ำเป็น Idempotent (`skipped`)
- **HAR ภายนอก (ไม่มี `_artexExchangeId`):** คำนวณ ID จากแฮชของเนื้อหา:
  `har-<hex(sha256(ts_unix_seconds + NUL + METHOD + NUL + canonical_url + NUL + status + NUL + sha256(req_body) + NUL + sha256(resp_body)))>`

### การจัดเก็บและขีดจำกัด
- ตัด `user:pass@` ออกจาก URL ก่อนจัดเก็บ, ถอด `postData.params` และ `cookies` arrays เป็น Header เมื่อจำเป็น, และแยก Body ที่เกิน 256 KiB ลง Blob store (`_blobs/sha256/...`) พร้อมทำดัชนีข้อความใน `ex_fts`
- **ไม่นำ Capture rewrite rules มาใช้กับข้อมูลที่นำเข้า** (`rewritten: false` เสมอ)
- จำกัดขนาดรวมของ Request + Response body ที่ถอดรหัสแล้วไม่เกิน **32 MiB** (หากเกินจะหยุดนำเข้ารายการที่เหลือและตั้ง `"truncated": true`)

---

## การส่งออก: `GET /api/traffic/export/har`

คืนค่าไฟล์ `application/json` HAR 1.2 (`artex-traffic.har`) เรียงตาม `(ts ASC, id ASC)` รองรับตัวกรองเดียวกับ `GET /api/traffic` (`host`, `method`, `path`, `status`, `q`, `body`, `rewritten`, `resp_min`, `resp_max`)

- ฟิลด์ที่ระบบไม่ได้บันทึกจะใส่ค่า Placeholder ตามมาตรฐาน HAR 1.2 (`entry.time: 0`, `timings: -1`, `headersSize: -1`)
- Body ที่เป็นข้อความ UTF-8 ปราศจาก NUL จะส่งออกเป็น `text` ส่วน Binary จะเข้ารหัสเป็น `base64`

### ขีดจำกัดการส่งออกและการแจ้งเตือนการตัดทอน
| ขีดจำกัด | ค่าเริ่มต้น | `truncatedReason` |
| :--- | :--- | :--- |
| จำนวนรายการที่ส่งออก | `1,000` | `max_entries` |
| ขนาด Raw headers + bodies รวม | `20 MiB` | `max_bytes` |
| ขนาด Marshaled JSON สูงสุด | `31 MiB` | `max_bytes` |

การตัดทอนจะแจ้งเตือนเสมอผ่าน Header (`X-ARTEX-HAR-Truncated`, `X-ARTEX-HAR-Truncated-Reason`, `X-ARTEX-HAR-Exported`, `X-ARTEX-HAR-Matched`) และฟิลด์ `_truncated`, `_truncatedReason`, `_totalMatched` ในออบเจกต์ `log` เพื่อให้มั่นใจว่าไฟล์ที่ส่งออกทุกไฟล์สามารถนำกลับเข้า `POST /api/traffic/import/har` (ขีดจำกัด 32 MiB) ได้เสมอ
