# การจัดเก็บ Task Archive บน Object Storage (`S3`)

โดยค่าเริ่มต้น Task Archives จะถูกเก็บบนดิสก์ในเครื่อง Backend เสริมที่รองรับ S3 ช่วยย้ายแพ็กเกจ Task ที่ปิดแล้ว (Cold packages) ไปยัง Object Storage โดยยังคงฟังก์ชัน Archive, Restore และ Delete ไว้ครบถ้วน ทั้งนี้ Workspace ที่กำลังทำงานและ PostgreSQL ยังคงอยู่บนเครื่องท้องถิ่นเสมอ

## การตั้งค่า

ใช้ Private Bucket และแยก Prefix สำหรับแต่ละการติดตั้ง พร้อมเปิดการเข้ารหัสฝั่งเซิร์ฟเวอร์ (SSE) ที่ Bucket ให้ตรงกัน:

```dotenv
ARTEX_ARCHIVE_STORAGE=s3
ARTEX_ARCHIVE_S3_ENDPOINT=https://s3.us-east-1.amazonaws.com
ARTEX_ARCHIVE_S3_REGION=us-east-1
ARTEX_ARCHIVE_S3_BUCKET=your-artex-archives
ARTEX_ARCHIVE_S3_PREFIX=artex/tasks
ARTEX_ARCHIVE_S3_SSE=AES256
```

| ตัวแปร | ความหมาย |
| :--- | :--- |
| `ARTEX_ARCHIVE_STORAGE` | `local` (ค่าเริ่มต้น) หรือ `s3` |
| `ARTEX_ARCHIVE_S3_ENDPOINT` | Origin แบบ HTTPS (อนุญาต Loopback HTTP เฉพาะการทดสอบในเครื่อง) |
| `ARTEX_ARCHIVE_S3_REGION` | Signing region (ค่าเริ่มต้น `us-east-1`) |
| `ARTEX_ARCHIVE_S3_BUCKET` | ชื่อ Bucket (จำเป็น) |
| `ARTEX_ARCHIVE_S3_PREFIX` | Prefix ของ Object (ค่าเริ่มต้น `artex/tasks`) |
| `ARTEX_ARCHIVE_S3_SSE` | `AES256` (ค่าเริ่มต้น SSE-S3) หรือ `aws:kms` (SSE-KMS) — ไม่มีโหมดไม่เข้ารหัส |
| `ARTEX_ARCHIVE_S3_KMS_KEY_ID` | KMS Key ARN ฉบับเต็ม (ใช้ได้เฉพาะกับ `aws:kms`) |
| `ARTEX_ARCHIVE_S3_ACCESS_KEY_ID` / `SECRET_ACCESS_KEY` / `SESSION_TOKEN` | Credential เฉพาะทาง (หากไม่ตั้งจะใช้ AWS SDK default credential chain เช่น EC2/ECS role) |
| `ARTEX_ARCHIVE_S3_PATH_STYLE` | `true` สำหรับเซิร์ฟเวอร์แบบ Path-style (เช่น MinIO) |

## การเข้ารหัส สิทธิ์ และ Credential Isolation

- ทุกการอัปโหลดจะระบุ SSE ชัดเจน และขั้นตอนตรวจสอบจะเช็กทั้ง `HEAD` metadata (โหมด SSE และ KMS Key ARN), ขนาดไฟล์ และ **SHA-256 readback เต็มไฟล์** ก่อนยอมรับ Object
- Principal ต้องมีสิทธิ์ Put, Read (HEAD + ranged GET), Delete, Multipart upload/abort, `s3:DeleteObjectVersion` (สำหรับ Bucket ที่เปิด Versioning) และ `kms:GenerateDataKey`/`kms:Decrypt` หากใช้ KMS
- **Environment scrubbing:** ตอนเริ่มเซิร์ฟเวอร์ Archive client จะจับค่า Credential ก่อนแล้วลบตัวแปร AWS/Archive keys ออกจาก Process environment เพื่อไม่ให้ Agent shell หรือ MCP สืบทอดค่านั้นไปได้ และปฏิเสธ HTTP Redirects ทุกชนิด (รวมถึง 307/308)

## วงจรชีวิต (Lifecycle) และการกู้คืนเมื่อถูกขัดจังหวะ

1. **Archive:** สร้างแพ็กเกจ `.tar.zst` ชั่วคราวในเครื่อง → อัปโหลดแบบ Multipart (ชิ้นละ 8 MiB, 2 Workers) → ตรวจ Encryption metadata และอ่านกลับเช็ก SHA-256 → **หลังจาก Commit ลง PostgreSQL สำเร็จแล้วเท่านั้น** จึงลบไฟล์ชั่วคราวในเครื่องและบันทึกตำแหน่งเป็น `s3://`
2. **Restore:** ดาวน์โหลดแบบ Ranged GET (8 MiB ผูกกับ ETag, ลองใหม่ได้ 5 ครั้ง) และตรวจ SHA-256 ก่อนติดตั้งไฟล์และแถวฐานข้อมูล
3. **Delete:** Commit การลบ Archive stub ในฐานข้อมูลก่อน แล้วจึงลบ Object บน S3 (มี Journal ที่ `data/archives/tasks/.remote` สำหรับทำซ้ำหากลบไม่สำเร็จ)

## การทดสอบการเชื่อมต่อ

รัน `apex-archive-check` (หรือ `go run ./cmd/artex-archive-check`) เพื่อทดสอบอัปโหลด ตรวจสอบ SHA-256 ดาวน์โหลด และลบ Object ทดสอบขนาดเล็กโดยไม่แตะต้องข้อมูล Task จริง
