# ดัชนีสำหรับการคิวรี Task แบบออนไลน์ (`scripts/sql`)

ไฟล์ `20261115-task-query-indexes.sql` เพิ่ม PostgreSQL Indexes 2 ตัวสำหรับคิวรีที่มีอยู่แล้ว:

- `activity(tool_use_id) INCLUDE (is_error) WHERE kind = 'tool_result'` รองรับการ Join ผลลัพธ์เครื่องมือใน `db/commands.go` (`LEFT JOIN activity r ON r.tool_use_id = u.tool_use_id AND r.kind = 'tool_result'`) ซึ่งไม่ได้จำกัดด้วย `exploration_id`
- `llm_usage((COALESCE(task_id, '')), model) INCLUDE (task_id, input_tokens, output_tokens, cache_read, cache_write)` รองรับการรวมยอด Token รายโมเดลต่อ Task ใน `db/llm_usage.go` (`TokenByModel`) ที่กรองด้วย `COALESCE(task_id,'') = $1`

## การนำไปใช้งาน

```sh
psql -X -v ON_ERROR_STOP=1 -d <database> -f scripts/sql/20261115-task-query-indexes.sql
```

**ต้องรันนอก Transaction:** คำสั่ง `CREATE INDEX CONCURRENTLY` ไม่สามารถรันภายใน Transaction ได้ จึงห้ามครอบด้วย `BEGIN`/`COMMIT` หรือใช้ `psql -1`

Index ทั้งสองถูกสร้างแบบ Concurrent ทำให้การอ่านและเขียนข้อมูลปกติทำงานต่อไปได้ สคริปต์ตั้งค่า Lock timeout 5 วินาที, Statement timeout 10 นาที และรัน `VACUUM (ANALYZE)` แบบปกติ (ไม่ใช่ `VACUUM FULL`) ในตอนท้ายเพื่ออัปเดตสถิติ โดยไม่ต้องรีสตาร์ตแอปพลิเคชันหรือฐานข้อมูล

## กรณีที่การทำงานถูกขัดจังหวะ

สคริปต์จะตั้งใจให้ล้มเหลวหากมี Index ชื่อเดียวกันอยู่แล้ว ก่อนลองรันใหม่ให้ตรวจสอบสถานะของ Index ทั้งสองก่อน:

```sql
SELECT c.relname, i.indisvalid, i.indisready
FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
WHERE c.relname IN ('idx_activity_tool_result_lookup', 'idx_llm_usage_task_model_tokens');
```

ทั้งคู่ต้องแสดง `indisvalid = true` และ `indisready = true` หากตัวใดไม่พร้อมให้ลบด้วย `DROP INDEX CONCURRENTLY` หรือรันสคริปต์ Rollback ด้านล่าง แล้วค่อยรันใหม่

## การย้อนกลับ (Rollback)

```sh
psql -X -v ON_ERROR_STOP=1 -d <database> -f scripts/sql/20261115-task-query-indexes.rollback.sql
```

สคริปต์จะลบเฉพาะ Index ทั้งสองตัวนี้แบบ Concurrent โดยคงข้อมูลในตารางไว้ทั้งหมด และไม่ต้องรีสตาร์ตแอปพลิเคชัน
