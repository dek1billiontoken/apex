# การนำทางในเบราว์เซอร์ (Browser navigation)

การนำทางหน้าเว็บจะถูกแทนค่าด้วย query parameter การกระทำของผู้ใช้จะ push history entry ใหม่ ส่วนการกู้คืนค่าเริ่มต้นที่บันทึกไว้จะ replace entry ปัจจุบัน การ render, การ polling และการจัดการปุ่ม back/forward จะไม่คัดลอก state เก่าของ component กลับเข้าไปใน URL โดย native history API จะทำงานร่วมกับ router ของ Next และรักษา query parameter อื่นๆ รวมถึง hash ไว้ และมี server snapshot ที่เสถียรเพื่อรองรับ static export

| มุมมอง | Query parameter |
| --- | --- |
| รายละเอียดงาน (Task detail), รายละเอียดช่องโหว่ (Finding detail), คลังงาน (Task archive), สินทรัพย์ (Assets), โมเดล (Models), กฎ (Rules), เครื่องมือ (Tools), การแจ้งเตือน (Notifications) | `tab` |
| การจัดกลุ่มช่องโหว่ (Findings grouping) | `view` |
| บทสนทนา (Conversation) รวมถึงแบบร่างว่างที่ระบุชัดเจน | `c` |
| ไดเรกทอรี Workspace | `path` |
| ตัวตรวจสอบ Traffic / Tool execution / LLM record | `exchange` / `command` / `record` |
| การย้อนกลับจากช่องโหว่ที่เปิดจากภายในงาน | `from_task` |

`context_task` ยังคงความหมายเดิมสำหรับการเข้าถึงช่องโหว่ที่สืบทอดมา พารามิเตอร์การย้อนกลับใหม่ไม่ได้เปลี่ยนแปลงข้อมูลช่องโหว่ที่ API ส่งกลับมา

Payload ของตัวตรวจสอบจะถูกเก็บไว้ในหน่วยความจำ (สูงสุด 100 แถวที่เคยเปิดดู) ปุ่ม back/forward สามารถกู้คืนแถวที่เคยเปิดดูข้ามการนำทางฝั่ง client ได้ แต่หลังจากการโหลดหน้าใหม่ทั้งหมด (full reload) รายการที่เลือกต้องอยู่ในรายการที่โหลดมา พารามิเตอร์เหล่านี้ไม่ใช่ API สำหรับ permalink ของ record ใดๆ โดยตรง Payload, ข้อมูลรับรอง (credentials) และเนื้อหาฟอร์มจะไม่ถูกบันทึกลงใน URL หรือที่เก็บข้อมูลของเบราว์เซอร์ Dialog สำหรับสร้าง/แก้ไขและตัวกรองต่างๆ จะยังคงเป็น state ของฟอร์มตามปกติ

## การตรวจสอบการถดถอย (Regression checks)

รัน `npm run test:navigation` ใน `web/` เพื่อทดสอบตรรกะของ history การทดสอบนี้ถูกรวมอยู่ใน CI และสคริปต์ตรวจสอบของ repository

สำหรับการตรวจสอบบนเบราว์เซอร์ ให้ใช้สภาพแวดล้อม Python ที่ติดตั้ง Playwright และเบราว์เซอร์ Chromium แล้ว จากนั้นเริ่มต้น mock frontend:

```sh
cd web
NEXT_PUBLIC_MOCK=1 npm run dev -- --hostname 127.0.0.1 --port 18791
```

ในอีกเทอร์มินัลหนึ่ง ให้รัน:

```sh
ARTEX_TEST_URL=http://127.0.0.1:18791 python3 web/scripts/navigation-browser.py
```

สคริปต์เบราว์เซอร์จะใช้ demo fixtures ที่มีอยู่ สร้างผลลัพธ์ JSON และภาพหน้าจอไว้ข้างๆ สคริปต์ และจะ exit ด้วยสถานะไม่สำเร็จหากมีเคสใดล้มเหลว สคริปต์นี้ครอบคลุมการกด back, forward, refresh, การเลือก tab ซ้ำๆ, tab ที่ไม่ถูกต้อง, task → finding → contextual return, การเลือก/ร่างแชท, ตัวตรวจสอบ record และไดเรกทอรี workspace โดยสามารถใช้ `ARTEX_TEST_FILTER` เพื่อเลือกเฉพาะเคสที่ชื่อมีข้อความที่ระบุได้ ให้ใช้สคริปต์นี้กับ mock frontend เท่านั้น ห้ามใช้กับชุดข้อมูล production
