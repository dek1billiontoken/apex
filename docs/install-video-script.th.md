# สคริปต์วิดีโอการติดตั้ง (Installation video script)

กลุ่มเป้าหมาย: ผู้ติดตั้งแบบ self-host ครั้งแรกที่มี Docker อยู่แล้วแต่ยังไม่เคยใช้งาน ARTEX (หรือ `apex`) มาก่อน
ความยาว: 75 ถึง 90 วินาที รูปแบบ: 16:9, 1080p, เทอร์มินัลและเบราว์เซอร์, คำบรรยาย, เสียงพากย์โทนสงบ (ทางเลือก) คำสั่งต้องตรงกับ [INSTALL.th.md](../INSTALL.th.md); หากคู่มือมีการเปลี่ยนแปลง ให้อัปเดตสคริปต์นี้ใน pull request เดียวกัน

## ก่อนเริ่มบันทึก

- ใช้เทอร์มินัลที่สะอาดตา, ธีมมืด, ขนาดตัวอักษร 16 ขึ้นไป และ prompt ที่เป็นกลาง เช่น `~/artex-demo`
- ใช้รหัสผ่านตัวอย่าง `change-me-please` ห้ามแสดง setup token, API key, cookie หรือข้อมูลเป้าหมายจริงเด็ดขาด ให้แทนที่ token ด้วย `SETUP-TOKEN` ในขั้นตอนตัดต่อหากจำเป็น
- ดึง base images ล่วงหน้า (pre-pull) เพื่อไม่ให้ขั้นตอนการ build กินเวลาส่วนใหญ่ของวิดีโอ
- ขยับเคอร์เซอร์อย่างตั้งใจ ตัดช่วงเวลาที่ไม่มีความเคลื่อนไหวออก และอย่าเร่งความเร็วข้อความที่ผู้ชมต้องอ่าน

## รายการช็อต (Shot list)

| เวลา | ภาพ (Visual) | ข้อความบนหน้าจอ | เสียงพากย์ (Voiceover) |
| --- | --- | --- | --- |
| 0:00 ถึง 0:08 | โลโก้ ARTEX และภาพหน้าจอคอนโซล | ติดตั้ง ARTEX ด้วยคำสั่งไม่กี่ขั้นตอน | ARTEX เป็นระบบ self-hosted และติดตั้งได้ด้วย Docker Compose |
| 0:08 ถึง 0:20 | การ์ดแสดงความต้องการระบบ | Docker Desktop หรือ Docker Engine, Compose v2, buildx ไม่จำเป็นต้องมี LLM key ตอนติดตั้ง | คุณต้องมี Docker พร้อม Compose v2 และ buildx ส่วน PostgreSQL จะมาพร้อมกับ stack |
| 0:20 ถึง 0:38 | เทอร์มินัล: clone, เข้าโฟลเดอร์, คัดลอก env | `git clone`, `cd ARTEX`, `cp .env.example .env` | Clone repository และสร้างไฟล์สภาพแวดล้อมของคุณ |
| 0:38 ถึง 0:48 | เปิด editor ที่ `.env`, เคอร์เซอร์อยู่ที่ `POSTGRES_PASSWORD` | ตั้งค่า `POSTGRES_PASSWORD` และ `ARTEX_RUNNER_TOKEN` | ตั้งรหัสผ่านฐานข้อมูลและ runner token สามารถเพิ่ม LLM key ตอนนี้หรือทีหลังใน UI ก็ได้ |
| 0:48 ถึง 1:05 | เทอร์มินัล: compose build, compose up, compose ps | `docker compose build artex artex-runner`, `docker compose --profile build-only build artex-worker artex-egress-proxy`, `docker compose up -d`, `docker compose ps` | Build images ของ stack — คำสั่งที่สองจะ build sandbox images ที่ runner ใช้เปิดต่อแต่ละงาน จะมี 3 container ทำงานขึ้นมา: ARTEX, runner และ PostgreSQL |
| 1:05 ถึง 1:20 | เทอร์มินัล: grep log แล้วเปิดเบราว์เซอร์ที่ localhost:8787 | `docker compose logs artex \| grep "Setup token"` | Log จะพิมพ์ setup token แบบใช้ครั้งเดียวออกมา เปิด localhost พอร์ต 8787 แล้ววางโทเคนลงไป |
| 1:20 ถึง 1:28 | หน้าจอตั้งค่าในเบราว์เซอร์, token จำลอง, ฟอร์มรหัสผ่าน | ตั้งค่าแบบใช้ครั้งเดียว จากนั้นตั้งรหัสผ่านคอนโซลของคุณ | ตั้งรหัสผ่านคอนโซล เท่านี้ก็พร้อมใช้งาน |
| 1:28 ถึง 1:38 | การ์ดแก้ปัญหา 3 ใบ | เปิดไม่ได้: ตรวจ `docker compose port artex 8787` Docker Desktop: เพิ่ม desktop overlay เวอร์ชันขึ้น `dev`: รัน `./update.sh` | หาก localhost ไม่ตอบสนอง ให้ตรวจ port mapping บน Docker Desktop ให้ใช้ไฟล์ overlay |
| 1:38 ถึง 1:45 | การ์ดปิดท้าย | INSTALL.md, Discord | คู่มือฉบับเต็มและการแก้ปัญหาอยู่ใน INSTALL.md หากมีคำถามสามารถสอบถามได้ที่ Discord |

## คำสั่งที่จะบันทึก

```bash
git clone https://github.com/BaaRai/ARTEX.git
cd ARTEX
cp .env.example .env
# edit .env: POSTGRES_PASSWORD=change-me-please, ARTEX_RUNNER_TOKEN=$(openssl rand -hex 32)
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
docker compose ps
docker compose logs artex | grep "Setup token"
# open http://localhost:8787
```

ทางเลือกสำหรับ Docker Desktop ในการ์ดแก้ปัญหา (หลังจาก build ด้านบนแล้ว; overlay จะสลับเฉพาะ bind mounts เป็น named volumes):

```bash
docker compose -f docker-compose.yml -f docker-compose.desktop.yml up -d
```

## รูปแบบคำบรรยาย (Caption style)

- คำสั่งใช้ฟอนต์ monospace หนึ่งบรรทัดต่อหนึ่งคำสั่ง ไม่ตัดบรรทัดกลาง flag
- ให้อ่านว่า "localhost พอร์ต 8787" แทนการอ่าน URL ทีละตัวอักษร
- ใช้คำว่า "one-time setup token" สำหรับโทเคน ไม่ใช้คำว่า "password"
- ไม่มีคำบรรยายแนวมีมหรือโฆษณาเกินจริง น้ำเสียงเป็นการสาธิตการติดตั้งที่สั้น กระชับ และแม่นยำ

## สิ่งที่ห้ามแสดง

- Setup token, รหัสผ่านฐานข้อมูล, API key หรือ JWT จริง
- ชื่อเป้าหมายจริงหรือทราฟฟิกที่ดักจับได้จริง
- ประวัติเทอร์มินัลหรือ shell prompt ที่มีชื่อผู้ใช้ที่คุณไม่ต้องการเผยแพร่
