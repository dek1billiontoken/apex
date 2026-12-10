# การติดตั้ง ARTEX บน systemd ในเครื่อง (Local deployment)

คู่มือนี้อธิบายวิธีการติดตั้ง ARTEX บนเครื่องภายใต้ `systemd` โดยใช้ไฟล์ตัวอย่าง unit ที่ `docs/examples/artex.service`

## ค่า Placeholder และค่าเริ่มต้น

ไฟล์ unit ตัวอย่างใช้ค่าเริ่มต้นต่อไปนี้ ให้เปลี่ยนค่าหากโฮสต์ของคุณใช้พาธหรือชื่ออื่น:

- ไดเรกทอรีติดตั้ง (`<install-dir>`): `/opt/artex` (ไฟล์ปฏิบัติการอยู่ที่ `/opt/artex/artex`)
- ผู้ใช้และกลุ่มระบบ (`<artex-user>`): `artex` (ไม่ใช่ root)
- ยูนิตบริการ PostgreSQL (`<pg-unit>`): ขึ้นอยู่กับดิสทริบิวชัน — เช่น `postgresql.service` บน RHEL/Fedora/Arch หรือ `postgresql@<pg-version>-<pg-cluster>.service` บน Debian/Ubuntu (โดย `<pg-version>/<pg-cluster>` ดูได้จาก `pg_lsclusters` เช่น `18/main`)
- การตั้งค่า: `<install-dir>/config.json` ซึ่งถูก Git ละเว้นไว้ และกำหนดสิทธิ์เฉพาะเจ้าของ `0600`
- Web UI: `http://127.0.0.1:8787`; recording proxy: `127.0.0.1:8788`
- ไฟล์ unit ตัวอย่าง: `docs/examples/artex.service`; ติดตั้งที่ `/etc/systemd/system/artex.service`
- Python 3.11 ขึ้นไปสำหรับ custom Python tools: เครื่องมือเหล่านี้รันด้วย `-P` ซึ่งเวอร์ชัน 3.10 และเก่ากว่าจะปฏิเสธ ส่วน Docker image ที่ให้มาใช้ 3.11 และ 3.12 อยู่แล้ว

## ผู้ใช้ระบบและสิทธิ์ของไดเรกทอรี

สร้างผู้ใช้และกลุ่มระบบแบบ non-login เฉพาะก่อนติดตั้งไบนารี:

```bash
sudo useradd --system --user-group --home-dir /opt/artex --shell /usr/sbin/nologin artex
```

สร้างไดเรกทอรีติดตั้ง, ข้อมูลรันไทม์ และคีย์ พร้อมกำหนดความเป็นเจ้าของและโหมดอย่างชัดเจน:

```bash
sudo install -d -o root -g artex -m 0755 /opt/artex
sudo install -d -o artex -g artex -m 0770 /opt/artex/data
sudo install -d -o artex -g artex -m 0700 /opt/artex/keys
```

ความเป็นเจ้าของและโหมดของไดเรกทอรี:

- `<install-dir>` (`/opt/artex`): `root:<artex-user>`, โหมด `0755` (ไฟล์ปฏิบัติการ `/opt/artex/artex` โหมด `0755`)
- `<install-dir>/data` (`/opt/artex/data`): `<artex-user>:<artex-user>`, โหมด `0770` เพื่อให้ผู้ใช้บริการ (และในการติดตั้งแบบรันด้วย root ที่ใช้กลุ่ม executor, กลุ่มนั้นด้วย) สามารถเขียนไดเรกทอรีรันงานได้พร้อมกันการเข้าถึงจากภายนอก
- `<install-dir>/keys` (`/opt/artex/keys`): `<artex-user>:<artex-user>`, โหมด `0700` ใช้เก็บ `jwt.key` และ `secret.key` (โหมด `0600`) แยกออกมานอกไดเรกทอรี `data/` ที่เปิดดูได้ โดย `docs/examples/artex.service` ตั้งค่า `Environment=ARTEX_JWT_KEY_DIR=/opt/artex/keys` เพื่อให้บริการที่ไม่ใช่ root เขียนไฟล์คีย์ลงที่นี่แทนที่จะเขียนลงใน `/opt/artex` ที่เป็นของ `root` (หากปล่อย `ARTEX_JWT_KEY_DIR` ว่างไว้ ARTEX จะย้อนกลับไปใช้ `<install-dir>` และล้มเหลวในการสร้าง `jwt.key` และ `secret.key` เมื่อ `<install-dir>` เป็น `root:<artex-user>` `0755`)
- `<install-dir>/config.json` (`/opt/artex/config.json`): `<artex-user>:<artex-user>`, โหมด `0600`

## ฐานข้อมูลและข้อมูลรับรอง (Credentials)

ติดตั้ง PostgreSQL บนโฮสต์ (หรือใช้ PostgreSQL instance ที่มีอยู่และเข้าถึงได้) แล้วสร้าง login role ที่ไม่ใช่ superuser และฐานข้อมูลชื่อ `artex` โดยไม่มีสิทธิ์สร้าง role หรือสร้างฐานข้อมูล

บน Debian/Ubuntu ให้ยืนยันชื่อ cluster (`<pg-version>/<pg-cluster>`) ด้วย `pg_lsclusters`, เริ่ม `<pg-unit>` และสร้าง role กับฐานข้อมูลหากยังไม่มี:

```bash
sudo systemctl start <pg-unit>
sudo -u postgres createuser --pwprompt artex
sudo -u postgres createdb --owner=artex artex
```

ป้อนรหัสผ่านที่ไม่ซ้ำกันเมื่อระบบถาม ใน `<install-dir>/config.json` ให้ตั้งค่า `database.host` เป็น `127.0.0.1`, `port` เป็น `5432`, `user` และ `dbname` เป็น `artex`, `password` เป็นความลับนั้น และ `sslmode` เป็น `disable` (การปิด TLS เหมาะสมเฉพาะทราฟฟิกบน loopback เท่านั้น) รักษาการตั้งค่าอื่นไว้และจำกัดการเข้าถึง:

```bash
sudo chown artex:artex /opt/artex/config.json
sudo chmod 0600 /opt/artex/config.json
```

`ARTEX_PG_DSN` หากตั้งค่าไว้ใน systemd drop-in override จะมีลำดับความสำคัญเหนือกว่า `config.json` ห้าม commit การตั้งค่า, ข้อมูลรับรอง, คีย์เข้ารหัส/ลงนาม หรือ log ตอนเริ่มต้นเข้า Git เด็ดขาด

## การ Build และติดตั้ง

ไบนารีจะฝัง UI เข้าไปเมื่อ build ด้วย `-tags embedui` หากต้องการ build UI ใหม่จากซอร์สโค้ด ให้รัน `npm ci` และ `npm run build:static` ใน `web/`, สร้างไดเรกทอรีแม่ด้วย `mkdir -p server/webui` และแทนที่ `server/webui/dist` ด้วย `web/out` จากนั้น build ไบนารีด้วย:

```bash
CGO_ENABLED=0 go build -tags embedui -trimpath -o artex ./cmd/artex
```

ติดตั้งไบนารีลงใน `<install-dir>`:

```bash
sudo install -o root -g artex -m 0755 artex /opt/artex/artex
```

สำหรับการติดตั้งที่กำลังทำงานอยู่ ให้ build ไปยังพาธ staging แยกต่างหากและหยุดบริการก่อนแทนที่ `/opt/artex/artex` หรือ asset ที่สร้างขึ้น หลีกเลี่ยงการรัน `install.sh` ซ้ำโดยไม่ตรวจทานคำถามของมัน: มันจะสร้าง `config.json` ใหม่และสตาร์ท process แยกอีกตัว

ตรวจสอบ `User`, `Group`, `WorkingDirectory`, `Environment=ARTEX_JWT_KEY_DIR=...` และ `ExecStart` ใน `docs/examples/artex.service` ก่อนติดตั้งลงบนโฮสต์ของคุณ:

```bash
systemd-analyze verify docs/examples/artex.service
sudo install -o root -g root -m 0644 docs/examples/artex.service /etc/systemd/system/artex.service
sudo systemctl daemon-reload
```

### การพึ่งพาฐานข้อมูลและการ Override ตัวแปรสภาพแวดล้อม

`docs/examples/artex.service` จงใจประกาศเพียง `After=network.target` และไม่ระบุยูนิต PostgreSQL เฉพาะดิสทริบิวชันแบบตายตัว (เช่น `postgresql@<pg-version>-<pg-cluster>.service` ของ Debian) เพื่อให้ใช้งานได้ข้าม Linux หลายดิสทริบิวชันและกับเซิร์ฟเวอร์ PostgreSQL ระยะไกล

เมื่อ PostgreSQL รันอยู่ในเครื่องเดียวกัน ให้เพิ่ม systemd drop-in (`sudo systemctl edit artex.service`) เพื่อให้ ARTEX เริ่มทำงานหลังจากและพึ่งพายูนิต PostgreSQL ในเครื่องของคุณ:

```ini
[Unit]
Requires=<pg-unit>
After=<pg-unit>
```

ตัวอย่างเช่น ตั้งค่า `<pg-unit>` เป็น `postgresql.service` บน RHEL/Fedora/Arch หรือเป็น `postgresql@<pg-version>-<pg-cluster>.service` บน Debian/Ubuntu (และตรวจสอบว่า `/etc/postgresql/<pg-version>/<pg-cluster>/start.conf` เป็น `auto` ไม่ใช่ `disabled`) โดย `ARTEX_JWT_KEY_DIR=/opt/artex/keys` ถูกตั้งไว้ใน `docs/examples/artex.service` อยู่แล้ว ให้ override ใน drop-in เฉพาะเมื่อคุณติดตั้ง ARTEX ภายใต้ `<install-dir>` อื่น จากนั้นรัน `sudo systemctl daemon-reload` หลังแก้ไข drop-in

### การเปิดใช้งานและการเริ่มต้น

หาก ARTEX กำลังทำงานอยู่นอก `systemd` ให้ระบุ PID/executable ของมันและส่ง `SIGTERM` ไปยัง process ที่ตรวจสอบแล้ว รอให้ปิดตัวลงและปล่อยพอร์ต `8787` และ `8788` ก่อนเปิดใช้งานบริการ:

```bash
ss -ltnp '( sport = :8787 or sport = :8788 )'
sudo systemctl enable --now artex.service
systemctl status artex.service --no-pager
curl --fail --silent --show-error http://127.0.0.1:8787/api/health
```

ยูนิตนี้รัน `/opt/artex/artex` โดยตรงโดยไม่ต้องมีสคริปต์ supervisor เพิ่มเติม โดยเริ่มหลัง `network.target`, รีสตาร์ทอัตโนมัติเมื่อล้มเหลวหลังจาก 5 วินาที, ให้เวลา 30 วินาทีสำหรับการปิดตัวอย่างนุ่มนวล, บันทึก log ลง journal และใช้ `UMask=0002` (แทนที่จะเป็น `0077` ซึ่งจะบล็อกการเขียนของกลุ่มในการติดตั้งแบบรันด้วย root ที่การลดสิทธิ์ executor ตั้ง umask `002` สำหรับกลุ่ม executor; ไฟล์ละเอียดอ่อน เช่น `config.json`, `keys/jwt.key` และ `keys/secret.key` ได้รับการปกป้องอย่างชัดเจนด้วยสิทธิ์ `0600`/`0700` แล้ว) การเริ่มต้น 5 ครั้งภายใน 60 วินาทีจะกระตุ้นขีดจำกัดการเริ่มต้น (start limit)

### การแยกส่วน Agent (Agent isolation)

เนื่องจาก `docs/examples/artex.service` รันเซิร์ฟเวอร์ในฐานะ `<artex-user>` ที่ไม่ใช่ root (`User=artex`) จึงไม่สามารถใช้การลดสิทธิ์ `-exec-uid`/`-exec-gid` ได้: `ResolveExecPrivilege` จะปิดการลดสิทธิ์เมื่อเซิร์ฟเวอร์ไม่ใช่ root (และจะ error หากส่ง flag เหล่านั้นเข้ามาอย่างชัดเจน) ไฟล์ unit ตัวอย่างจงใจละเว้น `-exec-uid`/`-exec-gid` ดังนั้น agent และเครื่องมือที่ถูกเรียกใช้จะรันภายใต้ตัวตนบริการ `<artex-user>` แทนที่จะเป็นบัญชี executor แยกต่างหาก โครงสร้างไดเรกทอรีรันที่เป็นของ root และการกักกันด้วยกลุ่ม executor มีอยู่เฉพาะเมื่อเซิร์ฟเวอร์รันเป็น root พร้อมระบุ `-exec-uid`/`-exec-gid` อย่างชัดเจน หากคุณต้องการการกักกันด้วย executor ที่ไม่มีสิทธิ์พิเศษ ให้ใช้การติดตั้งแบบ Docker ซึ่งเป็นเส้นทางที่รองรับสำหรับโมเดลการแยกส่วนนั้น

ทุกครั้งที่เริ่มต้น เซิร์ฟเวอร์จะรันการทดสอบตัวเองด้านการแยกส่วน agent (agent isolation self-test) ก่อนที่จะเปิดคลังข้อมูล ภายใต้ยูนิตนี้ การทดสอบตัวเองจะรายงานว่าการลดสิทธิ์ถูกปิดอยู่ และเซิร์ฟเวอร์จะเริ่มต้นในโหมดการแยกส่วนแบบ **degraded**; ไม่จำเป็นต้องใส่ flag และไม่ต้องแก้ยูนิต การเริ่มต้นแบบ degraded จะ:

- บันทึกแบนเนอร์ที่ขึ้นต้นด้วย `[isolation] !!!` และมีข้อความ `AGENT ISOLATION IS DEGRADED` พร้อมกับความล้มเหลวของการทดสอบตัวเอง (ดูใน `journalctl -u artex.service`);
- แสดงแบนเนอร์สีแดงบนทุกหน้าของเว็บ UI (จากฟิลด์ `isolation` ของ `GET /api/health` ซึ่งส่งให้เฉพาะผู้ใช้ที่ลงชื่อเข้าใช้แล้วเท่านั้น)

ในโหมด degraded ตัว shell ของ agent, custom tools, MCP stdio servers และ file tools จะรันในฐานะ `<artex-user>` ซึ่งเป็นเจ้าของ `config.json`, `keys/` และ `data/`: พวกมันสามารถอ่านคีย์ลงนาม JWT, secret key และรหัสผ่านฐานข้อมูลได้ ห้ามใช้การติดตั้งแบบนี้บนเซิร์ฟเวอร์ที่เก็บเป้าหมายหรือข้อมูลรับรองจริง

เซิร์ฟเวอร์ Linux ที่รันเป็น root พร้อมเปิดใช้การลดสิทธิ์ (Docker image) จะถูกบังคับด้วย self-test แทน: เมื่อการแยกส่วนเสียหายที่นั่น เซิร์ฟเวอร์จะปฏิเสธการเริ่มต้น ส่วน `-dev-insecure-no-isolation` จะยอมให้เริ่มแบบ degraded ได้ สำหรับการพัฒนาเท่านั้น กฎเดียวกันนี้ทำให้ Windows, macOS และ `dev.sh` (ที่รันด้วยผู้ใช้ของคุณเอง) อยู่ในโหมด degraded พร้อมแบนเนอร์เดียวกัน

## การตั้งค่าผ่านเว็บ

บนฐานข้อมูลใหม่ ให้ไปที่ `http://127.0.0.1:8787/setup`, กรอก one-time setup token จาก startup log ส่วนตัวหรือ journal (`journalctl -u artex.service`) และตั้งรหัสผ่านที่ไม่ซ้ำกันความยาวอย่างน้อย 12 ตัวอักษร ชื่อผู้ใช้คือ `ARTEX` ให้บันทึกรหัสผ่านไว้ในโปรแกรมจัดการรหัสผ่านของคุณแทนการเก็บในไฟล์ข้อความธรรมดาบนดิสก์

## การตรวจสอบความคงอยู่หลังรีบูต (ตัวอย่าง)

การตรวจสอบก่อนรีบูตยืนยันการเปิดใช้งาน ARTEX แบบถาวร, บริการ PostgreSQL และ ARTEX ที่ทำงานอยู่, สถานะ HTTP 200 health และการตั้งค่าการยืนยันตัวตนเริ่มต้น แต่ตัวมันเองยังไม่พิสูจน์การรอดพ้นจากการรีบูต

เพื่อตรวจสอบความคงอยู่หลังรีบูตบนโฮสต์ ให้บันทึก boot ID ปัจจุบันและ timestamp ลงในไฟล์รันไทม์ที่ถูก Git ละเว้น เช่น `<install-dir>/data/reboot-verification-baseline.json` ก่อนรีบูต และอย่าเขียนทับค่าพื้นฐานนั้นจนกว่าการทดสอบจะเสร็จสมบูรณ์:

```bash
sudo -u artex python3 -c 'import json, time; from pathlib import Path; Path("/opt/artex/data/reboot-verification-baseline.json").write_text(json.dumps({"boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(), "ts": time.time()}))'
```

บันทึกงานอื่นๆ ให้เรียบร้อยก่อนรีบูต คำสั่งนี้จะตัดการเชื่อมต่อเซสชันทั้งในเครื่องและระยะไกล:

```bash
sudo systemctl reboot
```

หลังเชื่อมต่อกลับเข้ามาแล้ว อย่าเพิ่งสตาร์ท ARTEX ด้วยตนเองก่อนตรวจสอบการเริ่มต้นอัตโนมัติ ให้เปรียบเทียบ boot ID ปัจจุบันกับค่าพื้นฐานที่บันทึกไว้และตรวจสอบบริการต่างๆ:

```bash
cd /opt/artex
python3 -c 'import json; from pathlib import Path; old=json.loads(Path("data/reboot-verification-baseline.json").read_text())["boot_id"]; new=Path("/proc/sys/kernel/random/boot_id").read_text().strip(); print("PASS: a reboot occurred" if old != new else "FAIL: no reboot occurred"); raise SystemExit(0 if old != new else 1)'
systemctl is-enabled artex.service
systemctl is-active <pg-unit> artex.service
curl --fail --silent --show-error http://127.0.0.1:8787/api/health
python3 -c 'import json, urllib.request; r=json.load(urllib.request.urlopen("http://127.0.0.1:8787/api/auth/status", timeout=5)); print("Authentication initialized:", r.get("initialized")); raise SystemExit(0 if r.get("initialized") else 1)'
systemctl show artex.service --no-pager -p ActiveState -p SubState -p MainPID -p ActiveEnterTimestamp
```

ความสำเร็จต้องมี boot ID ที่เปลี่ยนไป, ARTEX ยังคง enabled, ทั้งสองบริการทำงานอยู่โดยไม่ต้องสตาร์ทด้วยมือ, HTTP 200 และการยืนยันตัวตนยังคงตั้งค่าอยู่ การได้ PID ใหม่เพียงอย่างเดียวไม่ใช่ข้อพิสูจน์การรีบูต หากระบบเพิ่งบูตเสร็จ ให้รอเวลาเริ่มต้นสักครู่แล้วตรวจ health ซ้ำ ให้รีเฟรชค่าพื้นฐานก่อนรันการทดสอบรีบูตอิสระในอนาคต

### ตัวอย่างบันทึกการตรวจสอบหลังรีบูต

ตัวอย่างการตรวจสอบหลังรีบูตที่เสร็จสมบูรณ์ (บันทึกจากการติดตั้งอ้างอิง Debian/PostgreSQL 18 ดั้งเดิมเมื่อ 2026-11-17 โดยไม่มีการสตาร์ทหรือรีสตาร์ทบริการใดด้วยตนเอง):

- Boot ID ปัจจุบันแตกต่างจากค่าพื้นฐานก่อนรีบูตที่บันทึกไว้ ยืนยันว่ามีการรีบูตจริง
- `artex.service` ยังคงสถานะ enabled และเป็น `active (running)` ภายใต้ผู้ใช้บริการที่ไม่ใช่ root โดยมี `NRestarts=0`
- บริการ PostgreSQL cluster ในเครื่องมีสถานะ `active`
- `/api/health` คืนค่า HTTP 200
- `/api/auth/status` ยืนยันว่าการตั้งค่าการยืนยันตัวตนยังคงอยู่

Timestamp, PID และจำนวนการรีสตาร์ทที่สังเกตได้เป็นตัวอย่างเฉพาะเครื่อง ไม่ใช่ค่าการตั้งค่าคงที่

## การปฏิบัติการและการแก้ไขปัญหา

```bash
sudo systemctl restart artex.service
sudo systemctl stop artex.service
sudo systemctl start artex.service
journalctl -b -u artex.service --no-pager
journalctl -u artex.service -f
```

ให้ถือว่าข้อมูลใน journal อาจมีความละเอียดอ่อน ห้ามแชร์ setup tokens หรือข้อมูลรับรองที่ไม่ได้ปิดบัง หากการเริ่มต้นล้มเหลว ให้ตรวจสอบสถานะ PostgreSQL, การตั้งค่าฐานข้อมูลและสิทธิ์บน `<install-dir>/config.json`, `<install-dir>/data` และ `<install-dir>/keys`, พอร์ตที่ถูกใช้งานอยู่ (`8787`/`8788`) และ journal หลังจากเกิดความล้มเหลวของ dependency ของ PostgreSQL ให้รีสตาร์ท ARTEX อย่างชัดเจนเมื่อฐานข้อมูลกลับมาทำงานปกติ หากต้องการกู้คืนจาก start limit:

```bash
sudo systemctl reset-failed artex.service
sudo systemctl start artex.service
```

สำรองข้อมูล PostgreSQL, `<install-dir>/config.json`, `<install-dir>/data` และ `<install-dir>/keys` (`jwt.key` และ `secret.key`) อย่างปลอดภัยก่อนการอัปเกรด แอปพลิเคชันยังคงทำงานเฉพาะบน loopback เท่านั้น การเข้าถึงจากระยะไกลต้องใช้ tunnel หรือ reverse proxy ที่ผ่านการตรวจสอบแยกต่างหาก
