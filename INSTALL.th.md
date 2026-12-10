# การติดตั้ง `apex` / ARTEX

`apex` / ARTEX เป็นระบบแบบ Self-hosted รูปแบบที่รองรับอย่างเป็นทางการคือ Docker Compose ซึ่งจะรันระบบหลักและ PostgreSQL ควบคู่กัน คุณจำเป็นต้องมี LLM API Key สำหรับการสำรวจเป้าหมาย แต่หน้าคอนโซลสามารถเปิดใช้งานได้โดยไม่ต้องใส่ Key ตั้งแต่แรก และสามารถมาเพิ่มภายหลังในหน้า UI ได้

| แนวทาง | สิ่งที่ต้องใช้ | เหมาะสำหรับ |
| :--- | :--- | :--- |
| สคริปต์ติดตั้งคลิกเดียว | Docker พร้อม Compose v2 หรือ Toolchain สำหรับคอมไพล์และ Node 22 | ต้องการให้สคริปต์เลือก Docker หรือ Local build ให้อัตโนมัติ |
| Docker Compose | Docker Engine 24+ หรือ Docker Desktop, Compose v2, buildx | ต้องการเห็นและควบคุมทุกขั้นตอนด้วยตนเอง |
| ไบนารีสำเร็จรูปหรือ Build จากซอร์ส | Cargo/Rust (สำหรับ `apex`) หรือ Go 1.26 (สำหรับต้นฉบับ), Node 22, PostgreSQL ที่มีอยู่แล้ว | ไม่สามารถรัน Docker ได้ หรือต้องการไบนารีไฟล์เดียว |

## ความต้องการของระบบ (Requirements)

- Docker Engine พร้อมปลั๊กอิน Compose v2 และ buildx (Docker Desktop มีมาให้ทั้งคู่ หากขาด buildx การ Build จากซอร์สจะหยุดที่ `failed to parse platform`)
- Rootless Podman สามารถใช้เป็น Container Engine ได้เมื่อ API socket เข้าถึงได้ในรูป Unix socket โดย Runner จะเชื่อมต่อไปที่ `/var/run/docker.sock` ภายในคอนเทนเนอร์เสมอ และ Compose จะ Mount ฝั่งโฮสต์จากตัวแปร `ARTEX_DOCKER_SOCK` (`install.sh` และ `update.sh` จะตรวจหา Socket ของ Rootless Podman ผ่าน `podman info` ตรวจสอบความถูกต้อง และบันทึกลง `.env` ให้อัตโนมัติ) ทั้งนี้ Task networking, cgroup limits และ port publishing ภายใต้ Rootless Podman ยังไม่ได้รับการยืนยันเต็มรูปแบบ (#742)
- PostgreSQL 16 (เริ่มทำงานอัตโนมัติผ่านไฟล์ Compose; หากใช้ Local binary หรือ Standalone container จำเป็นต้องมีฐานข้อมูลเตรียมไว้ล่วงหน้า)
- Anthropic หรือ OpenAI-compatible API Key สำหรับการสำรวจ (ตั้งค่าได้ใน `.env` หรือภายหลังใน **System → LLM**)
- พอร์ต `8787` (คอนโซล) และ `8788` (Recording Proxy) ต้องว่างบนเครื่องโฮสต์

## ตัวเลือกที่ 1: สคริปต์ติดตั้งคลิกเดียว (แนะนำ)

```bash
git clone https://github.com/BaaRai/ARTEX.git
cd ARTEX
./install.sh
```

เลือก **1) all-Docker** สคริปต์จะสร้างไฟล์ `.env`, เริ่มทำงาน Stack และพิมพ์ URL ออกมา นอกจากนี้ยังสามารถติดตั้ง Docker ให้บน Linux ดิสทริบิวชันที่รองรับได้ด้วย

เปิดเบราว์เซอร์ไปที่ <http://localhost:8787> ในการเข้าใช้งานครั้งแรก หน้า `/setup` จะถามหา One-time Setup Token ที่พิมพ์ไว้ใน Log ตอนเริ่มต้นระบบ:

```bash
docker compose logs artex | grep "Setup token"
```

## ตัวเลือกที่ 2: Docker Compose แบบกำหนดเอง

```bash
git clone https://github.com/BaaRai/ARTEX.git
cd ARTEX
cp .env.example .env            # ตั้งค่า POSTGRES_PASSWORD และ LLM key (ถ้ามี)
# ตั้งค่า ARTEX_RUNNER_TOKEN ด้วย: Compose จะปฏิเสธการเริ่มทำงานหากค่านี้ว่าง
# (สร้างด้วย: openssl rand -hex 32)
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
docker compose logs artex | grep "Setup token"
```

ต้องรันคำสั่ง Build ทั้งสองคำสั่ง: `artex-worker` และ `artex-egress-proxy` เป็นบริการแบบ `build-only` ที่ Runner จะสร้างขึ้นใหม่สำหรับแต่ละ Task หากใช้เพียง `docker compose up -d --build` ระบบจะข้ามการ Build ภาพทั้งสองนี้ และ Task แรกจะล้มเหลวด้วยข้อผิดพลาด `No such image: artex-egress-proxy:local` (#900)

เปิด <http://localhost:8787> วาง Setup Token แล้วตั้งรหัสผ่านของคอนโซล

ตรวจสอบสถานะ Stack:

```bash
docker compose ps
docker compose port artex 8787
curl -sS http://127.0.0.1:8787/api/health
```

`/api/health` จะตอบกลับว่า `{"ok":true}` โดยไม่ต้องมี Session และ `docker compose port` ควรแสดงเป็น `127.0.0.1:8787`

### Docker Desktop บน Windows และ macOS

Docker Desktop ให้บริการ Host bind mounts ในลักษณะที่ทำให้การทดสอบตัวเองด้านการแยกสิทธิ์ของ Agent (Agent isolation self-test) ไม่ผ่าน ส่งผลให้คอนเทนเนอร์หลักรีสตาร์ตวนลูปพร้อมข้อความ `self-test failed` ให้ซ้อนไฟล์ Named-volume overlay เข้าไป:

```bash
# จากการ Checkout โค้ด — ภาพ Sandbox แบบ build-only ต้องสั่ง Build แยก (#900):
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose -f docker-compose.yml -f docker-compose.desktop.yml up -d
```

ใช้คู่พารามิเตอร์ `-f` เดียวกันนี้กับทุกคำสั่งถัดไป (`logs`, `up -d artex`, `down`) สำหรับ Docker Engine ภายใน WSL2 ที่เก็บโค้ดไว้ใต้ `/mnt/c` จะเจอปัญหาเดียวกัน ให้ใช้ Overlay นี้หรือย้ายโฟลเดอร์โปรเจกต์เข้าไปอยู่ใน Native filesystem ของ WSL2 ดูหัวข้อ [Docker Desktop on Windows and macOS](README.th.md#docker-desktop-บน-windows-และ-macos) สำหรับการย้าย `keys` และ `data` ที่มีอยู่เดิม

### การเข้าถึงจากเครื่องอื่น

โดยค่าเริ่มต้น คอนโซลจะ Bind ไว้ที่ `127.0.0.1` หากต้องการเข้าถึงจาก Windows เมื่อรันใน WSL, จากเซิร์ฟเวอร์ระยะไกล หรือจากเครื่องอื่น สามารถคงการ Bind แบบ Loopback ไว้แล้วใช้ SSH Tunnel:

```bash
ssh -L 8787:127.0.0.1:8787 user@server
```

จากนั้นเปิด <http://localhost:8787> บนเครื่องของคุณ หรือเปิดรับการเชื่อมต่อโดยตรงผ่าน `.env`:

```bash
# .env
ARTEX_BIND_ADDR=0.0.0.0
```

```bash
docker compose up -d artex
```

ควรเปิดเผยพอร์ตเฉพาะเมื่ออยู่หลัง Firewall หรือ Reverse Proxy เท่านั้น เนื่องจาก Setup Token ใช้ป้องกันการเข้ายึดสิทธิ์ครั้งแรก ไม่ได้ใช้ป้องกันตัวคอนโซลหลังจากตั้งค่าแล้ว

## แนวทางการติดตั้งอื่นๆ

- ไบนารีสำเร็จรูปและ Release archives: ดูใน [README.th.md](README.th.md) ตัวเลือกที่ 3 และ 5
- คอมไพล์ไบนารีจากซอร์สโค้ด: ดูตัวเลือกที่ 4 ในส่วนเดียวกัน (และดูขั้นตอนของ Cargo ได้ใน [SECURITY_AND_INSTALL.th.md](docs-th/SECURITY_AND_INSTALL.th.md))
- ภาพ GHCR สำเร็จรูป: ตั้งแต่เวอร์ชัน `0.7.1` เป็นต้นไปเผยแพร่แบบสาธารณะและสามารถ Pull ได้โดยไม่ต้องใช้ Credential

## การแก้ไขปัญหาเบื้องต้น (Troubleshooting)

### `http://localhost:8787` ไม่ตอบสนอง

1. `docker compose ps` ต้องแสดงสถานะ `postgres` และ `artex` เป็น `running` ไม่ใช่ `restarting`
2. `docker compose port artex 8787` ต้องแสดง Port mapping หากไม่แสดงอะไรเลย แสดงว่าคุณรันผิดไฟล์ Compose หรือมี Override ที่ลบพอร์ตออก
3. รัน `curl -sS http://127.0.0.1:8787/api/health` บนเครื่อง Docker host หากคืนค่า `{"ok":true}` แสดงว่าระบบทำงานปกติ ปัญหาอยู่ที่เครือข่ายหรือเบราว์เซอร์
4. อ่าน Log ตอนเริ่มทำงาน: `docker compose logs --tail=120 artex` (ห้ามแชร์ Setup Token ให้ผู้อื่น)
5. หากเบราว์เซอร์ไม่ได้อยู่บนเครื่อง Docker host ดูหัวข้อ [การเข้าถึงจากเครื่องอื่น](#การเข้าถึงจากเครื่องอื่น)

### คอนเทนเนอร์หลักรีสตาร์ตวนลูป

มองหาคำว่า `self-test failed` หรือ `crash` ใน Log บน Docker Desktop หรือ Docker Engine ใน WSL2 บน `/mnt/c` ให้ใช้ [Desktop overlay](#docker-desktop-บน-windows-และ-macos) ส่วนบน Native Linux ให้ตรวจสอบว่า `./data`, `./keys` และ `./skills` อยู่บน Filesystem ที่บังคับใช้ POSIX ownership ไม่ใช่ Windows mount หรือ 9p mount

### SELinux ปฏิเสธการเข้าถึง `./data`, `./keys` หรือ `./skills`

บน Fedora, RHEL, Rocky หรือ Alma ที่เปิด SELinux แบบ Enforcing การทำ Bind mount จำเป็นต้องมี Label ให้ซ้อนไฟล์ Overlay ที่กำหนด Label `:Z` แบบส่วนตัว เพื่อไม่ให้คอนเทนเนอร์อื่นอ่าน Key ได้:

```bash
docker compose -f docker-compose.yml -f docker-compose.selinux.yml up -d
```

ห้ามใส่ `:z` (ตัวพิมพ์เล็ก) ลงในไฟล์หลัก เพราะเป็น Shared label ที่จะทำให้คอนเทนเนอร์อื่นบนโฮสต์อ่าน Encryption keys ได้

### `docker buildx version` ล้มเหลว

ติดตั้งปลั๊กอิน buildx:
- Debian/Ubuntu: `sudo apt-get install docker-buildx-plugin`
- Fedora: `sudo dnf install docker-buildx-plugin`
- macOS with Colima: `brew install docker-buildx`

### `fork/exec /usr/bin/bash: no such file or directory`

เครื่องมือ Bash ของ Agent จะเรียก `bash` ก่อนรันคำสั่ง ดังนั้นปัญหานี้เกิดจากสภาพแวดล้อมของโฮสต์หรือ Image ไม่ใช่ข้อผิดพลาดของคำสั่ง ตรวจสอบด้วย:

```bash
ls -l /usr/bin/bash /bin/bash /bin/sh
file /usr/bin/bash
ldd /usr/bin/bash
```

ติดตั้ง bash หากหายไป หรือสร้าง Symlink `ln -s /bin/bash /usr/bin/bash` ด้วยสิทธิ์ root หรือใช้ Docker image อย่างเป็นทางการที่มี bash รวมอยู่แล้ว จากนั้นรีสตาร์ตเซิร์ฟเวอร์

### มุมขวาบนแสดงคำว่า `dev`

`dev` หมายถึงการ Build นั้นไม่ได้ฝัง Version stamp ไม่ได้หมายความว่าอยู่คนละ Branch การ Build ผ่าน `install.sh` หรือ `update.sh` จะฝัง `ARTEX_VERSION` จาก `git describe` และ `ARTEX_REVISION` จาก `git rev-parse HEAD` ให้อัตโนมัติ

### พอร์ต 8787 หรือ 8788 ถูกใช้งานอยู่แล้ว

หยุด Process ที่ใช้พอร์ตนั้น (`ss -ltnp | grep 8787`) หรือเปลี่ยนฝั่งโฮสต์ใน `docker-compose.yml` โดยคงฝั่งคอนเทนเนอร์ไว้ที่ 8787

### ทำ Setup Token หาย

Token จะถูกพิมพ์ออกมาตอนเริ่มระบบ สามารถอ่านย้อนหลังจาก Log ของคอนเทนเนอร์ปัจจุบันได้:

```bash
docker compose logs artex | grep -i "setup token"
```

หากตั้งค่าครั้งแรกเสร็จสิ้นแล้ว ให้ใช้รหัสผ่านคอนโซลแทน การรีสตาร์ต Stack จะไม่รีเซ็ตรหัสผ่านที่มีอยู่

### ไม่สามารถ Pull ภาพจาก GHCR ได้

`ghcr.io/baarai/artex:0.7.1` สามารถ Pull ได้โดยไม่ต้องใช้ Credential หากเกิดข้อผิดพลาด `denied` มักเกิดจากพิมพ์ชื่อ Tag ผิดหรือเป็น Tag เก่ากว่าที่เผยแพร่ ให้ตั้งค่า `ARTEX_IMAGE_TAG` เป็น Tag ที่เผยแพร่แล้ว (`0.7.1` หรือ `latest`) หรือใช้วิธี Build จากซอร์ส

## การอัปเดตและการสำรองข้อมูล

อัปเดตระบบที่ Build จากโค้ดด้วย `./update.sh` หรือหลัง `git pull` ให้ Build ภาพใหม่ด้วยคำสั่ง `docker compose ... build` ทั้งสองคำสั่งจาก [ตัวเลือกที่ 2](#ตัวเลือกที่-2-docker-compose-แบบกำหนดเอง) แล้วรัน `docker compose up -d`

ควรสำรองข้อมูล PostgreSQL, `./data` และ `./keys` อย่างสม่ำเสมอ การ Dump ฐานข้อมูลโดยไม่มี `keys/secret.key` จะไม่สามารถกู้คืนข้อมูลลับที่เข้ารหัสไว้ได้

## การขอความช่วยเหลือ

เปิด Installation Issue พร้อมระบุ OS, การตั้งค่า Docker, วิธีติดตั้ง, ผลลัพธ์จาก `docker compose ps`, ข้อความ Error ที่แน่นอน และ Log 120 บรรทัดล่าสุด โดยลบ Setup Token, รหัสผ่าน, API Keys และข้อมูลเป้าหมายออกก่อนส่งทุกครั้ง
