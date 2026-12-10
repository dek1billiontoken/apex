# Stdio MCP แยกตาม Task ในคอนเทนเนอร์ (Docker)

เมื่อเปิดใช้งาน `ARTEX_SANDBOX=required` บริการ stdio MCP จะรันในคอนเทนเนอร์เฉพาะแยกตาม Task และชื่อ MCP โดยการตั้งค่าฝั่งผู้ดูแลระบบของ Runner จะเป็นผู้กำหนด Image, Command, Arguments, Environment และ Memory limit ทั้งนี้ Task หรือ LLM ไม่สามารถส่ง Image, Command, Mount หรือตัวเลือก Docker ผ่าน MCP API ได้ ส่วน HTTP/SSE MCP ยังคงใช้ Remote transport ตามปกติ และ Runtime เสริมนี้ยังไม่รองรับ Kubernetes

## ตัวอย่างการตั้งค่า REA (Optional)

Build Image บน Docker engine ที่ Runner ใช้งาน:

```sh
docker build -f Dockerfile.mcp-rea --target rea -t artex-mcp-rea:local .
```

คำสั่งนี้ติดตั้ง REA 6.8.0 (Node, JDK 21, JADX MCP JAR ที่ตรวจ Checksum แล้ว) สำหรับวิเคราะห์ APK/JADX แบบ Static (ไม่รวม Android emulator หรือ Ghidra) จากนั้นสร้างไฟล์ `mcp-profiles.json` สำหรับผู้ดูแลระบบนอก Workspace ของ Task:

```json
{
  "rea": {
    "image": "artex-mcp-rea:local",
    "command": "/usr/local/bin/rea-task",
    "args": ["mcp"],
    "env": {
      "REA_JADX_HEAP_MIB": "2048"
    },
    "memory_mib": 4096
  }
}
```

ใน `docker-compose.yml` ให้ Mount ไฟล์นี้แบบ Read-only เข้า `artex-runner` ผ่าน `ARTEX_MCP_PROFILES_FILE=/etc/artex/mcp-profiles.json` แล้วสร้าง Runner ใหม่เพื่อโหลดโปรไฟล์ จากนั้นลงทะเบียน Server ชื่อ **rea** ในหน้าจัดการ MCP ของ UI (ค่า `command/args/env` ในฐานข้อมูลจะไม่ถูกใช้ในโหมด Sandbox เพราะ Runner profile มีอำนาจตัดสินสูงสุด)

## โครงสร้าง Image อื่นๆ และขอบเขตความปลอดภัย

Image ของ Stdio MCP ที่สร้างเองจาก Target `runtime` ใน `Dockerfile.mcp-rea` ต้องมี `/usr/local/bin/artex-mcp-bridge` (`apex-mcp-bridge`) และ `/usr/local/bin/artex-exec-wrap` (`apex-exec-wrap`), รองรับ UID/GID `10001`, Rootfs แบบ Read-only และไม่ประกาศ `VOLUME` เพิ่มเติม:

- **Shared Workspace:** ทั้ง Bash และ MCP เห็นโฟลเดอร์ Task เดียวกันที่ `/workspace` แต่ไม่เห็น Task อื่น, `keys/` หรือ Docker socket
- **การส่งผ่านค่า:** `apex-mcp-bridge` ใช้ Base64-encoded arguments ผ่าน Unix socket `/tmp/artex-mcp.sock` (ไม่ใช่การเข้ารหัส) และระบบปฏิเสธตัวแปร Environment ที่ดูเหมือน Credential (`*_KEY`, `*_TOKEN`, `*_PASSWORD`, `*_SECRET`)
- **Network & Resources:** คอนเทนเนอร์ MCP เชื่อมต่อเฉพาะเครือข่ายภายในของ Task ผ่าน Egress Proxy จำกัด 2 CPU / 256 PIDs และปิด Swap

## เซสชัน ความล้มเหลว และการทดสอบ

การเรียกใช้งานต่อ Task/ชื่อจะถูกเรียงคิว (Serialized) และใช้ Stdio session เดิมซ้ำ หาก Transport ล้มเหลว, Timeout หรือตอบกลับเกินขนาด ระบบจะรีเซ็ตเฉพาะคอนเทนเนอร์ MCP นั้น (โดยไม่กระทบ Bash หรือไฟล์ใน `/workspace`) และไม่ Replay คำขออัตโนมัติ

การทดสอบ Isolation:

```sh
docker build -f Dockerfile.mcp-rea --target runtime -t artex-mcp-runtime:test .
docker build -f Dockerfile.egress-proxy -t artex-egress-proxy:local .
ARTEX_MCP_TEST_IMAGE=artex-mcp-runtime:test go test -race ./sandbox -run TestDockerMCPIsolation -count=1 -v
```
