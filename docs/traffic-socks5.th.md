# SOCKS5 Inbound Proxy และการบันทึก Raw TCP (`traffic-socks5`)

`apex` / ARTEX มี **RFC 1928 SOCKS5 `CONNECT`** inbound listener แบบ Opt-in ใน `traffic/` เพื่อบันทึกการเชื่อมต่อ Raw TCP แยกจากทราฟฟิก HTTP

## การตั้งค่าแบบ Opt-in (ปิดเป็นค่าเริ่มต้น)

| ตัวแปรสภาพแวดล้อม | ค่าเริ่มต้น | พฤติกรรม |
| :--- | :--- | :--- |
| `ARTEX_SOCKS5_ENABLED` | ไม่ตั้งค่า (ปิด) | ตั้งเป็น `1`/`true`/`on`/`yes` เพื่อเปิด SOCKS5 listener ที่ `127.0.0.1:1080` |
| `ARTEX_SOCKS5_ADDR` | `127.0.0.1:1080` | ระบุ TCP bind address เอง (ต้องเปิด Traffic recorder ด้วยจึงจะทำงาน) |

- **รับเฉพาะ Loopback clients:** การเชื่อมต่อจาก Address อื่นที่ไม่ใช่ Loopback จะถูกปฏิเสธด้วย `0xFF` (*no acceptable methods*) เพื่อไม่ให้กลายเป็น Open proxy
- รองรับคำสั่ง `CONNECT` (`0x01`) และ `UDP ASSOCIATE` (`0x03` เมื่อตั้ง `ARTEX_SOCKS5_UDP_ENABLED=1`) รวมถึง Addressing แบบ IPv4 (`0x01`), Domain (`0x03`) และ IPv6 (`0x04`)
- รองรับ No-Auth (`0x00`) และ Username/Password (`0x02` เพื่อส่ง Pace marker `artex-pace`)

## การบังคับใช้นโยบายก่อนเชื่อมต่อ

ก่อนเปิด Socket ขาออก Listener จะผ่าน 2 ด่านเช่นเดียวกับเส้นทาง HTTP:
1. **Egress governor (`egress.Do`):** บังคับใช้ Noise profile (หากรอเกิน `PaceTimeout` จะตอบกลับ SOCKS5 `0x02`)
2. **Target gate (`intercept.PinnedDialer`):** ตรวจ Global asset block rules และ TargetScope pins/exemptions ทั้งก่อนและหลัง Resolve DNS (ถูกบล็อกตอบ `0x02`, DNS ล้มเหลวตอบ `0x04`)

## การจัดเก็บ Raw TCP (SQLite)

ทุกการเชื่อมต่อที่จบลงจะเขียน 1 แถวลงตาราง `raw_tcp_streams` ใน SQLite (`traffic/traffic.go`) โดยไม่ยุ่งกับตาราง `exchanges`:
- เก็บตัวอย่างข้อมูลสูงสุด `PreviewBytes` (`8 KiB`) แบบ Inline และส่วนที่เกิน (สูงสุด `MaxBytesPerDir` `4 MiB` ต่อทิศทาง) จะ Spill แบบ Atomic ลง `_blobs/sha256/` พร้อมอ้างอิงใน `blob_refs`
- ขีดจำกัดการทำงาน: `MaxConcurrent = 64`, `IdleTimeout = 2m`, `HandshakeTimeout = 10s`, `DialTimeout = 30s`, `PaceTimeout = 30s`
