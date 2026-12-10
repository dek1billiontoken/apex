# SOCKS5 `UDP ASSOCIATE` และการบันทึก Raw UDP (`traffic-socks5-udp`)

ส่วนขยายของ SOCKS5 listener เพื่อรองรับ **RFC 1928 `UDP ASSOCIATE` (`0x03`)** (รองรับ IPv4 เป็นหลัก) บังคับใช้นโยบายปลายทางต่อทุก Datagram และบันทึกแยกใน SQLite

## การตั้งค่า (ปิดเป็นค่าเริ่มต้น)

| ตัวแปรสภาพแวดล้อม | ค่าเริ่มต้น | พฤติกรรม |
| :--- | :--- | :--- |
| `ARTEX_SOCKS5_UDP_ENABLED` | ไม่ตั้งค่า (ปิด) | ตั้งเป็น `1`/`true`/`on`/`yes` เพื่อเปิด `UDP ASSOCIATE` |
| `ARTEX_SOCKS5_ENABLED` | ไม่ตั้งค่า (ปิด) | หากตั้งเป็น `0`/`false`/`off`/`no` จะปิดทั้ง TCP และ UDP |
| `ARTEX_SOCKS5_ADDR` | `127.0.0.1:1080` | ที่อยู่ TCP control listener (UDP relay socket จะ Bind บน IPv4 interface เดียวกันด้วยพอร์ต `:0`) |

## ขอบเขตโปรโตคอลและอายุการเชื่อมต่อ
- **IPv4 first:** รับเฉพาะ IPv4 (`0x01`) และ Domain (`0x03`, Resolve เป็น IPv4); ปฏิเสธ IPv6 (`0x04`) ด้วย `0x08`
- **No fragmentation reassembly:** Datagram ที่มี `FRAG != 0` จะถูกทิ้งทันที
- **Client source pinning:** รับ UDP datagram เฉพาะจาก Client IPv4 ที่คาดหวัง และรับ Reply เฉพาะจากปลายทางที่เคยส่งอนุญาตออกไปก่อนหน้า
- **ผูกติดกับ TCP control connection:** เมื่อปิด TCP control หรือเกิน `UDPIdleTimeout` (`2m`), `UDPMaxDatagrams` (`1000`), หรือ `UDPMaxBytes` (`4 MiB`) จะปิด UDP relay ทันที

## การบังคับใช้นโยบายต่อทุก Datagram (Fail-Closed)
ก่อนส่งต่อ Client-to-server UDP datagram ทุกก้อน ระบบจะตรวจ:
1. **Target gate (`ResolveUDP4` / `PinnedUDP4Resolver`):** ตรวจ Block rules และ `TargetScope` ทั้งก่อนและหลัง Resolve DNS IPv4
2. **Egress governor (`egress.Do`):** บังคับใช้ Noise profile
3. หากไม่ผ่านด่านใดด่านหนึ่ง Datagram จะถูก **ดรอปทิ้งทันที** โดยไม่ส่งต่อและไม่บันทึก

## การจัดเก็บ Raw UDP (SQLite)
บันทึกลงตาราง `raw_udp_datagrams` (`id`: `udp-<ms>-<seq>`, `association_id`: `udpa-<ms>-<seq>`) เก็บ Preview สูงสุด `8 KiB` แบบ Inline และส่วนที่เกินจะ Spill ลง `_blobs/sha256/` เช่นเดียวกับ Raw TCP
