# Linux Transparent TCP Inbound และการบันทึก Raw TCP (`traffic-transparent`)

Inbound listener แบบ IPv4 Transparent TCP (เฉพาะ Linux) ที่รับการเชื่อมต่อที่ถูก Redirect มาจากกฎ `iptables` หรือ `nftables` `REDIRECT` แล้วกู้คืนปลายทางเดิมผ่าน `getsockopt(SOL_IP, SO_ORIGINAL_DST)` เพื่อบังคับใช้ Target Gate และ Egress Governor ก่อน Dial และบันทึกลง SQLite `raw_tcp_streams`

## การตั้งค่า (ปิดเป็นค่าเริ่มต้น)

| ตัวแปรสภาพแวดล้อม | ค่าเริ่มต้น | พฤติกรรม |
| :--- | :--- | :--- |
| `ARTEX_TRANSPARENT_TCP_ENABLED` | ไม่ตั้งค่า (ปิด) | ตั้งเป็น `1`/`true`/`on`/`yes` เพื่อเปิด Listener ที่ `127.0.0.1:1081` |
| `ARTEX_TRANSPARENT_TCP_ADDR` | `127.0.0.1:1081` | IPv4 TCP bind address (ใช้ `0.0.0.0:1081` เฉพาะเมื่อรับจาก Interface อื่นผ่าน `PREROUTING` และต้องมี Host firewall ป้องกัน) |

- **เฉพาะ Linux และ IPv4:** บน OS อื่นจะคืน `ErrTransparentTCPNotLinux`; ไม่รองรับ IPv6
- **ระบบไม่แตะต้อง Firewall เอง:** ผู้ดูแลระบบเป็นผู้ติดตั้งและลบกฎ `iptables` / `nftables` เอง โดยต้องยกเว้น UID ของระบบ (`--uid-owner artex` / `meta skuid "artex"`) และ `127.0.0.0/8` เพื่อไม่ให้เกิด Loop

## ตัวอย่างกฎ Firewall (Operator-Managed)

**Option 1 (`iptables`):**
```bash
sudo iptables -t nat -N ARTEX_TRANSPARENT
sudo iptables -t nat -A ARTEX_TRANSPARENT -m owner --uid-owner artex -j RETURN
sudo iptables -t nat -A ARTEX_TRANSPARENT -d 127.0.0.0/8 -j RETURN
sudo iptables -t nat -A ARTEX_TRANSPARENT -p tcp -d 198.51.100.0/24 -j REDIRECT --to-ports 1081
sudo iptables -t nat -A OUTPUT -p tcp -j ARTEX_TRANSPARENT
```

**Option 2 (`nftables`):**
```bash
sudo nft -f - <<'NFT'
table ip artex_transparent {
  chain output {
    type nat hook output priority -100; policy accept;
    meta skuid "artex" return
    ip daddr 127.0.0.0/8 return
    ip daddr 198.51.100.0/24 tcp redirect to :1081
  }
}
NFT
```

## การบังคับใช้นโยบายและการจัดเก็บ
1. กู้คืน IP/Port ปลายทางเดิมด้วย `SO_ORIGINAL_DST` และปฏิเสธ **Self-redirects** (การเชื่อมต่อตรงมายังพอร์ต Listener โดยไม่ได้ Redirect)
2. ผ่าน **Egress governor** และ **Target gate** (เนื่องจาก Listener รู้เฉพาะ IP ปลายทาง ไม่รู้ DNS hostname จึงใช้กฎระดับ IP และ CIDR เป็นหลัก)
3. Relay แบบ Full-duplex และบันทึกลง SQLite `raw_tcp_streams` พร้อม Blob spilling เช่นเดียวกับ P4.1a
