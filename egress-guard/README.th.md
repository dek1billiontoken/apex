# `egress-guard`

Egress Allowlist ที่ขับเคลื่อนด้วย DNS สำหรับคอนเทนเนอร์ `apex` / ARTEX เพื่อบล็อกไม่ให้ข้อมูลรั่วไหลไปยังโฮสต์ที่ไม่เกี่ยวข้อง (เช่น PoC ที่เป็นอันตรายพยายามส่งกุญแจลับออกไปยังผู้โจมตี) โดยไม่ขัดขวางการค้นหา Asset: Subdomain ใดๆ ของโดเมนที่อยู่ในขอบเขต (In-scope) จะได้รับอนุญาตโดยอัตโนมัติทันทีที่มีการ Resolve DNS

ส่วนเสริมนี้เป็นแบบ Opt-in และรองรับเฉพาะ Linux เท่านั้น โดยแยกเป็นไฟล์ Compose ต่างหากและต้องการสิทธิ์ `NET_ADMIN` เนื่องจากมีการแก้ไข Firewall ของเครื่องโฮสต์ โปรดอ่านเอกสารนี้ก่อนเปิดใช้งาน

## หลักการทำงาน

1. คอนเทนเนอร์หลักใช้ `172.31.250.1` (บริการ `dnsmasq` ของ `egress-guard`) เป็น DNS Server คำขอ DNS ไปยัง Server อื่น (เช่น `dnsx`, `bbot`, `dig @8.8.8.8`) จะถูก Redirect มาที่นี่
2. ชื่อโดเมนที่ตรงกับ Suffix ใน `lists/base-domains.txt` หรือ `lists/scope-domains.txt` จะนำ IP ที่ Resolve ได้เพิ่มเข้าใน ipset `artex_allow` (หมดอายุ 6 ชั่วโมงหลังจาก Query ล่าสุด)
3. ใน Chain `DOCKER-USER` การเชื่อมต่อขาออกใหม่จากเครือข่ายของระบบจะได้รับอนุญาตเฉพาะเมื่อปลายทางอยู่ใน `artex_allow` หรือใน `lists/scope-cidrs.txt` ส่วนที่เหลือทั้งหมดจะถูกบันทึก Log (`ARTEX-EGRESS-*` ใน Kernel log) และถูกปฏิเสธในโหมด `enforce`

## โหมดการทำงาน (`EGRESS_MODE` ใน `.env`)

| โหมด | ผลลัพธ์ |
| :--- | :--- |
| `enforce` (**ค่าเริ่มต้นเมื่อมีรายการขอบเขต**) | Allowlist จะบล็อกทราฟฟิกขาออกนอกเหนือจาก `scope-domains.txt` / `scope-cidrs.txt` / `base-domains.txt` อย่างจริงจัง |
| `monitor` (ใช้เป็น Fallback เมื่อรายการขอบเขตว่าง) | **สังเกตการณ์เท่านั้น** — พิมพ์คำเตือนและไม่บล็อกทราฟฟิก |
| `off` | ไม่มีกฎ Firewall; ทำเพียง DNS redirect (พิมพ์คำเตือน) |

**`EGRESS_MODE=enforce` เป็นค่าเริ่มต้นเสมอเมื่อ `lists/scope-domains.txt` หรือ `lists/scope-cidrs.txt` มีข้อมูลอย่างน้อย 1 รายการ** ในโหมด `enforce` การตั้งค่าจะเป็นแบบ **Fail-closed**: ระบบจะติดตั้งกฎ Blanket deny ก่อนสร้าง Allowlist ดังนั้นหากการตั้งค่าล้มเหลว คอนเทนเนอร์จะสูญเสียการเชื่อมต่อขาออกทั้งหมด (ยกเว้น DNS) จนกว่า Guard จะรีสตาร์ตได้สำเร็จ

## การใช้งานประจำวัน

- **งานทดสอบใหม่:** แก้ไข `lists/scope-domains.txt` และ `lists/scope-cidrs.txt` (หรือสร้างจากฐานข้อมูลด้วย `export-scope.sh`) แล้วรัน:
  `docker compose -f docker-compose.yml -f docker-compose.egress.yml restart egress-guard`
- **ปรับเทียบรายการ:** รัน `sudo egress-guard/report.sh` (หรือส่ง `"48 hours ago"`) เพื่อดูรายการเชื่อมต่อและชื่อที่ถูก Resolve นอก Allowlist
- **เปิดการบล็อก:** ตั้ง `EGRESS_MODE=enforce` ใน `.env` แล้วสั่ง Restart บริการ
- **การหยุดบริการ:** การหยุดบริการตามปกติจะลบกฎ Firewall ออก แต่หาก `dnsmasq` ล่มเอง กฎ Firewall จะยังคงอยู่ (Fail-closed)

## การสร้างรายการขอบเขตจากฐานข้อมูล (`export-scope.sh`)

`export-scope.sh` จะสร้าง `lists/scope-domains.txt` และ `lists/scope-cidrs.txt` จากฐานข้อมูลโดยตรงแทนการเขียนด้วยมือ เพื่อไม่ให้คลาดเคลื่อนจากขอบเขตที่ Operator อนุมัติ:

```bash
egress-guard/export-scope.sh            # ทุก Task ที่ยังไม่จบ
egress-guard/export-scope.sh --tasks 12,15
docker compose -f docker-compose.yml -f docker-compose.egress.yml restart egress-guard
```

- **ใช้แหล่งข้อมูลเดียวกับ Sandbox Egress Proxy:** ดึงเฉพาะ `task_scope` ที่ Operator อนุมัติ (`approved_by_operator = true`), Company grants ที่ Freeze ไว้ตอนอนุมัติ และกฎ Allow ที่ Operator เปิดใช้งาน (ไม่รวมรายการที่ Agent/Auto เพิ่มเข้ามาเพื่อวัด Coverage)
- **หนึ่ง Allowlist สำหรับทุก Task:** Overlay นี้กรองทั้งเครือข่ายรวมกัน จึงไม่สามารถแยกขอบเขตทีละ Task เหมือน Per-task Proxy ได้
- **Fail-closed:** ไฟล์จะถูกแทนที่แบบ Atomic rename เฉพาะเมื่อการ Export สำเร็จสมบูรณ์เท่านั้น และปฏิเสธการ Export ที่ว่างเปล่าเว้นแต่จะส่ง `--allow-empty`
- **ไม่เป็นแบบ Live:** ต้อง Export ใหม่และ Restart `egress-guard` ทุกครั้งที่มีการอนุมัติหรือเพิกถอน Scope
- **รองรับเฉพาะ IPv4:** รายการ IPv6 จะถูกรายงานและข้ามไป
- สคริปต์จะเรียก `docker compose exec -T artex /app/artex -export-egress-guard-scope` (หรือส่งคำสั่งอื่นหลัง `--` เช่น ไบนารี `apex` พร้อม `ARTEX_PG_DSN`)

## ข้อจำกัดที่ทราบ (Known Gaps)

- **IPv6 ไม่ถูกกรอง:** Allowlist เป็น IPv4-only (`ipset` `hash:ip`/`hash:net`) ควรปิด `enable_ipv6` บนเครือข่าย หรือตั้งค่า `ARTEX_SUBNET6` เพื่อให้ `enforce` ติดตั้งกฎ `ip6tables` ปฏิเสธไว้
- **ทราฟฟิกไปยัง Host/Gateway ข้ามการกรอง `DOCKER-USER`:** ทราฟฟิกจากคอนเทนเนอร์ไปยัง Gateway วิ่งผ่าน `INPUT` chain ไม่ใช่ `FORWARD` จึงควรหลีกเลี่ยงการรัน Forward proxy บน Gateway หรือตั้ง `EGRESS_FILTER_GATEWAY=1` เพื่อเพิ่มกฎ `INPUT` ดรอปทราฟฟิกทั้งหมดยกเว้น DNS
- **ช่องทางรั่วไหลอื่นๆ:** การส่งข้อมูลผ่านปลายทางที่อนุญาต (เช่น GitHub Gist, OAST servers, โฮสต์ใน Scope ที่ผู้โจมตีควบคุม), การซ่อนข้อมูลใน DNS queries (ตรวจสอบได้ใน `logs/dnsmasq.log`), และ IP ที่ใช้ร่วมกันบน CDN
