# ชุด Wordlist สำหรับ `ffuf` ที่รวมมากับระบบ

ชุด Wordlist ขนาดกะทัดรัดที่คัดสรรมาเพื่อให้ `ffuf` ทำงานได้ทันทีแบบ Offline-first ในทุกสภาพแวดล้อม (Docker image, Release zip, Local checkout) โดยไม่ต้องดาวน์โหลด SecLists ขณะรัน

| ไฟล์ | การใช้งาน | พาธใน Image | พาธใน Checkout |
| :--- | :--- | :--- | :--- |
| `common.txt` | ค้นหาเนื้อหาเว็บ (`/FUZZ`) | `/opt/wordlists/common.txt` | `./wordlists/common.txt` |
| `api.txt` | ส่วนประกอบพาธ API (`/api/FUZZ`) | `/opt/wordlists/api.txt` | `./wordlists/api.txt` |
| `subdomains.txt` | สุ่มหา vhost (`Host: FUZZ.target`) | `/opt/wordlists/subdomains.txt` | `./wordlists/subdomains.txt` |
| `params.txt` | ชื่อพารามิเตอร์ (`?FUZZ=test`) | `/opt/wordlists/params.txt` | `./wordlists/params.txt` |

ตัวแปร `WORDLISTS_DIR` / `FFUF_WORDLISTS_DIR` ชี้ไปที่ `/opt/wordlists` ภายในคอนเทนเนอร์ ส่วนการรันบนเครื่องโฮสต์จะอยู่ที่ `./wordlists/`

## ขนาดและสัญญาอนุญาต

ไฟล์ทั้ง 4 ชุดถูกคัดสรรขึ้นเองสำหรับโปรเจกต์นี้ (ไม่ได้นำไฟล์บุคคลที่สามมาแจกจ่ายซ้ำ) และอยู่ภายใต้สัญญาอนุญาต **AGPL-3.0**:

| ไฟล์ | จำนวนรายการ | ขนาด (bytes) | สัญญาอนุญาต | แหล่งที่มา |
| :--- |---:|---:|---|---|
| `common.txt` | 391 | 3,091 | AGPL-3.0 | คัดสรรโดย ARTEX |
| `api.txt` | 964 | 10,121 | AGPL-3.0 | คัดสรรโดย ARTEX |
| `subdomains.txt` | 453 | 3,160 | AGPL-3.0 | คัดสรรโดย ARTEX |
| `params.txt` | 949 | 9,641 | AGPL-3.0 | คัดสรรโดย ARTEX |
| **รวม** | **2,757** | **26,013** | | |

ไฟล์เหล่านี้มีเฉพาะคำศัพท์ ไม่มีบรรทัดคอมเมนต์หัวไฟล์ (เพราะ `ffuf` อ่านทุกบรรทัดรวมถึง `#` เป็นคำที่จะทดสอบ) ขนาดรวมใน Docker image (รวม `fetch-seclists.sh` และ `README.md`) อยู่ที่ประมาณ **50 KB**

### สัญญาอนุญาตของแหล่งข้อมูลชุมชนเมื่อดาวน์โหลดเพิ่ม (`fetch-seclists.sh`)

ไม่มีรายการจากชุมชนใดถูกบันเดิลมาใน Image หรือ Release zip สคริปต์ `fetch-seclists.sh` จะดาวน์โหลดตามคำขอไปยังพื้นที่ชั่วคราวที่ถูกยกเว้นใน `.gitignore` และ `.dockerignore`:

| ต้นทาง | สัญญาอนุญาต |
| :--- | :--- |
| `danielmiessler/SecLists` | MIT |
| `chrislockard/api_wordlist` | MIT |
| `n0kovo/n0kovo_subdomains` | GPL-3.0 |
| Assetnote (`wordlists-cdn.assetnote.io`) | Apache-2.0 |
| `six2dez/OneListForAll` | ไม่มีไฟล์สัญญาอนุญาตที่ต้นทาง |
| `jhaddix` gists | ไม่มีหัวข้อสัญญาอนุญาตที่ต้นทาง |

## ตัวอย่างคำสั่งใช้งานด่วน (Quick Recipes)

```bash
# 1. ค้นหาเนื้อหาเว็บ (แบบเร็ว: 200 บรรทัดแรกเพื่อไม่ให้เกิน Deadline)
head -n 200 /opt/wordlists/common.txt > /tmp/common-fast.txt
ffuf -u https://target/FUZZ -w /tmp/common-fast.txt \
  -mc 200,301,302,307,308,401,403 -fc 404 \
  -rate 50 -t 20 -of json -o ffuf.json

# 2. รันชุดคัดสรรเต็ม
ffuf -u https://target/FUZZ -w /opt/wordlists/common.txt \
  -mc 200,301,302,307,308,401,403 \
  -rate 50 -t 20 -of json -o ffuf.json

# 3. ค้นหา API surface
ffuf -u https://target/api/FUZZ -w /opt/wordlists/api.txt \
  -mc 200,201,301,302,401,403 -e .json \
  -rate 50 -t 20 -of json -o ffuf-api.json

# 4. ค้นหา vhost / subdomain
ffuf -u http://target -H "Host: FUZZ.target" -w /opt/wordlists/subdomains.txt \
  -mc 200,301,302 -rate 50 -t 20 -of json -o ffuf-vhost.json

# 5. ค้นหาชื่อพารามิเตอร์
ffuf -u "https://target/page?FUZZ=test" -w /opt/wordlists/params.txt \
  -mc 200 -rate 50 -t 20 -of json -o ffuf-param.json
```

ให้นำเข้าผลลัพธ์ด้วย `ingest_scan_output` (`ffuf-json`) เสมอแทนการวาง Raw output และปฏิบัติตาม Noise profile ของ Task (`-rate`/`-t`)

## การดึงชุด Wordlist ขนาดใหญ่ตามต้องการ (`fetch-seclists.sh`)

```bash
./wordlists/fetch-seclists.sh --list    # แสดงรายการและขนาดโดยไม่ดาวน์โหลด
./wordlists/fetch-seclists.sh --check   # ตรวจสอบ HEAD ของทุก URL โดยไม่ดาวน์โหลด
./wordlists/fetch-seclists.sh --small   # ชุดเล็กที่รวดเร็ว (ค่าเริ่มต้น <1 MB)
./wordlists/fetch-seclists.sh --medium  # ชุดมาตรฐาน (~55 MB)
./wordlists/fetch-seclists.sh --full    # ชุดเจาะลึก (~400 MB)
```

ผลลัพธ์จะถูกสร้างใน Staging แล้วจึงย้ายเข้า `wordlists/upstream/` (`content.txt`, `api.txt`, `dns.txt`, `params.txt` และ `MANIFEST.txt`) หลังจากตรวจสอบ **SHA-256** ของทุกแหล่งข้อมูลที่ปักหมุดไว้ (Pinned commit/revision) สำเร็จเท่านั้น หาก Checksum ไม่ตรงจะหยุดทำงานทันที

### นโยบายความซ้ำซ้อนและตัวพิมพ์ใหญ่-เล็ก (Unique + Case Policy)
- **คงตัวพิมพ์ใหญ่-เล็กไว้ทั้งหมด (Case-sensitive):** `Admin`, `ADMIN` และ `admin` ถูกเก็บแยกกันทั้งหมด ไม่มีการแปลงเป็นตัวพิมพ์เล็ก
- **พบก่อนชนะ (First occurrence wins):** รักษาลำดับความถี่ของแหล่งข้อมูลต้นทางไว้ครบถ้วน โดยตัดเฉพาะ CRLF, ช่องว่างหัวท้าย, บรรทัดว่าง และคอมเมนต์ `#`
