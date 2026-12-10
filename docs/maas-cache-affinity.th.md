# Provider Cache Affinity

ชั้น provider จะคลี่คลายคำใบ้การกำหนดเส้นทางแคชเฉพาะ endpoint (endpoint-specific cache-routing hints) และสามารถกู้คืน TokenHub routing binding ที่หมดอายุได้ API ของโปรไฟล์และการทดสอบการเชื่อมต่อจะส่งค่าที่ปรับมาตรฐานแล้วผ่าน `agent.Config.Options`; ส่วน environment fallback จะยังคงพฤติกรรมเดิมโดยไม่เปิดใช้ affinity การเรียกใช้โดยตรงที่ละเว้นตัวเลือกใหม่จะยังคงพฤติกรรมเดิม (legacy behavior)

## สัญญาการตั้งค่า (Configuration contract)

ค่าศูนย์ `llmpolicy.Options{}` ใน `agent.Config` จะคงเส้นทาง provider เดิมไว้: `SessionHeaderKey` ที่ว่างจะไม่ส่ง header และ key ที่ไม่ว่างจะส่ง logical session ID โดยจะไม่เพิ่ม body cache key หรือการกู้คืน binding ที่หมดอายุ และ `Config.CachePolicy()` จะรายงานนโยบายเดิมเช่นกัน

ผู้เรียกสามารถเปิดใช้ค่าเริ่มต้นของ endpoint อย่างชัดเจนได้ดังนี้:

```go
cfg.Options = llmpolicy.Options{
    SessionHeaderMode:   llmpolicy.Auto,
    SessionRecoveryMode: llmpolicy.Auto,
    PromptCacheKeyMode:  llmpolicy.Auto,
}
```

สำหรับนโยบายที่เลือกอย่างชัดเจน โหมดที่ละไว้จะถูกปรับเป็น `off` ยกเว้นชื่อ legacy header ที่ไม่ว่างจะเลือก `custom` เมื่อละเว้น header mode โหมดที่รองรับได้แก่:

- `SessionHeaderMode`: `auto`, `custom` หรือ `off`; `SessionHeaderKey` ระบุชื่อ custom header
- `SessionRecoveryMode`: `auto` หรือ `off`; การกู้คืนอัตโนมัติจำกัดเฉพาะการตอบสนองของ TokenHub ด้านล่าง
- `PromptCacheKeyMode`: `auto`, `session` หรือ `off`; explicit session key ต้องใช้รูปแบบสายส่ง (wire format) แบบ Chat Completions หรือ Responses

การควบคุมเหล่านี้เป็นอิสระต่อกัน การปิด header จะปิดการกู้คืนที่อาศัย header แต่ไม่ได้ปิด body key หรือ implicit cache ของตัว provider เอง `llmpolicy.Resolve` และ `Config.CachePolicy()` จะคลี่คลายนโยบายโดยไม่ทำ DNS หรือส่งคำขอไปยัง provider ผลลัพธ์ของมันไม่มีข้อมูลรับรอง, prompts หรือค่าตัวระบุเซสชัน

## การตั้งค่าโปรไฟล์ (Profile configuration)

โปรไฟล์จะบันทึก `session_header_mode`, `session_recovery_mode` และ `prompt_cache_key_mode` โดย custom headers เดิมที่ไม่ว่างจะถูกย้ายไปเป็น `custom` และ headers ที่ว่างจะย้ายไปเป็น `off` ส่วน recovery และ cache keys มีค่าเริ่มต้นเป็น `off` รวมถึงแถวใหม่และการอ่านแบบ fallback การ migrate สามารถทำซ้ำได้และยังคงโหมดที่ระบุชัดเจนรวมถึง `auto` ไว้ API จะใช้นโยบายที่ปรับมาตรฐานเดียวกันกับโปรไฟล์ที่ใช้งานอยู่, providers ที่ผูกกับโปรไฟล์ และการทดสอบการเชื่อมต่อ

การตั้งค่าที่ละไว้จะคงค่าเดิมที่บันทึกไว้ หากไม่มีโปรไฟล์ที่บันทึกไว้ โหมดที่ละไว้จะเป็น `off` (legacy header ที่ส่งมาจะยังคงเลือก `custom`); การตั้งค่าเฉพาะ cache-key mode จะไม่มีวันเปิดใช้ header routing หรือ recovery แบบฟอร์มโปรไฟล์ใหม่มีค่าเริ่มต้นเป็น `off` และ environment fallback จะไม่เปิดใช้ affinity ให้เลือกโหมดอย่างชัดเจนในโปรไฟล์เพื่อ opt in ส่วน client เก่าที่ส่ง `session_header_key` ว่างเข้ามาอย่างชัดเจนโดยไม่มีโหมดจะเป็นการปิด header; และการเลือก `auto` อย่างชัดเจนจะเปิดใช้ค่าเริ่มต้นของ endpoint การอัปเดตผ่าน `POST /api/llm` แบบเดิมจะคงนโยบายที่บันทึกไว้และขีดจำกัด output-token ไว้, ตรวจสอบความเข้ากันได้ของการเปลี่ยนแปลงโปรโตคอลก่อนบันทึก และสร้างรันไทม์ใหม่จากโปรไฟล์ที่บันทึกไว้ทั้งหมด

## การแสดงตัวอย่างการตั้งค่า (Settings preview)

ลิ้นชักการตั้งค่า LLM จะแสดงโหมด header, recovery และ body-key และแสดงตัวอย่างนโยบายที่คลี่คลายแล้วเมื่อ endpoint, รูปแบบ API หรือตัวเลือกเปลี่ยนไป โดยจะแยกแยะระหว่างคำใบ้ที่ถูกปิดใช้งานกับค่าเริ่มต้นอัตโนมัติที่ไม่รองรับ ทั้งนี้แพลตฟอร์มที่รู้จักไม่ได้รับประกันว่าจะเกิด cache hit เสมอไป

Endpoint `POST /api/llm/policy` แบบอ่านอย่างเดียวที่ต้องยืนยันตัวตน ใช้ตัวคลี่คลายนโยบายและค่าเริ่มต้น SDK URL เดียวกันกับรันไทม์ โดยไม่โหลดข้อมูลรับรอง, ไม่เข้าถึงฐานข้อมูล, ไม่ resolve DNS, ไม่ติดต่อ provider และไม่บันทึกโปรไฟล์ โหมดร่างที่ละไว้จะถูกปรับเป็น `off` ให้ตรงกับตัวเลือกรันไทม์; UI จะส่งโหมดที่เลือกไว้อย่างชัดเจน UI จะหน่วงเวลาคำขอ (debounce) และเพิกเฉยต่อคำตอบสำหรับอินพุตที่ล้าสมัย; การเปลี่ยนแปลงร่างยังต้องกด Save จึงจะมีผล

## ค่าเริ่มต้นและหลักฐาน (Defaults and evidence)

การจับคู่อัตโนมัติต้องใช้ HTTPS, ชื่อโฮสต์ที่ parse ได้ตรงกันทุกตัวอักษร, พอร์ตเริ่มต้นหรือ 443, path segment ที่ตรงกัน และรูปแบบ API ที่รองรับ โดย path ที่ตรงกันและยาวกว่าจะมีลำดับความสำคัญสูงกว่า ชื่อโฮสต์บางส่วน, DNS aliases, การเดาชื่อโมเดล และ private proxies ที่ไม่รู้จักจะไม่กระตุ้นค่าเริ่มต้น

| Endpoint / path prefix | รูปแบบ API | Automatic header | Automatic body key / recovery | หลักฐาน |
| --- | --- | --- | --- | --- |
| `tokenhub.tencentmaas.com/v1` | Chat | `X-Session-ID` | Key; กู้คืน binding ที่หมดอายุ 1 ครั้ง | [Caching](https://cloud.tencent.com/document/product/1823/131410), [Chat fields](https://cloud.tencent.com/document/product/1823/135872), [error codes](https://cloud.tencent.com/document/product/1823/131595) |
| `openrouter.ai/api` | Chat, Responses, Messages | `x-session-id` | ไม่มี | [Sticky routing](https://openrouter.ai/docs/guides/best-practices/prompt-caching), [Messages](https://openrouter.ai/docs/api/api-reference/anthropic-messages/create-a-message) |
| `api.fireworks.ai/inference/v1` | Chat | `x-session-affinity` | ไม่มี | [Prompt caching](https://docs.fireworks.ai/guides/prompt-caching) |
| `api.modelarts-maas.com`, `api-ap-southeast-1.modelarts-maas.com` | Chat, Messages | `X-Session-ID` | ไม่มี | [MaaS caching guide](https://support.huaweicloud.com/bestpractice-maas/bestpractice_maas_0027_02.html) |
| `opencode.ai/inference/openai`, `/inference/go/openai` | Chat, Responses | `x-opencode-session` | ไม่มี | [Harness integration](https://opencode.ai/docs/console/harnesses/) |
| `opencode.ai/inference/anthropic`, `/inference/go/anthropic` | Messages | `x-opencode-session` | ไม่มี | [Harness integration](https://opencode.ai/docs/console/harnesses/) |
| `ark.cn-beijing.volces.com/api/v3` | Chat, Responses | ไม่มี | เฉพาะ Key | [Context caching](https://console.volcengine.com/ark/region:cn-beijing/docs/context-cache) |
| `api.openai.com/v1` | Chat, Responses | ไม่มี | ไม่มี; มี explicit session key ให้ใช้ | ค่าเริ่มต้นแบบระมัดระวัง; ผู้ใช้สามารถ opt in ได้ |

การรองรับ routing field ไม่ได้พิสูจน์ว่าทุกโมเดลจะแคชหรือคำขอหนึ่งๆ จะ hit เสมอไป การรองรับของโมเดล, ความยาว/ความเสถียรของ prefix, การถูกขับออก (eviction) และภาระงานยังคงมีผล ส่วน TokenHub Responses/Anthropic automatic affinity, Ark Messages metadata, Gemini cache resources และ gateway ที่ไม่รู้จักถูกกันไว้นอกตารางเริ่มต้นนี้อย่างตั้งใจ OpenRouter สามารถเปลี่ยนเส้นทาง provider ที่ไม่พร้อมใช้งานได้เอง; ARTEX ไม่ได้สร้างการรีเซ็ตเซสชันฝั่ง client แบบทั่วไปสำหรับแพลตฟอร์มอื่น

## พฤติกรรมคำขอและการกู้คืน (Request and recovery behavior)

Logical transcript session ID เดิมยังคงเสถียร เมื่อเปิดใช้งาน `prompt_cache_key` ระดับคำขอจะเป็นค่า SHA-256 digest 64 ตัวอักษรของมัน; โดยไม่รวม prompts, ข้อมูลรับรอง หรือตัวระบุที่สร้างใหม่ต่อการเรียก Transport จะเพิ่ม key เฉพาะในคำขอสร้างผลลัพธ์ (generation requests) แบบ Chat และ Responses ที่มี session ID เท่านั้น ค่า JSON อื่นๆ รวมถึงขีดจำกัด token และข้อมูลเครื่องมือจะถูกคงไว้เป็น raw JSON ส่วนการ serialize ของ Anthropic ไม่เปลี่ยนแปลง

เมื่อใช้นโยบายที่เลือกอย่างชัดเจน headers จะถูกนำไปใช้กับคำขอ POST สำหรับการสร้างผลลัพธ์เท่านั้น การกู้คืน TokenHub ต้องพบ HTTP 410 ร่วมกับรหัสโครงสร้าง `410001`, `X-Session-ID` header จริง, body ที่สามารถ replay ได้, context ที่ยังทำงานอยู่ และงบประมาณการกู้คืนต่อการเรียกที่ยังไม่ถูกใช้ โดยจะเปลี่ยนเฉพาะ routing header, ลองใหม่ 1 ครั้งด้วย body/deadline เดิม และคงบทสนทนาเชิงตรรกะ, body cache key และขีดจำกัด output-token ไว้ ตัว wrapper จะส่งต่อ `MaxTokens` โดยไม่เปลี่ยนแปลง รวมถึงค่า 0 (ให้ SDK/provider เป็นผู้เลือก); มันจะไม่ลดขีดจำกัดที่ตั้งไว้หรือเปลี่ยนฟิลด์ขีดจำกัด token ที่เลือก งบประมาณนี้ใช้ร่วมกันข้าม SDK HTTP retries การตอบกลับ 410 ทั่วไป, 429/5xx, ข้อผิดพลาดเครือข่ายทั่วไป และ cache misses จะไม่หมุนเวียนเซสชัน

Bindings ที่หมุนเวียนแล้วจะถูกเก็บไว้ต่อ provider instance และ origin/logical session, ซิงโครไนซ์สำหรับผู้เรียกพร้อมกัน, จำกัดไว้ที่ 4,096 รายการ และหมดอายุหลังไม่มีการใช้งาน 24 ชั่วโมง การรีสตาร์ทโปรเซสหรือการถูกขับออกอาจทำให้เกิด 410 ที่กู้คืนได้อีกครั้ง การ redirect ข้าม origin ยังคงถูกบล็อก และนโยบายการ redirect ที่เข้มงวดกว่าที่มีอยู่ยังคงถูกรักษาไว้ Log การกู้คืนจะมีเฉพาะ platform/status/code เท่านั้น ไม่มีค่า header

## การผสานรวมและ Dependency

การเปลี่ยนแปลงใน provider, profile/API และ settings UI เป็นหน่วยการตรวจทานที่แยกจากกัน อินพุตของโปรไฟล์และการแสดงตัวอย่างร่างจะปรับมาตรฐานตัวเลือกก่อนสร้างหรือตรวจสอบ provider; client เก่ายังคงความหมายของฟิลด์ที่ละไว้และ header ที่ถูกล้างอย่างชัดเจนไว้

ส่วนนี้ใช้ release ทางการ `github.com/BaaRai/Norma v0.4.13` ตัวเดียวกับ main โดย cache keys ระดับคำขอถูกนำไปใช้โดย ARTEX transport; ส่วน endpoint fallback สะท้อนถึง SDK release ที่ปักหมุดไว้นั้นและถูกส่งให้ SDK อย่างชัดเจน ไม่มี fork ส่วนตัวหรือ SDK ที่ยังไม่เผยแพร่เป็นข้อกำหนดเบื้องต้น
