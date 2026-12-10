# AI PR Review: การวิเคราะห์ด้วย REA และแผนการผสานรวมเข้ากับ ARTEX

สถานะ: งานวิจัย + การออกแบบ ไม่มีการคัดลอกซอร์สโค้ด, prompts หรือสินทรัพย์ที่เป็นกรรมสิทธิ์จากผลิตภัณฑ์อ้างอิงมาไว้ที่นี่ การวิเคราะห์นี้อ้างอิงจาก client bundle สาธารณะที่สังเกตการณ์ด้วย REA, UI ที่ผ่านการยืนยันตัวตนขององค์กรทดลองใช้งาน และเอกสารสาธารณะรวมถึงหน้าการตลาดของผู้จำหน่าย ชื่อฟิลด์และ enum ด้านล่างมาจาก client schema ที่ถูกสร้างขึ้น และเป็นหลักฐานของ wire/data model ไม่ใช่สำเนาของโค้ดฝั่งเซิร์ฟเวอร์

วันที่: 2026-10-22
เป้าหมาย: เว็บแอปพลิเคชันอ้างอิง
เครื่องมือ: REA 6.7.0 (`analyze-web-bundle`, `analyze-javascript-application`, `capture-web-screenshot`, `list-browser-targets`), Chrome 155 ผ่าน CDP, เอกสารสาธารณะของผู้จำหน่าย

## 1. TL;DR

การตรวจสอบ PR ของระบบอ้างอิงไม่ใช่แค่ prompt เดียวแบบ "ให้ LLM ตรวจ diff" โมเดลข้อมูลฝั่ง client เผยให้เห็น pipeline ที่มีขั้นตอนแยกจากกันอย่างชัดเจนดังนี้:

1. **การสแกน PR ที่ถูกกระตุ้นด้วย Webhook และควบคุมด้วยนโยบาย** — ทำงานเมื่อเปิดหรืออัปเดต PR/MR, ข้าม draft/fork/ผู้ร่วมพัฒนาภายนอก, จำกัดไฟล์ที่เปลี่ยนแปลงสูงสุด 500 ไฟล์ และปฏิบัติตามค่า config และข้อยกเว้นของ repository
2. **การประกอบบริบทของ Repository** — การทำดัชนี repo (symbols, call graph, จำนวน token), threat model ที่สร้างอัตโนมัติ, เอกสารบริบทที่อัปโหลด และกฎของ repository
3. **การค้นหาผู้สมัครช่องโหว่ (Candidate discovery)** — การวิเคราะห์ data-flow/taint แบบสถิต ร่วมกับ agent ตรวจทานด้วย LLM; ช่องโหว่ที่พบจะมี `taint_path`, `affected_code`, `affected_file`, `cwe_id` และ `owasp_category`
4. **การตรวจสอบยืนยัน (Validation)** — agent ตรวจสอบยืนยันจะสร้าง `verified_claims` / `unverified_claims` และอาจทำการทดสอบแบบไดนามิกใน sandbox เพิ่มเติม ซึ่งจะได้ `dynamic_verdict` และ `dynamic_evidence`
5. **การคัดกรองซ้ำ + การจัดลำดับความสำคัญ (Dedup + triage)** — การจัดการรายการซ้ำด้วย fingerprint/embedding, `detection_count` และสถานะต่างๆ เช่น `true_positive`, `false_positive`, `accepted_risk`, `resolved`
6. **ผลลัพธ์บน GitHub** — คอมเมนต์แบบ inline บน PR ร่วมกับ check run ที่มีทั้งแบบ annotations หรือ status-only; check จะล้มเหลวเฉพาะเมื่อตั้งค่า `fail_on.severity` ไว้และมีช่องโหว่ที่ open/valid ถึงเกณฑ์นั้น
7. **การแก้ไข (Remediation)** — agent จะตรวจสอบความสามารถในการโจมตีจริง, เขียนการแก้ไขที่น้อยที่สุด, รันเทสต์, เพิ่ม regression test และเปิด PR จากนั้นการ retest ในภายหลังจะทำเครื่องหมายเป็น `verified_fixed` หรือ `not_fixed`

สำหรับ ARTEX (และ `apex`) ส่วนเพิ่มเติมที่คุ้มค่าที่สุดคือ **ชั้นคัดกรองสิทธิ์ PR/diff**, **ดัชนี code-context + ผู้สมัคร taint**, **รอบการตรวจยืนยัน (validator pass)**, **วงจรชีวิต dedup/triage** และ **ตัวเผยแพร่ check-run** ส่วนกราฟการทดสอบเจาะระบบอัตโนมัติและกลไก finding/retest ที่มีอยู่สามารถนำกลับมาใช้ซ้ำได้โดยไม่ต้องสร้างซ้ำ

### 1.1 บริบทของแพลตฟอร์ม

หน้าแรกสาธารณะของผู้จำหน่ายทำการตลาดผลิตภัณฑ์ 3 ส่วน การตรวจ PR เป็นเพียงส่วนแรก ส่วนอีกสองส่วนมีความสำคัญเพราะใช้โมเดล finding, triage และการตรวจสอบยืนยันร่วมกัน

| ด้าน | ผลิตภัณฑ์ | ข้อมูลที่เปิดเผยต่อสาธารณะ |
| --- | --- | --- |
| Code security | PR review | ตรวจทานทุก PR/MR, ยืนยันช่องโหว่ก่อน merge, แสดงคอมเมนต์ inline และ checks เอกสารนี้จำลองโครงสร้างของส่วนนี้ขึ้นมาใหม่ |
| Product security | Whitebox pentest | ผสานบริบทของ repository เข้ากับการทดสอบเชิงรุกกับ target URLs และคำแนะนำการยืนยันตัวตน; ให้ retest ฟรี 1 ครั้ง; ใช้การตรวจสอบแบบไดนามิกหนักขึ้น |
| Organization security | Continuous red teaming | "จำลองผู้โจมตีที่ต่อเนื่อง" ทำการตลาดเป็นหนึ่งพื้นที่ผลิตภัณฑ์ แต่ไม่มีเอกสารทางเทคนิคสาธารณะใดอธิบายการจัดตาราง, ขอบเขต, agent หรือผลลัพธ์ |

หน้าแรกยังทำการตลาดวงจรเชื่อมข้ามผลิตภัณฑ์สองวงจร: auto-triage/autofix เพื่อยืนยันช่องโหว่และเตรียมการแก้ไขที่ทดสอบแล้ว และ self-improving threat models ตามผลตอบรับจากการ triage ทั้งสองสอดคล้องกับ client schemas และเวิร์กโฟลว์การแก้ไขด้านล่าง แต่กลไกภายในของ red-teaming ไม่สามารถสังเกตได้จากหลักฐานสาธารณะ

## 2. หลักฐานและความเชื่อมั่น

| หลักฐาน | สิ่งที่หลักฐานยืนยัน |
| --- | --- |
| REA `analyze_web_bundle` บนแอปที่ยืนยันตัวตนแล้ว (135 scripts, 64 routes), หลักฐาน `ev_455acd3a8b10796167f2499ac63b1e131a63e48e9696065a8b6633c6f9a47b3b` | แผนผัง route, รายการ script, shell ของแอปที่ยืนยันตัวตน, การตั้งค่า และข้อความ UI |
| REA `analyze_javascript_application` (127 files, 6,877 findings), หลักฐาน `ev_f0d14c017237436a907624c1d8f4db8b7a81ee9309cfa2eb9cead52f6e9dcf9b` | กราฟโมดูลแบบสถิตและการสังเกตการณ์ endpoint/storage |
| ตัวแปลง/ตัวสร้าง protobuf-es ใน `_nuxt/ba334sRx.js` | Wire model ฝั่ง client ฉบับเต็มสำหรับ findings, scans, PR checks, fixes, validation และ repo indexing |
| เอกสารสาธารณะ: `code-review/overview`, `code-review/config`, `code-review/rules`, `code-review/findings-feedback`, `platform/automations/remediation`, `white-box-pentest/overview`, `api-reference/scans/create-scan` | พฤติกรรมการทริกเกอร์, ความหมายของการ gate, ขีดจำกัดการตรวจทาน, เฟสการแก้ไข และฟิลด์คำขอสแกน |
| ข้อความ UI ที่ยืนยันตัวตนแล้ว | ข้อความ empty-state, การตั้งค่า, การกระทำ triage/fix/retest, การจัดการคำแนะนำการยืนยันตัวตน |
| หน้าการตลาดของผู้จำหน่าย (EN/FR) | พื้นที่ผลิตภัณฑ์ทั้งสาม รวมถึง continuous red teaming; คำกล่าวอ้าง auto-triage/autofix ข้ามผลิตภัณฑ์และ self-improving threat-model; ไม่มีกลไกภายในของ red-team |

**พิสูจน์แล้ว:** การมีอยู่ของ route และฟิลด์; ชื่อ enums และสถานะ; พฤติกรรม PR check/comment/gating ตามเอกสาร; เฟสการแก้ไข; ขีดจำกัด 500 ไฟล์; พฤติกรรม config/rules; ฟิลด์ validation/dynamic-verification

**อนุมาน:** ลำดับที่แน่นอนและการอิมพลีเมนต์ static taint analysis, LLM prompting และ validation; ว่าทุก PR scan ทำการทดสอบแบบไดนามิกหรือไม่; และ parsing/static-analysis engines ตัวใดที่ใช้ฝั่งเซิร์ฟเวอร์

**ไม่ทราบ:** การอิมพลีเมนต์ฝั่งเซิร์ฟเวอร์, ผู้ให้บริการโมเดล, ข้อความ prompt, กลไกภายในของ rule engine, สูตรการให้คะแนน/จัดอันดับภายใน และ pipeline ของ continuous red-teaming (การจัดตาราง, ขอบเขต, โครงสร้าง agent, ผลลัพธ์) ฝั่ง client เปิดเผยเฉพาะชุดโมเดล `Default` / `Legacy` และการนับต้นทุน/token ไม่ใช่ชื่อผู้ให้บริการ

## 3. สิ่งที่ PR Check ทำ

### 3.1 การทริกเกอร์และสิทธิ์การเข้าร่วม (Trigger and eligibility)

- บน GitHub การเชื่อมต่อจะเป็น GitHub App; ส่วน GitLab/Bitbucket/Azure DevOps มี flow ที่เทียบเท่ากัน Webhook จะส่งเมื่อเปิดหรืออัปเดต PR/MR โดยมีโมเดลสถานะการส่ง (`Webhooks delivering` / `failing` / `Webhook status unavailable`) แสดงใน UI
- การตรวจ PR เปิดใช้งานแยกตามแต่ละ repository โดยสามารถข้าม PR แบบ Draft และ PR จาก fork หรือผู้ร่วมพัฒนาภายนอกได้โดยไม่ต้องคอมเมนต์; การข้ามกรณีอื่นจะโพสต์เหตุผลลงบน PR หากเปิดการคอมเมนต์ไว้
- การสแกน PR/MR แต่ละครั้งรองรับ **ไฟล์ที่เปลี่ยนแปลงสูงสุด 500 ไฟล์**; PR ที่ใหญ่กว่านั้นจะถูกข้าม (ตามเอกสารสาธารณะ)
- คำสั่งเรียกให้ตรวจทานแบบบังคับ (เช่น การ mention บอทในคอมเมนต์ PR) จะบังคับให้ตรวจทานแม้ว่า config จะระบุให้ยกเว้น PR นั้นก็ตาม
- บันทึกการตรวจสอบ (check record) จะเก็บ `checkRunId`, `headSha`, `installationId`, `prNumber`, owner/name ของ repository, ตัวตนผู้เขียน PR, `prReviewReactionId` และ enum สถานะ `pending / in_progress / completed / failed / cancelled / skipped`

### 3.2 การตั้งค่าและการ Gate (Configuration and gating)

ไฟล์ config ของ repository จะถูกอ่านจาก **default branch** เพื่อไม่ให้ PR สามารถแก้ไขกฎของตัวเองได้ โดยรองรับ:

- `exclude.{branches,labels,keywords,paths,authors}` และ `include.{branches,labels,...}` การยกเว้น path จะมีผลเฉพาะเมื่อ **ทุก** ไฟล์ที่เปลี่ยนแปลงตรงตามเงื่อนไข
- `fail_on.severity`: `critical | high | medium | low | info` หากไม่ตั้งค่า check จะยังคงเป็นสีเขียวเมื่อสแกนเสร็จสิ้น โดยช่องโหว่จะเป็นเพียงคอมเมนต์เท่านั้น หากตั้งค่าไว้ check จะล้มเหลวเมื่อมีช่องโหว่ที่ **open หรือ confirmed-valid** อยู่ในระดับความรุนแรงเท่ากับหรือสูงกว่าเกณฑ์
- Repo config จะชนะในระดับหมวดหมู่; หมวดหมู่ที่ไม่ได้ตั้งค่าจะสืบทอดค่าเริ่มต้นขององค์กร; และ `[]` จะล้างค่าเริ่มต้นขององค์กร
- Config ที่ไม่ถูกต้องจะ fail open (ไฟล์ที่หายไปหรือรูปแบบผิดจะถูกข้าม; key ที่ไม่รู้จักจะถูกข้าม; ชนิดข้อมูลไม่ตรงกันจะทิ้งไฟล์นั้น)

ไฟล์ rules ของ repository แยกจากเรื่องขอบเขต: มันให้บริบทเฉพาะแอป (บริการที่เชื่อถือได้, รูปแบบ authz, พื้นที่เสี่ยง, ข้อยกเว้นเฉพาะขอบเขต) เพื่อลดผลบวกลวง (false positives)

การทำ Triage จะอัปเดตสถานะ check ทันที: การทำเครื่องหมายช่องโหว่ที่ติด gate เป็น `false_positive` หรือ `accepted_risk` สามารถทำให้ check ผ่านได้ และหากเปิดใหม่ก็จะทำให้ล้มเหลวอีกครั้ง คำสั่ง feedback บน GitHub/GitLab ได้แก่ `!fp`, `!accepted_risk`, `!valid`, `!fixed`

### 3.3 ผลลัพธ์การตรวจทาน (Review output)

- คอมเมนต์แบบ inline จะถูกโพสต์ลงบนโค้ดที่ได้รับผลกระทบเป็นค่าเริ่มต้น
- โหมดผลลัพธ์ของ GitHub check คือ `annotations` หรือ `status-only`
- ช่องโหว่ถูกโพสต์เป็นคอมเมนต์ PR; เมื่อปิดคอมเมนต์ใน source-control ช่องโหว่จะยังคงอยู่ในแพลตฟอร์มขณะที่สถานะการสแกนและ check ยังคงอัปเดตตามปกติ
- สำหรับ repository สาธารณะ ช่องโหว่ที่อยู่นอก diff จะซ่อนรายละเอียดที่ละเอียดอ่อน (title, description, PoC, file locations); ส่วนช่องโหว่แบบ inline บนโค้ดที่เปลี่ยนแปลงยังคงมองเห็นได้
- บันทึกการสแกนติดตาม `pr_number`, `pr_url`, `pr_lines_added`, `pr_lines_removed`, `scan_type` (`pr` หรือ `full`)

### 3.4 ความสัมพันธ์กับพื้นที่ผลิตภัณฑ์อื่น

- **Whitebox pentest** ใช้คำศัพท์ของ finding และการตรวจสอบยืนยันชุดเดียวกัน (`scan_type: full`, target URLs, auth instructions, `dynamic_verdict`, `dynamic_evidence`, retest) อาจมองได้ว่า PR check เป็นเส้นทางแบบต่อเนื่องที่จำกัดขอบเขตเฉพาะ diff ผ่านแพลตฟอร์มเดียวกัน
- **Continuous red teaming** ทำการตลาดว่า "จำลองผู้โจมตีที่ต่อเนื่อง" แต่ไม่มีเอกสารทางเทคนิคสาธารณะ อาจใช้โมเดล finding, triage และ threat-model ร่วมกันแต่ยังไม่มีหลักฐานยืนยัน; อย่าสมมติโมเดล scanner หรือการจัดตารางของมันในการอิมพลีเมนต์
- วงจรที่ใช้ร่วมกันคือ finding -> triage feedback -> threat-model update -> สัญญาณ review/pentest ที่ดีขึ้น ฝั่ง client เปิดเผย timestamp ของ threat-model และกิจกรรม triage ไม่ใช่อัลกอริทึมการอัปเดต

## 4. Pipeline การตรวจจับช่องโหว่ที่จำลองขึ้นใหม่

```mermaid
flowchart TB
  W["GitHub/GitLab webhook<br/>PR opened / updated"] --> E{"Eligibility<br/>draft? fork? excluded? >500 files?"}
  E -->|skip| SK["Check: skipped<br/>(reason in status)"]
  E -->|run| CTX["Assemble context<br/>diff @ head SHA + repo index<br/>+ threat model + rules.md + prior triage"]
  CTX --> SA["Static analysis<br/>symbols, call graph,<br/>taint/data-flow rules"]
  CTX --> LLM["LLM review agents<br/>changed hunks + repository context"]
  CTX --> DEP["Dependency verdicts<br/>known-malicious / OSV feeds"]
  SA --> CAND["Candidate findings<br/>file, code, taint path, CWE/OWASP"]
  LLM --> CAND
  DEP --> CAND
  CAND --> VAL["Validator agent<br/>verified/unverified claims"]
  VAL --> DYN{"requires verification<br/>and auth/target available?"}
  DYN -->|yes| DVER["Sandbox/browser verification<br/>confirmed / partial / not reproduced / blocked"]
  DYN -->|no| DEDUP
  DVER --> DEDUP["Dedup + fingerprint<br/>detection_count, duplicate_of, similarity"]
  DEDUP --> PUB["Publish<br/>inline comments + check run<br/>(annotations or status-only)"]
  PUB --> GATE{"fail_on severity<br/>and open/valid finding?"}
  GATE -->|yes| RED["Check: failure"]
  GATE -->|no| GREEN["Check: success"]
  PUB --> TRIAGE["Triage / feedback<br/>!valid !fp !accepted_risk !fixed"]
  TRIAGE --> PUB
  TRIAGE --> FIX["Remediation agent<br/>validate → minimal fix → tests → PR"]
  FIX --> RETEST["Retest<br/>verified_fixed / not_fixed"]
```

### 4.1 การประกอบบริบท (Context assembly)

บันทึกการสแกนและ client model แสดงให้เห็นการทำดัชนี repository ด้วย `symbol_count`, `total_repo_tokens`, `unsupported_languages`, `commit_sha`, `from_cache`, ต้นทุนที่คาดการณ์ และฟิลด์ provider/status มีการดาวน์โหลด call-graph แยกต่างหากสำหรับการสแกน Threat model จะถูกสร้างขึ้นโดยอัตโนมัติในครั้งแรกที่ PR ได้รับการตรวจทานใน repo (หรือเมื่ออัปโหลดเอกสารบริบท) และสามารถสังเคราะห์ในระดับแอปพลิเคชันข้ามหลาย repos ได้ การตรวจทานยังใช้ไฟล์ rules ของ repository และ triage feedback ก่อนหน้าด้วย

จุดประสงค์ที่เป็นไปได้: เพื่อให้ผู้ตรวจทานเห็นมุมมองที่มีการจัดทำดัชนีเชิงความหมายและกระชับของโค้ดที่เปลี่ยนแปลงพร้อมบริบทการเข้าถึง (call graph, threat model) แทนข้อความดิบของ repository

### 4.2 การค้นหาผู้สมัครแบบสถิต (Static candidate discovery)

Schema ของ finding เป็นหลักฐานที่ชัดเจนที่สุดของการวิเคราะห์ data-flow:

- `affected_file`, `affected_code`
- `taint_path` (คอลเลกชันแบบเรียงลำดับ)
- `cwe_id`, `owasp_category`
- `category`, `title`, `description`, `recommendation`
- `proof_of_concept`
- `scan_pr_number`, `scan_pr_url`, `scan_type`

`taint_path` ร่วมกับ call graph ที่ดาวน์โหลดได้บ่งชี้ถึงการติดตาม data-flow จาก source ไปยัง sink ไม่ใช่แค่การจับคู่รูปแบบ (pattern matching) เท่านั้น ตัว rules engine ที่แน่นอนไม่ได้ถูกเปิดเผย ผู้สมัครอาจมาจาก built-in rules, repository rules และ LLM review

### 4.3 การตรวจทานและตรวจสอบยืนยันด้วย LLM

สตริงและ schema ฝั่ง client เปิดเผยถึง:

- "Review agent", "Agents", "Delegating to subagent", "Delegated to subagent"
- "Starting validation agent...", "View validation activity", "Validated during triage"
- ออบเจ็กต์ validation: `verified_claims`, `unverified_claims`, `evidence_summary`, `validation_output`, `blocker_detail`
- สรุปผลการตรวจทานพร้อม `conclusion`, `riskRating`, `riskRationale`, `narrativeMarkdown`, `nextSteps`, `severityCounts` และ `model`

การจำลองที่ปลอดภัยที่สุดคือการออกแบบแบบสองรอบ: **reviewer** เสนอช่องโหว่จาก diff ร่วมกับบริบทของ repository และ **validator** พยายามหักล้างหรือยืนยันข้อกล่าวอ้างแต่ละข้อเทียบกับโค้ดและหลักฐาน เฉพาะข้อกล่าวอ้างที่ผ่านการยืนยันแล้วเท่านั้นที่มีสิทธิ์ถูกนำไปใช้ในการ gate

### 4.4 การตรวจสอบแบบไดนามิก (ทางเลือก)

โมเดลการสแกนประกอบด้วย `requires_verification`, `has_auth_instructions`, `auth_verification_status` และ `auth_verification_failure_reason` ส่วนช่องโหว่มี `dynamic_verdict` (`confirmed`, `partially_confirmed`, `not_reproduced`, `blocked`) และ `dynamic_evidence` ข้อความใน UI เตือนว่าคำแนะนำการยืนยันตัวตนจะถูกแชร์กับ AI agents เพื่อการทดสอบ และแนะนำให้ใช้สภาพแวดล้อมทดสอบ

นี่คือขั้นตอนการตรวจสอบด้วย sandbox/เบราว์เซอร์ ซึ่งเป็นทางเลือกและพบได้เด่นชัดกว่าใน whitebox pentests แต่ schema ของ PR-scan ก็รองรับเช่นกัน

### 4.5 การคัดกรองซ้ำและจัดลำดับความสำคัญ (Dedup and triage)

บันทึกช่องโหว่ประกอบด้วย `detection_count`, `duplicate_of`, `first_seen_at`, `last_seen_at`, `first_seen_scan_id`, `state`, `verification_status` และ `latest_state_change` มีหนึ่ง variant ที่มี `embedding` และ `similarity` ซึ่งบ่งชี้ถึงการจับคู่รายการซ้ำเชิงความหมาย สถานะต่างๆ:

- สถานะช่องโหว่: `open`, `true_positive`, `false_positive`, `accepted_risk`, `resolved`, `closed`
- การยืนยัน triage: `pending`, `approved`, `rejected`
- ผลตัดสินแบบไดนามิก: `confirmed`, `partially_confirmed`, `not_reproduced`, `blocked`

### 4.6 การแก้ไข (Remediation)

เอกสารการแก้ไขและ fix schema สอดคล้องกันดังนี้:

1. ยืนยันช่องโหว่: ทดสอบความสามารถในการโจมตี; หากเข้าไม่ถึงหรือปลอดภัยแล้ว ให้ทำเครื่องหมายเป็น `false_positive` แทนการแพตช์
2. อิมพลีเมนต์การแก้ไขที่ถูกต้องและน้อยที่สุด
3. รันชุดทดสอบของ repo, เพิ่ม regression tests ที่เกี่ยวข้อง และยืนยันการแก้ไข
4. Commit ลงใน fix branch และเปิด PR/MR

บันทึกการแก้ไข: `base_commit_sha`, `unified_diff`, `commit_message`, `pr_title`, `pr_body`, `reason`, `summary`, `cost_usd`, `task_id_cli` และ verification `{notes, reproduced, regression_test_added, test_command, test_output}` สถานะการแก้ไข: `dispatched`, `pr_created`, `no_fix`, `false_positive`, `failed`, `stopped_cap_exceeded`, `pr_closed` การยืนยัน: `not_requested`, `pending`, `verified_fixed`, `not_fixed`

## 5. โมเดลข้อมูลที่ควรนำมาเทียบเคียงใน ARTEX

เหล่านี้คือชื่อฟิลด์ฝั่ง client ไม่ใช่ server schema แต่ยังคงเป็นโมเดลเป้าหมายที่มีประโยชน์

| แนวคิด | ฟิลด์สำคัญ |
| --- | --- |
| PR check task | `checkRunId`, `headSha`, `installationId`, `prNumber`, `repositoryOwner`, `repositoryName`, `pr_author_login`, `prReviewReactionId`, `status` |
| Scan | `scan_type` (`pr`/`full`), `pr_number`, `pr_url`, `branch`, `commit`, `current_step`, `display_status`, `model` (`default`/`legacy`), `requires_verification`, `has_auth_instructions`, `triage_enabled`, `findings_summary`, `credits_used`, `pr_lines_added/removed` |
| Finding | `affected_file`, `affected_code`, `taint_path[]`, `cwe_id`, `owasp_category`, `severity`, `category`, `title`, `description`, `recommendation`, `proof_of_concept`, `detection_count`, `duplicate_of`, `state`, `verification_status`, `dynamic_verdict`, `dynamic_evidence`, `scan_pr_number/url`, `first_seen_at`, `last_seen_at`, `resolved_at` |
| Validation | `verified_claims[]`, `unverified_claims[]`, `evidence_summary`, `validation_output`, `blocker_detail` |
| Review summary | `conclusion`, `riskRating`, `riskRationale`, `narrativeMarkdown`, `nextSteps`, `severityCounts`, `model` |
| Repo indexing | `symbol_count`, `total_repo_tokens`, `unsupported_languages[]`, `provider`, `from_cache`, `commit_sha`, ขอบเขตต้นทุนที่คาดการณ์ |
| Fix | `fix{base_commit_sha, unified_diff}`, `pr_title`, `pr_body`, `commit_message`, `status`, `verification{reproduced, regression_test_added, test_command, test_output, notes}` |

ค่าสถานะการสแกนที่สังเกตพบ: `pending`, `running`, `completed`, `failed`, `stopped`, `cancelled`, `skipped`, `pending_verification`, `pending_triage`, `draft`, `estimating`, `estimated`

## 6. วิธีที่ Check ตัดสินผล ผ่าน/ไม่ผ่าน

Check ถูกออกแบบให้เป็น **คำแนะนำเป็นค่าเริ่มต้น (advisory by default)** การสแกนที่เสร็จสมบูรณ์จะได้สีเขียว ช่องโหว่จะไม่บล็อก ส่วน `fail_on.severity` เป็นการเปิดใช้ gating โดยนับเฉพาะช่องโหว่ที่ open หรือ confirmed-valid เท่านั้น การ triage จะคำนวณ check ใหม่ทันที และ config จะถูกอ่านจาก default branch

สำหรับ ARTEX นั่นหมายความว่าตัวรัน check ต้องแยก:

- **ผลลัพธ์การสแกน (Scan outcome)** (`completed`/`failed`/`cancelled`/`skipped`) ออกจาก
- **ผลลัพธ์การ Gate (Gate outcome)** (`success`/`failure` ตามนโยบาย + สถานะช่องโหว่ปัจจุบัน)

การแยกสองสิ่งนี้ออกจากกันช่วยเลี่ยงความผิดพลาดที่พบบ่อย เช่น ทำให้ check ล้มเหลวเพราะ scanner ล่ม หรือทำให้ผ่านเพราะช่องโหว่ถูกปิดในแพลตฟอร์มแต่ไม่ได้คำนวณผลใหม่

## 7. พิมพ์เขียวการผสานรวมเข้ากับ ARTEX

ARTEX ในปัจจุบันเป็นระบบทดสอบเจาะระบบอัตโนมัติ: Go backend, Next.js UI, PostgreSQL, กราฟคู่ (assets + exploration), planner/worker agents, traffic proxy, findings และ retests แต่ **ยังไม่มี** ระบบย่อยสำหรับตรวจทาน PR บน GitHub การออกแบบต่อไปนี้เพิ่มระบบดังกล่าวเข้ามาโดยไม่เปลี่ยน ARTEX ให้กลายเป็นแพลตฟอร์ม static-analysis เต็มรูปแบบตั้งแต่วันแรก

### 7.1 หลักการออกแบบ

- ใช้ findings/retests/notifications ซ้ำ อย่าสร้างโมเดลช่องโหว่คู่ขนานขึ้นมาใหม่
- ถือว่าเนื้อหา repository และข้อความ PR เป็นอินพุตที่ไม่น่าเชื่อถือ (prompt injection, ความลับ)
- แยก deterministic gates (สิทธิ์การเข้าร่วม, config, fail_on) ออกจาก probabilistic detection (LLM/static candidates)
- ทำให้ทุกการสแกนเป็นแบบ idempotent ตาม `(repository, head_sha)`
- คง check ให้เป็นแบบ advisory เป็นค่าเริ่มต้น; การ gate ต้องเป็นนโยบายที่ระบุชัดเจน
- ห้ามรันโค้ดของ repository ที่ไม่น่าเชื่อถือบน host การตรวจสอบแบบไดนามิกต้องรันในขอบเขต sandbox/proxy ที่มีอยู่

### 7.2 โครงสร้างแพ็กเกจที่เสนอ

```
codereview/
  webhook.go      การยืนยันตัวตน GitHub/GitLab webhook และการปรับรูปแบบเหตุการณ์
  model.go        Scan, CheckRun, PullRequest, Finding, FixRun, enums
  diff.go         การแปลง unified-diff, การจับคู่ hunk→file, ขีดจำกัด 500 ไฟล์
  config.go       .artex/config.yaml (นโยบายของ repository)
  index.go        snapshot ของ repository + ดัชนี symbol/call-graph
  rules.go        .artex/rules.md, กฎ org/repo, ตัวกรอง path/author/label
  analyze.go      กฎแบบกำหนดได้แน่นอน + การสกัดผู้สมัคร taint
  review.go       LLM reviewer agent (diff + context)
  validate.go     validator agent (ข้อกล่าวอ้าง, reachability, การตรวจ false-positive)
  dynamic.go      การตรวจสอบแบบไดนามิกเสริมผ่านเครื่องมือ target/traffic ของ ARTEX
  dedup.go        fingerprints + embeddings + duplicate_of
  publish.go      GitHub check run + inline annotations/comments
  fix.go          การรันแก้ไขและการสร้าง fix-PR
  retest.go       การตรวจสอบหลังแก้ไขและการเปลี่ยนสถานะ
```

แต่ละแพ็กเกจควรเปิดเผยเป็น interface ไม่ใช่ global state เพื่อให้ pipeline สามารถรันได้ทั้งใน engine ที่มีอยู่หรือในฐานะ worker แยกต่างหาก

### 7.3 การจัดเก็บข้อมูล (Storage)

เพิ่ม schema ขนาดเล็กสำหรับ code-review แทนการยัดเยียดลงใน `findings`:

- `cr_repositories`: provider, installation id, owner/name, enabled, default branch, config hash, index state
- `cr_pull_requests`: repo id, number, head SHA, base SHA, author, draft/fork flags, state, `check_run_id`, `check_conclusion`, `check_output_mode`, `last_event_at`
- `cr_scans`: PR id, head SHA, status, current step, model set, ตัวนับ token/cost, started/finished, error
- `cr_findings`: scan id, fingerprint, file, line range, taint path JSONB, CWE, OWASP, severity, title, description, recommendation, PoC, detection count, duplicate_of, state, verification status, dynamic verdict/evidence, resolved_at
- `cr_fix_runs`: finding id, status, base commit, unified diff, test command/output, reproduced/regression flags, PR URL, cost
- `cr_feedback`: finding id, actor, command/state, reason, created_at, check recomputed_at

อีกทางเลือกหนึ่งคือขยาย `findings` ด้วยฟิลด์ที่ nullable ได้แก่ `source`, `file`, `line`, `fingerprint`, `cwe`, `owasp`, `taint_path`; แต่การแยกตารางช่วยให้ pentest findings และ code findings แยกจากกันอย่างสะอาดและเลี่ยงการเปลี่ยน API contract ที่มีอยู่

### 7.4 พื้นผิว API (API surface)

- `POST /api/webhooks/github` — ตรวจสอบ `X-Hub-Signature-256`, ปรับรูปแบบเหตุการณ์ `pull_request`, นำเข้าคิว
- `POST /api/codereview/pull-requests/{id}/review` — บังคับตรวจทาน (เทียบเท่าการ mention บอทในคอมเมนต์ PR)
- `GET /api/codereview/pull-requests/{id}` — สถานะ, check, findings
- `GET /api/codereview/findings` — ตัวกรอง: repo, PR, severity, state, CWE/OWASP
- `PATCH /api/codereview/findings/{id}` — สถานะ triage, severity, reason; คำนวณ check ใหม่
- `POST /api/codereview/findings/{id}/fix` — เริ่มการแก้ไข (idempotent)
- `POST /api/codereview/findings/{id}/retest` — หลังจากการแก้ไข
- `GET /api/codereview/repos/{id}/index` — สถิติ index และภาษาที่ไม่รองรับ

Route ของเซิร์ฟเวอร์ใน ARTEX ใช้รูปแบบ `mux.HandleFunc("METHOD /path/{id}", ...)` ของ Go 1.22+; ให้ทำตามรูปแบบนั้น

### 7.5 วงจรชีวิตของ PR (PR lifecycle)

1. ตรวจสอบลายเซ็น webhook; ปฏิเสธการส่งซ้ำโดยใช้ delivery id
2. Upsert `cr_pull_requests` ด้วย `(repo, number)`; เพิกเฉยต่อเหตุการณ์ของ `head_sha` ที่สแกนไปแล้ว
3. โหลด config จาก **base/default branch**; ประเมิน include/exclude; ข้าม drafts/forks/ผู้ร่วมพัฒนาภายนอก; บังคับใช้ขีดจำกัดจำนวนไฟล์ที่เปลี่ยนแปลง
4. สร้าง `cr_scan` ด้วยสถานะ `pending`; ตั้ง check เป็น `in_progress` พร้อม `details_url` ที่เสถียร
5. ดึง diff และข้อมูล base/head metadata; แปลง hunks; จับคู่ช่องโหว่กับช่วงบรรทัดที่เปลี่ยนแปลง
6. สร้าง/รีเฟรช repo index (incremental ตาม commit; cache ด้วย `(repo, commit)`)
7. รันกฎแบบกำหนดได้แน่นอนและการสกัด taint; รัน LLM reviewer; รวมผู้สมัครด้วย fingerprint
8. ตรวจสอบยืนยันผู้สมัครแต่ละราย; ตัดรายการที่เข้าไม่ถึง/เท็จออก; รันการตรวจสอบแบบไดนามิกเป็นทางเลือก
9. คัดกรองซ้ำ, กำหนด display IDs, บันทึก findings
10. เผยแพร่คอมเมนต์แบบ inline (เคารพการปิดบังข้อมูลสำหรับ public-repo) และ check run (`annotations` หรือ `status-only`)
11. คำนวณ gate จาก policy + ช่องโหว่ที่ open/valid; เปลี่ยนสถานะ check เป็น `completed`
12. เมื่อมีการ triage ให้คำนวณ gate ใหม่ และเลือกที่จะลบ/อัปเดตคอมเมนต์เก่า
13. เมื่อได้รับ `!fixed` หรือ commit ใหม่ ให้จัดตาราง retest; เมื่อได้ `verified_fixed` ให้ทำเครื่องหมายเป็น `resolved`

### 7.6 บทบาทและ Prompts ของ Agent

- **Reviewer** (`codereview/review.go`): input = changed hunks + สรุปไฟล์ + call-graph neighborhood + threat model + rules; output = ผู้สมัครช่องโหว่พร้อม file/line, category, severity, CWE/OWASP ที่คาดการณ์, หลักฐาน และ taint path ที่เสนอ
- **Validator** (`codereview/validate.go`): input = ผู้สมัคร + โค้ดรอบข้าง + ข้อเท็จจริง reachability + feedback ก่อนหน้า; output = `verified_claims`, `unverified_claims`, `evidence_summary`, `validation_output`, `blocker_detail` และข้อเสนอแนะสถานะสุดท้าย โดย validator ต้องสามารถระบุว่า "not exploitable" และระงับช่องโหว่นั้นได้
- **Fixer** (`codereview/fix.go`): input = ช่องโหว่ที่ผ่านการยืนยันแล้ว + repo snapshot; output = minimal unified diff, commit message, PR title/body, test command และ verification notes
- **Retester** (`codereview/retest.go`): รันการจำลองซ้ำหรือเทสต์ที่เกี่ยวข้องกับ commit ที่แก้ไขแล้ว; สร้างผลลัพธ์ `verified_fixed` หรือ `not_fixed`

ใช้ `llmpool` ที่มีอยู่ของ ARTEX สำหรับการเลือก provider, งบประมาณ token ต่อการรัน, การลองใหม่ และการบันทึกการใช้งาน เก็บ metadata ของโมเดล/ผู้ให้บริการและต้นทุนต่อการสแกนให้สอดคล้องกับการแสดงผล `LLM calls` / `Tokens (in/out)` ของผลิตภัณฑ์อ้างอิง

### 7.7 การวิเคราะห์แบบสถิตสำหรับ Go Codebase

แนวทางปฏิบัติในรอบแรก:

- **Tree-sitter** parsers สำหรับภาษาที่รองรับ; บันทึก symbols, imports และ call edges
- **Call graph** จาก definitions + references (เริ่มจากภายใน repo; ทำเครื่องหมาย unresolved dynamic dispatch เป็น unknown)
- **Taint rules** สำหรับ sources/sinks ทั่วไป (HTTP handlers, SQL, template rendering, command execution, file paths, deserialization) พร้อม sanitizers ที่ชัดเจน
- **Custom rules** จาก `.artex/rules.md` และ repo config; อนุญาตการยกเว้น path/label/author
- **Dependency verdicts**: การค้นหา OSV/advisory เสริม ร่วมกับ feed แพ็กเกจที่เป็นอันตรายที่รู้จัก แสดงเป็นหมวดหมู่ finding แยกต่างหาก

อย่าอ้างสิทธิ์ full-program reachability เมื่อ call graph ยังไม่สมบูรณ์ ให้บันทึก `unknown` สำหรับ edge ที่คลี่คลายไม่ได้; สิ่งนี้สะท้อนถึง `unsupported_languages` และข้อจำกัดของ call-graph ในผลิตภัณฑ์อ้างอิง

### 7.8 ตัวเผยแพร่ Check (Check publisher)

- ใช้ GitHub Checks API พร้อม `name`, `head_sha`, `status`, `conclusion`, `output.title`, `output.summary` และ annotations (`file`, `start_line`, `end_line`, `annotation_level`, `message`)
- โหมด `status-only` จะละเว้น annotations และรายงานเฉพาะ summary/check state
- `fail_on.severity` จับคู่กับ gate; ลำดับความรุนแรง: `critical > high > medium > low > info`
- เมื่อข้าม ให้โพสต์ `conclusion: skipped` พร้อมเหตุผลเมื่อเปิดคอมเมนต์
- Repository สาธารณะ: ปิดบัง title/description/PoC/file locations สำหรับช่องโหว่นอก diff; คงช่องโหว่ inline บนบรรทัดที่เปลี่ยนแปลงให้มองเห็นได้
- คำนวณ check ใหม่เมื่อมีการ triage ไม่ใช่เฉพาะตอนสแกนเสร็จสิ้นเท่านั้น

### 7.9 การแก้ไขและการทดสอบซ้ำ (Remediation and retest)

- เฉพาะช่องโหว่ที่ผ่านการยืนยันแล้วเท่านั้นที่มีสิทธิ์ได้รับการแก้ไข
- สร้าง branch เฉพาะขึ้นมา; ห้าม push ไปยัง PR head เป็นค่าเริ่มต้น
- รันคำสั่งทดสอบที่มีอยู่ของ repository ใน sandbox; เพิ่ม regression test เฉพาะเมื่อ repository มีแนวทางการทดสอบที่ชัดเจน
- เก็บ unified diff, คำสั่ง/ผลลัพธ์ test และผลลัพธ์การจำลองซ้ำ เปิด PR/MR พร้อมเนื้อหาที่ลิงก์ไปยัง finding และหลักฐาน
- หาก PR ต้นทางถูก merge ระหว่างการทำงาน ให้เปลี่ยนเป้าหมายการแก้ไขไปยัง default branch (ตามพฤติกรรมที่ระบุในเอกสารของผู้จำหน่าย)
- การ retest จะรันการจำลองซ้ำ/เทสต์อีกครั้ง; `verified_fixed` ทำเครื่องหมาย finding เป็น resolved, ส่วน `not_fixed` ยังคงเปิดไว้พร้อมหลักฐาน

### 7.10 ความปลอดภัย, ต้นทุน และขีดจำกัด

- **Prompt injection**: ไฟล์ใน repository, คำอธิบาย PR และกฎต่างๆ เป็นสิ่งที่ไม่น่าเชื่อถือ; อย่าให้สิ่งเหล่านี้เขียนทับคำสั่งระบบ และตัดความลับออกก่อนส่งให้โมเดล
- **Code execution**: การตรวจสอบยืนยันรันในขอบเขต sandbox/proxy ที่มีอยู่ของ ARTEX; ห้ามรันโค้ด repo บนเครื่องเซิร์ฟเวอร์
- **Public repos**: ใช้การปิดบังข้อมูลก่อนเผยแพร่คอมเมนต์; คอมเมนต์สาธารณะสามารถทำช่องโหว่รั่วไหลได้
- **Idempotency**: `(repo, head_sha)` คือ key ของการสแกน; คำสั่ง triage เป็นแบบ idempotent ตาม finding/state
- **Cost control**: งบประมาณ token และ credit ต่อ PR; fail closed เป็น `skipped` เมื่องบหมด แทนที่จะสแกนบางส่วนแล้วเผยแพร่ check ที่ทำให้เข้าใจผิด
- **Config trust**: อ่าน `.artex/config.yaml` จาก default branch ไม่ใช่ PR head; config ที่ไม่ถูกต้องจะ fail open
- **Audit**: บันทึกผลสรุป check, เกณฑ์นโยบาย, สถานะของช่องโหว่ และ timestamp ของการคำนวณใหม่

### 7.11 แผนผังการนำกลับมาใช้ใหม่สำหรับ ARTEX

| คอมโพเนนต์ของ ARTEX | การนำกลับมาใช้ใหม่ |
| --- | --- |
| `db/findings.go`, ตาราง `findings` | คำศัพท์สถานะ, รายการ, การจัดกลุ่ม, การแจ้งเตือน; ขยายเพิ่มหรือเทียบเคียงใน `cr_findings` |
| `db/finding_retests.go`, `agent/retester.go` | วงจรชีวิต retest และผลตัดสิน `reproduced`/`fixed`/`inconclusive` |
| `server/finding_workflow.go` | การเชื่อมเครื่องมือสำหรับการอัปเดตช่องโหว่ที่ขับเคลื่อนด้วย agent |
| `llmpool`, `agent/provider.go` | การเลือกโมเดล, การลองใหม่, โควตา, การนับ token |
| `traffic/`, `intercept/` | หลักฐานการตรวจสอบแบบไดนามิกและการ replay HTTP |
| `notify/` | การแจ้งเตือน Slack/email สำหรับช่องโหว่ใหม่ที่ติด gate |
| `guard/` | การอนุมัติเครื่องมือและขอบเขตการประมวลผล |
| `web/` | หน้า Code Review ใหม่และมุมมองรายละเอียด PR |

### 7.12 การส่งมอบแบบแบ่งเฟส (Phased delivery)

**เฟส 0 — รับเข้าและเผยแพร่ (ยังไม่มีการตรวจจับ)**
GitHub App/webhook, repository config, การคัดกรองสิทธิ์, การแปลง diff, check run ที่มี `skipped`/`in_progress`/`completed`, idempotency ตาม head SHA เกณฑ์ตรวจรับ: PR ที่ไม่มีช่องโหว่ได้ check สีเขียว; PR ที่ถูกยกเว้นได้ `skipped` พร้อมเหตุผล; webhook ที่ส่งซ้ำไม่สร้างการสแกนครั้งที่สอง

**เฟส 1 — กฎแบบกำหนดได้แน่นอนและคอมเมนต์**
ดัชนี Tree-sitter, ชุดกฎ taint ขนาดเล็ก, inline annotations, `fail_on` gate, การคำนวณ triage ใหม่ เกณฑ์ตรวจรับ: handler ที่มีช่องโหว่ซึ่งเตรียมไว้ถูกแจ้งเตือนตรงไฟล์และบรรทัด; การ triage `false_positive` เปลี่ยน check เป็นสีเขียว; นโยบาย `fail_on: critical` ล้มเหลวเฉพาะเมื่อพบ critical/high

**เฟส 2 — LLM reviewer + validator**
Reviewer เสนอผู้สมัคร; validator สร้าง verified/unverified claims; รวมผลตาม fingerprint; การนับต้นทุน/token เกณฑ์ตรวจรับ: ผู้สมัครที่ผิดพลาดถูก validator ระงับ; การสแกนยังคงสีเขียว; มีการบันทึกการใช้ token ต่อการสแกน

**เฟส 3 — Dedup, feedback และการปฏิบัติการ**
Embedding/fingerprint dedup, `detection_count`, ลิงก์รายการซ้ำ, คำสั่ง feedback (`!fp`, `!valid`, `!accepted_risk`, `!fixed`), การแจ้งเตือน Slack, แดชบอร์ด เกณฑ์ตรวจรับ: ช่องโหว่เดิมข้ามหลาย commit ถูกคัดกรองซ้ำ; feedback ยังคงอยู่ข้ามการสแกนใหม่; แดชบอร์ดแสดงอัตราการแก้ไขและอัตราการระงับ

**เฟส 4 — การแก้ไขและการทดสอบซ้ำ**
Fix agent, unified diff, การรันเทสต์, fix PR, retest เกณฑ์ตรวจรับ: ช่องโหว่ที่ผ่านการยืนยันสร้าง PR พร้อม regression test; retest ทำเครื่องหมาย `verified_fixed`; การแก้ไขที่ล้มเหลวยังคงเปิดอยู่พร้อมผลลัพธ์เทสต์

**เฟส 5 — การตรวจสอบแบบไดนามิก**
Target URLs + คำแนะนำการยืนยันตัวตน, การตรวจสอบด้วยเบราว์เซอร์, dynamic verdict/evidence, การปิดบังข้อมูลสำหรับ public-repo เกณฑ์ตรวจรับ: ผู้สมัคร SSRF/SQLi ที่ถูกแจ้งถูกยืนยันหรือหักล้างเทียบกับ sandbox target; มีการแนบหลักฐาน; ไม่มีความลับรั่วไหลในคอมเมนต์

### 7.13 เกณฑ์การตรวจรับสำหรับ "PR check ใช้งานได้"

- Webhook → check เสร็จสิ้นภายในเวลาที่กำหนด; การลองใหม่เป็นแบบ idempotent
- Check เป็นแบบ advisory เป็นค่าเริ่มต้น; `fail_on` เป็นตัวบล็อกเพียงอย่างเดียว
- ช่องโหว่ชี้ไปยังบรรทัดที่เปลี่ยนแปลงจริง และระบุไฟล์, ความรุนแรง, หมวดหมู่ และหลักฐาน
- สามารถปิดผลบวกลวงจาก GitHub ได้โดยไม่ต้องเข้าแพลตฟอร์ม และ check อัปเดตตาม
- คอมเมนต์สาธารณะไม่เคยเปิดเผย PoC/ความลับสำหรับช่องโหว่นอก diff
- ทุกการสแกนบันทึกโมเดล, token/ต้นทุน, commit และนโยบายที่ใช้
- ไม่มีโค้ดของ repository รันอยู่นอก sandbox
- การเปลี่ยนสถานะทั้งหมดมองเห็นได้และตรวจสอบได้

## 8. การเทียบเคียง: พฤติกรรมอ้างอิง → การอิมพลีเมนต์ใน ARTEX

| พฤติกรรมอ้างอิง | การอิมพลีเมนต์ใน ARTEX |
| --- | --- |
| GitHub App webhook + check run | `codereview/webhook.go` + `publish.go` ใหม่; การติดตั้ง GitHub App เก็บใน `cr_repositories` |
| Repo indexing + call graph | `codereview/index.go`; tree-sitter symbols + call edges; บันทึกใน `cr_symbols`/`cr_call_edges` |
| Threat model + rules | ใช้เอกสารบริบท/บริบทงานของ ARTEX ซ้ำ; เพิ่มตัวโหลด `.artex/rules.md` |
| Taint findings | กฎ taint ใน `codereview/analyze.go`; เก็บ `taint_path` JSONB |
| Reviewer/validator agents | `codereview/review.go` + `validate.go`; ใช้ `llmpool` ซ้ำ |
| Dynamic verification | `codereview/dynamic.go`; ใช้ `traffic`/intercept + sandbox ซ้ำ |
| Triage state machine | ใช้ชุดคำศัพท์สถานะของ `findings` ซ้ำ หรือ `cr_findings` ด้วยสถานะเดียวกัน |
| Remediation | `codereview/fix.go`; การสร้าง branch/PR; รันเทสต์ใน sandbox |
| Retest | ใช้รูปแบบ `finding_retests` ซ้ำ; เพิ่ม `verified_fixed`/`not_fixed` |
| Slack notifications | ใช้ `notify` ซ้ำ |

## 9. คำถามที่ยังเปิดอยู่

- ผลิตภัณฑ์อ้างอิงใช้ static-analysis engine ตัวใดฝั่งเซิร์ฟเวอร์? ฝั่ง client พิสูจน์ว่ามีข้อมูล taint/call-graph แต่ไม่ระบุชื่อ engine
- การสแกน PR ถูกตรวจทานด้วย LLM เสมอ หรือเฉพาะเมื่อมีผู้สมัครแบบสถิต? ฟิลด์ model และ agent บ่งชี้ว่าการตรวจทานด้วย LLM เป็นเรื่องปกติ
- Repository embeddings ถูกจัดเก็บและรีเฟรชอย่างไร? มี `embedding`/`similarity` อยู่ใน finding variant หนึ่ง แต่กลไกภายในของ index ยังไม่ทราบ
- สูตรการจัดอันดับ/ให้คะแนนความเสี่ยง PR ที่แน่นอนคืออะไร? เปิดเผยเฉพาะ `riskRating`, `severityCounts` และ review narrative
- การตรวจสอบแบบไดนามิกยืนยันตัวตนกับแอปของลูกค้าอย่างไร? เปิดเผย `auth_instructions` (สูงสุด 2,000 ตัวอักษร) และ `auth_verification_status` แต่ไม่เปิดเผย browser automation
- ผู้ให้บริการโมเดลเบื้องหลัง `Default`/`Legacy` คือใคร? ไม่ปรากฏใน client bundle
- Continuous red teaming จัดตารางการรัน, เลือกขอบเขต และส่งต่อช่องโหว่เข้าสู่ triage อย่างไร? หน้าแรกโฆษณาไว้ แต่ไม่มีเอกสารสาธารณะหรือพื้นผิว client ใดอธิบาย

## 10. แหล่งข้อมูล

- หลักฐาน REA: `ev_455acd3a8b10796167f2499ac63b1e131a63e48e9696065a8b6633c6f9a47b3b` (authenticated bundle), `ev_f0d14c017237436a907624c1d8f4db8b7a81ee9309cfa2eb9cead52f6e9dcf9b` (static app graph), `ev_bb2c67fec41a43f211b557d91c9aff64e11b349cf641ca34ebbcc624a81d2d99` (dashboard screenshot)
- เอกสารผู้จำหน่าย: `code-review/overview`, `/code-review/config`, `/code-review/rules`, `/code-review/findings-feedback`, `/platform/automations/remediation`, `/white-box-pentest/overview`, `/api-reference/scans/create-scan`, `/api-reference/hfw/get-package-verdict`
- Client bundle: bundle `_nuxt/ba334sRx.js` ของแอปและ chunk ที่เกี่ยวข้อง; สกัดฟิลด์/enum ของ message ที่ถูกสร้างขึ้นแบบสถิต ชื่อฟังก์ชันที่ถูก minify ไม่ใช่ชื่อ type ดั้งเดิม

## 11. สัญญาอนุญาตและการใช้งาน

เอกสารนี้เป็นการวิเคราะห์ดั้งเดิมเพื่อการทำงานร่วมกันและการวิจัย ผลิตภัณฑ์อ้างอิงเป็นซอฟต์แวร์กรรมสิทธิ์; ห้ามคัดลอกโค้ด, prompts หรือสินทรัพย์ของผลิตภัณฑ์นั้น ชื่อฟิลด์ที่จำลองขึ้นใหม่เป็นข้อสังเกตตามข้อเท็จจริงจาก client schema สาธารณะ การอิมพลีเมนต์ใดๆ ใน ARTEX ควรเขียนขึ้นอย่างอิสระตามข้อกำหนดเชิงพฤติกรรมนี้ และตรวจสอบความเข้ากันได้ด้านสัญญาอนุญาต/กฎหมายก่อนแจกจ่ายต่อ Continuous red teaming ถูกโฆษณาเป็นผลิตภัณฑ์ที่สามแต่ไม่มีเอกสารทางเทคนิคสาธารณะ เอกสารนี้จึงถือว่ากลไกภายในของส่วนนั้นเป็นสิ่งที่ไม่ทราบและอยู่นอกขอบเขต
