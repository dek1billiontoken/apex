use crate::findings::nz;
use crate::quality::quality_from_db_finding;
use crate::report::severity_rank;
use apex_support::db::DBFinding;
use chrono::{DateTime, SecondsFormat, Utc};
use regex::Regex;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const SARIF_VERSION: &str = "2.1.0";
const TOOL_NAME: &str = "APEX";
const TOOL_INFO_URI: &str = "https://github.com/dek1billiontoken/apex";

#[derive(Debug, Clone, Copy)]
struct SeverityMapping {
    rank: usize,
    level: &'static str,
    security_severity: &'static str,
}

fn map_severity(severity: &str) -> SeverityMapping {
    match severity.trim().to_ascii_lowercase().as_str() {
        "critical" => SeverityMapping {
            rank: 0,
            level: "error",
            security_severity: "9.5",
        },
        "high" => SeverityMapping {
            rank: 1,
            level: "error",
            security_severity: "8.0",
        },
        "medium" => SeverityMapping {
            rank: 2,
            level: "warning",
            security_severity: "5.5",
        },
        "low" => SeverityMapping {
            rank: 3,
            level: "note",
            security_severity: "3.0",
        },
        _ => SeverityMapping {
            rank: 4,
            level: "note",
            security_severity: "1.0",
        },
    }
}

fn sort_findings(fs: &[DBFinding]) -> Vec<DBFinding> {
    let mut items = fs.to_vec();
    items.sort_by(|a, b| {
        let ra = severity_rank(&a.severity);
        let rb = severity_rank(&b.severity);
        ra.cmp(&rb)
            .then_with(|| b.created_at.cmp(&a.created_at))
            .then_with(|| a.id.cmp(&b.id))
    });
    items
}

fn normalize_rule_id(f: &DBFinding) -> String {
    let raw = nz(f.vuln_class.trim(), nz(f.name.trim(), "uncategorized"));
    let mut out = String::with_capacity(raw.len());
    let mut prev_dash = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if ch.is_alphanumeric() {
            for lower in ch.to_lowercase() {
                out.push(lower);
            }
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        "uncategorized".to_string()
    } else {
        out
    }
}

fn tag_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:CWE-\d+|CAPEC-\d+|WSTG-[A-Z0-9]{2,8}-\d+)\b").unwrap()
    })
}

fn extract_tags_from_finding(f: &DBFinding) -> Vec<String> {
    let re = tag_regex();
    let mut seen = HashSet::new();
    let mut tags = Vec::new();
    for text in [
        f.vuln_class.as_str(),
        f.name.as_str(),
        f.summary.as_str(),
        f.evidence.as_str(),
        f.report.as_str(),
        f.task_description.as_str(),
    ] {
        for m in re.find_iter(text) {
            let tag = m.as_str().to_ascii_uppercase();
            if seen.insert(tag.clone()) {
                tags.push(tag);
            }
        }
    }
    tags
}

fn file_line_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?:^|[\s"'`(\[<])((?:\./|\.\./|[A-Za-z]:[\\/])?(?:[A-Za-z0-9_.-]+[/\\])+[A-Za-z0-9_.-]+\.[A-Za-z0-9]{1,10}|[A-Za-z0-9_.-]+\.(?:rs|py|js|jsx|ts|tsx|mjs|cjs|go|java|kt|rb|php|c|cc|cpp|h|hpp|cs|swift|scala|sh|bash|zsh|ps1|sql|html|htm|xml|json|yaml|yml|toml|ini|conf|cfg|env|md|txt|tf|hcl|vue|svelte)):(\d{1,7})(?::(\d{1,7}))?"#,
        )
        .unwrap()
    })
}

fn uri_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)\b(?:https?|wss?|file)://[^\s"'`<>)\]]+"#).unwrap())
}

#[derive(Debug, Clone)]
struct ExtractedLocation {
    uri: String,
    start_line: Option<u64>,
    start_column: Option<u64>,
}

fn extract_file_line(text: &str) -> Option<ExtractedLocation> {
    let re = file_line_regex();
    for caps in re.captures_iter(text) {
        let path_match = caps.get(1)?;
        let line_match = caps.get(2)?;
        let full_match = caps.get(0)?;

        // Reject host:port inside URLs (e.g. "https://example.com:8080/path").
        let before = &text[..path_match.start()];
        if before.ends_with("://") || before.ends_with(":/") {
            continue;
        }
        let after = &text[full_match.end()..];
        if after.starts_with('/') || after.starts_with('\\') {
            continue;
        }

        let line = line_match.as_str().parse::<u64>().ok()?;
        if line == 0 {
            continue;
        }
        let column = caps
            .get(3)
            .and_then(|m| m.as_str().parse::<u64>().ok())
            .filter(|&c| c > 0);

        let mut uri = path_match.as_str().replace('\\', "/");
        while let Some(stripped) = uri.strip_prefix("./") {
            uri = stripped.to_string();
        }
        if uri.is_empty() || uri.split('/').any(|seg| seg == "..") {
            continue;
        }
        return Some(ExtractedLocation {
            uri,
            start_line: Some(line),
            start_column: column,
        });
    }
    None
}

fn trim_uri_punctuation(raw: &str) -> &str {
    raw.trim_end_matches(['.', ',', ';', ':', ')', ']', '}', '"', '\'', '`'])
}

fn extract_uri(f: &DBFinding) -> Option<String> {
    for b in &f.traffic_bindings {
        let u = b.snapshot.url.trim();
        if !u.is_empty() {
            if u.contains("://") {
                return Some(u.to_string());
            }
            let rel = u.trim_start_matches('/');
            if !rel.is_empty() && !rel.split('/').any(|seg| seg == "..") {
                return Some(rel.to_string());
            }
        }
    }
    let re = uri_regex();
    for text in [
        f.evidence.as_str(),
        f.summary.as_str(),
        f.report.as_str(),
        f.task_description.as_str(),
        f.name.as_str(),
    ] {
        if let Some(m) = re.find(text) {
            let cleaned = trim_uri_punctuation(m.as_str());
            if !cleaned.is_empty() {
                return Some(cleaned.to_string());
            }
        }
    }
    None
}

fn fallback_location_uri(f: &DBFinding) -> String {
    if f.id > 0 {
        format!("findings/finding-{}.md", f.id)
    } else {
        format!("findings/{}", normalize_rule_id(f))
    }
}

fn extract_location(f: &DBFinding) -> ExtractedLocation {
    for text in [
        f.evidence.as_str(),
        f.summary.as_str(),
        f.report.as_str(),
        f.task_description.as_str(),
        f.name.as_str(),
    ] {
        if let Some(loc) = extract_file_line(text) {
            return loc;
        }
    }
    if let Some(uri) = extract_uri(f) {
        return ExtractedLocation {
            uri,
            start_line: None,
            start_column: None,
        };
    }
    ExtractedLocation {
        uri: fallback_location_uri(f),
        start_line: None,
        start_column: None,
    }
}

fn sha256_hex(input: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut padded = input.to_vec();
    padded.push(0x80);
    let rem = (padded.len() + 8) & 63;
    if rem != 0 {
        padded.resize(padded.len() + (64 - rem), 0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut hex = String::with_capacity(64);
    for word in h {
        use std::fmt::Write;
        let _ = write!(hex, "{:08x}", word);
    }
    hex
}

fn finding_fingerprint(f: &DBFinding, rule_id: &str, loc: &ExtractedLocation) -> String {
    let mut buf = Vec::new();
    let mut push_field = |s: &[u8]| {
        buf.extend_from_slice(&(s.len() as u64).to_le_bytes());
        buf.extend_from_slice(s);
    };
    push_field(rule_id.as_bytes());
    push_field(&f.id.to_le_bytes());
    push_field(f.vuln_class.as_bytes());
    push_field(f.name.as_bytes());
    push_field(loc.uri.as_bytes());
    push_field(&loc.start_line.unwrap_or(0).to_le_bytes());
    push_field(f.summary.as_bytes());
    push_field(f.evidence.as_bytes());
    sha256_hex(&buf)
}

#[derive(Debug, Clone)]
struct RuleAcc {
    id: String,
    name: String,
    short_description: String,
    full_description: String,
    has_summary: bool,
    sev: SeverityMapping,
    tags: Vec<String>,
    tag_set: HashSet<String>,
}

impl RuleAcc {
    fn into_json(self) -> Value {
        json!({
            "id": self.id,
            "name": self.name,
            "shortDescription": {
                "text": self.short_description,
            },
            "fullDescription": {
                "text": self.full_description,
            },
            "defaultConfiguration": {
                "level": self.sev.level,
            },
            "properties": {
                "security-severity": self.sev.security_severity,
                "tags": self.tags,
            }
        })
    }
}

#[derive(Serialize)]
struct MessageText<'a> {
    text: &'a str,
}

fn result_message_text(f: &DBFinding) -> String {
    let title = nz(f.name.trim(), nz(f.vuln_class.trim(), "Uncategorized finding"));
    let summary = f.summary.trim();
    if summary.is_empty() {
        title.to_string()
    } else {
        format!("{title}: {summary}")
    }
}

pub fn findings_sarif_json(fs: &[DBFinding], generated_at: DateTime<Utc>) -> Value {
    let items = sort_findings(fs);

    let mut rules: Vec<RuleAcc> = Vec::new();
    let mut rule_index_by_id: HashMap<String, usize> = HashMap::new();
    let mut results: Vec<Value> = Vec::with_capacity(items.len());

    for f in &items {
        let rule_id = normalize_rule_id(f);
        let sev = map_severity(&f.severity);
        let tags = extract_tags_from_finding(f);

        let rule_index = if let Some(&idx) = rule_index_by_id.get(&rule_id) {
            let rule = &mut rules[idx];
            if sev.rank < rule.sev.rank {
                rule.sev = sev;
            }
            if !rule.has_summary && !f.summary.trim().is_empty() {
                rule.full_description = f.summary.trim().to_string();
                rule.has_summary = true;
            }
            for tag in tags {
                if rule.tag_set.insert(tag.clone()) {
                    rule.tags.push(tag);
                }
            }
            idx
        } else {
            let short_desc = nz(
                f.vuln_class.trim(),
                nz(f.name.trim(), "Security finding"),
            )
            .to_string();
            let summary = f.summary.trim();
            let (full_desc, has_summary) = if summary.is_empty() {
                (short_desc.clone(), false)
            } else {
                (summary.to_string(), true)
            };
            let rule_name = nz(f.vuln_class.trim(), nz(f.name.trim(), &rule_id)).to_string();
            let mut tag_set = HashSet::new();
            let mut dedup_tags = Vec::new();
            for tag in tags {
                if tag_set.insert(tag.clone()) {
                    dedup_tags.push(tag);
                }
            }
            let idx = rules.len();
            rules.push(RuleAcc {
                id: rule_id.clone(),
                name: rule_name,
                short_description: short_desc,
                full_description: full_desc,
                has_summary,
                sev,
                tags: dedup_tags,
                tag_set,
            });
            rule_index_by_id.insert(rule_id.clone(), idx);
            idx
        };

        let loc = extract_location(f);
        let fingerprint = finding_fingerprint(f, &rule_id, &loc);
        let msg = result_message_text(f);
        let q = quality_from_db_finding(f);

        let mut physical_location = json!({
            "artifactLocation": {
                "uri": loc.uri,
            }
        });
        if let Some(start_line) = loc.start_line {
            let mut region = json!({ "startLine": start_line });
            if let Some(start_column) = loc.start_column {
                region["startColumn"] = json!(start_column);
            }
            physical_location["region"] = region;
        }

        results.push(json!({
            "ruleId": rule_id,
            "ruleIndex": rule_index,
            "level": sev.level,
            "message": MessageText { text: &msg },
            "locations": [
                {
                    "physicalLocation": physical_location
                }
            ],
            "partialFingerprints": {
                "primaryLocationLineHash": fingerprint,
            },
            "properties": {
                "finding_id": f.id,
                "status": nz(f.status.trim(), "pending"),
                "report_state": nz(f.report_state.trim(), "none"),
                "severity": nz(f.severity.trim(), "info"),
                "security-severity": sev.security_severity,
                "task_description": f.task_description.trim(),
                "created_at": f.created_at.to_rfc3339_opts(SecondsFormat::Secs, true),
                "poe_level": q.poe,
                "verification_status": nz(q.verification.trim(), "unverified"),
                "verification_note": q.verification_note.trim(),
                "confidence_rationale": q.confidence_rationale.trim(),
                "counterevidence": q.counterevidence.trim(),
                "traffic_count": q.traffic_count,
                "evidence_version": q.evidence_version,
                "report_evidence_version": q.report_evidence_version,
            }
        }));
    }

    let rule_values: Vec<Value> = rules
        .into_iter()
        .map(|mut r| {
            r.tags.sort();
            r.into_json()
        })
        .collect();

    json!({
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": env!("CARGO_PKG_VERSION"),
                        "informationUri": TOOL_INFO_URI,
                        "rules": rule_values,
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": true,
                        "endTimeUtc": generated_at.to_rfc3339_opts(SecondsFormat::Secs, true),
                    }
                ],
                "results": results,
            }
        ]
    })
}

pub fn findings_sarif(fs: &[DBFinding], generated_at: DateTime<Utc>) -> Vec<u8> {
    let value = findings_sarif_json(fs, generated_at);
    let mut bytes = serde_json::to_vec_pretty(&value).unwrap_or_else(|_| b"{}".to_vec());
    bytes.push(b'\n');
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    use apex_support::db::{TrafficBinding, TrafficSnapshot, VERIFICATION_VERIFIED};
    use chrono::TimeZone;

    fn sample_finding(id: i64, severity: &str, vuln_class: &str, name: &str) -> DBFinding {
        DBFinding {
            id,
            name: name.to_string(),
            vuln_class: vuln_class.to_string(),
            severity: severity.to_string(),
            status: "confirmed".to_string(),
            report_state: "ready".to_string(),
            task_description: "Assess auth endpoints".to_string(),
            summary: format!("Summary for {name}"),
            evidence: String::new(),
            report: String::new(),
            poe_level: 3,
            verification_status: VERIFICATION_VERIFIED.to_string(),
            verification_note: "Reproduced via replay".to_string(),
            confidence_rationale: "Deterministic 500 error with SQL syntax leak".to_string(),
            counterevidence: String::new(),
            traffic_count: 1,
            evidence_version: 2,
            report_evidence_version: 2,
            traffic_bindings: Vec::new(),
            created_at: Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap(),
        }
    }

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn empty_findings_produces_valid_sarif_envelope() {
        let ts = Utc.with_ymd_and_hms(2026, 12, 15, 1, 2, 3).unwrap();
        let bytes = findings_sarif(&[], ts);
        assert!(bytes.ends_with(b"\n"));
        let text = String::from_utf8(bytes).unwrap();
        let v: Value = serde_json::from_str(&text).unwrap();

        assert_eq!(v["$schema"], "https://json.schemastore.org/sarif-2.1.0.json");
        assert_eq!(v["version"], "2.1.0");
        let run = &v["runs"][0];
        assert_eq!(run["tool"]["driver"]["name"], "APEX");
        assert!(run["tool"]["driver"]["informationUri"]
            .as_str()
            .unwrap()
            .starts_with("https://"));
        assert_eq!(run["tool"]["driver"]["rules"].as_array().unwrap().len(), 0);
        assert_eq!(run["results"].as_array().unwrap().len(), 0);
        assert_eq!(run["invocations"][0]["executionSuccessful"], true);
        assert_eq!(run["invocations"][0]["endTimeUtc"], "2026-12-15T01:02:03Z");
    }

    #[test]
    fn multi_severity_ordering_and_mappings() {
        let ts = Utc.with_ymd_and_hms(2026, 12, 15, 0, 0, 0).unwrap();
        let mut f_info = sample_finding(1, "informational", "Info Disclosure", "Banner leak");
        let mut f_low = sample_finding(2, "low", "Cookie Flag", "Missing HttpOnly");
        let mut f_med = sample_finding(3, "medium", "XSS", "Reflected XSS");
        let mut f_high_older = sample_finding(4, "high", "SSRF", "Older SSRF");
        let mut f_high_newer = sample_finding(5, "high", "IDOR", "Newer IDOR");
        let f_crit = sample_finding(6, "critical", "SQLi", "Auth bypass");

        f_high_older.created_at = Utc.with_ymd_and_hms(2026, 12, 10, 10, 0, 0).unwrap();
        f_high_newer.created_at = Utc.with_ymd_and_hms(2026, 12, 10, 11, 0, 0).unwrap();
        f_med.created_at = Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap();
        f_low.created_at = Utc.with_ymd_and_hms(2026, 12, 10, 13, 0, 0).unwrap();
        f_info.created_at = Utc.with_ymd_and_hms(2026, 12, 10, 14, 0, 0).unwrap();

        let v = findings_sarif_json(
            &[f_info, f_low, f_med, f_high_older, f_high_newer, f_crit],
            ts,
        );
        let results = v["runs"][0]["results"].as_array().unwrap();
        let ordered_ids: Vec<i64> = results
            .iter()
            .map(|r| r["properties"]["finding_id"].as_i64().unwrap())
            .collect();
        assert_eq!(ordered_ids, vec![6, 5, 4, 3, 2, 1]);

        let expected = [
            ("error", "9.5"),
            ("error", "8.0"),
            ("error", "8.0"),
            ("warning", "5.5"),
            ("note", "3.0"),
            ("note", "1.0"),
        ];
        for (res, (lvl, sec_sev)) in results.iter().zip(expected.iter()) {
            assert_eq!(res["level"], *lvl);
            assert_eq!(res["properties"]["security-severity"], *sec_sev);
        }
    }

    #[test]
    fn extracts_cwe_capec_wstg_tags_and_deduplicates_rules() {
        let ts = Utc.with_ymd_and_hms(2026, 12, 15, 0, 0, 0).unwrap();
        let mut f1 = sample_finding(10, "medium", "CWE-89 SQL Injection", "Login SQLi");
        f1.evidence = "Payload triggered cwe-89 and CAPEC-66 on WSTG-INPV-05".to_string();

        let mut f2 = sample_finding(11, "critical", "cwe-89 / SQL Injection", "Search SQLi");
        f2.report = "Also maps to WSTG-INPV-05 and CWE-564.".to_string();

        let v = findings_sarif_json(&[f1, f2], ts);
        let rules = v["runs"][0]["tool"]["driver"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 1);

        let rule = &rules[0];
        assert_eq!(rule["id"], "cwe-89-sql-injection");
        // Highest severity across findings sharing the rule wins.
        assert_eq!(rule["defaultConfiguration"]["level"], "error");
        assert_eq!(rule["properties"]["security-severity"], "9.5");

        let tags: Vec<&str> = rule["properties"]["tags"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t.as_str().unwrap())
            .collect();
        assert_eq!(tags, vec!["CAPEC-66", "CWE-564", "CWE-89", "WSTG-INPV-05"]);

        let results = v["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.len(), 2);
        assert_eq!(results[0]["ruleId"], "cwe-89-sql-injection");
        assert_eq!(results[0]["ruleIndex"], 0);
        assert_eq!(results[1]["ruleId"], "cwe-89-sql-injection");
        assert_eq!(results[1]["ruleIndex"], 0);
    }

    #[test]
    fn extracts_file_line_and_uri_locations_with_clean_fallback() {
        let ts = Utc.with_ymd_and_hms(2026, 12, 15, 0, 0, 0).unwrap();

        let mut f_file = sample_finding(20, "high", "Auth Bypass", "Hardcoded token check");
        f_file.evidence = "See ./crates/apex-server/src/auth.rs:142:9 for check".to_string();

        let mut f_url = sample_finding(21, "high", "SSRF", "Proxy fetch");
        f_url.evidence = "Target host example.com:8443/health responded".to_string();
        f_url.traffic_bindings = vec![TrafficBinding {
            id: 7,
            role: "exploit".to_string(),
            note: "metadata fetch".to_string(),
            snapshot: TrafficSnapshot {
                method: "POST".to_string(),
                url: "https://example.com/api/fetch".to_string(),
                status: 200,
            },
        }];

        let mut f_text_url = sample_finding(22, "low", "Headers", "Missing CSP");
        f_text_url.summary = "Observed at https://app.example.com/dashboard.".to_string();

        let f_fallback = sample_finding(23, "low", "", "Generic issue");

        let v = findings_sarif_json(&[f_file, f_url, f_text_url, f_fallback], ts);
        let results = v["runs"][0]["results"].as_array().unwrap();

        let loc0 = &results[0]["locations"][0]["physicalLocation"];
        assert_eq!(
            loc0["artifactLocation"]["uri"],
            "crates/apex-server/src/auth.rs"
        );
        assert_eq!(loc0["region"]["startLine"], 142);
        assert_eq!(loc0["region"]["startColumn"], 9);

        let loc1 = &results[1]["locations"][0]["physicalLocation"];
        assert_eq!(
            loc1["artifactLocation"]["uri"],
            "https://example.com/api/fetch"
        );
        assert!(loc1.get("region").is_none());

        let loc2 = &results[2]["locations"][0]["physicalLocation"];
        assert_eq!(
            loc2["artifactLocation"]["uri"],
            "https://app.example.com/dashboard"
        );

        let loc3 = &results[3]["locations"][0]["physicalLocation"];
        assert_eq!(loc3["artifactLocation"]["uri"], "findings/finding-23.md");
    }

    #[test]
    fn fingerprints_are_deterministic_and_independent_of_generated_at() {
        let mut f1 = sample_finding(30, "high", "XSS", "Stored XSS");
        f1.evidence = "web/src/components/Comment.tsx:88".to_string();
        let f2 = sample_finding(31, "high", "XSS", "Reflected XSS");

        let t1 = Utc.with_ymd_and_hms(2026, 12, 15, 0, 0, 0).unwrap();
        let t2 = Utc.with_ymd_and_hms(2026, 12, 16, 9, 30, 0).unwrap();

        let v1 = findings_sarif_json(&[f1.clone(), f2.clone()], t1);
        let v2 = findings_sarif_json(&[f1, f2], t2);

        let r1 = v1["runs"][0]["results"].as_array().unwrap();
        let r2 = v2["runs"][0]["results"].as_array().unwrap();

        let fp1_a = r1[0]["partialFingerprints"]["primaryLocationLineHash"]
            .as_str()
            .unwrap();
        let fp1_b = r2[0]["partialFingerprints"]["primaryLocationLineHash"]
            .as_str()
            .unwrap();
        let fp2_a = r1[1]["partialFingerprints"]["primaryLocationLineHash"]
            .as_str()
            .unwrap();

        assert_eq!(fp1_a.len(), 64);
        assert!(fp1_a.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(fp1_a, fp1_b);
        assert_ne!(fp1_a, fp2_a);
    }

    #[test]
    fn result_properties_include_quality_and_finding_metadata() {
        let ts = Utc.with_ymd_and_hms(2026, 12, 15, 0, 0, 0).unwrap();
        let mut f = sample_finding(42, "critical", "RCE", "Template injection");
        f.counterevidence = "WAF blocks second payload".to_string();

        let bytes = findings_sarif(&[f], ts);
        assert!(bytes.ends_with(b"\n"));
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        let props = &v["runs"][0]["results"][0]["properties"];

        assert_eq!(props["finding_id"], 42);
        assert_eq!(props["status"], "confirmed");
        assert_eq!(props["report_state"], "ready");
        assert_eq!(props["severity"], "critical");
        assert_eq!(props["security-severity"], "9.5");
        assert_eq!(props["task_description"], "Assess auth endpoints");
        assert_eq!(props["poe_level"], 3);
        assert_eq!(props["verification_status"], "verified");
        assert_eq!(props["verification_note"], "Reproduced via replay");
        assert_eq!(
            props["confidence_rationale"],
            "Deterministic 500 error with SQL syntax leak"
        );
        assert_eq!(props["counterevidence"], "WAF blocks second payload");
        assert_eq!(props["traffic_count"], 1);
        assert_eq!(props["evidence_version"], 2);
        assert_eq!(props["report_evidence_version"], 2);
    }

    #[test]
    fn rule_id_fallbacks_and_safe_location_filtering() {
        let ts = Utc.with_ymd_and_hms(2026, 12, 15, 0, 0, 0).unwrap();

        let mut f_name_only = sample_finding(50, "medium", "", "Cross-Site Scripting (XSS)");
        // Traversal and line 0 should be skipped; valid path should be selected or fallback used.
        f_name_only.evidence = "Ignore ../secret/key.txt:12 and foo.rs:0".to_string();

        let mut f_empty = sample_finding(51, "low", "   ", "   ");
        f_empty.id = 0;

        let v = findings_sarif_json(&[f_name_only, f_empty], ts);
        let rules = v["runs"][0]["tool"]["driver"]["rules"].as_array().unwrap();
        let results = v["runs"][0]["results"].as_array().unwrap();

        assert_eq!(rules[0]["id"], "cross-site-scripting-xss");
        assert_eq!(
            results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "findings/finding-50.md"
        );

        assert_eq!(rules[1]["id"], "uncategorized");
        assert_eq!(
            results[1]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "findings/uncategorized"
        );
    }
}
