use apex_support::db::{
    DBFinding, FindingQuality, VERIFICATION_BLOCKED, VERIFICATION_FALSE_POSITIVE,
    VERIFICATION_NOT_ASSESSED, VERIFICATION_UNVERIFIED, VERIFICATION_VERIFIED,
};
use std::collections::HashMap;

pub const REPORT_MAX_REPORT_BYTES: usize = 8 << 10;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Quality {
    pub poe: i32,
    pub verification: String,
    pub verification_note: String,
    pub confidence_rationale: String,
    pub counterevidence: String,
    pub traffic_count: usize,
    pub record_id: i64,
    pub report: String,
    pub evidence_version: i64,
    pub report_evidence_version: i64,
    pub missing: bool,
    pub unavailable: bool,
}

impl Quality {
    pub fn report_stale(&self) -> bool {
        report_stale(&self.report, self.evidence_version, self.report_evidence_version)
    }
}

pub fn report_stale(report: &str, evidence_version: i64, report_evidence_version: i64) -> bool {
    !report.is_empty() && evidence_version != report_evidence_version
}

pub fn quality_from_rows(
    node_id: i64,
    rows: Option<&HashMap<i64, FindingQuality>>,
) -> Quality {
    let Some(rows) = rows else {
        return Quality {
            unavailable: true,
            ..Default::default()
        };
    };
    let Some(q) = rows.get(&node_id) else {
        return Quality {
            missing: true,
            ..Default::default()
        };
    };
    Quality {
        poe: q.poe_level,
        verification: q.verification_status.clone(),
        verification_note: q.verification_note.clone(),
        confidence_rationale: q.confidence_rationale.clone(),
        counterevidence: q.counterevidence.clone(),
        traffic_count: q.traffic_count,
        record_id: q.id,
        report: q.report.clone(),
        evidence_version: q.evidence_version,
        report_evidence_version: q.report_evidence_version,
        missing: false,
        unavailable: false,
    }
}

pub fn quality_from_db_finding(f: &DBFinding) -> Quality {
    Quality {
        poe: f.poe_level,
        verification: f.verification_status.clone(),
        verification_note: f.verification_note.clone(),
        confidence_rationale: f.confidence_rationale.clone(),
        counterevidence: f.counterevidence.clone(),
        traffic_count: f.traffic_count,
        record_id: f.id,
        report: f.report.clone(),
        evidence_version: f.evidence_version,
        report_evidence_version: f.report_evidence_version,
        missing: false,
        unavailable: false,
    }
}

pub fn quality_bullets(q: &Quality, always_proof: bool) -> String {
    let mut b = String::new();
    if q.unavailable {
        b.push_str("- **Verification**: unknown (quality lookup failed — proof strength unavailable)\n\n");
        return b;
    }
    if q.missing {
        b.push_str("- **Verification**: not assessed (no finding record — quality fields unavailable)\n\n");
        return b;
    }
    if q.record_id > 0 {
        b.push_str(&format!("- **Finding record**: #{}\n", q.record_id));
    }
    b.push_str(&format!("- **PoE level**: {}\n", q.poe));
    b.push_str(&format!(
        "- **Verification**: {}\n",
        verification_label(&q.verification)
    ));
    if always_proof || q.traffic_count == 0 {
        if q.traffic_count > 0 {
            b.push_str(&format!(
                "- **Proof**: {} bound traffic exchange(s)\n",
                q.traffic_count
            ));
        } else {
            b.push_str("- **Proof**: no bound traffic evidence\n");
        }
    }
    let note = one_line(&q.verification_note);
    if !note.is_empty() {
        b.push_str(&format!("- **Verification note**: {}\n", note));
    }
    b.push('\n');
    b
}

pub fn quality_narrative(q: &Quality) -> String {
    if q.missing || q.unavailable {
        return String::new();
    }
    let mut b = String::new();
    let cr = q.confidence_rationale.trim();
    if !cr.is_empty() {
        b.push_str(&format!("**Confidence rationale**:\n\n{}\n\n", cr));
    }
    let ce = q.counterevidence.trim();
    if !ce.is_empty() {
        b.push_str(&format!("**Counterevidence**:\n\n{}\n\n", ce));
    }
    b
}

pub fn stale_report_notice(stale: bool) -> &'static str {
    if stale {
        "The evidence has changed; the detailed report needs updating.\n\n"
    } else {
        ""
    }
}

pub fn detailed_report(body: &str, heading: &str) -> String {
    detailed_report_limit(body, heading, REPORT_MAX_REPORT_BYTES)
}

pub fn detailed_report_full(body: &str, heading: &str) -> String {
    detailed_report_limit(body, heading, 0)
}

fn detailed_report_limit(body: &str, heading: &str, limit: usize) -> String {
    let s = body.trim();
    if s.is_empty() {
        return String::new();
    }
    if limit > 0 && s.len() > limit {
        let mut end = limit;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        let mut cut = s[..end].trim().to_string();
        if unbalanced_fence(&cut) {
            cut.push_str("\n```");
        }
        return format!(
            "{}\n\n{}\n\n_Detailed report truncated at {} KiB; read the full text from the finding record._\n\n",
            heading,
            cut,
            limit >> 10
        );
    }
    format!("{}\n\n{}\n\n", heading, s)
}

pub fn unbalanced_fence(s: &str) -> bool {
    let mut fences = 0usize;
    for line in s.split('\n') {
        if line.trim_start_matches([' ', '\t']).starts_with("```") {
            fences += 1;
        }
    }
    fences % 2 == 1
}

pub fn verification_label(s: &str) -> &str {
    match s {
        "" | VERIFICATION_UNVERIFIED => "Unverified",
        VERIFICATION_VERIFIED => "Verified",
        VERIFICATION_BLOCKED => "Blocked",
        VERIFICATION_NOT_ASSESSED => "Not assessed",
        VERIFICATION_FALSE_POSITIVE => "False positive",
        _ => s,
    }
}

fn one_line(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}
