use crate::quality::{
    detailed_report_full, quality_bullets, quality_from_db_finding, quality_narrative,
    report_stale, stale_report_notice,
};
use crate::report::severity_rank;
use apex_support::db::DBFinding;
use chrono::{DateTime, Utc};
use regex::Regex;
use std::sync::OnceLock;

const MAX_FINDING_FILENAME_BASE_BYTES: usize = 120;

pub fn nz<'a>(s: &'a str, d: &'a str) -> &'a str {
    if s.trim().is_empty() {
        d
    } else {
        s
    }
}

fn sort_findings_for_export(fs: &mut [DBFinding]) {
    fs.sort_by(|a, b| {
        let ra = severity_rank(&a.severity);
        let rb = severity_rank(&b.severity);
        if ra != rb {
            ra.cmp(&rb)
        } else {
            b.created_at.cmp(&a.created_at)
        }
    });
}

fn finding_title(f: &DBFinding) -> &str {
    nz(&f.name, nz(&f.vuln_class, "Uncategorized"))
}

pub fn findings_markdown(fs: &[DBFinding], generated_at: DateTime<Utc>) -> String {
    let mut items = fs.to_vec();
    sort_findings_for_export(&mut items);

    let mut b = String::new();
    b.push_str("# Vulnerability Findings Summary Report\n\n");
    b.push_str(&format!(
        "- **Generated at**: {}\n",
        generated_at.format("%Y-%m-%d %H:%M:%S")
    ));
    b.push_str(&format!("- **Total findings**: {}\n\n", items.len()));

    let mut counts = std::collections::HashMap::<&str, usize>::new();
    for f in &items {
        *counts.entry(f.severity.as_str()).or_insert(0) += 1;
    }
    b.push_str("## Summary\n\n");
    b.push_str("| Severity | Count |\n| --- | --- |\n");
    for (key, label) in [
        ("critical", "Critical"),
        ("high", "High"),
        ("medium", "Medium"),
        ("low", "Low"),
    ] {
        b.push_str(&format!(
            "| {} | {} |\n",
            label,
            counts.get(key).copied().unwrap_or(0)
        ));
    }
    b.push('\n');

    if items.is_empty() {
        b.push_str("_No matching vulnerabilities._\n");
        return b;
    }

    b.push_str("## Vulnerability Details\n\n");
    for (i, f) in items.iter().enumerate() {
        b.push_str(&format!(
            "### {}. [{}] {}\n\n",
            i + 1,
            nz(&f.severity, "info").to_uppercase(),
            finding_title(f)
        ));
        if !f.vuln_class.is_empty() {
            b.push_str(&format!("- **Class**: {}\n", f.vuln_class));
        }
        b.push_str(&format!("- **Status**: {}\n", nz(&f.status, "pending")));
        b.push_str(&format!(
            "- **Report stage**: {}\n",
            nz(&f.report_state, "none")
        ));
        let desc = f.task_description.trim();
        if !desc.is_empty() {
            b.push_str(&format!("- **Task**: {}\n", desc));
        }
        b.push_str(&format!(
            "- **Found at**: {}\n",
            f.created_at.format("%Y-%m-%d %H:%M:%S")
        ));
        let q = quality_from_db_finding(f);
        b.push_str(&quality_bullets(&q, false));
        let s = f.summary.trim();
        if !s.is_empty() {
            b.push_str(&format!("{}\n\n", s));
        }
        let e = f.evidence.trim();
        if !e.is_empty() {
            b.push_str(&format!("**Evidence:**\n\n{}\n", fenced_block(e)));
        }
        b.push_str(&quality_narrative(&q));
        b.push_str(&detailed_report_full(&f.report, "**Detailed report:**"));
        b.push_str(&finding_traffic_markdown(f, false));
        b.push_str("---\n\n");
    }
    b
}

pub fn single_finding_markdown(f: &DBFinding, generated_at: DateTime<Utc>) -> String {
    let mut b = String::new();
    b.push_str(&format!(
        "# [{}] {}\n\n",
        nz(&f.severity, "info").to_uppercase(),
        finding_title(f)
    ));
    if !f.vuln_class.is_empty() {
        b.push_str(&format!("- **Class**: {}\n", f.vuln_class));
    }
    b.push_str(&format!("- **Severity**: {}\n", nz(&f.severity, "info")));
    b.push_str(&format!("- **Status**: {}\n", nz(&f.status, "pending")));
    b.push_str(&format!(
        "- **Report stage**: {}\n",
        nz(&f.report_state, "none")
    ));
    let desc = f.task_description.trim();
    if !desc.is_empty() {
        b.push_str(&format!("- **Task**: {}\n", desc));
    }
    b.push_str(&format!(
        "- **Found at**: {}\n",
        f.created_at.format("%Y-%m-%d %H:%M:%S")
    ));
    b.push_str(&format!(
        "- **Generated at**: {}\n",
        generated_at.format("%Y-%m-%d %H:%M:%S")
    ));
    let q = quality_from_db_finding(f);
    b.push_str(&quality_bullets(&q, false));
    let s = f.summary.trim();
    if !s.is_empty() {
        b.push_str(&format!("## Summary\n\n{}\n\n", s));
    }
    let e = f.evidence.trim();
    if !e.is_empty() {
        b.push_str(&format!("## Evidence\n\n{}\n", fenced_block(e)));
    }
    b.push_str(&quality_narrative(&q));
    b.push_str(&detailed_report_full(&f.report, "## Detailed Report"));
    b.push_str(&finding_traffic_markdown(f, true));
    b
}

fn unsafe_filename_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[^\p{Han}\p{L}\p{N}._-]+").unwrap())
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if max_bytes == 0 || s.is_empty() {
        return "";
    }
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

pub fn finding_filename(f: &DBFinding) -> String {
    let re = unsafe_filename_re();
    let mut sev = re
        .replace_all(nz(&f.severity, "info"), "_")
        .trim_matches(['.', '_'])
        .to_string();
    if sev.is_empty() {
        sev = "info".to_string();
    }
    let title = re
        .replace_all(finding_title(f), "_")
        .trim_matches(['.', '_'])
        .to_string();
    let suffix = format!("_{}", f.id);
    let mut prefix = if title.is_empty() {
        sev
    } else {
        format!("{}_{}", sev, title)
    };
    let budget = MAX_FINDING_FILENAME_BASE_BYTES.saturating_sub(suffix.len());
    if prefix.len() > budget {
        prefix = truncate_utf8_bytes(&prefix, budget)
            .trim_end_matches(['.', '_'])
            .to_string();
    }
    let mut name = if prefix.is_empty() {
        format!("finding_{}", f.id)
    } else {
        format!("{}{}", prefix, suffix)
    };
    if let Some(base) = std::path::Path::new(&name).file_name().and_then(|s| s.to_str()) {
        name = base.to_string();
    }
    if name.is_empty() || name == "." || name == ".." {
        name = format!("finding_{}", f.id);
    }
    format!("{}.md", name)
}

pub fn findings_csv(fs: &[DBFinding]) -> Vec<u8> {
    let mut items = fs.to_vec();
    sort_findings_for_export(&mut items);

    let mut out = Vec::new();
    out.extend_from_slice(b"\xEF\xBB\xBF");
    let headers = [
        "ID",
        "Name",
        "Class",
        "Severity",
        "Status",
        "Report Stage",
        "Task",
        "Found At",
        "Summary",
        "Traffic Evidence Count",
        "Traffic Evidence IDs",
    ];
    write_csv_row(&mut out, &headers);
    for f in &items {
        let id_s = f.id.to_string();
        let count_s = f.traffic_bindings.len().to_string();
        let tids = finding_traffic_ids(f);
        let found_at = f.created_at.format("%Y-%m-%d %H:%M:%S").to_string();
        let row = [
            id_s.as_str(),
            &csv_cell(finding_title(f)),
            &csv_cell(&f.vuln_class),
            &csv_cell(nz(&f.severity, "info")),
            &csv_cell(nz(&f.status, "pending")),
            &csv_cell(nz(&f.report_state, "none")),
            &csv_cell(&f.task_description),
            &csv_cell(&found_at),
            &csv_cell(f.summary.trim()),
            count_s.as_str(),
            &csv_cell(&tids),
        ];
        write_csv_row(&mut out, &row);
    }
    out
}

fn write_csv_row(out: &mut Vec<u8>, cols: &[&str]) {
    for (i, c) in cols.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        if c.contains([',', '"', '\n', '\r']) {
            out.push(b'"');
            for b in c.bytes() {
                if b == b'"' {
                    out.push(b'"');
                }
                out.push(b);
            }
            out.push(b'"');
        } else {
            out.extend_from_slice(c.as_bytes());
        }
    }
    out.push(b'\n');
}

pub fn csv_cell(s: &str) -> String {
    if s.is_empty() {
        return String::new();
    }
    if matches!(s.as_bytes()[0], b'=' | b'+' | b'-' | b'@' | b'\t' | b'\r') {
        format!("'{}", s)
    } else {
        s.to_string()
    }
}

fn finding_traffic_ids(f: &DBFinding) -> String {
    f.traffic_bindings
        .iter()
        .map(|b| b.id.to_string())
        .collect::<Vec<_>>()
        .join(",")
}

fn finding_traffic_markdown(f: &DBFinding, attachments: bool) -> String {
    let stale = report_stale(&f.report, f.evidence_version, f.report_evidence_version);
    if f.traffic_bindings.is_empty() && !stale {
        return String::new();
    }
    let mut out = String::new();
    out.push_str("\n## Related Traffic Evidence\n\n");
    out.push_str(&format!(
        "Evidence version: {}; bindings: {}.\n\n",
        f.evidence_version,
        f.traffic_bindings.len()
    ));
    out.push_str(stale_report_notice(stale));
    for (i, b) in f.traffic_bindings.iter().enumerate() {
        out.push_str(&format!(
            "{}. **Evidence #{} · {}** — `{} {}`, status {}\n",
            i + 1,
            b.id,
            b.role,
            b.snapshot.method,
            b.snapshot.url.replace('`', "%60"),
            b.snapshot.status
        ));
        if !b.note.is_empty() {
            out.push_str(&format!("   {}\n", b.note.replace('\n', "\n   ")));
        }
        if attachments {
            out.push_str(&format!(
                "   [Request message](evidence/{}/{}/request.http) · [Response message](evidence/{}/{}/response.http)\n",
                f.id, b.id, f.id, b.id
            ));
        }
    }
    out.push('\n');
    out
}

pub fn fenced_block(s: &str) -> String {
    let mut longest = 0usize;
    let mut run = 0usize;
    for ch in s.chars() {
        if ch == '`' {
            run += 1;
            if run > longest {
                longest = run;
            }
        } else {
            run = 0;
        }
    }
    let fence = "`".repeat((longest + 1).max(3));
    format!("{}\n{}\n{}\n", fence, s, fence)
}
