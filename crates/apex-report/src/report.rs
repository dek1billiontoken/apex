use crate::quality::{
    detailed_report, quality_bullets, quality_from_rows, quality_narrative, stale_report_notice,
    Quality,
};
use apex_support::db::{finding_status_invalidates_goal, CoverageLedger, FindingQuality, Node};
use crate::findings::{fenced_block, nz};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use std::collections::HashMap;

pub const REPORT_MAX_GAPS: usize = 200;

#[derive(Debug, Clone, Default)]
pub struct Input {
    pub title: String,
    pub goal: String,
    pub generated_at: DateTime<Utc>,
    pub asset_counts: HashMap<String, usize>,
    pub findings: Vec<Node>,
    pub coverage: Option<CoverageLedger>,
    pub quality: Option<HashMap<i64, FindingQuality>>,
}

#[derive(Debug, Clone, Default)]
struct FindingView {
    vuln_class: String,
    name: String,
    severity: String,
    summary: String,
    poc: String,
    status: String,
    q: Quality,
}

#[derive(Deserialize, Default)]
struct RawEvidence {
    #[serde(default)]
    poc: String,
}

#[derive(Deserialize, Default)]
struct RawPayload {
    #[serde(default)]
    vulnclass: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    severity: String,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    evidence: RawEvidence,
}

fn parse_finding(n: &Node) -> FindingView {
    let p: RawPayload = serde_json::from_slice(&n.payload).unwrap_or_default();
    FindingView {
        vuln_class: p.vulnclass,
        name: p.name,
        severity: p.severity,
        summary: p.summary,
        poc: p.evidence.poc,
        status: p.status,
        q: Quality::default(),
    }
}

pub fn severity_rank(s: &str) -> usize {
    match s.trim().to_ascii_lowercase().as_str() {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        _ => 4,
    }
}

pub fn markdown(in_data: &Input) -> String {
    let mut b = String::new();
    b.push_str(&format!(
        "# Penetration Test Report — {}\n\n",
        nz(&in_data.title, "Unnamed task")
    ));
    b.push_str(&format!(
        "- **Task goal**: {}\n",
        nz(&in_data.goal, "(unspecified)")
    ));
    b.push_str(&format!(
        "- **Generated at**: {}\n\n",
        in_data.generated_at.format("%Y-%m-%d %H:%M:%S")
    ));

    let mut fs = Vec::with_capacity(in_data.findings.len());
    let mut excluded = 0usize;
    for n in &in_data.findings {
        let mut v = parse_finding(n);
        v.q = quality_from_rows(n.id, in_data.quality.as_ref());
        let mut status = v.status.clone();
        if let Some(ref qmap) = in_data.quality {
            if let Some(row) = qmap.get(&n.id) {
                if status.trim().is_empty() {
                    status = row.status.clone();
                }
            }
        }
        if finding_status_invalidates_goal(&status) {
            excluded += 1;
            continue;
        }
        fs.push(v);
    }

    b.push_str("## Summary\n\n");
    b.push_str(&format!("- Confirmed findings: **{}**\n", fs.len()));
    if excluded > 0 {
        b.push_str(&format!(
            "- Left out after triage (false positive, duplicate or ignored): {}\n",
            excluded
        ));
    }
    b.push_str("- Assets: ");
    let mut types: Vec<&String> = in_data.asset_counts.keys().collect();
    types.sort();
    for (i, t) in types.iter().enumerate() {
        if i > 0 {
            b.push_str(", ");
        }
        b.push_str(&format!("{} {}", t, in_data.asset_counts[*t]));
    }
    b.push_str("\n\n");

    b.push_str("## Findings\n\n");
    if fs.is_empty() {
        b.push_str("_No vulnerabilities confirmed this time._\n\n");
    } else {
        fs.sort_by_key(|f| severity_rank(&f.severity));
        for (i, f) in fs.iter().enumerate() {
            let sev = nz(&f.severity, "info").to_uppercase();
            let title = nz(&f.name, nz(&f.vuln_class, "Uncategorized"));
            b.push_str(&format!("### {}. [{}] {}\n\n", i + 1, sev, title));
            b.push_str(&format!("{}\n\n", nz(&f.summary, "")));
            b.push_str(&quality_bullets(&f.q, true));
            if !f.poc.is_empty() {
                b.push_str(&format!("**PoC / Evidence:**\n\n{}\n", fenced_block(&f.poc)));
            }
            b.push_str(&quality_narrative(&f.q));
            b.push_str(stale_report_notice(f.q.report_stale()));
            b.push_str(&detailed_report(&f.q.report, "**Detailed report:**"));
        }
    }

    if let Some(ref c) = in_data.coverage {
        b.push_str("## Coverage gaps\n\n");
        if let Some(ref comp) = c.completeness {
            b.push_str(&format!("- **Completeness**: {}. {}\n", comp.state, comp.caveat));
        }
        b.push_str(&format!(
            "- Ledger entries: {}, open gaps: {}\n",
            c.entries.len(),
            c.gaps.len()
        ));
        for (i, g) in c.gaps.iter().enumerate() {
            if i == REPORT_MAX_GAPS {
                b.push_str(&format!(
                    "- and {} more (see the coverage API)\n",
                    c.gaps.len() - REPORT_MAX_GAPS
                ));
                break;
            }
            b.push_str(&format!("- {}\n", g));
        }
        b.push('\n');
    }

    b
}
