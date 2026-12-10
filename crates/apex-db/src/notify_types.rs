use serde::{Deserialize, Serialize};

pub const EVENT_FINDING_CREATED: &str = "finding_created";
pub const EVENT_FINDING_STATUS_CHANGED: &str = "finding_status_changed";

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Snapshot {
    pub kind: String,
    pub finding_id: i64,
    pub task_id: i64,
    pub vulnclass: String,
    pub name: String,
    pub severity: String,
    pub summary: String,
    #[serde(default)]
    pub asset_ids: Vec<i64>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub from_status: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub to_status: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Filter {
    #[serde(default)]
    pub min_severity: String,
    #[serde(default)]
    pub task_ids: Vec<i64>,
    #[serde(default)]
    pub asset_ids: Vec<i64>,
    #[serde(default)]
    pub vulnclass_include: Vec<String>,
    #[serde(default)]
    pub vulnclass_exclude: Vec<String>,
    #[serde(default)]
    pub on_status_change: bool,
}

pub fn severity_rank(severity: &str) -> i32 {
    match severity {
        "low" => 1,
        "medium" => 2,
        "high" => 3,
        "critical" => 4,
        _ => 0,
    }
}

pub fn at_least(severity: &str, min: &str) -> bool {
    if min.is_empty() {
        return true;
    }
    severity_rank(severity) >= severity_rank(min)
}

pub fn parse_filter(raw: &[u8]) -> Filter {
    if raw.is_empty() {
        return Filter::default();
    }
    serde_json::from_slice(raw).unwrap_or_default()
}

pub fn match_filter(f: &Filter, s: &Snapshot) -> bool {
    if s.kind == EVENT_FINDING_STATUS_CHANGED && !f.on_status_change {
        return false;
    }
    if !at_least(&s.severity, &f.min_severity) {
        return false;
    }
    if !f.task_ids.is_empty() && !f.task_ids.contains(&s.task_id) {
        return false;
    }
    if !f.asset_ids.is_empty() && !s.asset_ids.iter().any(|v| f.asset_ids.contains(v)) {
        return false;
    }
    if !f.vulnclass_exclude.is_empty() && contains_any_fold(&s.vulnclass, &f.vulnclass_exclude) {
        return false;
    }
    if !f.vulnclass_include.is_empty() && !contains_any_fold(&s.vulnclass, &f.vulnclass_include) {
        return false;
    }
    true
}

fn contains_any_fold(s: &str, keywords: &[String]) -> bool {
    let lower = s.to_lowercase();
    for kw in keywords {
        let kw = kw.trim().to_lowercase();
        if !kw.is_empty() && lower.contains(&kw) {
            return true;
        }
    }
    false
}
