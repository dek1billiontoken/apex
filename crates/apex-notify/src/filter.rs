use serde::{Deserialize, Serialize};

use crate::event::Snapshot;
use crate::{at_least, severity_rank, EVENT_FINDING_STATUS_CHANGED};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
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

pub fn parse_filter(raw: &[u8]) -> Filter {
    if raw.is_empty() {
        return Filter::default();
    }
    serde_json::from_slice::<Filter>(raw).unwrap_or_default()
}

pub fn valid_min_severity(s: &str) -> bool {
    if s.is_empty() {
        return true;
    }
    severity_rank(s) > 0
}

impl Filter {
    pub fn validate(&self) -> Result<(), String> {
        if !valid_min_severity(&self.min_severity) {
            return Err(format!(
                "invalid min_severity {:?}; valid values: low / medium / high / critical, or empty for no threshold",
                self.min_severity
            ));
        }
        Ok(())
    }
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
    if !f.asset_ids.is_empty() && !intersects_int(&f.asset_ids, &s.asset_ids) {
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

fn intersects_int(a: &[i64], b: &[i64]) -> bool {
    for v in b {
        if a.contains(v) {
            return true;
        }
    }
    false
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
