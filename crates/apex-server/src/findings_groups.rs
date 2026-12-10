//! Port of the pure helpers in artex/server/findings_groups.go. The HTTP
//! handlers (`findingGroups`, `findingAssetTree`) live in handlers/exploration.rs.

use apex_db::findings::FindingFilter;
use std::collections::HashMap;

/// Maximum length (in chars) of a manual deep-exploitation description.
pub const MAX_FINDING_FOLLOW_UP_RUNES: usize = 4000;

fn atoi_default(raw: &str, d: i64) -> i64 {
    raw.parse::<i64>().unwrap_or(d)
}

fn norm_filter(v: &str) -> String {
    if v == "all" {
        String::new()
    } else {
        v.to_string()
    }
}

pub fn finding_pagination_param(raw: &str, fallback: i64, upper_bound: i64) -> i64 {
    let mut value = atoi_default(raw, fallback);
    if value <= 0 {
        value = fallback;
    }
    if upper_bound > 0 && value > upper_bound {
        value = upper_bound;
    }
    value
}

/// Shared findings filter from a request's query string.
pub fn finding_filter_from_query(q: &HashMap<String, String>) -> FindingFilter {
    let g = |k: &str| q.get(k).map(String::as_str).unwrap_or("");
    let mut f = FindingFilter::default();
    f.severity = norm_filter(g("severity"));
    f.status = norm_filter(g("status"));
    f.report_state = norm_filter(g("report_state"));
    f.verification_status = norm_filter(g("verification_status"));
    f.vuln_class = norm_filter(g("vulnclass"));
    f.task_id = norm_filter(g("task_id"));
    f.query = g("q").to_string();
    f.sort = g("sort").to_string();
    f.asset_scope = g("asset_scope").trim().to_string();
    f.company = g("company").trim().to_string();
    f
}

/// Validates a deepen-finding description; returns the trimmed text or the
/// 400 error message.
pub fn validate_follow_up_description(raw: &str) -> Result<String, String> {
    let d = raw.trim();
    if d.is_empty() {
        return Err("description is required".into());
    }
    if d.chars().count() > MAX_FINDING_FOLLOW_UP_RUNES {
        return Err(format!(
            "description must be at most {MAX_FINDING_FOLLOW_UP_RUNES} characters"
        ));
    }
    Ok(d.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_finding_pagination_param() {
        for (name, raw, fallback, upper, want) in [
            ("missing", "", 10, 100, 10),
            ("invalid", "not-a-number", 10, 100, 10),
            ("zero", "0", 10, 100, 10),
            ("negative", "-2", 1, 0, 1),
            ("bounded", "500", 10, 100, 100),
            ("valid", "25", 10, 100, 25),
        ] {
            assert_eq!(finding_pagination_param(raw, fallback, upper), want, "{name}");
        }
    }

    #[test]
    fn filter_normalizes_all() {
        let q: HashMap<String, String> = [("severity", "all"), ("status", "open"), ("company", " acme ")]
            .into_iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect();
        let f = finding_filter_from_query(&q);
        assert_eq!(f.severity, "");
        assert_eq!(f.status, "open");
        assert_eq!(f.company, "acme");
    }

    #[test]
    fn deepen_validates_description() {
        assert_eq!(validate_follow_up_description("  ").unwrap_err(), "description is required");
        assert!(validate_follow_up_description(&"x".repeat(4001)).is_err());
        assert!(validate_follow_up_description(&"界".repeat(4000)).is_ok());
    }
}
