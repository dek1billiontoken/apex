//! Findings export JSON shape (Go `findingFromDB`, `FindingDTO`, `assetLabel`
//! in `server/dto.go`), used by `GET /api/exploration/findings/export?format=json`.

use std::collections::HashMap;

use apex_db::assets::Asset;
use apex_db::findings::{DBFinding, FINDING_PENDING, FINDING_REPORT_NONE};
use serde_json::{Map, Value, json};

/// Go `assetLabel`: the most identifying field of an asset for compact display.
pub fn asset_label(a: &Asset) -> String {
    if !a.url.is_empty() {
        return if a.method.is_empty() {
            a.url.clone()
        } else {
            format!("{} {}", a.method, a.url)
        };
    }
    if !a.domain.is_empty() {
        return match a.port {
            Some(p) if p > 0 => format!("{}:{p}", a.domain),
            _ => a.domain.clone(),
        };
    }
    if !a.ip.is_empty() {
        return match a.port {
            Some(p) if p > 0 => join_host_port(&a.ip, p),
            _ => a.ip.clone(),
        };
    }
    for v in [&a.app_name, &a.bundle_id, &a.service_name, &a.root_domain] {
        if !v.is_empty() {
            return v.clone();
        }
    }
    format!("#{}", a.id)
}

/// Go `net.JoinHostPort`: IPv6 literals are bracketed.
fn join_host_port(host: &str, port: i32) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Go `findingFromDB`. Traffic bindings must already have their request and
/// response heads cleared (Go clears them before calling this).
pub fn finding_export_dto(f: &DBFinding, assets: &HashMap<i64, Asset>) -> Value {
    let status = if f.status.is_empty() {
        FINDING_PENDING
    } else {
        f.status.as_str()
    };
    let report_state = if f.report_state.is_empty() {
        FINDING_REPORT_NONE
    } else {
        f.report_state.as_str()
    };
    let mut d = Map::new();
    d.insert("traffic_count".into(), json!(f.traffic_count));
    d.insert("evidence_version".into(), json!(f.evidence_version));
    d.insert(
        "report_evidence_version".into(),
        json!(f.report_evidence_version),
    );
    d.insert(
        "report_stale".into(),
        json!(!f.report.is_empty() && f.evidence_version != f.report_evidence_version),
    );
    if !f.traffic_bindings.is_empty() {
        let bindings: Vec<Value> = f
            .traffic_bindings
            .iter()
            .map(|b| serde_json::to_value(b).unwrap_or(Value::Null))
            .collect();
        d.insert("traffic_bindings".into(), Value::Array(bindings));
    }
    d.insert("poe_level".into(), json!(f.poe_level));
    d.insert("verification_status".into(), json!(f.verification_status));
    d.insert("verification_note".into(), json!(f.verification_note));
    insert_nonempty(&mut d, "counterevidence", &f.counterevidence);
    insert_nonempty(&mut d, "confidence_rationale", &f.confidence_rationale);

    let id = f.id.to_string();
    d.insert("id".into(), json!(id));
    d.insert("finding_id".into(), json!(id));
    d.insert("vulnclass".into(), json!(f.vuln_class));
    insert_nonempty(&mut d, "name", &f.name);
    d.insert("severity".into(), json!(f.severity));
    d.insert("status".into(), json!(status));
    d.insert("report_state".into(), json!(report_state));
    d.insert("summary".into(), json!(f.summary));
    d.insert("evidence".into(), json!(f.evidence));
    insert_nonempty(&mut d, "report", &f.report);
    if let Some(task_id) = f.task_id {
        d.insert("task_id".into(), json!(task_id.to_string()));
        insert_nonempty(&mut d, "task_description", &f.task_description);
    }
    let found: Vec<Value> = f
        .asset_ids
        .iter()
        .filter_map(|aid| assets.get(aid).map(|a| (aid, a)))
        .map(|(aid, a)| {
            json!({
                "id": aid.to_string(),
                "type": a.r#type,
                "label": asset_label(a),
            })
        })
        .collect();
    if !found.is_empty() {
        d.insert("assets".into(), Value::Array(found));
    }
    d.insert(
        "ts".into(),
        json!(
            f.created_at
                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
        ),
    );
    Value::Object(d)
}

fn insert_nonempty(d: &mut Map<String, Value>, key: &str, value: &str) {
    if !value.is_empty() {
        d.insert(key.into(), json!(value));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{TimeZone, Utc};

    fn asset(id: i64) -> Asset {
        Asset {
            id,
            ..Default::default()
        }
    }

    #[test]
    fn asset_label_prefers_url_then_host_then_fallback() {
        let mut a = asset(7);
        assert_eq!(asset_label(&a), "#7");
        a.ip = "2001:db8::1".into();
        a.port = Some(443);
        assert_eq!(asset_label(&a), "[2001:db8::1]:443");
        a.domain = "example.com".into();
        a.port = Some(8080);
        assert_eq!(asset_label(&a), "example.com:8080");
        a.url = "https://example.com/x".into();
        assert_eq!(asset_label(&a), "https://example.com/x");
        a.method = "POST".into();
        assert_eq!(asset_label(&a), "POST https://example.com/x");
    }

    #[test]
    fn dto_matches_go_field_rules() {
        let mut assets = HashMap::new();
        assets.insert(
            3,
            Asset {
                id: 3,
                r#type: "domain".into(),
                domain: "a.test".into(),
                ..Default::default()
            },
        );
        let f = DBFinding {
            id: 9,
            vuln_class: "xss".into(),
            name: String::new(),
            severity: "high".into(),
            report: "## r".into(),
            evidence_version: 2,
            report_evidence_version: 1,
            task_id: Some(5),
            task_description: "t".into(),
            asset_ids: vec![3, 404],
            created_at: Utc.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).unwrap(),
            ..Default::default()
        };
        let v = finding_export_dto(&f, &assets);
        assert_eq!(v["id"], "9");
        assert_eq!(v["finding_id"], "9");
        assert_eq!(v["status"], FINDING_PENDING);
        assert_eq!(v["report_state"], FINDING_REPORT_NONE);
        assert_eq!(v["report_stale"], true);
        assert_eq!(v["task_id"], "5");
        assert_eq!(v["task_description"], "t");
        assert_eq!(v["ts"], "2026-01-02T03:04:05Z");
        assert_eq!(
            v["assets"],
            json!([{"id":"3","type":"domain","label":"a.test"}])
        );
        assert!(v.get("name").is_none(), "empty name is omitted");
        assert!(v.get("traffic_bindings").is_none());
        assert!(v.get("counterevidence").is_none());
    }

    #[test]
    fn dto_omits_task_and_assets_when_absent() {
        let f = DBFinding {
            id: 1,
            created_at: Utc::now(),
            ..Default::default()
        };
        let v = finding_export_dto(&f, &HashMap::new());
        assert!(v.get("task_id").is_none());
        assert!(v.get("task_description").is_none());
        assert!(v.get("assets").is_none());
        assert_eq!(v["report_stale"], false);
    }
}
