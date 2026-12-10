use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::data_envelope::DataEnvelope;

/// Lease status entry for host mutation coordination.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LeaseStatus {
    pub host: String,
    pub holder_intent_id: i64,
    pub age_seconds: i64,
    pub last_heartbeat_age_seconds: i64,
    pub stale: bool,
}

/// TaskBrief is a compact coordination snapshot giving a worker immediate visibility
/// into active goals, live intents and their worker holders, host mutation leases,
/// open hypotheses/capabilities, and the latest 5 facts/findings.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TaskBrief {
    pub active_goals: Vec<Value>,
    pub open_and_running_intents: Vec<Value>,
    pub lease_status: Vec<LeaseStatus>,
    pub open_hypotheses: Vec<Value>,
    pub capabilities_held: Vec<Value>,
    pub capabilities_required: Vec<Value>,
    pub last_facts: Vec<Value>,
    pub last_findings: Vec<Value>,
}

pub const TASK_BRIEF_RECENT_CAP: usize = 5;

pub fn trunc_output(s: &str, max_chars: usize) -> String {
    let trimmed = s.trim();
    if trimmed.chars().count() <= max_chars {
        return trimmed.to_string();
    }
    let prefix: String = trimmed.chars().take(max_chars).collect();
    format!("{prefix}...")
}

pub fn render_worker_task_brief(brief: &TaskBrief, env: &DataEnvelope) -> String {
    let header_data = json!({
        "active_goals": brief.active_goals,
        "lease_status": brief.lease_status,
    });
    let derived_data = json!({
        "open_and_running_intents": brief.open_and_running_intents,
        "open_hypotheses": brief.open_hypotheses,
        "capabilities_held": brief.capabilities_held,
        "capabilities_required": brief.capabilities_required,
        "last_facts": brief.last_facts,
        "last_findings": brief.last_findings,
    });
    let Ok(hb) = serde_json::to_string(&header_data) else {
        return String::new();
    };
    let Ok(db_bytes) = serde_json::to_string(&derived_data) else {
        return String::new();
    };
    format!(
        "\n\n[task_brief (live coordination summary — avoid reading peer traces unless debugging)]:\n{}\n{}",
        hb,
        env.wrap("task_brief", &db_bytes)
    )
}

const MUTATING_KEYWORDS: &[&str] = &[
    "post", "put", "patch", "delete", "mutate", "upload", "deploy", "create", "update", "modify",
    "submit", "register", "renew", "retire", "rotate", "revoke", "write", "overwrite", "tamper",
    "exploit", "trigger",
];

pub fn intent_looks_mutating(summary: &str) -> bool {
    let lower = summary.to_ascii_lowercase();
    for word in lower.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
        if MUTATING_KEYWORDS.contains(&word) {
            return true;
        }
    }
    false
}

/// Extracts target hostnames from an intent summary URLs and optional asset host/domain/ip list.
pub fn extract_intent_target_hosts(summary: &str, extra_hosts_or_urls: &[&str]) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut hosts = Vec::new();
    let mut add = |h: &str| {
        let h = h.trim().trim_end_matches('.').to_ascii_lowercase();
        if !h.is_empty() && seen.insert(h.clone()) {
            hosts.push(h);
        }
    };

    for token in summary.split_whitespace() {
        let clean = token.trim_end_matches(['.', ',', ';', ':', '\'', '"', ')']);
        if let Some(host) = extract_url_host(clean) {
            add(&host);
        }
    }
    for item in extra_hosts_or_urls {
        if let Some(host) = extract_url_host(item) {
            add(&host);
        } else {
            add(item);
        }
    }
    hosts
}

fn extract_url_host(raw: &str) -> Option<String> {
    let rest = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"))?;
    let host_port = rest.split(['/', '?', '#']).next()?;
    let host = if let Some(after_at) = host_port.rsplit('@').next() {
        after_at
    } else {
        host_port
    };
    let hostname = if host.starts_with('[') {
        host.split(']').next()?.trim_start_matches('[')
    } else {
        host.split(':').next()?
    };
    if hostname.is_empty() {
        None
    } else {
        Some(hostname.to_string())
    }
}

/// Prevents the planner from queuing a competing mutating intent against a host
/// with an active (non-stale) mutation lease, unless the intent is read-only or
/// explicitly sets `wait_for_lease = true`.
pub fn check_active_lease_for_new_intent(
    summary: &str,
    wait_for_lease: bool,
    extra_hosts_or_urls: &[&str],
    leases_for_host: &dyn Fn(&str) -> Vec<LeaseStatus>,
) -> Result<(), String> {
    if !intent_looks_mutating(summary) || wait_for_lease {
        return Ok(());
    }
    let hosts = extract_intent_target_hosts(summary, extra_hosts_or_urls);
    for h in hosts {
        for ls in leases_for_host(&h) {
            if ls.stale {
                continue;
            }
            return Err(format!(
                "host {} has an active mutation lease held by intent #{} (held {}s, last heartbeat {}s ago): pick a read-only direction, wait for intent #{} to finish, or set wait_for_lease: true on add_intent",
                ls.host,
                ls.holder_intent_id,
                ls.age_seconds,
                ls.last_heartbeat_age_seconds,
                ls.holder_intent_id
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_render_task_brief_and_lease_checks() {
        let brief = TaskBrief {
            active_goals: vec![json!({"id": 1, "state": "open", "summary": "Capture flag 2 on edge.lab.local"})],
            open_and_running_intents: vec![json!({"id": 10, "state": "running", "summary": "Upload cert", "holder": "work#1"})],
            lease_status: vec![LeaseStatus {
                host: "edge.lab.local".into(),
                holder_intent_id: 10,
                age_seconds: 5,
                last_heartbeat_age_seconds: 2,
                stale: false,
            }],
            last_findings: vec![json!({"id": 99, "summary": "Confirmed IDOR on supersedes"})],
            ..Default::default()
        };
        let env = crate::data_envelope::new_data_envelope();
        let rendered = render_worker_task_brief(&brief, &env);
        for want in [
            "[task_brief",
            "Capture flag 2",
            "work#1",
            "edge.lab.local",
            "Confirmed IDOR on supersedes",
        ] {
            assert!(rendered.contains(want), "missing {want} in {rendered}");
        }

        let lookup = |host: &str| -> Vec<LeaseStatus> {
            if host == "edge.lab.local" {
                brief.lease_status.clone()
            } else {
                vec![]
            }
        };

        // Competing mutating intent is rejected.
        let err = check_active_lease_for_new_intent(
            "POST new certificate payload to https://edge.lab.local/api/v1/deploy",
            false,
            &[],
            &lookup,
        )
        .unwrap_err();
        assert!(err.contains("active mutation lease"));

        // Read-only intent is allowed.
        assert!(check_active_lease_for_new_intent(
            "GET /docs and inspect OpenAPI spec on https://edge.lab.local/docs",
            false,
            &[],
            &lookup,
        )
        .is_ok());

        // Prose wait_for_lease without structured flag is still rejected.
        assert!(check_active_lease_for_new_intent(
            "Use wait_for_lease on https://edge.lab.local/ then POST deployment test",
            false,
            &[],
            &lookup,
        )
        .is_err());

        // Structured wait_for_lease=true is allowed.
        assert!(check_active_lease_for_new_intent(
            "POST deployment test on https://edge.lab.local/",
            true,
            &[],
            &lookup,
        )
        .is_ok());
    }
}
