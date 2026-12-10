use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::core::{
    extract_url_host, ApexAssetStore, ApexDataEnvelope, ApexNode, KIND_FACT, KIND_FINDING,
    KIND_GOAL, KIND_HINT,
};
use crate::tools::{compact_fact, compact_finding, ApexToolSet};
use crate::tools_creds::task_credential_overview;
use crate::capability::is_capability_node;

/// Restores the legacy full-graph worker launch overview when set to
/// `1`/`true`/`on`/`yes`, allowing direct A/B comparison against the default
/// intent-scoped projection. Matches Go's `WorkerFullOverviewEnv`.
pub const WORKER_FULL_OVERVIEW_ENV: &str = "ARTEX_WORKER_FULL_OVERVIEW";

pub const WORKER_PROJECTION_MAX_FACTS: usize = 12;
pub const WORKER_PROJECTION_MAX_FINDINGS: usize = 8;
pub const WORKER_PROJECTION_FALLBACK_FACTS: usize = 5;

const OPERATOR_HINT_ORIGIN: &str = "human";
const AGENT_CREDENTIAL_SOURCE: &str = "agent";

pub fn worker_full_overview_enabled() -> bool {
    let val = std::env::var(WORKER_FULL_OVERVIEW_ENV).unwrap_or_default();
    matches!(
        val.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "on" | "yes"
    )
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

/// Host- and lineage-scoped subgraph delivered to a worker at launch in place
/// of the full task `graph_overview`, bounding long-horizon context growth
/// while keeping `graph_overview` and `list_facts` available as pull tools.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WorkerIntentProjection {
    pub intent_id: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub target_hosts: Vec<String>,
    #[serde(default)]
    pub target_facts: Vec<Value>,
    #[serde(default)]
    pub target_findings: Vec<Value>,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub omitted_facts: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub omitted_findings: usize,
    /// `graph_overview` fields that do not depend on the intent's host
    /// (`task`, `goals`, `hints`, `task_credentials`). Not serialized inside
    /// the projection JSON frame so operator text stays outside the data
    /// envelope just as in the full overview.
    #[serde(skip)]
    pub task_fields: Map<String, Value>,
}

fn push_unique_host(hosts: &mut Vec<String>, raw: &str) {
    let h = raw.trim().to_ascii_lowercase();
    let h = h.trim_end_matches('.').to_string();
    if !h.is_empty() && !hosts.contains(&h) {
        hosts.push(h);
    }
}

/// Extracts target hostnames from an intent node's `asset_ids` (if present in
/// `asset_store`) and URL tokens inside `payload.summary`.
pub fn extract_intent_hosts_from_node(
    intent: Option<&ApexNode>,
    asset_store: Option<&ApexAssetStore>,
) -> Vec<String> {
    let Some(intent) = intent else {
        return Vec::new();
    };
    let mut hosts = Vec::new();

    // 1. Check asset_ids against asset_store if available.
    if let (Some(as_store), Some(asset_ids)) = (
        asset_store,
        intent.payload.get("asset_ids").and_then(|v| v.as_array()),
    ) {
        let wanted: HashSet<i64> = asset_ids
            .iter()
            .filter_map(|v| {
                v.as_i64()
                    .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
            })
            .filter(|id| *id > 0)
            .collect();
        if !wanted.is_empty() {
            for asset in as_store.list_assets() {
                let id = asset.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
                if !wanted.contains(&id) {
                    continue;
                }
                for key in ["host", "domain", "value", "url", "name"] {
                    if let Some(s) = asset.get(key).and_then(|v| v.as_str()) {
                        if let Some(h) = extract_url_host(s) {
                            push_unique_host(&mut hosts, &h);
                        } else if !s.contains(' ') && s.contains('.') {
                            push_unique_host(&mut hosts, s);
                        }
                    }
                }
            }
        }
    }

    // 2. Pick up URL hosts from payload.summary.
    let summary = intent
        .payload
        .get("summary")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if !summary.is_empty() {
        for raw_tok in summary.split_whitespace() {
            let tok = raw_tok.trim_matches(|c: char| {
                matches!(
                    c,
                    '.' | ',' | ';' | ':' | '\'' | '"' | '(' | ')' | '[' | ']' | '{' | '}'
                )
            });
            if tok.contains("://") {
                if let Some(h) = extract_url_host(tok) {
                    push_unique_host(&mut hosts, &h);
                }
            }
        }
    }

    hosts
}

pub fn host_matches_text(hosts: &[String], text: &str) -> bool {
    if hosts.is_empty() || text.is_empty() {
        return false;
    }
    let lower = text.to_ascii_lowercase();
    hosts
        .iter()
        .any(|h| !h.is_empty() && lower.contains(h.as_str()))
}

fn is_hypothesis_node(n: &ApexNode) -> bool {
    n.payload
        .get("subtype")
        .and_then(|v| v.as_str())
        .is_some_and(|s| s.eq_ignore_ascii_case("hypothesis"))
}

fn gate_constant_host_path(n: &ApexNode) -> Option<(String, String)> {
    let subtype = n.payload.get("subtype").and_then(|v| v.as_str())?;
    if !subtype.eq_ignore_ascii_case("gate_constant") {
        return None;
    }
    let host = n
        .payload
        .get("host")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let path = n
        .payload
        .get("path")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    Some((host, path))
}

fn append_capped(dst: &mut Vec<Value>, src: Vec<Value>, cap_n: usize) -> usize {
    let mut dropped = 0usize;
    for item in src {
        if dst.len() < cap_n {
            dst.push(item);
        } else {
            dropped += 1;
        }
    }
    dropped
}

impl ApexToolSet {
    /// Returns the host-independent task fields (`goals`, `hints`,
    /// `task_credentials`) matching Go's `ToolSet.overviewTaskFields`.
    pub fn overview_task_fields(&self) -> Map<String, Value> {
        let mut out = Map::new();
        let Some(ts) = self.exploration_store() else {
            return out;
        };

        let goals = ts.list_by_kind(KIND_GOAL, 100).unwrap_or_default();
        let gsum: Vec<Value> = goals
            .iter()
            .filter_map(|g| {
                let text = g
                    .payload
                    .get("text")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim();
                if text.is_empty() {
                    return None;
                }
                Some(json!({ "id": g.id, "state": g.state, "text": text }))
            })
            .collect();
        out.insert("goals".to_string(), Value::Array(gsum));

        let hints = ts.list_by_kind(KIND_HINT, 50).unwrap_or_default();
        let hsum: Vec<Value> = hints
            .iter()
            .map(|h| {
                json!({
                    "id": h.id,
                    "state": h.state,
                    "text": h.payload.get("text").cloned().unwrap_or(Value::Null),
                    "origin": h.worker,
                })
            })
            .collect();
        out.insert("hints".to_string(), Value::Array(hsum));

        if let Some(creds) = task_credential_overview(Some(&ts), self.task_id()) {
            if !creds.is_empty() {
                out.insert("task_credentials".to_string(), Value::Array(creds));
            }
        }

        out
    }

    /// Builds a host- and lineage-scoped `WorkerIntentProjection` for `intent`.
    pub fn build_worker_intent_projection(
        &self,
        intent: Option<&ApexNode>,
    ) -> WorkerIntentProjection {
        let mut proj = WorkerIntentProjection::default();
        if let Some(intent_node) = intent {
            proj.intent_id = intent_node.id;
            proj.target_hosts =
                extract_intent_hosts_from_node(Some(intent_node), self.asset_store().as_deref());
        }
        let Some(ts) = self.exploration_store() else {
            return proj;
        };

        // Collect explicitly linked parent/reference node IDs for this intent
        // so upstream lineage facts are always retained regardless of host match.
        let mut ref_set: HashSet<i64> = HashSet::new();
        if let Some(intent_node) = intent {
            if intent_node.id > 0 {
                if let Ok(ids) = ts.intent_reference_ids(intent_node.id, 0, 32) {
                    for id in ids {
                        ref_set.insert(id);
                    }
                }
            }
        }

        // 1. Facts: prioritize lineage refs, target-host gate_constant facts,
        // and target-host facts. When no target hosts can be extracted, fall
        // back to a small bounded window of the latest facts.
        if let Ok(facts) = ts.list_by_kind(KIND_FACT, 200) {
            let mut lineage = Vec::new();
            let mut gate_consts = Vec::new();
            let mut host_matched = Vec::new();
            let mut fallback = Vec::new();
            let mut omitted = 0usize;

            for f in &facts {
                if f.state == "origin" {
                    continue;
                }
                if is_hypothesis_node(f) {
                    continue;
                }
                if is_capability_node(f).is_some() {
                    continue;
                }
                let cf = compact_fact(f);
                if ref_set.contains(&f.id) {
                    lineage.push(cf);
                    continue;
                }
                let payload_text = f.payload.to_string();
                if let Some((gc_host, gc_path)) = gate_constant_host_path(f) {
                    let combined = format!("{gc_host} {gc_path} {payload_text}");
                    if proj.target_hosts.is_empty()
                        || host_matches_text(&proj.target_hosts, &combined)
                    {
                        gate_consts.push(cf);
                    } else {
                        omitted += 1;
                    }
                    continue;
                }
                if !proj.target_hosts.is_empty() {
                    if host_matches_text(&proj.target_hosts, &payload_text) {
                        host_matched.push(cf);
                    } else {
                        omitted += 1;
                    }
                } else if fallback.len() < WORKER_PROJECTION_FALLBACK_FACTS {
                    fallback.push(cf);
                } else {
                    omitted += 1;
                }
            }

            omitted += append_capped(
                &mut proj.target_facts,
                lineage,
                WORKER_PROJECTION_MAX_FACTS,
            );
            omitted += append_capped(
                &mut proj.target_facts,
                gate_consts,
                WORKER_PROJECTION_MAX_FACTS,
            );
            if !proj.target_hosts.is_empty() {
                omitted += append_capped(
                    &mut proj.target_facts,
                    host_matched,
                    WORKER_PROJECTION_MAX_FACTS,
                );
            } else {
                omitted += append_capped(
                    &mut proj.target_facts,
                    fallback,
                    WORKER_PROJECTION_MAX_FACTS,
                );
            }
            proj.omitted_facts = omitted;
        }

        // 2. Findings: retain findings matching target hosts (or all up to cap
        // if hostless) so workers avoid filing duplicates on the same surface.
        if let Ok(findings) = ts.list_by_kind(KIND_FINDING, 100) {
            let mut omitted = 0usize;
            for fd in &findings {
                let payload_text = fd.payload.to_string();
                let matched = proj.target_hosts.is_empty()
                    || ref_set.contains(&fd.id)
                    || host_matches_text(&proj.target_hosts, &payload_text);
                if !matched {
                    omitted += 1;
                    continue;
                }
                if proj.target_findings.len() < WORKER_PROJECTION_MAX_FINDINGS {
                    proj.target_findings.push(compact_finding(fd));
                } else {
                    omitted += 1;
                }
            }
            proj.omitted_findings = omitted;
        }

        // 3. Task-level operator fields (goals, hints, task credentials).
        proj.task_fields = self.overview_task_fields();

        proj
    }
}

/// Renders the task-level operator vs. agent-derived sections of `task_fields`
/// mirroring Go's `renderOverviewSections`: operator text (`task`, `goals`,
/// operator hints, operator credentials) stays outside `env`'s data envelope,
/// while agent-written hints and credentials are wrapped inside `env`.
pub fn render_projection_task_sections(
    task_fields: &Map<String, Value>,
    env: &ApexDataEnvelope,
) -> String {
    if task_fields.is_empty() {
        return String::new();
    }
    let mut operator = Map::new();
    let mut op_creds = Vec::new();
    let mut agent_hints = Vec::new();
    let mut agent_creds = Vec::new();

    for (k, v) in task_fields {
        match k.as_str() {
            "task" | "goals" => {
                operator.insert(k.clone(), v.clone());
            }
            "hints" => {
                let mut own = Vec::new();
                if let Some(arr) = v.as_array() {
                    for h in arr {
                        let is_human = h
                            .get("origin")
                            .or_else(|| h.get("worker"))
                            .and_then(|o| o.as_str())
                            .is_some_and(|o| o == OPERATOR_HINT_ORIGIN);
                        if is_human {
                            own.push(h.clone());
                        } else {
                            agent_hints.push(h.clone());
                        }
                    }
                }
                operator.insert(k.clone(), Value::Array(own));
            }
            "task_credentials" => {
                if let Some(arr) = v.as_array() {
                    for c in arr {
                        let is_agent = c
                            .get("source")
                            .and_then(|s| s.as_str())
                            .is_some_and(|s| s == AGENT_CREDENTIAL_SOURCE);
                        if is_agent {
                            agent_creds.push(c.clone());
                        } else {
                            op_creds.push(c.clone());
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let mut b = String::new();
    if !operator.is_empty() {
        if let Ok(js) = serde_json::to_string(&operator) {
            b.push_str(
                "\n\n[Operator (set by the operator: the task and its goal, the goal nodes, and the operator's own hints; these define the work)]:\n",
            );
            b.push_str(&js);
        }
    }
    if !op_creds.is_empty() {
        if let Ok(js) = serde_json::to_string(&op_creds) {
            b.push_str("\n\n[Operator test accounts for this task]:\n");
            b.push_str(&js);
        }
    }
    if !agent_hints.is_empty() {
        if let Ok(js) = serde_json::to_string(&agent_hints) {
            b.push_str("\n\n");
            b.push_str(&env.wrap("agent_hints", &js));
        }
    }
    if !agent_creds.is_empty() {
        if let Ok(js) = serde_json::to_string(&agent_creds) {
            b.push_str("\n\n");
            b.push_str(&env.wrap("agent_credentials", &js));
        }
    }
    b
}

/// Formats the intent-scoped subgraph projection for the worker's launch user
/// message. Operator text stays outside `env`'s data envelope; all
/// agent/target-derived content is framed inside it.
pub fn render_worker_intent_projection(
    proj: &WorkerIntentProjection,
    env: &ApexDataEnvelope,
) -> String {
    let Ok(js) = serde_json::to_string(proj) else {
        return String::new();
    };
    let omission_note = if proj.omitted_facts > 0 || proj.omitted_findings > 0 {
        format!(
            " ({} unrelated-host fact(s) and {} finding(s) omitted; call graph_overview or list_facts if cross-host context is needed)",
            proj.omitted_facts, proj.omitted_findings
        )
    } else {
        String::new()
    };
    format!(
        "{}{}\n\n[Intent-scoped context projection for AWARENESS ONLY - execute ONLY your assigned intent{}]:\n{}",
        env.intro(),
        render_projection_task_sections(&proj.task_fields, env),
        omission_note,
        env.wrap("intent_projection", &js)
    )
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::core::{
        ApexExplorationStore, ApexTaskCredentialInput, KIND_INTENT, REL_DERIVED_FROM,
    };

    #[test]
    fn test_worker_intent_projection_filters_unrelated_hosts_and_keeps_lineage() {
        let ts = Arc::new(ApexExplorationStore::new(1, 10));
        let tools = ApexToolSet::new(Some(ts.clone()), "worker");
        tools.set_task_id(10);

        // Parent lineage fact (does not mention target host, but linked to intent).
        let parent_fact_id = ts
            .add_node(
                KIND_FACT,
                json!({ "summary": "Upstream discovery noted token header X-Internal-Auth" }),
                0,
                "confirmed",
                "worker-0",
                vec![],
            )
            .unwrap();

        // Target-host fact + gate_constant fact on api.alpha.test.
        ts.add_node(
            KIND_FACT,
            json!({ "summary": "GET https://api.alpha.test/admin returned 403 for anon", "outcome": "negative" }),
            0,
            "confirmed",
            "worker-1",
            vec![],
        )
        .unwrap();
        ts.add_node(
            KIND_FACT,
            json!({
                "subtype": "gate_constant",
                "host": "api.alpha.test",
                "path": "/login",
                "status": 401,
                "summary": "gate constant 401 on /login"
            }),
            0,
            "confirmed",
            "worker-1",
            vec![],
        )
        .unwrap();

        // Target-host finding.
        ts.add_node(
            KIND_FINDING,
            json!({
                "summary": "IDOR on https://api.alpha.test/orders/123",
                "vulnclass": "idor",
                "severity": "high"
            }),
            0,
            "confirmed",
            "worker-1",
            vec![],
        )
        .unwrap();

        // 20 noisy facts and 3 findings on unrelated host beta.
        for i in 0..20 {
            ts.add_node(
                KIND_FACT,
                json!({ "summary": format!("Noise observation #{i} on https://unrelated.beta.test/path/{i}") }),
                0,
                "confirmed",
                "worker-2",
                vec![],
            )
            .unwrap();
        }
        for i in 0..3 {
            ts.add_node(
                KIND_FINDING,
                json!({
                    "summary": format!("Unrelated XSS #{i} on https://unrelated.beta.test/page/{i}"),
                    "vulnclass": "xss",
                    "severity": "medium"
                }),
                0,
                "confirmed",
                "worker-2",
                vec![],
            )
            .unwrap();
        }

        let intent_id = ts
            .add_node(
                KIND_INTENT,
                json!({ "summary": "Test admin authorization bypass on https://api.alpha.test/admin" }),
                0,
                "running",
                "planner",
                vec![],
            )
            .unwrap();
        ts.link(parent_fact_id, REL_DERIVED_FROM, intent_id)
            .unwrap();
        let intent = ts.get_node(intent_id).unwrap().unwrap();

        let proj = tools.build_worker_intent_projection(Some(&intent));
        assert_eq!(proj.target_hosts, vec!["api.alpha.test".to_string()]);
        assert_eq!(proj.omitted_facts, 20);
        assert_eq!(proj.omitted_findings, 3);
        assert_eq!(proj.target_facts.len(), 3);
        assert_eq!(proj.target_findings.len(), 1);

        let env = ApexDataEnvelope::new("test-nonce-1");
        let rendered = render_worker_intent_projection(&proj, &env);
        assert!(rendered.contains("field=intent_projection"));
        assert!(!rendered.contains("unrelated.beta.test"));
        assert!(rendered.contains("api.alpha.test"));
        assert!(rendered.contains("X-Internal-Auth"));
        assert!(rendered.contains("20 unrelated-host fact(s) and 3 finding(s) omitted"));
    }

    #[test]
    fn test_worker_intent_projection_fallback_without_host() {
        let ts = Arc::new(ApexExplorationStore::new(1, 10));
        let tools = ApexToolSet::new(Some(ts.clone()), "worker");
        for i in 0..8 {
            ts.add_node(
                KIND_FACT,
                json!({ "summary": format!("general fact {i}") }),
                0,
                "confirmed",
                "worker",
                vec![],
            )
            .unwrap();
        }
        let intent_id = ts
            .add_node(
                KIND_INTENT,
                json!({ "summary": "Analyze local binary artifact" }),
                0,
                "running",
                "planner",
                vec![],
            )
            .unwrap();
        let intent = ts.get_node(intent_id).unwrap().unwrap();

        let proj = tools.build_worker_intent_projection(Some(&intent));
        assert!(proj.target_hosts.is_empty());
        assert_eq!(proj.target_facts.len(), WORKER_PROJECTION_FALLBACK_FACTS);
        assert_eq!(proj.omitted_facts, 3);
    }

    #[test]
    fn test_worker_intent_projection_separates_operator_and_agent_content() {
        let ts = Arc::new(ApexExplorationStore::new(1, 10));
        ts.add_node(
            KIND_GOAL,
            json!({ "text": "GOAL_NODE_TEXT read the admin report" }),
            0,
            "open",
            "human",
            vec![],
        )
        .unwrap();
        ts.add_node(
            KIND_HINT,
            json!({ "text": "OPERATOR_HINT_TEXT stay off /payments" }),
            0,
            "active",
            "human",
            vec![],
        )
        .unwrap();
        ts.add_node(
            KIND_HINT,
            json!({ "text": "AGENT_HINT_TEXT the login form looks injectable" }),
            0,
            "active",
            "worker-2",
            vec![],
        )
        .unwrap();
        ts.upsert_task_credential(
            10,
            ApexTaskCredentialInput {
                domain: "alpha.test".to_string(),
                username: "op-user".to_string(),
                password: "fixture-only".to_string(),
                source: "user".to_string(),
                note: "OPERATOR_CRED_NOTE".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        ts.upsert_task_credential(
            10,
            ApexTaskCredentialInput {
                domain: "alpha.test".to_string(),
                username: "bot-user".to_string(),
                password: "fixture-only".to_string(),
                source: "agent".to_string(),
                note: "AGENT_CRED_NOTE".to_string(),
                ..Default::default()
            },
        )
        .unwrap();

        let intent_id = ts
            .add_node(
                KIND_INTENT,
                json!({ "summary": "Test admin authorization on https://api.alpha.test/admin" }),
                0,
                "running",
                "planner",
                vec![],
            )
            .unwrap();
        let intent = ts.get_node(intent_id).unwrap().unwrap();

        let tools = ApexToolSet::new(Some(ts.clone()), "worker");
        tools.set_task_id(10);
        let proj = tools.build_worker_intent_projection(Some(&intent));
        let env = ApexDataEnvelope::new("sep-nonce");
        let out = render_worker_intent_projection(&proj, &env);

        // Operator text is outside UNTRUSTED_DATA frames; agent hints & creds are inside.
        let op_idx = out.find("[Operator (").unwrap();
        let agent_hints_idx = out.find("field=agent_hints").unwrap();
        let agent_creds_idx = out.find("field=agent_credentials").unwrap();
        assert!(out[op_idx..agent_hints_idx].contains("GOAL_NODE_TEXT"));
        assert!(out[op_idx..agent_hints_idx].contains("OPERATOR_HINT_TEXT"));
        assert!(out[op_idx..agent_hints_idx].contains("op-user"));
        assert!(out[op_idx..agent_hints_idx].contains("OPERATOR_CRED_NOTE"));
        assert!(!out[op_idx..agent_hints_idx].contains("AGENT_HINT_TEXT"));
        assert!(!out[op_idx..agent_hints_idx].contains("bot-user"));
        assert!(out[agent_hints_idx..agent_creds_idx].contains("AGENT_HINT_TEXT"));
        assert!(out[agent_creds_idx..].contains("bot-user"));
        assert!(out[agent_creds_idx..].contains("AGENT_CRED_NOTE"));
    }
}
