use std::collections::HashSet;
use std::sync::Arc;

use serde_json::{Map, Value, json};

use crate::core::{
    int_prop, obj_schema, ApexCoreTool, ApexExplorationStore, ApexNode, ApexSpecTool,
    ApexToolResult, KIND_DIGEST,
};

pub fn digest_member_entry(store: &ApexExplorationStore, id: i64) -> Value {
    let Ok(Some(n)) = store.get_node(id) else {
        return json!({ "id": id, "missing": true });
    };
    let mut m = Map::new();
    m.insert("id".to_string(), json!(n.id));
    m.insert("kind".to_string(), json!(n.kind));
    m.insert("state".to_string(), json!(n.state));
    if let Some(s) = n.payload.get("summary").and_then(|v| v.as_str()) {
        m.insert("summary".to_string(), json!(s));
    }
    if let Some(c) = n
        .payload
        .get("confidence")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        m.insert("confidence".to_string(), json!(c));
    }
    Value::Object(m)
}

pub fn cold_digests_recent(
    store: &ApexExplorationStore,
    cap: usize,
) -> (Vec<Value>, Vec<i64>) {
    let Ok(ads) = store.active_digests() else {
        return (Vec::new(), Vec::new());
    };
    if ads.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let mut items: Vec<(i64, Value, i64)> = ads
        .into_iter()
        .map(|d| {
            let body = d
                .payload
                .get("body")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let ms = store.digest_members(d.id).unwrap_or_default();
            let freshness = ms.iter().copied().max().unwrap_or(0);
            let entry = json!({
                "id": d.id,
                "body": body,
                "member_count": ms.len(),
            });
            (d.id, entry, freshness)
        })
        .collect();
    items.sort_by(|a, b| b.2.cmp(&a.2));
    let mut shown = Vec::new();
    let mut more = Vec::new();
    for (i, (id, entry, _)) in items.into_iter().enumerate() {
        if i < cap {
            shown.push(entry);
        } else {
            more.push(id);
        }
    }
    (shown, more)
}

pub fn hidden_members_for(store: &ApexExplorationStore) -> HashSet<i64> {
    store.covered_members().unwrap_or_default()
}

pub fn resolve_digest(
    ts: &ApexExplorationStore,
    id: i64,
) -> Option<(ApexNode, Arc<ApexExplorationStore>, i64)> {
    if let Ok(Some(n)) = ts.get_node(id) {
        if n.kind == KIND_DIGEST {
            return Some((n, Arc::new(ApexExplorationStore::new(ts.id(), ts.task_id().unwrap_or(0))), 0));
        }
    }
    if let Ok(srcs) = ts.direct_source_stores() {
        for (src_task_id, s) in srcs {
            if let Ok(Some(n)) = s.get_node(id) {
                if n.kind == KIND_DIGEST {
                    return Some((n, s, src_task_id));
                }
            }
        }
    }
    None
}

pub fn expand_digest_tool(ts: Option<Arc<ApexExplorationStore>>) -> Arc<dyn ApexCoreTool> {
    let mut props = Map::new();
    props.insert(
        "id".to_string(),
        int_prop("digest node id (from the overview's cold_digests)"),
    );
    Arc::new(ApexSpecTool {
        name: "expand_digest".to_string(),
        description: "Expand a cold digest: returns the compact list of its folded members (id/summary/state/confidence), same shape as the overview's recent_facts/recent_done_intents. For a member's full detail/evidence use node_detail(member_id).".to_string(),
        input_schema: obj_schema(props, &["id"]),
        read_only: false,
        concurrency_safe: false,
        accepts_raw_input: false,
        run: Arc::new(move |input, _tc| {
            let Some(store) = ts.as_ref() else {
                return Ok(ApexToolResult::errorf(
                    "expand_digest requires a task context (exploration graph)",
                ));
            };
            let id = input.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
            if let Ok(Some(n)) = store.get_node(id) {
                if n.kind == KIND_DIGEST {
                    let body = n
                        .payload
                        .get("body")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let members = store.digest_members(id).unwrap_or_default();
                    let list: Vec<Value> = members
                        .into_iter()
                        .map(|m| digest_member_entry(store, m))
                        .collect();
                    return ApexToolResult::json(&json!({
                        "id": id,
                        "state": n.state,
                        "body": body,
                        "members": list,
                    }));
                }
            }
            if let Ok(srcs) = store.direct_source_stores() {
                for (src_task_id, s) in srcs {
                    if let Ok(Some(n)) = s.get_node(id) {
                        if n.kind == KIND_DIGEST {
                            let body = n
                                .payload
                                .get("body")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string();
                            let members = s.digest_members(id).unwrap_or_default();
                            let list: Vec<Value> = members
                                .into_iter()
                                .map(|m| {
                                    let mut v = digest_member_entry(&s, m);
                                    if let Some(o) = v.as_object_mut() {
                                        o.insert("inherited".to_string(), json!(true));
                                        o.insert("source_task_id".to_string(), json!(src_task_id));
                                    }
                                    v
                                })
                                .collect();
                            return ApexToolResult::json(&json!({
                                "id": id,
                                "state": n.state,
                                "body": body,
                                "members": list,
                                "inherited": true,
                                "source_task_id": src_task_id,
                            }));
                        }
                    }
                }
            }
            ApexToolResult::json(&json!({
                "error": format!("#{} is not a digest node (not found in this task or in directly related tasks)", id)
            }))
        }),
    })
}
