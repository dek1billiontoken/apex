use std::collections::HashMap;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::Arc;

use serde_json::{Map, Value, json};

use crate::core::{
    obj_schema, str_prop, ApexCoreTool, ApexIntentItem, ApexNode, ApexSpecTool, ApexToolResult,
    FACT_SUBTYPE_CAPABILITY, KIND_FACT, KIND_FINDING, REL_DERIVED_FROM,
};
use crate::layer7::tools::{json_result, parse_id, parse_id_list, ApexToolSet};

static CAPABILITY_STRICT_OVERRIDE: AtomicI32 = AtomicI32::new(0); // 0=env, 1=shadow(false), 2=strict(true)

pub fn set_capability_strict_mode(strict: bool) {
    CAPABILITY_STRICT_OVERRIDE.store(if strict { 2 } else { 1 }, Ordering::SeqCst);
}

pub fn reset_capability_strict_mode() {
    CAPABILITY_STRICT_OVERRIDE.store(0, Ordering::SeqCst);
}

pub fn capability_strict_enabled() -> bool {
    match CAPABILITY_STRICT_OVERRIDE.load(Ordering::SeqCst) {
        1 => false,
        2 => true,
        _ => std::env::var("APEX_CAPABILITY_STRICT").ok().as_deref() == Some("1")
            || std::env::var("ARTEX_CAPABILITY_STRICT").ok().as_deref() == Some("1"),
    }
}

#[derive(Debug, Clone, Default)]
pub struct ApexCapabilityPayload {
    pub subtype: String,
    pub status: String,
    pub holder: String,
    pub verb: String,
    pub object: String,
    pub precondition: String,
    pub evidence: String,
    pub confidence: String,
    pub verified: bool,
    pub close_reason: String,
    pub proving_ids: Vec<i64>,
    pub traffic_refs: Vec<String>,
}

pub fn is_capability_node(n: &ApexNode) -> Option<ApexCapabilityPayload> {
    if n.kind != KIND_FACT {
        return None;
    }
    let subtype = n.payload.get("subtype").and_then(|v| v.as_str()).unwrap_or("");
    if subtype != FACT_SUBTYPE_CAPABILITY {
        return None;
    }
    let s = |k: &str| {
        n.payload
            .get(k)
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    };
    let mut status = s("status");
    if status.is_empty() {
        status = "held".to_string();
    }
    let proving_ids = parse_id_list(n.payload.get("proving_ids"));
    let traffic_refs = n
        .payload
        .get("traffic_refs")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    Some(ApexCapabilityPayload {
        subtype: subtype.to_string(),
        status,
        holder: s("holder"),
        verb: s("verb"),
        object: s("object"),
        precondition: s("precondition"),
        evidence: s("evidence"),
        confidence: s("confidence"),
        verified: n.payload.get("verified").and_then(|v| v.as_bool()).unwrap_or(false),
        close_reason: s("close_reason"),
        proving_ids,
        traffic_refs,
    })
}

impl ApexToolSet {
    pub fn record_capability_full(&self) -> Arc<dyn ApexCoreTool> {
        let mut props = Map::new();
        props.insert(
            "status".to_string(),
            json!({"type": "string", "enum": ["held", "required", "closed"], "description": "held (acquired), required (needed by open goal), or closed (proven unreachable)"}),
        );
        props.insert("holder".to_string(), str_prop("actor/principal holding or needing the capability"));
        props.insert("verb".to_string(), str_prop("action verb"));
        props.insert("object".to_string(), str_prop("target object/resource"));
        props.insert("precondition".to_string(), str_prop("optional precondition"));
        props.insert("evidence".to_string(), str_prop("mandatory: observed evidence or goal requirement rationale"));
        props.insert(
            "confidence".to_string(),
            json!({"type": "string", "enum": ["observed", "inferred"], "description": "mandatory confidence level"}),
        );
        props.insert("proving_ids".to_string(), json!({"type": "array", "items": {"type": "integer"}}));
        props.insert("asset_ids".to_string(), json!({"type": "array", "items": {"type": "integer"}}));
        props.insert("traffic_refs".to_string(), json!({"type": "array", "items": {"type": "string"}}));
        props.insert("close_reason".to_string(), str_prop("required when status=closed"));

        let ts = self.clone();
        Arc::new(ApexSpecTool {
            name: "record_capability".to_string(),
            description: "Record an exploitation capability (held, required by an open goal, or closed/unreachable) in the exploitation capability ledger (#613).".to_string(),
            input_schema: obj_schema(props, &["holder", "verb", "object", "evidence", "confidence"]),
            read_only: false,
            concurrency_safe: false,
            accepts_raw_input: false,
            run: Arc::new(move |input, _tc| {
                let Some(store) = ts.exploration_store() else {
                    return Ok(ApexToolResult::errorf("record_capability requires a task context"));
                };
                let s = |k: &str| input.get(k).and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
                let mut status = s("status").to_ascii_lowercase();
                if status.is_empty() {
                    status = "held".to_string();
                }
                if !matches!(status.as_str(), "held" | "required" | "closed") {
                    return Ok(ApexToolResult::errorf("status must be held, required, or closed"));
                }
                let holder = s("holder");
                let verb = s("verb");
                let object = s("object");
                if holder.is_empty() || verb.is_empty() || object.is_empty() {
                    return Ok(ApexToolResult::errorf("holder, verb, and object are required"));
                }
                let evidence = s("evidence");
                let confidence = s("confidence");
                if evidence.is_empty() || confidence.is_empty() {
                    return Ok(ApexToolResult::errorf("evidence and confidence are mandatory on a capability"));
                }
                let close_reason = s("close_reason");
                if status == "closed" && close_reason.is_empty() {
                    return Ok(ApexToolResult::errorf("close_reason is required when status=closed"));
                }

                let proving_ids = parse_id_list(input.get("proving_ids"));
                let mut valid_proving = Vec::with_capacity(proving_ids.len());
                for pidv in proving_ids {
                    let node = store.get_node_with_sources(pidv)?;
                    let Some(n) = node else {
                        return Ok(ApexToolResult::errorf(format!(
                            "proving_id {} must be an existing finding or fact node",
                            pidv
                        )));
                    };
                    if n.kind != KIND_FINDING && n.kind != KIND_FACT {
                        return Ok(ApexToolResult::errorf(format!(
                            "proving_id {} must be an existing finding or fact node",
                            pidv
                        )));
                    }
                    valid_proving.push(pidv);
                }
                let traffic_refs: Vec<String> = input
                    .get("traffic_refs")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|x| x.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                let verified = status == "held" && (!valid_proving.is_empty() || !traffic_refs.is_empty());

                let mut p = Map::new();
                p.insert("subtype".to_string(), json!(FACT_SUBTYPE_CAPABILITY));
                p.insert("status".to_string(), json!(status));
                p.insert("holder".to_string(), json!(holder));
                p.insert("verb".to_string(), json!(verb));
                p.insert("object".to_string(), json!(object));
                p.insert("precondition".to_string(), json!(s("precondition")));
                p.insert("evidence".to_string(), json!(evidence));
                p.insert("confidence".to_string(), json!(confidence));
                p.insert("verified".to_string(), json!(verified));
                if status == "closed" {
                    p.insert("close_reason".to_string(), json!(close_reason));
                }
                if !valid_proving.is_empty() {
                    p.insert("proving_ids".to_string(), json!(valid_proving));
                }
                if !traffic_refs.is_empty() {
                    p.insert("traffic_refs".to_string(), json!(traffic_refs));
                }
                let anchors = parse_id_list(input.get("asset_ids"));
                let id = store.add_node(KIND_FACT, Value::Object(p.clone()), 0, "confirmed", "planner", anchors)?;
                for prov_id in valid_proving {
                    let _ = store.link(prov_id, REL_DERIVED_FROM, id);
                }
                json_result(&json!({
                    "id": id,
                    "status": status,
                    "verified": verified,
                    "holder": p.get("holder"),
                    "verb": p.get("verb"),
                    "object": p.get("object"),
                }))
            }),
        })
    }

    pub fn check_intent_capabilities(&self, it: &ApexIntentItem) -> anyhow::Result<String> {
        let mut warning = String::new();
        if let Some(store) = self.exploration_store() {
            if !it.consumes.is_empty() {
                let nodes = store.list_by_kind(KIND_FACT, 500).unwrap_or_default();
                let mut closed_by_id: HashMap<i64, ApexCapabilityPayload> = HashMap::new();
                for n in &nodes {
                    if let Some(p) = is_capability_node(n) {
                        if p.status == "closed" {
                            closed_by_id.insert(n.id, p);
                        }
                    }
                }
                for raw in &it.consumes {
                    let id = parse_id(Some(raw));
                    if id > 0 {
                        if let Some(cp) = closed_by_id.get(&id) {
                            let msg = format!(
                                "intent consumes closed capability #{} ({} {}: {})",
                                id, cp.verb, cp.object, cp.close_reason
                            );
                            if capability_strict_enabled() {
                                anyhow::bail!("{}", msg);
                            }
                            warning = msg;
                        }
                    }
                }
            }
        }
        if it.gains.is_empty() {
            let msg = "intent declares no capability gains (shadow capability ledger #613)".to_string();
            if capability_strict_enabled() {
                anyhow::bail!("intent rejected: must declare at least one capability in gains");
            }
            if warning.is_empty() {
                warning = msg;
            }
        }
        Ok(warning)
    }

    pub fn capability_overview(&self) -> (Vec<Value>, Vec<Value>, Vec<Value>) {
        let Some(store) = self.exploration_store() else {
            return (Vec::new(), Vec::new(), Vec::new());
        };
        let Ok(nodes) = store.list_by_kind(KIND_FACT, 500) else {
            return (Vec::new(), Vec::new(), Vec::new());
        };
        let mut held = Vec::new();
        let mut required = Vec::new();
        let mut closed = Vec::new();
        for n in &nodes {
            let Some(p) = is_capability_node(n) else {
                continue;
            };
            let mut m = Map::new();
            m.insert("id".to_string(), json!(n.id));
            m.insert("holder".to_string(), json!(p.holder));
            m.insert("verb".to_string(), json!(p.verb));
            m.insert("object".to_string(), json!(p.object));
            m.insert("verified".to_string(), json!(p.verified));
            if !p.precondition.is_empty() {
                m.insert("precondition".to_string(), json!(p.precondition));
            }
            match p.status.as_str() {
                "required" => required.push(Value::Object(m)),
                "closed" => {
                    m.insert("close_reason".to_string(), json!(p.close_reason));
                    closed.push(Value::Object(m));
                }
                _ => held.push(Value::Object(m)),
            }
        }
        (held, required, closed)
    }
}
