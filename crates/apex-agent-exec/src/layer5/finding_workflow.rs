use std::sync::{Arc, RwLock};

use serde_json::{Map, Value, json};

use crate::core::{
    normalize_traffic_refs, obj_schema, str_prop, ApexCoreTool, ApexExplorationStore,
    ApexSpecTool, ApexTrafficRef, KIND_HINT,
};

pub const FINDING_ID_GUIDANCE: &str = "\n\n**Finding ID conventions**: finding_id is the standalone vulnerability record ID; finding_node_id is the exploration node ID. The id returned by list_findings / list_task_findings / node_detail / get_task_node_detail remains the exploration node ID; read the standalone ID from the finding_id in the same response. get_finding_traffic / bind_finding_traffic use the standalone finding_id. The legacy update_finding_report's finding_id parameter still takes finding_node_id. Do not feed the number on the first line of report_finding to the evidence tools, and do not guess other numbers after an ID error.";

pub const TRAFFIC_CAPTURE_OFF_PROVE_GOAL_NOTE: &str = "\nNote: traffic capture is currently OFF on this server, so no HTTP traffic is being recorded and findings cannot be bound to captured traffic to prove HTTP goals. Recorded findings stay visible, and non-HTTP goals can still be proved with a fact backed by a recorded operator message; enable traffic capture in System settings to make HTTP findings provable.";

pub const TRAFFIC_CAPTURE_OFF_REPORT_FINDING_NOTE: &str = "\nNote: traffic capture is currently OFF on this server, so no HTTP traffic is being recorded. Findings still save with textual/command evidence, but cannot prove goals via prove_goal until traffic capture is enabled in System settings and verified traffic is bound.";

pub const FINDING_BINDING_OFF_PROVE_GOAL_NOTE: &str = "\nNote: automatic traffic binding is OFF on this server, so a finding cannot be bound to captured traffic here and cannot close an HTTP goal. Recorded findings stay visible; non-HTTP goals still close with a fact backed by a recorded operator message. An operator can enable binding (System settings) or bind captured traffic manually on the finding page, after which a bound finding closes the goal.";

pub const FINDING_BINDING_OFF_REPORT_FINDING_NOTE: &str = "\nNote: automatic traffic binding is OFF on this server, so report_finding carries no traffic parameters and the bind_finding_traffic tool is not in your toolset. Findings still save with their evidence, but stay unverified and cannot prove a goal. Register a reproducible PoC in evidence as usual; do not guess traffic IDs and do not re-probe only to capture packets.";

pub const FINDING_BINDING_OFF_HINT_NOTE: &str = "\nNote: automatic traffic binding is OFF on this server, so hint traffic parameters are not in this schema. Keep the verified evidence and the known real traffic IDs in the hint text; the receiving task registers the finding and the operator can bind captured traffic later.";

pub const FINDING_VERIFICATION_GUIDANCE: &str = "\n\n**Verification (S1)**: when you call update_finding_report, also declare poe_level (0-4) and evidence_quotes. poe_level 1 = error, timing or response variation; 2 = structural manipulation (boolean, UNION, parser difference); 3 = actual data extracted; 4 = critical impact (admin credentials, code execution). L3 is the minimum for a verified finding. evidence_quotes must be exact lines copied from a bound proof or verification response body (read it with get_finding_traffic first), never from memory or from the report text; the server checks each quote verbatim after whitespace normalization. If you cannot quote the proof, omit the quotes: the finding then stays unverified, which is acceptable. Do not raise poe_level to get a verified status.";

pub const ERR_EVIDENCE_HINT_NOT_FOUND: &str = "evidence_hint_id is not a local hint node";

type BoolHook = Arc<dyn Fn() -> bool + Send + Sync>;

static FINDING_TRAFFIC_BINDING_HOOK: RwLock<Option<BoolHook>> = RwLock::new(None);
static TRAFFIC_CAPTURE_HOOK: RwLock<Option<BoolHook>> = RwLock::new(None);

pub fn set_finding_traffic_binding_enabled(hook: Option<BoolHook>) {
    *FINDING_TRAFFIC_BINDING_HOOK.write().unwrap() = hook;
}

pub fn finding_traffic_binding_enabled() -> bool {
    let guard = FINDING_TRAFFIC_BINDING_HOOK.read().unwrap();
    guard.as_ref().is_some_and(|f| f())
}

pub fn set_traffic_capture_enabled(hook: Option<BoolHook>) {
    *TRAFFIC_CAPTURE_HOOK.write().unwrap() = hook;
}

pub fn traffic_capture_explicitly_off() -> bool {
    let guard = TRAFFIC_CAPTURE_HOOK.read().unwrap();
    guard.as_ref().is_some_and(|f| !f())
}

pub fn traffic_capture_off_tool_note(tool_name: &str, capture_off: bool) -> &'static str {
    if !capture_off {
        return "";
    }
    match tool_name {
        "prove_goal" => TRAFFIC_CAPTURE_OFF_PROVE_GOAL_NOTE,
        "report_finding" => TRAFFIC_CAPTURE_OFF_REPORT_FINDING_NOTE,
        _ => "",
    }
}

pub fn finding_binding_off_tool_note(tool_name: &str) -> &'static str {
    match tool_name {
        "prove_goal" => FINDING_BINDING_OFF_PROVE_GOAL_NOTE,
        "report_finding" => FINDING_BINDING_OFF_REPORT_FINDING_NOTE,
        "add_hint" | "add_task_hint" => FINDING_BINDING_OFF_HINT_NOTE,
        _ => "",
    }
}

pub fn decorate_tool(
    inner: Arc<dyn ApexCoreTool>,
    desc: String,
    schema: Value,
) -> Arc<dyn ApexCoreTool> {
    let read_only = inner.is_read_only();
    let concurrency_safe = inner.is_concurrency_safe();
    let accepts_raw_input = inner.accepts_raw_input();
    let name = inner.name().to_string();
    Arc::new(ApexSpecTool {
        name,
        description: desc,
        input_schema: schema,
        read_only,
        concurrency_safe,
        accepts_raw_input,
        run: Arc::new(move |input, tc| inner.call(input, tc)),
    })
}

pub fn strip_traffic_parameters(schema: &mut Value) {
    let Some(obj) = schema.as_object_mut() else {
        return;
    };
    if let Some(props) = obj.get_mut("properties").and_then(|v| v.as_object_mut()) {
        props.remove("traffic_refs");
        props.remove("evidence_hint_id");
        if let Some(hints) = props.get_mut("hints").and_then(|v| v.as_object_mut()) {
            if let Some(items) = hints.get_mut("items") {
                strip_traffic_parameters(items);
            }
        }
    }
    if let Some(req) = obj.get_mut("required").and_then(|v| v.as_array_mut()) {
        req.retain(|k| {
            k.as_str()
                .is_none_or(|s| s != "traffic_refs" && s != "evidence_hint_id")
        });
    }
}

pub fn hint_traffic_schema() -> Value {
    let mut item_props = Map::new();
    item_props.insert("traffic_id".to_string(), str_prop("real traffic ID"));
    item_props.insert(
        "role".to_string(),
        str_prop("baseline / proof / verification / supporting"),
    );
    item_props.insert(
        "note".to_string(),
        str_prop("which conclusion this traffic supports"),
    );
    json!({
        "type": "array",
        "description": "Optional: verified traffic references corresponding to the specific vulnerability in this hint, order preserved; after handoff, report_finding can carry these references via evidence_hint_id.",
        "items": obj_schema(item_props, &["traffic_id"]),
    })
}

pub fn finding_workflow_tools(
    agent_key: &str,
    tools: Vec<Arc<dyn ApexCoreTool>>,
) -> (Vec<Arc<dyn ApexCoreTool>>, String) {
    let capture_off = traffic_capture_explicitly_off();
    if !finding_traffic_binding_enabled() {
        let mut out = Vec::with_capacity(tools.len());
        for tool in tools {
            let tname = tool.name().to_string();
            if tname == "bind_finding_traffic" {
                continue;
            }
            if agent_key == "reporter"
                && matches!(
                    tname.as_str(),
                    "traffic_search" | "traffic_get" | "traffic_blob" | "traffic_messages"
                )
            {
                continue;
            }
            let mut desc = tool.description().to_string();
            let mut schema = tool.input_schema();
            let mut decorated = false;
            if matches!(tname.as_str(), "report_finding" | "add_hint" | "add_task_hint") {
                strip_traffic_parameters(&mut schema);
                decorated = true;
            }
            let cap_note = traffic_capture_off_tool_note(&tname, capture_off);
            if !cap_note.is_empty() {
                desc.push_str(cap_note);
                decorated = true;
            }
            let bind_note = finding_binding_off_tool_note(&tname);
            if !bind_note.is_empty() {
                desc.push_str(bind_note);
                decorated = true;
            }
            if decorated {
                out.push(decorate_tool(tool, desc, schema));
            } else {
                out.push(tool);
            }
        }
        return (out, String::new());
    }

    let mut has = std::collections::HashSet::new();
    let mut out = Vec::with_capacity(tools.len());
    for tool in tools {
        let tname = tool.name().to_string();
        has.insert(tname.clone());
        let mut note = match tname.as_str() {
            "report_finding" => "\nBy default the report agent verifies and binds traffic before writing the report. The reporter keeps verification commands, key output, any known real traffic IDs and their purpose in evidence, so the report agent can check them against the execution records; no extra packet capture is needed for binding. Explicit immediate binding is still supported: traffic_refs or evidence_hint_id may submit already-verified references, the latter reading the structured references of the given hint in this task; if either is invalid the whole report fails. A finding without bound traffic stays recorded and visible, but cannot close a goal via prove_goal until verified traffic matching its asset host is bound (non-HTTP goals close via a fact backed by a recorded operator message). The returned finding_id and finding_node_id denote the standalone record and the exploration node respectively.".to_string(),
            "add_hint" | "add_task_hint" => "\nWhen handing off a confirmed vulnerability, keep the verified traffic's IDs, purpose, notes, and order in the corresponding hint's traffic_refs (top-level for a single hint, inside the corresponding hints element for a batch), and state in text exactly which vulnerability it proves. The caller must not hand off only text while dropping existing traffic references. Unverified candidates must not be passed as evidence.".to_string(),
            "get_finding_traffic"
            | "bind_finding_traffic"
            | "list_findings"
            | "list_task_findings"
            | "node_detail"
            | "get_task_node_detail"
            | "update_finding_report" => FINDING_ID_GUIDANCE.to_string(),
            _ => String::new(),
        };
        let cap_note = traffic_capture_off_tool_note(&tname, capture_off);
        if !cap_note.is_empty() {
            note.push_str(cap_note);
        }
        if !note.is_empty() {
            let desc = format!("{}{}", tool.description(), note);
            let schema = tool.input_schema();
            out.push(decorate_tool(tool, desc, schema));
        } else {
            out.push(tool);
        }
    }

    let mut guidance = String::new();
    if has.contains("report_finding") || has.contains("add_task_hint") || has.contains("add_hint") {
        guidance.push_str("\n\n**Traffic evidence handoff (optional)**: automatic binding is done by default by the report agent after the vulnerability is stored and before the report is written. Reporters should keep verification commands, key output, known real traffic IDs and their purpose in evidence, with the intent_id in the task, so the report agent can trace them; no extra packet capture is needed for binding. When Auto / Planner reports on someone's behalf, do not drop the executor's existing references. add_hint / add_task_hint can hand off via traffic_refs; explicit immediate binding via report_finding's traffic_refs / evidence_hint_id is still supported. For TCP or no-capture cases, register normally — do not guess IDs, and do not re-probe just to capture packets.");
        if has.contains("add_task_hint") && !has.contains("add_hint") {
            guidance.push_str("\nWhen a platform conversation has no task context, do not call report_finding directly; hand off via add_task_hint to the existing corresponding task, let the task agent register it, and verify the result with list_task_findings.");
        }
        if has.contains("prove_goal") || has.contains("goal_met") {
            guidance.push_str("\nBefore judging a goal complete, finish reporting/handing off the evidence at hand. A finding only closes a goal via prove_goal once it has at least one server-verified bound traffic_ref matching its asset host (an unbound finding stays recorded and visible, and non-HTTP goals close via a fact backed by a recorded operator message). Do not end the task or cancel Workers while evidence binding is still pending.");
        }
    }
    if has.contains("update_finding_report")
        && has.contains("bind_finding_traffic")
        && has.contains("get_finding_traffic")
    {
        guidance.push_str("\n\n**Auto-link traffic before reporting (enabled)**: you are responsible for verifying and binding traffic for the vulnerability that triggered this run, then writing the report. First obtain the unambiguous finding_id and finding_node_id from the report_finding return JSON or get_task_node_detail / list_task_findings. Read the vulnerability details, the corresponding intent's execution records, and the existing evidence list, preferring the real IDs handed off by the reporter. If this verification is HTTP and the traffic tools are available, use traffic_search to filter candidates, then traffic_get to verify item by item that the request/response truly supports the vulnerability; domains and times are only for filtering and do not prove attribution. Bind the confirmed evidence in reproduction order via bind_finding_traffic(finding_id, traffic_refs), choosing baseline / proof / verification / supporting and stating the purpose. Operate only on this vulnerability — do not recreate vulnerabilities or re-probe the target. After a successful bind, call get_finding_traffic again for the latest version, read the bodies you need, then pass the version you actually read as evidence_version to update_finding_report (whose finding_id parameter still takes finding_node_id). Do not re-append existing bindings. For TCP, no-capture, unavailable tools, or no exact match, skip auto-binding, write the report from textual/command evidence with the reason stated, and never guess to force traffic in. Do not claim success when binding fails; keep the existing evidence and explain in the report why nothing was bound.");
    }
    if has.contains("update_finding_report") {
        guidance.push_str(FINDING_VERIFICATION_GUIDANCE);
    }
    if !guidance.is_empty()
        || has.contains("get_finding_traffic")
        || has.contains("update_finding_report")
    {
        guidance.push_str(FINDING_ID_GUIDANCE);
    }
    (out, guidance)
}

pub fn finding_refs_from_hint(
    ts: &ApexExplorationStore,
    hint_id: i64,
    explicit: Vec<ApexTrafficRef>,
) -> anyhow::Result<Vec<ApexTrafficRef>> {
    if hint_id <= 0 {
        return normalize_traffic_refs(explicit);
    }
    let Some(n) = ts.get_node(hint_id)? else {
        anyhow::bail!(
            "{}: evidence_hint_id={} must be a hint node of this task (inherited hints cannot be bound directly)",
            ERR_EVIDENCE_HINT_NOT_FOUND,
            hint_id
        );
    };
    if n.kind != KIND_HINT {
        anyhow::bail!(
            "{}: evidence_hint_id={} must be a hint node of this task (inherited hints cannot be bound directly)",
            ERR_EVIDENCE_HINT_NOT_FOUND,
            hint_id
        );
    }
    let mut combined = explicit;
    if let Some(arr) = n.payload.get("traffic_refs").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(r) = ApexTrafficRef::from_json(item) {
                combined.push(r);
            }
        }
    }
    normalize_traffic_refs(combined)
}
