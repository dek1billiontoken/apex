use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, RwLock};

use serde_json::{Map, Value, json};

use crate::core::{
    id_prop, int_prop, obj_schema, str_prop, ApexAssetStore, ApexCompanyStore, ApexCoreTool,
    ApexExplorationStore, ApexFactItem, ApexIntentItem, ApexNode, ApexRecordFindingInput,
    ApexSpecTool, ApexToolResult, ApexTrafficRef, KIND_FACT, KIND_FINDING,
    KIND_GOAL, KIND_HINT, KIND_INTENT, REL_DERIVED_FROM, REL_PROVES,
};
use crate::layer5::finding_fingerprint::fingerprint_duplicate;
use crate::layer5::finding_recorder::ApexFindingRecorder;
use crate::layer5::triage::ApexTriageClient;
use crate::layer6::network_access::network_access_tool;
use crate::layer7::knowledge_tool::knowledge_lookup_tool;
use crate::layer7::tools_creds::{list_task_credentials_tool, save_task_credential_tool};
use crate::layer7::tools_digest::{cold_digests_recent, expand_digest_tool, hidden_members_for};
use crate::layer7::tools_ghidra::{
    ghidra_analyze_tool, ghidra_attack_surface_tool, ghidra_decompile_tool,
    ghidra_functions_tool, ghidra_job_tool, ghidra_status_tool, ghidra_strings_tool,
};

pub const STAGNATION_MIN_REPEATS: usize = 3;
pub const FACTS_PAGE_SIZE: usize = 20;
pub const TOOL_PAGE_MAX: usize = 100;
pub const TOOL_OFFSET_MAX: i64 = 1_000_000;
pub const TOOL_PAGE_INDEX_MAX: i64 = 10_000;
pub const FACT_SUMMARY_MAX: usize = 160;

pub const FACT_SOURCE_TARGET_RESPONSE: &str = "target_response";
pub const FACT_SOURCE_TOOL_OUTPUT: &str = "tool_output";
pub const FACT_SOURCE_THIRD_PARTY_INTEL: &str = "third_party_intel";
pub const FACT_SOURCE_OPERATOR_INPUT: &str = "operator_input";
pub const FACT_SOURCE_INFERENCE: &str = "inference";

pub const FACT_PROVENANCE_RECORDED: &str = "recorded_activity";
pub const FACT_PROVENANCE_OPERATOR: &str = "operator_input";
pub const FACT_PROVENANCE_UNVERIFIED: &str = "unverified";

pub trait ApexEnrichTrigger: Send + Sync {
    fn resolve_domain(&self, id: i64, host: &str);
    fn probe_site(&self, id: i64, url: &str);
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApexWriteCounts {
    pub facts: usize,
    pub assets: usize,
    pub findings: usize,
}

impl ApexWriteCounts {
    pub fn total(&self) -> usize {
        self.facts + self.assets + self.findings
    }
}

impl fmt::Display for ApexWriteCounts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "facts={} assets={} findings={}",
            self.facts, self.assets, self.findings
        )
    }
}

pub fn normalize_direction(summary: &str) -> String {
    let collapsed: String = summary.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut out = String::with_capacity(collapsed.len());
    let mut digit = false;
    for ch in collapsed.to_lowercase().chars() {
        if ch.is_ascii_digit() {
            if !digit {
                out.push('#');
            }
            digit = true;
            continue;
        }
        digit = false;
        out.push(ch);
    }
    out
}

pub fn detect_stagnation(done: &[ApexNode], findings: &[ApexNode]) -> Vec<Value> {
    struct Dir {
        first_id: i64,
        repeats: usize,
        summary: String,
    }
    let mut dirs: HashMap<String, Dir> = HashMap::new();
    let mut order: Vec<String> = Vec::new();
    for n in done {
        let summ = n
            .payload
            .get("summary")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if summ.trim().is_empty() {
            continue;
        }
        let fp = normalize_direction(summ);
        if fp.is_empty() {
            continue;
        }
        if let Some(d) = dirs.get_mut(&fp) {
            if n.id < d.first_id {
                d.first_id = n.id;
                d.summary = summ.to_string();
            }
            d.repeats += 1;
        } else {
            order.push(fp.clone());
            dirs.insert(
                fp,
                Dir {
                    first_id: n.id,
                    repeats: 1,
                    summary: summ.to_string(),
                },
            );
        }
    }
    let mut out = Vec::new();
    for fp in order {
        let Some(d) = dirs.get(&fp) else {
            continue;
        };
        if d.repeats < STAGNATION_MIN_REPEATS {
            continue;
        }
        if findings.iter().any(|f| f.id > d.first_id) {
            continue;
        }
        out.push(json!({
            "direction": d.summary,
            "repeats": d.repeats,
            "since": d.first_id,
        }));
        if out.len() >= 3 {
            break;
        }
    }
    out
}

pub fn compact_intents(
    ns: &[ApexNode],
    parents_of: &HashMap<i64, Vec<i64>>,
    yields_of: &HashMap<i64, Vec<i64>>,
) -> Vec<Value> {
    ns.iter()
        .map(|n| {
            let mut m = Map::new();
            m.insert("id".to_string(), json!(n.id));
            m.insert(
                "summary".to_string(),
                n.payload.get("summary").cloned().unwrap_or(Value::Null),
            );
            m.insert("state".to_string(), json!(n.state));
            if n.inherited {
                m.insert("source_task_id".to_string(), json!(n.source_task_id));
                m.insert("inherited".to_string(), json!(true));
            }
            if let Some(tg) = n.payload.get("asset_ids").filter(|v| !v.is_null()) {
                m.insert("asset_ids".to_string(), tg.clone());
            } else if let Some(tg) = n.payload.get("target_ids").filter(|v| !v.is_null()) {
                m.insert("asset_ids".to_string(), tg.clone());
            } else if let Some(tg) = n.payload.get("target_id").filter(|v| !v.is_null()) {
                m.insert("asset_ids".to_string(), json!([tg]));
            }
            if let Some(ps) = parents_of.get(&n.id).filter(|v| !v.is_empty()) {
                m.insert("parents".to_string(), json!(ps));
            }
            if let Some(ys) = yields_of.get(&n.id).filter(|v| !v.is_empty()) {
                m.insert("yields".to_string(), json!(ys));
            }
            Value::Object(m)
        })
        .collect()
}

pub fn compact_node(n: &ApexNode) -> Value {
    let mut m = Map::new();
    m.insert("id".to_string(), json!(n.id));
    m.insert("kind".to_string(), json!(n.kind));
    m.insert("state".to_string(), json!(n.state));
    if !n.worker.is_empty() {
        m.insert("worker".to_string(), json!(n.worker));
    }
    if let Some(s) = n.payload.get("summary").and_then(|v| v.as_str()) {
        m.insert("summary".to_string(), json!(s));
    }
    if let Some(s) = n.payload.get("source").and_then(|v| v.as_str()) {
        m.insert("source".to_string(), json!(s));
    }
    if n.inherited {
        m.insert("source_task_id".to_string(), json!(n.source_task_id));
        m.insert("inherited".to_string(), json!(true));
    }
    Value::Object(m)
}

pub fn compact_fact(n: &ApexNode) -> Value {
    let mut val = compact_node(n);
    if let Some(obj) = val.as_object_mut() {
        if let Some(s) = obj.get("summary").and_then(|v| v.as_str()).map(|s| s.to_string()) {
            let chars: Vec<char> = s.chars().collect();
            if chars.len() > FACT_SUMMARY_MAX {
                let trunc: String = chars[..FACT_SUMMARY_MAX].iter().collect();
                obj.insert("summary".to_string(), json!(format!("{}…", trunc)));
                obj.insert("summary_truncated".to_string(), json!(true));
            }
        }
    }
    val
}

pub fn compact_finding(n: &ApexNode) -> Value {
    let mut m = Map::new();
    m.insert("id".to_string(), json!(n.id));
    m.insert("state".to_string(), json!(n.state));
    for k in ["vulnclass", "name", "severity", "summary", "status"] {
        if let Some(v) = n.payload.get(k).filter(|x| !x.is_null()) {
            m.insert(k.to_string(), v.clone());
        }
    }
    if n.inherited {
        m.insert("source_task_id".to_string(), json!(n.source_task_id));
        m.insert("inherited".to_string(), json!(true));
    }
    Value::Object(m)
}

pub fn finding_payload_status(n: &ApexNode) -> String {
    n.payload
        .get("status")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

pub fn finding_triage_blocks_goal(status: &str) -> bool {
    matches!(status, "false_positive" | "duplicate" | "ignored")
}

pub fn count_actionable_findings(nodes: &[ApexNode]) -> usize {
    nodes
        .iter()
        .filter(|n| !finding_triage_blocks_goal(&finding_payload_status(n)))
        .count()
}

pub fn normalize_fact_source(s: &str) -> anyhow::Result<String> {
    let norm = s.trim().to_ascii_lowercase();
    if norm.is_empty() {
        return Ok(FACT_SOURCE_INFERENCE.to_string());
    }
    let valid = [
        FACT_SOURCE_TARGET_RESPONSE,
        FACT_SOURCE_TOOL_OUTPUT,
        FACT_SOURCE_THIRD_PARTY_INTEL,
        FACT_SOURCE_OPERATOR_INPUT,
        FACT_SOURCE_INFERENCE,
    ];
    if valid.contains(&norm.as_str()) {
        Ok(norm)
    } else {
        anyhow::bail!(
            "source {:?} is not valid: use one of {} (omit it for inference)",
            s,
            valid.join(", ")
        )
    }
}

pub fn clamp_tool_limit(n: i64, def: i64) -> usize {
    if n <= 0 {
        def as usize
    } else if n > TOOL_PAGE_MAX as i64 {
        TOOL_PAGE_MAX
    } else {
        n as usize
    }
}

pub fn first_line(s: &str, max_chars: usize) -> String {
    let line = s.lines().next().unwrap_or("").trim();
    let chars: Vec<char> = line.chars().collect();
    if chars.len() <= max_chars {
        line.to_string()
    } else {
        let mut out: String = chars[..max_chars].iter().collect();
        out.push('…');
        out
    }
}

pub fn parse_id(v: Option<&Value>) -> i64 {
    let Some(val) = v else { return 0 };
    if let Some(n) = val.as_i64() {
        return n;
    }
    if let Some(s) = val.as_str() {
        return s.trim().parse::<i64>().unwrap_or(0);
    }
    0
}

pub fn parse_id_list(v: Option<&Value>) -> Vec<i64> {
    let Some(arr) = v.and_then(|x| x.as_array()) else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|x| {
            let id = parse_id(Some(x));
            if id > 0 { Some(id) } else { None }
        })
        .collect()
}

pub fn json_result(v: &Value) -> anyhow::Result<ApexToolResult> {
    ApexToolResult::json(v)
}

pub type NotifyFn = Arc<dyn Fn() + Send + Sync>;
pub type NotifyFindingFn = Arc<dyn Fn(i64, &str) + Send + Sync>;
pub type NotifyGoalFn = Arc<dyn Fn(&[String]) + Send + Sync>;
pub type NotifyHintFn = Arc<dyn Fn(&str, &[String]) + Send + Sync>;
pub type KillWorkFn = Arc<dyn Fn(i64) -> anyhow::Result<()> + Send + Sync>;
pub type SteerWorkFn = Arc<dyn Fn(i64, &str) -> anyhow::Result<()> + Send + Sync>;

#[derive(Default)]
struct ApexToolSetState {
    ts: Option<Arc<ApexExplorationStore>>,
    as_store: Option<Arc<ApexAssetStore>>,
    cs_store: Option<Arc<ApexCompanyStore>>,
    finding_recorder: Option<Arc<dyn ApexFindingRecorder>>,
    triage: Option<Arc<dyn ApexTriageClient>>,
    enrich: Option<Arc<dyn ApexEnrichTrigger>>,
    worker: String,
    task_id: i64,
    coverage_disabled: bool,
    work_base: String,
    owner_node: i64,
    goal_met: bool,
    reason: String,
    writes: ApexWriteCounts,
    kill_work: Option<KillWorkFn>,
    steer_work: Option<SteerWorkFn>,
    notify: Option<NotifyFn>,
    notify_finding: Option<NotifyFindingFn>,
    resume_task: Option<NotifyFn>,
    notify_goal: Option<NotifyGoalFn>,
    notify_hint: Option<NotifyHintFn>,
}

#[derive(Clone)]
pub struct ApexToolSet {
    inner: Arc<RwLock<ApexToolSetState>>,
}

impl ApexToolSet {
    pub fn new(ts: Option<Arc<ApexExplorationStore>>, worker: &str) -> Self {
        let task_id = ts.as_ref().and_then(|s| s.task_id().ok()).unwrap_or(0);
        Self {
            inner: Arc::new(RwLock::new(ApexToolSetState {
                ts,
                worker: worker.to_string(),
                task_id,
                ..Default::default()
            })),
        }
    }

    pub fn exploration_store(&self) -> Option<Arc<ApexExplorationStore>> {
        self.inner.read().unwrap().ts.clone()
    }

    pub fn asset_store(&self) -> Option<Arc<ApexAssetStore>> {
        self.inner.read().unwrap().as_store.clone()
    }

    pub fn company_store(&self) -> Option<Arc<ApexCompanyStore>> {
        self.inner.read().unwrap().cs_store.clone()
    }

    pub fn set_asset_store(
        &self,
        as_store: Option<Arc<ApexAssetStore>>,
        cs_store: Option<Arc<ApexCompanyStore>>,
    ) {
        let mut st = self.inner.write().unwrap();
        st.as_store = as_store;
        st.cs_store = cs_store;
    }

    pub fn set_finding_recorder(&self, r: Option<Arc<dyn ApexFindingRecorder>>) {
        self.inner.write().unwrap().finding_recorder = r;
    }

    pub fn set_triage(&self, t: Option<Arc<dyn ApexTriageClient>>) {
        self.inner.write().unwrap().triage = t;
    }

    pub fn set_enrich(&self, e: Option<Arc<dyn ApexEnrichTrigger>>) {
        self.inner.write().unwrap().enrich = e;
    }

    pub fn set_task_id(&self, id: i64) {
        self.inner.write().unwrap().task_id = id;
    }

    pub fn task_id(&self) -> i64 {
        self.inner.read().unwrap().task_id
    }

    pub fn set_owner_node(&self, id: i64) {
        self.inner.write().unwrap().owner_node = id;
    }

    pub fn owner_node(&self) -> i64 {
        self.inner.read().unwrap().owner_node
    }

    pub fn set_work_base(&self, base: &str) {
        self.inner.write().unwrap().work_base = base.to_string();
    }

    pub fn work_base(&self) -> String {
        self.inner.read().unwrap().work_base.clone()
    }

    pub fn worker_name(&self) -> String {
        self.inner.read().unwrap().worker.clone()
    }

    pub fn set_coverage_enabled(&self, enabled: bool) {
        self.inner.write().unwrap().coverage_disabled = !enabled;
    }

    pub fn coverage_disabled(&self) -> bool {
        self.inner.read().unwrap().coverage_disabled
    }

    pub fn drop_coverage_tools(&self, tools: Vec<Arc<dyn ApexCoreTool>>) -> Vec<Arc<dyn ApexCoreTool>> {
        if !self.coverage_disabled() {
            return tools;
        }
        tools
            .into_iter()
            .filter(|t| !matches!(t.name(), "list_untested_assets" | "record_coverage"))
            .collect()
    }

    pub fn set_notify(&self, f: Option<NotifyFn>) {
        self.inner.write().unwrap().notify = f;
    }

    pub fn set_notify_finding(&self, f: Option<NotifyFindingFn>) {
        self.inner.write().unwrap().notify_finding = f;
    }

    pub fn set_resume_task(&self, f: Option<NotifyFn>) {
        self.inner.write().unwrap().resume_task = f;
    }

    pub fn set_notify_goal(&self, f: Option<NotifyGoalFn>) {
        self.inner.write().unwrap().notify_goal = f;
    }

    pub fn set_notify_hint(&self, f: Option<NotifyHintFn>) {
        self.inner.write().unwrap().notify_hint = f;
    }

    pub fn set_kill_work(&self, f: Option<KillWorkFn>) {
        self.inner.write().unwrap().kill_work = f;
    }

    pub fn set_steer_work(&self, f: Option<SteerWorkFn>) {
        self.inner.write().unwrap().steer_work = f;
    }

    pub fn trigger_notify(&self) {
        let f = self.inner.read().unwrap().notify.clone();
        if let Some(cb) = f {
            cb();
        }
    }

    pub fn writes(&self) -> ApexWriteCounts {
        self.inner.read().unwrap().writes.clone()
    }

    pub fn inc_asset_writes(&self) {
        self.inner.write().unwrap().writes.assets += 1;
    }

    pub fn inc_fact_writes(&self) {
        self.inner.write().unwrap().writes.facts += 1;
    }

    pub fn inc_finding_writes(&self) {
        self.inner.write().unwrap().writes.findings += 1;
    }

    pub fn goal_met_flag(&self) -> bool {
        self.inner.read().unwrap().goal_met
    }

    pub fn goal_met_reason(&self) -> String {
        self.inner.read().unwrap().reason.clone()
    }

    pub fn anchor_owner(&self, asset_id: i64) {
        let st = self.inner.read().unwrap();
        if let Some(ts) = &st.ts {
            if st.owner_node > 0 && asset_id > 0 {
                let _ = ts.link(st.owner_node, "anchors", asset_id);
            }
        }
    }

    pub fn graph_overview_data(&self) -> Value {
        let Some(ts) = self.exploration_store() else {
            return json!({});
        };
        let goals = ts.list_by_kind(KIND_GOAL, 100).unwrap_or_default();
        let gsum: Vec<Value> = goals
            .iter()
            .filter_map(|g| {
                let text = g.payload.get("text").and_then(|v| v.as_str()).unwrap_or("").trim();
                if text.is_empty() {
                    return None;
                }
                Some(json!({ "id": g.id, "state": g.state, "text": text }))
            })
            .collect();

        let hints = ts.list_by_kind(KIND_HINT, 50).unwrap_or_default();
        let hsum: Vec<Value> = hints
            .iter()
            .map(|h| {
                json!({
                    "id": h.id,
                    "state": h.state,
                    "text": h.payload.get("text").cloned().unwrap_or(Value::Null),
                    "worker": h.worker,
                })
            })
            .collect();

        let intents = ts.list_by_kind(KIND_INTENT, 300).unwrap_or_default();
        let mut open_intents = Vec::new();
        let mut running_intents = Vec::new();
        let mut done_intents = Vec::new();
        let covered = hidden_members_for(&ts);

        for n in intents {
            match n.state.as_str() {
                "open" => open_intents.push(n),
                "running" => running_intents.push(n),
                "done" | "blocked" | "exhausted" => {
                    if !covered.contains(&n.id) {
                        done_intents.push(n);
                    }
                }
                _ => {}
            }
        }
        let parents_of = HashMap::new();
        let yields_of = HashMap::new();

        let vuln_nodes = ts.list_by_kind(KIND_FINDING, 1000).unwrap_or_default();
        let fact_nodes = ts.list_by_kind(KIND_FACT, 1000).unwrap_or_default();

        let mut out = Map::new();
        out.insert("goals".to_string(), json!(gsum));
        out.insert("hints".to_string(), json!(hsum));
        out.insert(
            "open_intents".to_string(),
            json!(compact_intents(&open_intents, &parents_of, &yields_of)),
        );
        out.insert(
            "running_intents".to_string(),
            json!(compact_intents(&running_intents, &parents_of, &yields_of)),
        );
        out.insert("frontier_open".to_string(), json!(open_intents.len()));
        out.insert("done_intents_total".to_string(), json!(done_intents.len()));
        let recent_done: Vec<ApexNode> = done_intents.iter().take(12).cloned().collect();
        out.insert(
            "recent_done_intents".to_string(),
            json!(compact_intents(&recent_done, &parents_of, &yields_of)),
        );
        out.insert(
            "findings_total".to_string(),
            json!(count_actionable_findings(&vuln_nodes)),
        );
        out.insert("facts".to_string(), json!(fact_nodes.len()));

        let stale = detect_stagnation(&done_intents, &vuln_nodes);
        if !stale.is_empty() {
            out.insert(
                "stagnation_warning".to_string(),
                json!({
                    "directions": stale,
                    "instruction": "these directions were dispatched repeatedly with zero findings produced since their first attempt — do NOT re-dispatch the same approach again",
                }),
            );
        }

        let finding_list: Vec<Value> = vuln_nodes
            .iter()
            .take(10)
            .map(compact_finding)
            .collect();
        out.insert("finding_list".to_string(), json!(finding_list));

        let recent_facts: Vec<Value> = fact_nodes
            .iter()
            .filter(|n| !covered.contains(&n.id))
            .take(20)
            .map(compact_fact)
            .collect();
        out.insert("recent_facts".to_string(), json!(recent_facts));

        let (cds, more) = cold_digests_recent(&ts, 15);
        if !cds.is_empty() {
            out.insert("cold_digests".to_string(), json!(cds));
            if !more.is_empty() {
                out.insert("cold_digests_more".to_string(), json!(more));
            }
        }

        Value::Object(out)
    }

    pub fn record_one_fact(
        &self,
        item: &ApexFactItem,
        default_intent: i64,
    ) -> anyhow::Result<i64> {
        let Some(ts) = self.exploration_store() else {
            anyhow::bail!("exploration store not initialized");
        };
        if item.summary.trim().is_empty() {
            anyhow::bail!(
                "summary must not be empty: every fact, including each batch item, requires its own one-sentence summary"
            );
        }
        let source = normalize_fact_source(&item.source)?;
        let intent = if item.intent_id > 0 {
            item.intent_id
        } else {
            default_intent
        };
        if intent > 0 {
            let n = ts.get_node(intent)?;
            if n.as_ref().is_none_or(|node| node.kind != KIND_INTENT) {
                anyhow::bail!("intent_id must be an intent of this task");
            }
        }
        let mut payload = Map::new();
        payload.insert("summary".to_string(), json!(item.summary));
        payload.insert("source".to_string(), json!(source));
        if !item.checkpoint.trim().is_empty() {
            payload.insert("checkpoint".to_string(), json!(item.checkpoint));
        }
        if !item.revisit_condition.trim().is_empty() {
            payload.insert("revisit_condition".to_string(), json!(item.revisit_condition));
        }
        if !item.test_dimension.trim().is_empty() {
            payload.insert("test_dimension".to_string(), json!(item.test_dimension));
        }
        if !item.detail.is_empty() {
            payload.insert("detail".to_string(), json!(item.detail));
        }
        if item.supersedes > 0 {
            payload.insert("supersedes".to_string(), json!(item.supersedes));
        }
        let conf = if item.confidence.trim().is_empty() {
            "inferred"
        } else {
            item.confidence.trim()
        };
        payload.insert("confidence".to_string(), json!(conf));
        payload.insert(
            "provenance".to_string(),
            json!(FACT_PROVENANCE_RECORDED),
        );

        let anchors: Vec<i64> = item.asset_ids.clone();
        let worker = self.worker_name();
        let id = ts.add_node(
            KIND_FACT,
            Value::Object(payload),
            5,
            "confirmed",
            &worker,
            anchors,
        )?;
        if intent > 0 {
            let _ = ts.link(intent, "yields", id);
        }
        self.inc_fact_writes();
        Ok(id)
    }

    pub fn add_one_intent(&self, it: &ApexIntentItem) -> anyhow::Result<i64> {
        let Some(ts) = self.exploration_store() else {
            anyhow::bail!("exploration store not initialized");
        };
        if it.summary.trim().is_empty() {
            anyhow::bail!("summary must not be empty");
        }
        let priority = if it.priority == 0 { 5 } else { it.priority };
        let mut payload = Map::new();
        payload.insert("summary".to_string(), json!(it.summary));
        payload.insert("priority".to_string(), json!(priority));
        if !it.asset_ids.is_empty() {
            payload.insert("asset_ids".to_string(), json!(it.asset_ids));
        }
        if it.hypothesis_id > 0 {
            payload.insert("hypothesis_id".to_string(), json!(it.hypothesis_id));
        }
        if !it.reopen_reason.is_empty() {
            payload.insert("reopen_reason".to_string(), json!(it.reopen_reason));
        }
        let id = ts.add_node(
            KIND_INTENT,
            Value::Object(payload),
            priority as i64,
            "open",
            "planner",
            it.asset_ids.clone(),
        )?;
        if it.hypothesis_id > 0 {
            let _ = ts.link(it.hypothesis_id, REL_DERIVED_FROM, id);
        }
        Ok(id)
    }

    // ---- Tool builders ----

    pub fn network_access(&self) -> Arc<dyn ApexCoreTool> {
        network_access_tool(self.task_id(), self.asset_store(), None)
    }

    pub fn knowledge_lookup(&self) -> Arc<dyn ApexCoreTool> {
        knowledge_lookup_tool()
    }

    pub fn expand_digest(&self) -> Arc<dyn ApexCoreTool> {
        expand_digest_tool(self.exploration_store())
    }

    pub fn save_task_credential(&self) -> Arc<dyn ApexCoreTool> {
        save_task_credential_tool(self.exploration_store(), self.task_id())
    }

    pub fn list_task_credentials(&self) -> Arc<dyn ApexCoreTool> {
        list_task_credentials_tool(self.exploration_store(), self.task_id())
    }

    pub fn ghidra_status(&self) -> Arc<dyn ApexCoreTool> {
        ghidra_status_tool()
    }

    pub fn ghidra_analyze(&self) -> Arc<dyn ApexCoreTool> {
        ghidra_analyze_tool(self.work_base())
    }

    pub fn ghidra_job(&self) -> Arc<dyn ApexCoreTool> {
        ghidra_job_tool()
    }

    pub fn ghidra_functions(&self) -> Arc<dyn ApexCoreTool> {
        ghidra_functions_tool()
    }

    pub fn ghidra_decompile(&self) -> Arc<dyn ApexCoreTool> {
        ghidra_decompile_tool()
    }

    pub fn ghidra_strings(&self) -> Arc<dyn ApexCoreTool> {
        ghidra_strings_tool()
    }

    pub fn ghidra_attack_surface(&self) -> Arc<dyn ApexCoreTool> {
        ghidra_attack_surface_tool()
    }

    pub fn graph_overview(&self) -> Arc<dyn ApexCoreTool> {
        let ts = self.clone();
        Arc::new(ApexSpecTool {
            name: "graph_overview".to_string(),
            description: "(Exploration graph) distilled situational summary: asset counts, frontier, findings, hints.".to_string(),
            input_schema: obj_schema(Map::new(), &[]),
            read_only: true,
            concurrency_safe: true,
            accepts_raw_input: false,
            run: Arc::new(move |_input, _tc| {
                if ts.exploration_store().is_none() {
                    return Ok(ApexToolResult::errorf(
                        "graph_overview requires a task context (exploration graph)",
                    ));
                }
                json_result(&ts.graph_overview_data())
            }),
        })
    }

    pub fn list_findings(&self) -> Arc<dyn ApexCoreTool> {
        let ts = self.clone();
        Arc::new(ApexSpecTool {
            name: "list_findings".to_string(),
            description: "List the [confirmed findings] of this task and directly related tasks.".to_string(),
            input_schema: obj_schema(Map::new(), &[]),
            read_only: true,
            concurrency_safe: true,
            accepts_raw_input: false,
            run: Arc::new(move |_input, _tc| {
                let Some(store) = ts.exploration_store() else {
                    return Ok(ApexToolResult::errorf(
                        "list_findings requires a task context (exploration graph)",
                    ));
                };
                let f = store.list_by_kind_with_sources(KIND_FINDING, 500)?;
                let out: Vec<Value> = f.iter().map(compact_finding).collect();
                json_result(&Value::Array(out))
            }),
        })
    }

    pub fn list_facts(&self) -> Arc<dyn ApexCoreTool> {
        let mut props = Map::new();
        props.insert("limit".to_string(), int_prop("number of entries to return, default 20, max 100"));
        props.insert("before".to_string(), int_prop("pagination cursor"));
        props.insert("q".to_string(), str_prop("filter facts by summary keyword"));
        let ts = self.clone();
        Arc::new(ApexSpecTool {
            name: "list_facts".to_string(),
            description: "Page through the [exploration facts/conclusions] of this task and directly related tasks, newest first.".to_string(),
            input_schema: obj_schema(props, &[]),
            read_only: true,
            concurrency_safe: true,
            accepts_raw_input: false,
            run: Arc::new(move |input, _tc| {
                let Some(store) = ts.exploration_store() else {
                    return Ok(ApexToolResult::errorf(
                        "list_facts requires a task context (exploration graph)",
                    ));
                };
                let limit = clamp_tool_limit(
                    input.get("limit").and_then(|v| v.as_i64()).unwrap_or(0),
                    FACTS_PAGE_SIZE as i64,
                );
                let before = input.get("before").and_then(|v| v.as_i64()).unwrap_or(0);
                let q = input.get("q").and_then(|v| v.as_str()).unwrap_or("").trim().to_ascii_lowercase();
                let (mut nodes, has_more) = store.list_by_kind_page(KIND_FACT, before, limit)?;
                if !q.is_empty() {
                    nodes.retain(|n| {
                        n.payload
                            .get("summary")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_ascii_lowercase()
                            .contains(&q)
                    });
                }
                let facts: Vec<Value> = nodes.iter().map(compact_fact).collect();
                let mut res = Map::new();
                res.insert("total".to_string(), json!(facts.len()));
                res.insert("facts".to_string(), json!(facts));
                res.insert("has_more".to_string(), json!(has_more));
                if has_more {
                    if let Some(last) = nodes.last() {
                        res.insert("next_before".to_string(), json!(last.id));
                    }
                }
                json_result(&Value::Object(res))
            }),
        })
    }

    pub fn node_detail(&self) -> Arc<dyn ApexCoreTool> {
        let mut props = Map::new();
        props.insert("id".to_string(), id_prop("exploration graph node id"));
        let ts = self.clone();
        Arc::new(ApexSpecTool {
            name: "node_detail".to_string(),
            description: "Fetch the full content of an [exploration graph node] by id.".to_string(),
            input_schema: obj_schema(props, &["id"]),
            read_only: true,
            concurrency_safe: true,
            accepts_raw_input: false,
            run: Arc::new(move |input, _tc| {
                let Some(store) = ts.exploration_store() else {
                    return Ok(ApexToolResult::errorf(
                        "node_detail requires a task context (exploration graph)",
                    ));
                };
                let id = parse_id(input.get("id"));
                if id <= 0 {
                    return Ok(ApexToolResult::errorf("id is required"));
                }
                match store.get_node_with_sources(id)? {
                    Some(n) => json_result(&json!({
                        "id": n.id,
                        "kind": n.kind,
                        "state": n.state,
                        "worker": n.worker,
                        "priority": n.payload.get("priority").cloned().unwrap_or(Value::Null),
                        "payload": n.payload,
                        "anchors": n.anchors,
                    })),
                    None => Ok(ApexToolResult::errorf(format!(
                        "exploration node {} not found",
                        id
                    ))),
                }
            }),
        })
    }

    pub fn add_intent(&self) -> Arc<dyn ApexCoreTool> {
        let mut props = Map::new();
        props.insert("intents".to_string(), json!({"type": "array", "items": {"type": "object"}}));
        props.insert("summary".to_string(), str_prop("one sentence describing this exploration direction"));
        props.insert("asset_ids".to_string(), json!({"type": "array", "items": {"type": "integer"}}));
        props.insert("parent_ids".to_string(), json!({"type": "array", "items": {"type": "integer"}}));
        props.insert("priority".to_string(), int_prop("priority 0-10, default 5"));
        let ts = self.clone();
        Arc::new(ApexSpecTool {
            name: "add_intent".to_string(),
            description: "Generate [exploration directions] into the frontier and link them into the exploration graph.".to_string(),
            input_schema: obj_schema(props, &[]),
            read_only: false,
            concurrency_safe: false,
            accepts_raw_input: false,
            run: Arc::new(move |input, _tc| {
                if ts.exploration_store().is_none() {
                    return Ok(ApexToolResult::errorf(
                        "add_intent requires a task context (exploration graph)",
                    ));
                }
                let batch_arr = input.get("intents").and_then(|v| v.as_array()).cloned();
                let is_batch = batch_arr.as_ref().is_some_and(|a| !a.is_empty());
                let items: Vec<Value> = if is_batch {
                    batch_arr.unwrap_or_default()
                } else {
                    vec![input.clone()]
                };
                let mut ids = Vec::with_capacity(items.len());
                let mut errs = Map::new();
                let mut created_any = false;
                for (i, raw) in items.iter().enumerate() {
                    let it = ApexIntentItem {
                        summary: raw.get("summary").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                        asset_ids: parse_id_list(raw.get("asset_ids")),
                        priority: raw.get("priority").and_then(|v| v.as_i64()).unwrap_or(5) as i32,
                        hypothesis_id: parse_id(raw.get("hypothesis_id")),
                        reopen_reason: raw.get("reopen_reason").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                        consumes: Vec::new(),
                        gains: Vec::new(),
                    };
                    match ts.add_one_intent(&it) {
                        Ok(id) => {
                            ids.push(id);
                            created_any = true;
                        }
                        Err(e) => {
                            ids.push(0);
                            errs.insert(i.to_string(), json!(e.to_string()));
                        }
                    }
                }
                if created_any {
                    if let Some(cb) = ts.inner.read().unwrap().resume_task.clone() {
                        cb();
                    }
                }
                if !is_batch {
                    if let Some(err) = errs.get("0").and_then(|v| v.as_str()) {
                        return Ok(ApexToolResult::errorf(err));
                    }
                    return Ok(ApexToolResult::text(format!("intent created: {}", ids[0])));
                }
                let mut out = Map::new();
                out.insert("ids".to_string(), json!(ids));
                if !errs.is_empty() {
                    out.insert("errors".to_string(), Value::Object(errs));
                }
                json_result(&Value::Object(out))
            }),
        })
    }

    pub fn list_goals(&self) -> Arc<dyn ApexCoreTool> {
        let mut props = Map::new();
        props.insert("state".to_string(), str_prop("open or met"));
        props.insert("page".to_string(), int_prop("page number"));
        props.insert("limit".to_string(), int_prop("limit"));
        let ts = self.clone();
        Arc::new(ApexSpecTool {
            name: "list_goals".to_string(),
            description: "List task goal nodes.".to_string(),
            input_schema: obj_schema(props, &[]),
            read_only: true,
            concurrency_safe: true,
            accepts_raw_input: false,
            run: Arc::new(move |input, _tc| {
                let Some(store) = ts.exploration_store() else {
                    return Ok(ApexToolResult::errorf("list_goals requires a task context"));
                };
                let state_filter = input.get("state").and_then(|v| v.as_str()).unwrap_or("");
                if !state_filter.is_empty() && !matches!(state_filter, "open" | "met") {
                    return Ok(ApexToolResult::errorf("state must be open or met"));
                }
                let goals: Vec<Value> = store
                    .list_by_kind(KIND_GOAL, 200)?
                    .into_iter()
                    .filter(|g| state_filter.is_empty() || g.state == state_filter)
                    .map(|g| json!({ "id": g.id, "state": g.state, "payload": g.payload }))
                    .collect();
                json_result(&json!({ "goals": goals, "total": goals.len() }))
            }),
        })
    }

    pub fn prove_goal(&self) -> Arc<dyn ApexCoreTool> {
        let mut props = Map::new();
        props.insert("goal_id".to_string(), id_prop("goal node id"));
        props.insert("evidence_id".to_string(), id_prop("id of the finding/fact node that proves it"));
        props.insert("reason".to_string(), str_prop("why this evidence satisfies the goal"));
        let ts = self.clone();
        Arc::new(ApexSpecTool {
            name: "prove_goal".to_string(),
            description: "Call when you judge that a finding/fact proves a goal met: links the evidence node to the goal node and marks the goal met.".to_string(),
            input_schema: obj_schema(props, &["goal_id", "evidence_id"]),
            read_only: false,
            concurrency_safe: false,
            accepts_raw_input: false,
            run: Arc::new(move |input, _tc| {
                let Some(store) = ts.exploration_store() else {
                    return Ok(ApexToolResult::errorf("prove_goal requires a task context"));
                };
                let goal_id = parse_id(input.get("goal_id"));
                let ev_id = parse_id(input.get("evidence_id"));
                if goal_id == 0 || ev_id == 0 {
                    return Ok(ApexToolResult::errorf("goal_id and evidence_id are required"));
                }
                let Some(goal_node) = store.get_node(goal_id)? else {
                    return Ok(ApexToolResult::errorf("goal_id must be a goal node of this task"));
                };
                if goal_node.kind != KIND_GOAL {
                    return Ok(ApexToolResult::errorf("goal_id must be a goal node of this task"));
                }
                let Some(ev_node) = store.get_node(ev_id)? else {
                    return Ok(ApexToolResult::errorf("evidence_id must be a fact/finding node of this task"));
                };
                if ev_node.kind != KIND_FACT && ev_node.kind != KIND_FINDING {
                    return Ok(ApexToolResult::errorf("evidence_id must be a fact/finding node of this task"));
                }
                if ev_node.kind == KIND_FINDING {
                    let st = finding_payload_status(&ev_node);
                    if finding_triage_blocks_goal(&st) {
                        return Ok(ApexToolResult::errorf(format!(
                            "prove_goal refused: finding {} has status {:?}",
                            ev_id, st
                        )));
                    }
                }
                let _ = store.link(ev_id, REL_PROVES, goal_id);
                let goals = store.list_by_kind(KIND_GOAL, 1000).unwrap_or_default();
                let all_met = !goals.is_empty() && goals.iter().all(|g| g.id == goal_id || g.state == "met");
                if all_met {
                    let mut st = ts.inner.write().unwrap();
                    st.goal_met = true;
                    st.reason = format!("all {} goals are met (last triggered by goal {})", goals.len(), goal_id);
                    return Ok(ApexToolResult::text(format!(
                        "goal {} marked met; all goals of this task are met — the task is automatically judged complete",
                        goal_id
                    )));
                }
                Ok(ApexToolResult::text(format!("goal {} marked met", goal_id)))
            }),
        })
    }

    pub fn goal_met(&self) -> Arc<dyn ApexCoreTool> {
        let mut props = Map::new();
        props.insert("reason".to_string(), str_prop("grounds for completion"));
        let ts = self.clone();
        Arc::new(ApexSpecTool {
            name: "goal_met".to_string(),
            description: "[End the entire task immediately] — call only when you are sure [all of the task's goals are truly met and it is complete overall].".to_string(),
            input_schema: obj_schema(props, &["reason"]),
            read_only: false,
            concurrency_safe: false,
            accepts_raw_input: false,
            run: Arc::new(move |input, _tc| {
                let Some(store) = ts.exploration_store() else {
                    return Ok(ApexToolResult::errorf("goal_met requires a task context"));
                };
                let reason = input.get("reason").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let goals = store.list_by_kind(KIND_GOAL, 1000)?;
                let open = goals.iter().filter(|g| g.state != "met").count();
                if open > 0 {
                    return Ok(ApexToolResult::errorf(format!(
                        "goal_met refused: {} of {} goals of this task are still open; the task stays open",
                        open,
                        goals.len()
                    )));
                }
                {
                    let mut st = ts.inner.write().unwrap();
                    st.goal_met = true;
                    st.reason = reason;
                }
                Ok(ApexToolResult::text("acknowledged: goal marked met"))
            }),
        })
    }

    pub fn add_finding(&self) -> Arc<dyn ApexCoreTool> {
        let mut props = Map::new();
        props.insert("vulnclass".to_string(), str_prop("vulnerability class"));
        props.insert("name".to_string(), str_prop("vulnerability name"));
        props.insert("severity".to_string(), str_prop("critical|high|medium|low"));
        props.insert("summary".to_string(), str_prop("finding summary"));
        props.insert("intent_id".to_string(), id_prop("the current task's intent id"));
        props.insert("asset_ids".to_string(), json!({"type": "array", "items": {"type": "integer"}}));
        props.insert("evidence".to_string(), str_prop("evidence/PoC text"));
        props.insert("force_register".to_string(), json!({"type": "boolean"}));

        let ts = self.clone();
        Arc::new(ApexSpecTool {
            name: "report_finding".to_string(),
            description: "Record a confirmed finding, with evidence providing verifiable proof such as command output and logs.".to_string(),
            input_schema: obj_schema(props, &["vulnclass", "severity", "summary"]),
            read_only: false,
            concurrency_safe: false,
            accepts_raw_input: false,
            run: Arc::new(move |input, _tc| {
                let Some(store) = ts.exploration_store() else {
                    return Ok(ApexToolResult::errorf("report_finding requires a task context"));
                };
                let s = |k: &str| input.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
                let force = input.get("force_register").and_then(|v| v.as_bool()).unwrap_or(false);
                let rec_input = ApexRecordFindingInput {
                    intent_id: parse_id(input.get("intent_id")),
                    vuln_class: s("vulnclass"),
                    name: s("name"),
                    severity: s("severity"),
                    summary: s("summary"),
                    evidence: s("evidence"),
                    asset_ids: parse_id_list(input.get("asset_ids")),
                    remediation: s("remediation"),
                };
                if !force {
                    if let Some(dup) = fingerprint_duplicate(&store, ts.task_id(), &rec_input) {
                        let res = json!({
                            "duplicate_of_finding_id": dup.finding_id,
                            "duplicate_of_finding_node_id": dup.node_id,
                            "dedup_source": "fingerprint",
                            "fingerprint": dup.fingerprint,
                            "evidence_status": "duplicate_not_registered",
                        });
                        return Ok(ApexToolResult::text(format!(
                            "finding matched existing finding_id {} (node {}, fingerprint {}) — not registered again\n{}",
                            dup.finding_id, dup.node_id, dup.fingerprint, res
                        )));
                    }
                }
                let refs: Vec<ApexTrafficRef> = input
                    .get("traffic_refs")
                    .and_then(|v| v.as_array())
                    .map(|arr| arr.iter().filter_map(ApexTrafficRef::from_json).collect())
                    .unwrap_or_default();

                let recorder = ts.inner.read().unwrap().finding_recorder.clone();
                let refs_empty = refs.is_empty();
                let recorded = if let Some(rec) = recorder {
                    rec.record(rec_input.clone(), refs)?
                } else {
                    let mut payload = Map::new();
                    payload.insert("vulnclass".to_string(), json!(rec_input.vuln_class));
                    payload.insert("name".to_string(), json!(rec_input.name));
                    payload.insert("severity".to_string(), json!(rec_input.severity));
                    payload.insert("summary".to_string(), json!(rec_input.summary));
                    payload.insert("evidence".to_string(), json!(rec_input.evidence));
                    let node_id = store.add_node(
                        KIND_FINDING,
                        Value::Object(payload),
                        9,
                        "confirmed",
                        &ts.worker_name(),
                        rec_input.asset_ids.clone(),
                    )?;
                    crate::core::ApexRecordedFinding {
                        finding_id: node_id,
                        node_id,
                    }
                };
                if let Some(cb) = ts.inner.read().unwrap().notify_finding.clone() {
                    let iid = if rec_input.intent_id > 0 {
                        rec_input.intent_id
                    } else {
                        ts.owner_node()
                    };
                    cb(iid, &rec_input.summary);
                }
                ts.trigger_notify();
                ts.inc_finding_writes();
                let out = json!({
                    "finding_id": recorded.finding_id,
                    "node_id": recorded.node_id,
                    "evidence_status": if !refs_empty { "bound" } else { "not_bound" },
                });
                Ok(ApexToolResult::text(format!(
                    "finding recorded: {}\n{}",
                    recorded.node_id, out
                )))
            }),
        })
    }

    pub fn record_fact(&self) -> Arc<dyn ApexCoreTool> {
        let mut props = Map::new();
        props.insert("facts".to_string(), json!({"type": "array", "items": {"type": "object"}}));
        props.insert("summary".to_string(), str_prop("one-sentence summary"));
        props.insert("detail".to_string(), str_prop("related details"));
        props.insert("evidence".to_string(), str_prop("key evidence line"));
        props.insert("source".to_string(), str_prop("target_response|tool_output|third_party_intel|operator_input|inference"));
        props.insert("confidence".to_string(), str_prop("observed|inferred"));

        let ts = self.clone();
        Arc::new(ApexSpecTool {
            name: "record_fact".to_string(),
            description: "Write an exploration [fact/conclusion] into the exploration graph, linked to the intent that produced it.".to_string(),
            input_schema: obj_schema(props, &[]),
            read_only: false,
            concurrency_safe: false,
            accepts_raw_input: true,
            run: Arc::new(move |input, _tc| {
                if ts.exploration_store().is_none() {
                    return Ok(ApexToolResult::errorf("record_fact requires a task context"));
                }
                let batch_arr = input.get("facts").and_then(|v| v.as_array()).cloned();
                let is_batch = batch_arr.as_ref().is_some_and(|a| !a.is_empty());
                let items: Vec<Value> = if is_batch {
                    batch_arr.unwrap_or_default()
                } else {
                    vec![input.clone()]
                };
                let default_intent = ts.owner_node();
                let mut ids = Vec::with_capacity(items.len());
                let mut errs = Map::new();
                for (i, raw) in items.iter().enumerate() {
                    let s = |k: &str| raw.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
                    let it = ApexFactItem {
                        checkpoint: s("checkpoint"),
                        revisit_condition: s("revisit_condition"),
                        test_dimension: s("test_dimension"),
                        summary: s("summary"),
                        detail: s("detail"),
                        confidence: s("confidence"),
                        source: s("source"),
                        intent_id: parse_id(raw.get("intent_id")),
                        asset_ids: parse_id_list(raw.get("asset_ids")),
                        supersedes: parse_id(raw.get("supersedes")),
                    };
                    match ts.record_one_fact(&it, default_intent) {
                        Ok(id) => ids.push(id),
                        Err(e) => {
                            ids.push(0);
                            errs.insert(i.to_string(), json!(e.to_string()));
                        }
                    }
                }
                if !is_batch {
                    if let Some(err) = errs.get("0").and_then(|v| v.as_str()) {
                        return Ok(ApexToolResult::errorf(err));
                    }
                    return Ok(ApexToolResult::text(format!("fact recorded: {}", ids[0])));
                }
                let mut out = Map::new();
                out.insert("ids".to_string(), json!(ids));
                let has_err = !errs.is_empty();
                if has_err {
                    out.insert("errors".to_string(), Value::Object(errs));
                }
                let mut res = json_result(&Value::Object(out))?;
                res.is_error = has_err;
                Ok(res)
            }),
        })
    }

    pub fn set_goals(&self) -> Arc<dyn ApexCoreTool> {
        let mut props = Map::new();
        props.insert("goals".to_string(), json!({"type": "array", "items": {"type": "object"}}));
        props.insert("text".to_string(), str_prop("one independently verifiable final goal"));
        props.insert("vulnclass".to_string(), str_prop("optional vulnerability class"));
        let ts = self.clone();
        Arc::new(ApexSpecTool {
            name: "set_goals".to_string(),
            description: "Add exploration goals (goals) to [this task].".to_string(),
            input_schema: obj_schema(props, &[]),
            read_only: false,
            concurrency_safe: false,
            accepts_raw_input: false,
            run: Arc::new(move |input, _tc| {
                let Some(store) = ts.exploration_store() else {
                    return Ok(ApexToolResult::errorf(
                        "set_goals is not enabled: ExplorationStore is not initialized",
                    ));
                };
                let batch_arr = input.get("goals").and_then(|v| v.as_array()).cloned();
                let is_batch = batch_arr.as_ref().is_some_and(|a| !a.is_empty());
                let items: Vec<Value> = if is_batch {
                    batch_arr.unwrap_or_default()
                } else {
                    vec![input.clone()]
                };
                let mut ids = Vec::with_capacity(items.len());
                let mut errs = Map::new();
                let mut added_texts = Vec::new();
                let origin = {
                    let w = ts.worker_name();
                    if w.is_empty() { "system".to_string() } else { w }
                };
                for (i, raw) in items.iter().enumerate() {
                    let text = raw.get("text").and_then(|v| v.as_str()).unwrap_or("").trim();
                    if text.is_empty() {
                        ids.push(0);
                        errs.insert(i.to_string(), json!("text must not be empty"));
                        continue;
                    }
                    let vc = raw.get("vulnclass").and_then(|v| v.as_str()).unwrap_or("").trim();
                    let mut p = Map::new();
                    p.insert("text".to_string(), json!(text));
                    if !vc.is_empty() {
                        p.insert("vulnclass".to_string(), json!(vc));
                    }
                    match store.add_node(KIND_GOAL, Value::Object(p), 0, "open", &origin, Vec::new()) {
                        Ok(id) => {
                            ids.push(id);
                            added_texts.push(text.to_string());
                        }
                        Err(e) => {
                            ids.push(0);
                            errs.insert(i.to_string(), json!(e.to_string()));
                        }
                    }
                }
                if !added_texts.is_empty() {
                    let ng = ts.inner.read().unwrap().notify_goal.clone();
                    if let Some(cb) = ng {
                        cb(&added_texts);
                    } else {
                        ts.trigger_notify();
                    }
                    if let Some(cb) = ts.inner.read().unwrap().resume_task.clone() {
                        cb();
                    }
                }
                if !is_batch {
                    if let Some(err) = errs.get("0").and_then(|v| v.as_str()) {
                        return Ok(ApexToolResult::errorf(err));
                    }
                    return Ok(ApexToolResult::text(format!("goal added: {}", ids[0])));
                }
                let mut out = Map::new();
                out.insert("ids".to_string(), json!(ids));
                if !errs.is_empty() {
                    out.insert("errors".to_string(), Value::Object(errs));
                }
                json_result(&Value::Object(out))
            }),
        })
    }

    pub fn set_constraints(&self) -> Arc<dyn ApexCoreTool> {
        let mut props = Map::new();
        props.insert("constraints".to_string(), json!({"type": "array", "items": {"type": "object"}}));
        props.insert("text".to_string(), str_prop("the content of one operation constraint"));
        props.insert("type".to_string(), str_prop("allow or deny; defaults to deny"));
        let ts = self.clone();
        Arc::new(ApexSpecTool {
            name: "set_constraints".to_string(),
            description: "Add operation constraints to [this task] to bound exploration: type=allow or deny.".to_string(),
            input_schema: obj_schema(props, &[]),
            read_only: false,
            concurrency_safe: false,
            accepts_raw_input: false,
            run: Arc::new(move |input, _tc| {
                let Some(store) = ts.exploration_store() else {
                    return Ok(ApexToolResult::errorf(
                        "set_constraints is not enabled: ExplorationStore is not initialized",
                    ));
                };
                let batch_arr = input.get("constraints").and_then(|v| v.as_array()).cloned();
                let is_batch = batch_arr.as_ref().is_some_and(|a| !a.is_empty());
                let items: Vec<Value> = if is_batch {
                    batch_arr.unwrap_or_default()
                } else {
                    vec![input.clone()]
                };
                let mut ids = Vec::with_capacity(items.len());
                let mut errs = Map::new();
                let worker = ts.worker_name();
                for (i, raw) in items.iter().enumerate() {
                    let text = raw.get("text").and_then(|v| v.as_str()).unwrap_or("").trim();
                    if text.is_empty() {
                        ids.push(0);
                        errs.insert(i.to_string(), json!("text must not be empty"));
                        continue;
                    }
                    let kind_raw = raw.get("type").and_then(|v| v.as_str()).unwrap_or("").trim().to_ascii_lowercase();
                    let kind = if kind_raw.is_empty() { "deny" } else { kind_raw.as_str() };
                    if !matches!(kind, "allow" | "deny") {
                        ids.push(0);
                        errs.insert(i.to_string(), json!("type must be allow or deny"));
                        continue;
                    }
                    let id = store.add_node(
                        "constraint",
                        json!({ "type": kind, "text": text }),
                        0,
                        "active",
                        &worker,
                        Vec::new(),
                    )?;
                    ids.push(id);
                }
                if !is_batch {
                    if let Some(err) = errs.get("0").and_then(|v| v.as_str()) {
                        return Ok(ApexToolResult::errorf(err));
                    }
                    return Ok(ApexToolResult::text(format!("constraint added: {}", ids[0])));
                }
                let mut out = Map::new();
                out.insert("ids".to_string(), json!(ids));
                if !errs.is_empty() {
                    out.insert("errors".to_string(), Value::Object(errs));
                }
                json_result(&Value::Object(out))
            }),
        })
    }

    pub fn add_hint(&self) -> Arc<dyn ApexCoreTool> {
        let mut props = Map::new();
        props.insert("hints".to_string(), json!({"type": "array", "items": {"type": "object"}}));
        props.insert("text".to_string(), str_prop("hint content"));
        props.insert("asset_ids".to_string(), json!({"type": "array", "items": {"type": "integer"}}));
        let ts = self.clone();
        Arc::new(ApexSpecTool {
            name: "add_hint".to_string(),
            description: "Attach a strategic hint to the exploration graph; the planner reads it the next time it generates intents.".to_string(),
            input_schema: obj_schema(props, &[]),
            read_only: false,
            concurrency_safe: false,
            accepts_raw_input: false,
            run: Arc::new(move |input, _tc| {
                let Some(store) = ts.exploration_store() else {
                    return Ok(ApexToolResult::errorf("add_hint requires a task context"));
                };
                let batch_arr = input.get("hints").and_then(|v| v.as_array()).cloned();
                let is_batch = batch_arr.as_ref().is_some_and(|a| !a.is_empty());
                let items: Vec<Value> = if is_batch {
                    batch_arr.unwrap_or_default()
                } else {
                    vec![input.clone()]
                };
                let mut ids = Vec::with_capacity(items.len());
                let mut errs = Map::new();
                let mut texts = Vec::new();
                let worker = ts.worker_name();
                for (i, raw) in items.iter().enumerate() {
                    let text = raw.get("text").and_then(|v| v.as_str()).unwrap_or("").trim();
                    if text.is_empty() {
                        ids.push(0);
                        errs.insert(i.to_string(), json!("text must not be empty"));
                        continue;
                    }
                    let anchors = parse_id_list(raw.get("asset_ids"));
                    let id = store.add_node(
                        KIND_HINT,
                        json!({ "text": text }),
                        0,
                        "active",
                        &worker,
                        anchors,
                    )?;
                    ids.push(id);
                    texts.push(text.to_string());
                }
                if !texts.is_empty() {
                    let nh = ts.inner.read().unwrap().notify_hint.clone();
                    if let Some(cb) = nh {
                        cb(&worker, &texts);
                    } else {
                        ts.trigger_notify();
                    }
                }
                if !is_batch {
                    if let Some(err) = errs.get("0").and_then(|v| v.as_str()) {
                        return Ok(ApexToolResult::errorf(err));
                    }
                    return Ok(ApexToolResult::text(format!("hint added: {}", ids[0])));
                }
                let mut out = Map::new();
                out.insert("ids".to_string(), json!(ids));
                if !errs.is_empty() {
                    out.insert("errors".to_string(), Value::Object(errs));
                }
                json_result(&Value::Object(out))
            }),
        })
    }

    pub fn kill_work_tool(&self) -> Arc<dyn ApexCoreTool> {
        let mut props = Map::new();
        props.insert("intent_id".to_string(), id_prop("the id of the intent to terminate"));
        let ts = self.clone();
        Arc::new(ApexSpecTool {
            name: "kill_work".to_string(),
            description: "Terminate a running intent (work).".to_string(),
            input_schema: obj_schema(props, &["intent_id"]),
            read_only: false,
            concurrency_safe: false,
            accepts_raw_input: false,
            run: Arc::new(move |input, _tc| {
                let kw = ts.inner.read().unwrap().kill_work.clone();
                let Some(cb) = kw else {
                    return Ok(ApexToolResult::errorf("kill_work is currently unavailable"));
                };
                let id = parse_id(input.get("intent_id"));
                if id <= 0 {
                    return Ok(ApexToolResult::errorf("intent_id is required"));
                }
                cb(id)?;
                Ok(ApexToolResult::text(format!(
                    "termination signal sent to the work of intent {}",
                    id
                )))
            }),
        })
    }

    pub fn steer_work_tool(&self) -> Arc<dyn ApexCoreTool> {
        let mut props = Map::new();
        props.insert("intent_id".to_string(), id_prop("the id of the intent to steer"));
        props.insert("message".to_string(), str_prop("the course-correction instruction"));
        let ts = self.clone();
        Arc::new(ApexSpecTool {
            name: "steer_work".to_string(),
            description: "Inject a course-correction instruction into a running intent (work) in real time.".to_string(),
            input_schema: obj_schema(props, &["intent_id", "message"]),
            read_only: false,
            concurrency_safe: false,
            accepts_raw_input: false,
            run: Arc::new(move |input, _tc| {
                let sw = ts.inner.read().unwrap().steer_work.clone();
                let Some(cb) = sw else {
                    return Ok(ApexToolResult::errorf("steer_work is currently unavailable"));
                };
                let id = parse_id(input.get("intent_id"));
                if id <= 0 {
                    return Ok(ApexToolResult::errorf("intent_id is required"));
                }
                let msg = input.get("message").and_then(|v| v.as_str()).unwrap_or("");
                if msg.trim().is_empty() {
                    return Ok(ApexToolResult::errorf("message is required"));
                }
                cb(id, msg)?;
                Ok(ApexToolResult::text(format!(
                    "course-correction instruction injected into the work of intent {} (takes effect at its next step)",
                    id
                )))
            }),
        })
    }

    pub fn get_worker_output(&self) -> Arc<dyn ApexCoreTool> {
        let mut props = Map::new();
        props.insert("intent_id".to_string(), id_prop("intent id"));
        let ts = self.clone();
        Arc::new(ApexSpecTool {
            name: "get_worker_output".to_string(),
            description: "Fetch the final output conclusion of an intent (work).".to_string(),
            input_schema: obj_schema(props, &["intent_id"]),
            read_only: true,
            concurrency_safe: true,
            accepts_raw_input: false,
            run: Arc::new(move |input, _tc| {
                let Some(store) = ts.exploration_store() else {
                    return Ok(ApexToolResult::errorf("get_worker_output requires a task context"));
                };
                let id = parse_id(input.get("intent_id"));
                if id <= 0 {
                    return Ok(ApexToolResult::errorf("intent_id is required"));
                }
                let acts = store.activities();
                let pick = acts
                    .iter()
                    .rev()
                    .find(|a| a.intent_id == id && (a.kind == "result" || a.kind == "text"));
                match pick {
                    Some(a) => json_result(&json!({
                        "intent_id": id,
                        "final_text": if a.detail.is_empty() { &a.summary } else { &a.detail },
                        "summary": a.summary,
                        "is_error": a.is_error,
                    })),
                    None => Ok(ApexToolResult::text("(this work has no output yet)")),
                }
            }),
        })
    }

    pub fn get_worker_trace(&self) -> Arc<dyn ApexCoreTool> {
        let mut props = Map::new();
        props.insert("intent_id".to_string(), id_prop("intent id"));
        props.insert("q".to_string(), str_prop("keyword"));
        props.insert("step_ids".to_string(), json!({"type": "array", "items": {"type": "integer"}}));
        props.insert("limit".to_string(), int_prop("limit"));
        let ts = self.clone();
        Arc::new(ApexSpecTool {
            name: "get_worker_trace".to_string(),
            description: "View an intent (work)'s [execution process].".to_string(),
            input_schema: obj_schema(props, &["intent_id"]),
            read_only: true,
            concurrency_safe: true,
            accepts_raw_input: false,
            run: Arc::new(move |input, _tc| {
                let Some(store) = ts.exploration_store() else {
                    return Ok(ApexToolResult::errorf("get_worker_trace requires a task context"));
                };
                let id = parse_id(input.get("intent_id"));
                if id <= 0 {
                    return Ok(ApexToolResult::errorf("intent_id is required"));
                }
                let step_ids = parse_id_list(input.get("step_ids"));
                let q = input.get("q").and_then(|v| v.as_str()).unwrap_or("").trim().to_ascii_lowercase();
                let acts = store.activities();
                if !step_ids.is_empty() {
                    let steps: Vec<Value> = acts
                        .iter()
                        .filter(|a| a.intent_id == id && step_ids.contains(&a.id))
                        .take(5)
                        .map(|a| {
                            json!({
                                "step_id": a.id,
                                "kind": a.kind,
                                "worker": a.worker,
                                "is_error": a.is_error,
                                "detail": a.detail,
                            })
                        })
                        .collect();
                    return json_result(&json!({ "intent_id": id, "steps": steps }));
                }
                let steps: Vec<Value> = acts
                    .iter()
                    .filter(|a| {
                        a.intent_id == id
                            && (q.is_empty()
                                || a.summary.to_ascii_lowercase().contains(&q)
                                || a.detail.to_ascii_lowercase().contains(&q))
                    })
                    .map(|a| {
                        json!({
                            "step_id": a.id,
                            "kind": a.kind,
                            "worker": a.worker,
                            "is_error": a.is_error,
                            "summary": first_line(&a.summary, 100),
                        })
                    })
                    .collect();
                json_result(&json!({ "intent_id": id, "steps": steps }))
            }),
        })
    }

    pub fn search_all_worker_traces(&self) -> Arc<dyn ApexCoreTool> {
        let mut props = Map::new();
        props.insert("q".to_string(), str_prop("keyword"));
        props.insert("limit".to_string(), int_prop("limit"));
        let ts = self.clone();
        Arc::new(ApexSpecTool {
            name: "search_all_worker_traces".to_string(),
            description: "Keyword-search (q) across [the execution processes of this task's other works].".to_string(),
            input_schema: obj_schema(props, &["q"]),
            read_only: true,
            concurrency_safe: true,
            accepts_raw_input: false,
            run: Arc::new(move |input, _tc| {
                let Some(store) = ts.exploration_store() else {
                    return Ok(ApexToolResult::errorf("search_all_worker_traces requires a task context"));
                };
                let q = input.get("q").and_then(|v| v.as_str()).unwrap_or("").trim();
                if q.is_empty() {
                    return Ok(ApexToolResult::errorf("q is required"));
                }
                let ql = q.to_ascii_lowercase();
                let owner = ts.owner_node();
                let limit = clamp_tool_limit(
                    input.get("limit").and_then(|v| v.as_i64()).unwrap_or(100),
                    100,
                );
                let hits: Vec<Value> = store
                    .activities()
                    .into_iter()
                    .filter(|a| {
                        a.intent_id != owner
                            && (a.summary.to_ascii_lowercase().contains(&ql)
                                || a.detail.to_ascii_lowercase().contains(&ql))
                    })
                    .take(limit)
                    .map(|a| {
                        json!({
                            "intent_id": a.intent_id,
                            "step_id": a.id,
                            "worker": a.worker,
                            "kind": a.kind,
                            "is_error": a.is_error,
                            "summary": first_line(&a.summary, 100),
                        })
                    })
                    .collect();
                json_result(&json!({ "query": q, "hits": hits }))
            }),
        })
    }

    pub fn list_worker_traces(&self) -> Arc<dyn ApexCoreTool> {
        let mut props = Map::new();
        props.insert("q".to_string(), str_prop("filter by summary keyword (optional)"));
        props.insert("limit".to_string(), int_prop("return cap, default 50, max 100"));
        let ts = self.clone();
        Arc::new(ApexSpecTool {
            name: "list_worker_traces".to_string(),
            description: "List the index of [works (intents) that have run] in this task.".to_string(),
            input_schema: obj_schema(props, &[]),
            read_only: true,
            concurrency_safe: true,
            accepts_raw_input: false,
            run: Arc::new(move |input, _tc| {
                let Some(store) = ts.exploration_store() else {
                    return Ok(ApexToolResult::errorf("list_worker_traces requires a task context"));
                };
                let limit = clamp_tool_limit(
                    input.get("limit").and_then(|v| v.as_i64()).unwrap_or(50),
                    50,
                );
                let q = input.get("q").and_then(|v| v.as_str()).unwrap_or("").trim().to_ascii_lowercase();
                let all = store.list_by_kind_with_sources(KIND_INTENT, 500)?;
                let mut works = Vec::new();
                for n in all {
                    if !matches!(n.state.as_str(), "running" | "done" | "exhausted" | "blocked" | "stopped") {
                        continue;
                    }
                    let summary = n.payload.get("summary").and_then(|v| v.as_str()).unwrap_or("");
                    if !q.is_empty() && !summary.to_ascii_lowercase().contains(&q) {
                        continue;
                    }
                    works.push(json!({
                        "intent_id": n.id,
                        "summary": summary,
                        "state": n.state,
                    }));
                    if works.len() >= limit {
                        break;
                    }
                }
                json_result(&json!({ "works": works }))
            }),
        })
    }

    pub fn lease_status(&self) -> Arc<dyn ApexCoreTool> {
        let mut props = Map::new();
        props.insert("host".to_string(), str_prop("optional hostname to filter to"));
        Arc::new(ApexSpecTool {
            name: "lease_status".to_string(),
            description: "Inspect live per-host mutation leases for stateful targets in this task.".to_string(),
            input_schema: obj_schema(props, &[]),
            read_only: true,
            concurrency_safe: true,
            accepts_raw_input: false,
            run: Arc::new(|_input, _tc| {
                json_result(&json!({
                    "enabled": false,
                    "ttl_seconds": 120,
                    "leases": [],
                }))
            }),
        })
    }

    pub fn wait_for_lease(&self) -> Arc<dyn ApexCoreTool> {
        let mut props = Map::new();
        props.insert("host".to_string(), str_prop("target hostname whose mutation lease to wait for"));
        props.insert("max_wait_s".to_string(), int_prop("maximum seconds to wait (default 120, max 300)"));
        Arc::new(ApexSpecTool {
            name: "wait_for_lease".to_string(),
            description: "Wait server-side (without Bash sleep) for a host's per-task mutation lease to become free.".to_string(),
            input_schema: obj_schema(props, &["host"]),
            read_only: true,
            concurrency_safe: true,
            accepts_raw_input: false,
            run: Arc::new(|input, _tc| {
                let host = input.get("host").and_then(|v| v.as_str()).unwrap_or("").trim();
                if host.is_empty() {
                    return Ok(ApexToolResult::errorf("host is required"));
                }
                json_result(&json!({ "acquired": true, "host": host }))
            }),
        })
    }

    pub fn get_intent_context(&self) -> Arc<dyn ApexCoreTool> {
        let ts = self.clone();
        Arc::new(ApexSpecTool {
            name: "get_intent_context".to_string(),
            description: "Return the context of the current claimed intent.".to_string(),
            input_schema: obj_schema(Map::new(), &[]),
            read_only: true,
            concurrency_safe: true,
            accepts_raw_input: false,
            run: Arc::new(move |_input, _tc| {
                let Some(store) = ts.exploration_store() else {
                    return Ok(ApexToolResult::errorf("get_intent_context requires a task context"));
                };
                let owner = ts.owner_node();
                let node = store.get_node(owner)?;
                json_result(&json!({
                    "intent_id": owner,
                    "node": node.map(|n| json!({ "id": n.id, "kind": n.kind, "state": n.state, "payload": n.payload })),
                }))
            }),
        })
    }

    pub fn record_coverage(&self) -> Arc<dyn ApexCoreTool> {
        let mut props = Map::new();
        props.insert("asset_ids".to_string(), json!({"type": "array", "items": {"type": "integer"}}));
        props.insert("note".to_string(), str_prop("coverage note"));
        Arc::new(ApexSpecTool {
            name: "record_coverage".to_string(),
            description: "Record coverage for tested assets.".to_string(),
            input_schema: obj_schema(props, &[]),
            read_only: false,
            concurrency_safe: false,
            accepts_raw_input: false,
            run: Arc::new(|input, _tc| {
                let count = parse_id_list(input.get("asset_ids")).len();
                json_result(&json!({ "recorded": count }))
            }),
        })
    }

    pub fn task_brief_tool(&self) -> Arc<dyn ApexCoreTool> {
        let ts = self.clone();
        Arc::new(ApexSpecTool {
            name: "task_brief".to_string(),
            description: "Return a concise task brief for the worker.".to_string(),
            input_schema: obj_schema(Map::new(), &[]),
            read_only: true,
            concurrency_safe: true,
            accepts_raw_input: false,
            run: Arc::new(move |_input, _tc| {
                json_result(&json!({
                    "task_id": ts.task_id(),
                    "owner_node": ts.owner_node(),
                }))
            }),
        })
    }

    pub fn upsert_hypothesis(&self) -> Arc<dyn ApexCoreTool> {
        let mut props = Map::new();
        props.insert("summary".to_string(), str_prop("hypothesis summary"));
        props.insert("state".to_string(), str_prop("open|confirmed|falsified"));
        let ts = self.clone();
        Arc::new(ApexSpecTool {
            name: "upsert_hypothesis".to_string(),
            description: "Create or update a security testing hypothesis.".to_string(),
            input_schema: obj_schema(props, &["summary"]),
            read_only: false,
            concurrency_safe: false,
            accepts_raw_input: false,
            run: Arc::new(move |input, _tc| {
                let Some(store) = ts.exploration_store() else {
                    return Ok(ApexToolResult::errorf("upsert_hypothesis requires a task context"));
                };
                let summary = input.get("summary").and_then(|v| v.as_str()).unwrap_or("").trim();
                let state = input.get("state").and_then(|v| v.as_str()).unwrap_or("open");
                let id = store.add_node(
                    KIND_FACT,
                    json!({ "subtype": "hypothesis", "summary": summary }),
                    5,
                    state,
                    &ts.worker_name(),
                    Vec::new(),
                )?;
                json_result(&json!({ "id": id, "state": state }))
            }),
        })
    }

    pub fn record_capability(&self) -> Arc<dyn ApexCoreTool> {
        let mut props = Map::new();
        props.insert("verb".to_string(), str_prop("capability verb"));
        props.insert("object".to_string(), str_prop("capability object"));
        let ts = self.clone();
        Arc::new(ApexSpecTool {
            name: "record_capability".to_string(),
            description: "Record an acquired capability in the exploration graph.".to_string(),
            input_schema: obj_schema(props, &["verb", "object"]),
            read_only: false,
            concurrency_safe: false,
            accepts_raw_input: false,
            run: Arc::new(move |input, _tc| {
                let Some(store) = ts.exploration_store() else {
                    return Ok(ApexToolResult::errorf("record_capability requires a task context"));
                };
                let verb = input.get("verb").and_then(|v| v.as_str()).unwrap_or("");
                let object = input.get("object").and_then(|v| v.as_str()).unwrap_or("");
                let id = store.add_node(
                    KIND_FACT,
                    json!({ "subtype": "capability", "verb": verb, "object": object, "verified": true }),
                    5,
                    "confirmed",
                    &ts.worker_name(),
                    Vec::new(),
                )?;
                json_result(&json!({ "id": id }))
            }),
        })
    }

    pub fn report_planning_wait(&self) -> Arc<dyn ApexCoreTool> {
        let mut props = Map::new();
        props.insert("wait_on_intent_id".to_string(), id_prop("paused or running intent id"));
        props.insert("reason".to_string(), str_prop("wait reason"));
        let ts = self.clone();
        Arc::new(ApexSpecTool {
            name: "report_planning_wait".to_string(),
            description: "Report that planning is waiting on a paused or running intent.".to_string(),
            input_schema: obj_schema(props, &["wait_on_intent_id"]),
            read_only: false,
            concurrency_safe: false,
            accepts_raw_input: false,
            run: Arc::new(move |input, _tc| {
                let Some(store) = ts.exploration_store() else {
                    return Ok(ApexToolResult::errorf("report_planning_wait requires a task context"));
                };
                let wait_id = parse_id(input.get("wait_on_intent_id"));
                let reason = input.get("reason").and_then(|v| v.as_str()).unwrap_or("");
                match store.validate_planning_wait(&[wait_id], reason, 0) {
                    Ok(until) => json_result(&json!({ "waiting": true, "wait_on_intent_id": wait_id, "until": until })),
                    Err(e) => Ok(ApexToolResult::errorf(e.to_string())),
                }
            }),
        })
    }

    pub fn list_planning_continuations(&self) -> Arc<dyn ApexCoreTool> {
        let ts = self.clone();
        Arc::new(ApexSpecTool {
            name: "list_planning_continuations".to_string(),
            description: "List current planning continuation items (open intents, goals, hypotheses).".to_string(),
            input_schema: obj_schema(Map::new(), &[]),
            read_only: true,
            concurrency_safe: true,
            accepts_raw_input: false,
            run: Arc::new(move |_input, _tc| {
                let Some(store) = ts.exploration_store() else {
                    return Ok(ApexToolResult::errorf("list_planning_continuations requires a task context"));
                };
                let (conts, total, has_more) = store.planning_continuations(0, 20, "")?;
                let items: Vec<Value> = conts.iter().map(compact_node).collect();
                json_result(&json!({ "continuations": items, "total": total, "has_more": has_more }))
            }),
        })
    }

    pub fn planner_tools(&self) -> Vec<Arc<dyn ApexCoreTool>> {
        vec![
            self.network_access(),
            self.graph_overview(),
            self.lease_status(),
            self.wait_for_lease(),
            self.list_findings(),
            self.list_facts(),
            self.node_detail(),
            self.knowledge_lookup(),
            self.expand_digest(),
            self.get_worker_output(),
            self.get_worker_trace(),
            self.search_all_worker_traces(),
            self.list_goals(),
            self.upsert_hypothesis(),
            self.record_capability(),
            self.add_intent(),
            self.report_planning_wait(),
            self.list_planning_continuations(),
            self.prove_goal(),
            self.goal_met(),
            self.kill_work_tool(),
            self.steer_work_tool(),
            self.add_finding(),
            self.list_companies(),
            self.list_assets(),
            self.add_company_scope(),
            self.add_task_scope(),
            self.list_untested_assets(),
        ]
    }
}
