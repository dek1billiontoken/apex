use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::coldgraph::{
    block_signature, compute_stamp_ops, default_cold_params, Block, CgEdge, CgNode, ColdGraph,
    ColdParams, StampOp, KIND_INTENT,
};
use crate::untrusted_prompt::{COMPACTOR_DATA_RULE, UNTRUSTED_DATA_RULES};
use apex_support::llm::{CompletionRequest, Context as LlmContext, Provider};

/// Minimal node record used by the compactor.
#[derive(Debug, Clone)]
pub struct CompactionNode {
    pub id: i64,
    pub kind: String,
    pub state: String,
    pub origin: String,
    pub payload: Vec<u8>,
}

/// Abstract backing store interface for cold-node compaction.
pub trait CompactionStore: Send + Sync {
    fn exp_id(&self) -> i64;
    fn bump_round(&self) -> Result<i64, String>;
    fn round_no(&self) -> Result<i64, String>;
    fn nodes(&self, limit: usize) -> Result<Vec<CompactionNode>, String>;
    fn edges(&self, limit: usize) -> Result<Vec<CgEdge>, String>;
    fn cold_stamps(&self) -> Result<HashMap<i64, Option<i64>>, String>;
    fn apply_stamp_ops(&self, ops: &[StampOp]) -> Result<(), String>;
    fn covered_members(&self) -> Result<HashSet<i64>, String>;
    fn content_versions(&self) -> Result<HashMap<i64, i32>, String>;
    fn active_digests(&self) -> Result<Vec<CompactionNode>, String>;
    fn supersede_digests(&self, ids: &[i64]) -> Result<(), String>;
    fn add_digest(&self, payload: Value, members: &[i64]) -> Result<i64, String>;
}

/// Performs background cold-node compaction for explorations.
pub struct Compactor {
    prov: Arc<dyn Provider>,
    #[allow(dead_code)]
    model: String,
    params: ColdParams,
    n: usize,
    m: usize,
    cooldown: Duration,
    #[allow(dead_code)]
    max_dur: Duration,
    state: Mutex<CompactorState>,
}

#[derive(Default)]
struct CompactorState {
    running: HashMap<i64, bool>,
    last_run: HashMap<i64, Instant>,
}

impl Compactor {
    pub fn new(prov: Arc<dyn Provider>, model: impl Into<String>) -> Self {
        Self {
            prov,
            model: model.into(),
            params: default_cold_params(),
            n: 20,
            m: 8,
            cooldown: Duration::from_secs(60),
            max_dur: Duration::from_secs(300),
            state: Mutex::new(CompactorState::default()),
        }
    }

    pub fn maintain(
        &self,
        ts: &dyn CompactionStore,
    ) -> Result<(i64, usize, usize), String> {
        let round = ts.bump_round()?;
        let (g, _) = load_cold_graph(ts)?;
        let mut stamps = ts.cold_stamps()?;
        let hot = g.hot_set();
        let struct_cold = g.structural_cold(&hot);
        let ops = compute_stamp_ops(&struct_cold, &stamps, round);
        ts.apply_stamp_ops(&ops)?;
        apply_stamps_in_place(&mut stamps, &ops);
        let elig = g.eligible_cold(&struct_cold, &stamps, round, self.params);
        let covered = ts.covered_members()?;
        let uncompressed = elig.iter().filter(|id| !covered.contains(id)).count();
        let active_digests = ts.active_digests()?.len();
        Ok((round, uncompressed, active_digests))
    }

    pub async fn on_planner_round(&self, ts: Arc<dyn CompactionStore>) {
        let Ok((_round, uncompressed, active_digests)) = self.maintain(ts.as_ref()) else {
            return;
        };
        let need_minor = uncompressed >= self.n;
        let need_major = active_digests >= self.m;
        if !need_minor && !need_major {
            return;
        }
        let exp_id = ts.exp_id();
        if !self.try_start(exp_id) {
            return;
        }
        let ctx = LlmContext::background();
        if need_major {
            self.major(&ctx, ts.as_ref()).await;
        } else {
            self.minor(&ctx, ts.as_ref()).await;
        }
        self.finish(exp_id);
    }

    pub async fn minor(&self, ctx: &LlmContext, ts: &dyn CompactionStore) {
        let Ok(round) = ts.round_no() else { return };
        let Ok((g, node_by_id)) = load_cold_graph(ts) else {
            return;
        };
        let Ok(stamps) = ts.cold_stamps() else { return };
        let Ok(cvers) = ts.content_versions() else {
            return;
        };
        let Ok(covered) = ts.covered_members() else {
            return;
        };
        let hot = g.hot_set();
        let elig = g.eligible_cold(&g.structural_cold(&hot), &stamps, round, self.params);
        let uncompressed: HashSet<i64> = elig
            .into_iter()
            .filter(|id| !covered.contains(id))
            .collect();
        let blocks = g.group(&uncompressed, self.params);
        if blocks.is_empty() {
            return;
        }
        for b in &blocks {
            let gen = self.generation_for(b, &[]);
            self.fold_block(ctx, ts, &g, b, &node_by_id, &cvers, gen)
                .await;
        }
        if let Ok(ad) = ts.active_digests() {
            if ad.len() >= self.m {
                self.major(ctx, ts).await;
            }
        }
    }

    pub async fn major(&self, ctx: &LlmContext, ts: &dyn CompactionStore) {
        let Ok(round) = ts.round_no() else { return };
        let Ok((g, node_by_id)) = load_cold_graph(ts) else {
            return;
        };
        let Ok(stamps) = ts.cold_stamps() else { return };
        let Ok(cvers) = ts.content_versions() else {
            return;
        };
        let Ok(active) = ts.active_digests() else {
            return;
        };
        let hot = g.hot_set();
        let elig = g.eligible_cold(&g.structural_cold(&hot), &stamps, round, self.params);
        let blocks = g.group(&elig, self.params);

        let mut by_sig: HashMap<String, &CompactionNode> = HashMap::new();
        for d in &active {
            let (sig, _) = digest_sig_gen(d);
            by_sig.insert(sig, d);
        }
        let mut desired = HashSet::new();
        let mut to_create = Vec::new();
        for b in blocks {
            let sig = block_signature(&b, &cvers);
            desired.insert(sig.clone());
            if !by_sig.contains_key(&sig) {
                to_create.push(b);
            }
        }
        let stale: Vec<i64> = active
            .iter()
            .filter_map(|d| {
                let (sig, _) = digest_sig_gen(d);
                if !desired.contains(&sig) {
                    Some(d.id)
                } else {
                    None
                }
            })
            .collect();
        let _ = ts.supersede_digests(&stale);
        for b in &to_create {
            let gen = self.generation_for(b, &active);
            self.fold_block(ctx, ts, &g, b, &node_by_id, &cvers, gen)
                .await;
        }
    }

    async fn fold_block(
        &self,
        ctx: &LlmContext,
        ts: &dyn CompactionStore,
        g: &ColdGraph,
        b: &Block,
        node_by_id: &HashMap<i64, CompactionNode>,
        cvers: &HashMap<i64, i32>,
        generation: i32,
    ) {
        let Ok(body) = self.compress(ctx, g, b, node_by_id).await else {
            return;
        };
        let Ok((fresh, _)) = load_cold_graph(ts) else {
            return;
        };
        let fresh_hot = fresh.hot_set();
        let members: Vec<i64> = b
            .members
            .iter()
            .copied()
            .filter(|id| !fresh_hot.contains(id))
            .collect();
        if members.len() < self.params.k {
            return;
        }
        let final_block = Block {
            members: members.clone(),
            anchors: b.anchors.clone(),
        };
        let sig = block_signature(&final_block, cvers);
        let payload = digest_payload(&body, &final_block, node_by_id, generation, &sig);
        let _ = ts.add_digest(payload, &members);
    }

    pub fn generation_for(&self, b: &Block, active: &[CompactionNode]) -> i32 {
        if active.is_empty() {
            return 1;
        }
        let member_set: HashSet<i64> = b.members.iter().copied().collect();
        let mut best = 0;
        for d in active {
            let (_, gen) = digest_sig_gen(d);
            for m in digest_member_ids(d) {
                if member_set.contains(&m) {
                    if gen > best {
                        best = gen;
                    }
                    break;
                }
            }
        }
        best + 1
    }

    fn try_start(&self, exp_id: i64) -> bool {
        let mut s = self.state.lock().unwrap();
        if *s.running.get(&exp_id).unwrap_or(&false) {
            return false;
        }
        if let Some(t) = s.last_run.get(&exp_id) {
            if t.elapsed() < self.cooldown {
                return false;
            }
        }
        s.running.insert(exp_id, true);
        true
    }

    fn finish(&self, exp_id: i64) {
        let mut s = self.state.lock().unwrap();
        s.running.insert(exp_id, false);
        s.last_run.insert(exp_id, Instant::now());
    }

    pub async fn compress(
        &self,
        ctx: &LlmContext,
        g: &ColdGraph,
        b: &Block,
        node_by_id: &HashMap<i64, CompactionNode>,
    ) -> Result<String, String> {
        let mut req = CompletionRequest {
            model: self.model.clone(),
            system: vec![compression_system()],
            messages: vec![apex_support::llm::user_text(build_compression_input(g, b, node_by_id))],
            tools: vec![],
            max_tokens: 1500,
            temperature: None,
            thinking: String::new(),
            thinking_budget: None,
            reasoning_effort: String::new(),
            dynamic_boundary: 0,
            stop: vec![],
            extra: HashMap::new(),
        };
        let res = self.prov.complete(ctx, req.clone()).await;
        let (msg, _, _) = match res {
            Ok(ok) => ok,
            Err(err) if is_thinking_between_tools_error(&err.to_string()) => {
                req.thinking = "between_tools".to_string();
                self.prov
                    .complete(ctx, req)
                    .await
                    .map_err(|e| e.to_string())?
            }
            Err(err) => return Err(err.to_string()),
        };
        let body = msg.text().trim().to_string();
        if body.is_empty() {
            return Err("empty body from model".to_string());
        }
        Ok(body)
    }
}

pub fn load_cold_graph(
    ts: &dyn CompactionStore,
) -> Result<(ColdGraph, HashMap<i64, CompactionNode>), String> {
    const ALL_ROWS: usize = 1 << 30;
    let nodes = ts.nodes(ALL_ROWS)?;
    let edges = ts.edges(ALL_ROWS)?;
    let mut cg_nodes = Vec::with_capacity(nodes.len());
    let mut by_id = HashMap::with_capacity(nodes.len());
    for n in nodes {
        cg_nodes.push(CgNode {
            id: n.id,
            kind: n.kind.clone(),
            state: n.state.clone(),
        });
        by_id.insert(n.id, n);
    }
    Ok((ColdGraph::new(cg_nodes, edges), by_id))
}

pub fn apply_stamps_in_place(stamps: &mut HashMap<i64, Option<i64>>, ops: &[StampOp]) {
    for o in ops {
        if o.set {
            stamps.insert(o.id, Some(o.round));
        } else {
            stamps.insert(o.id, None);
        }
    }
}

pub fn digest_payload(
    body: &str,
    b: &Block,
    node_by_id: &HashMap<i64, CompactionNode>,
    generation: i32,
    signature: &str,
) -> Value {
    let mut facts = Vec::new();
    let mut intents = Vec::new();
    for &m in &b.members {
        if node_by_id.get(&m).is_some_and(|n| n.kind == KIND_INTENT) {
            intents.push(m);
        } else {
            facts.push(m);
        }
    }
    json!({
        "body": body,
        "member_ids": { "facts": facts, "intents": intents },
        "anchor_ids": b.anchors,
        "generation": generation,
        "signature": signature,
    })
}

pub fn digest_sig_gen(n: &CompactionNode) -> (String, i32) {
    let Ok(v) = serde_json::from_slice::<Value>(&n.payload) else {
        return (String::new(), 0);
    };
    let sig = v
        .get("signature")
        .and_then(|s| s.as_str())
        .unwrap_or("")
        .to_string();
    let gen = v.get("generation").and_then(|g| g.as_i64()).unwrap_or(0) as i32;
    (sig, gen)
}

pub fn digest_member_ids(n: &CompactionNode) -> Vec<i64> {
    let Ok(v) = serde_json::from_slice::<Value>(&n.payload) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(mids) = v.get("member_ids") {
        if let Some(arr) = mids.get("facts").and_then(|a| a.as_array()) {
            out.extend(arr.iter().filter_map(|x| x.as_i64()));
        }
        if let Some(arr) = mids.get("intents").and_then(|a| a.as_array()) {
            out.extend(arr.iter().filter_map(|x| x.as_i64()));
        }
    }
    out
}

fn node_field<'a>(n: Option<&CompactionNode>, key: &str) -> String {
    let Some(n) = n else { return String::new() };
    let Ok(v) = serde_json::from_slice::<Value>(&n.payload) else {
        return String::new();
    };
    v.get(key)
        .and_then(|s| s.as_str())
        .unwrap_or("")
        .to_string()
}

pub fn node_summary(n: Option<&CompactionNode>) -> String {
    let s = node_field(n, "summary");
    if !s.is_empty() {
        return s;
    }
    node_field(n, "text")
}

pub fn build_compression_input(
    g: &ColdGraph,
    b: &Block,
    node_by_id: &HashMap<i64, CompactionNode>,
) -> String {
    let member_set: HashSet<i64> = b.members.iter().copied().collect();
    let mut sb = String::from("[Member nodes (to be compressed)]:\n");
    for &m in &b.members {
        let n = node_by_id.get(&m);
        let kind = if n.is_some_and(|x| x.kind == KIND_INTENT) {
            "intent"
        } else {
            "fact"
        };
        let state = n.map(|x| x.state.as_str()).unwrap_or("");
        let mut line = format!("- #{} [{}/{}] {}", m, kind, state, node_summary(n));
        let mut attrs = Vec::new();
        let conf = node_field(n, "confidence");
        if !conf.is_empty() {
            attrs.push(format!("confidence={conf}"));
        }
        let src = node_field(n, "source");
        if !src.is_empty() {
            attrs.push(format!("source={src}"));
        }
        if let Some(x) = n {
            if !x.origin.is_empty() {
                attrs.push(format!("origin={}", x.origin));
            }
        }
        if !attrs.is_empty() {
            line.push_str(&format!(" ({})", attrs.join(", ")));
        }
        sb.push_str(&line);
        sb.push('\n');
    }

    let mut edge_lines = Vec::new();
    for &m in &b.members {
        if let Some(kids) = g.children.get(&m) {
            for &to in kids {
                if member_set.contains(&to) {
                    edge_lines.push(format!("- #{} yields/derives→ #{}", m, to));
                }
            }
        }
    }
    if !edge_lines.is_empty() {
        sb.push_str("\n[Lineage edges between members (parent→child)]:\n");
        edge_lines.sort();
        sb.push_str(&edge_lines.join("\n"));
        sb.push('\n');
    }

    if !b.anchors.is_empty() {
        sb.push_str("\n[Common parents / context anchors (not members; only used to understand which intent these results were explored from)]:\n");
        for &a in &b.anchors {
            let n = node_by_id.get(&a);
            let state = n.map(|x| x.state.as_str()).unwrap_or("");
            sb.push_str(&format!("- #{} [{}] {}\n", a, state, node_summary(n)));
        }
    }
    sb
}

pub fn is_thinking_between_tools_error(err: &str) -> bool {
    let msg = err.to_ascii_lowercase();
    msg.contains("between_tools") && msg.contains("thinking")
}

pub fn compression_system() -> String {
    format!(
        "{}{}{}",
        COMPRESSION_SYSTEM_PROMPT, UNTRUSTED_DATA_RULES, COMPACTOR_DATA_RULE
    )
}

pub const COMPRESSION_SYSTEM_PROMPT: &str = r#"You are compressing a group of [interconnected] exploration nodes into one consolidated conclusion (body), so the planner can quickly grasp "what this area has already established".

The input is a connected sub-graph:
- Nodes: each line is the summary (one sentence) of an intent or a fact, with id, kind (intent/fact), state, and confidence (if any).
- Relations: lineage edges between nodes (A derived from B / A yields B), explaining how they chain together.
- If nodes share no direct lineage edge but belong to the same upstream intent (given separately as "common parent #p"), consolidate them as "what this intent (#p) explored" — common parents are only context anchors, not members to compress.

Write the body accordingly:
1. Synthesize, don't enumerate: follow the relations to chain the causality (which fact spawned which intent, which intent produced which conclusion), telling "what this area of exploration concluded" — do not copy each summary verbatim.
2. Preserve distinctions: state differing conclusions separately; don't blend them into one vague sentence.
3. Preserve evidence strength: mark conclusions carrying confidence as observed / inferred; for inferred negative/doubtful conclusions, point out they are only inferences and can be rechecked — don't write them as settled facts.
4. Include ids: annotate each conclusion with its source node ids (e.g. "…(#12,#28)"), so the planner can restore the original nodes by id.
5. State positively, write only what the input contains: no speculation, no judgments absent from the input.
6. Length adapts to content: short when there are few conclusions, long enough when there are many distinct ones — but overall significantly shorter than the sum of all input summaries.

Output only the body text itself."#;

#[cfg(test)]
mod tests {
    use super::*;
    use apex_support::llm::{assistant_text, LlmError, Message, StreamResult, Usage};
    use async_trait::async_trait;
    use futures::stream;

    struct MockThinkingProvider {
        initial_thinking: String,
        seen_thinking: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl Provider for MockThinkingProvider {
        async fn stream(&self, _ctx: &LlmContext, _req: CompletionRequest) -> StreamResult {
            Box::pin(stream::empty())
        }

        async fn complete(
            &self,
            _ctx: &LlmContext,
            req: CompletionRequest,
        ) -> Result<(Message, String, Usage), LlmError> {
            let tt = if req.thinking.is_empty() {
                self.initial_thinking.clone()
            } else {
                req.thinking.clone()
            };
            self.seen_thinking.lock().unwrap().push(tt.clone());
            if tt == "disabled" {
                return Err(LlmError::HttpStatus {
                    provider: "anthropic".into(),
                    status: 400,
                    body: r#"To turn thinking off on this model, send "thinking": {"type": "between_tools"} instead of {"type": "disabled"}."#.into(),
                });
            }
            let text = if tt == "between_tools" {
                "Summary via between_tools (#10,#11)."
            } else {
                "Consolidated summary (#10,#11)."
            };
            Ok((assistant_text(text), "end_turn".into(), Usage::default()))
        }
    }

    fn sample_compaction_inputs() -> (ColdGraph, Block, HashMap<i64, CompactionNode>) {
        let n1 = CompactionNode {
            id: 10,
            kind: KIND_INTENT.into(),
            state: "done".into(),
            origin: "planner".into(),
            payload: br#"{"summary":"Scan /api/login"}"#.to_vec(),
        };
        let n2 = CompactionNode {
            id: 11,
            kind: crate::coldgraph::KIND_FACT.into(),
            state: "confirmed".into(),
            origin: "work#1".into(),
            payload: br#"{"summary":"Login returns 401"}"#.to_vec(),
        };
        let g = ColdGraph::new(
            vec![
                CgNode { id: 10, kind: KIND_INTENT.into(), state: "done".into() },
                CgNode { id: 11, kind: crate::coldgraph::KIND_FACT.into(), state: "confirmed".into() },
            ],
            vec![CgEdge { from: 10, rel: crate::coldgraph::REL_YIELDS.into(), to: 11 }],
        );
        let b = Block { members: vec![10, 11], anchors: vec![] };
        let nodes = [(10, n1), (11, n2)].into_iter().collect();
        (g, b, nodes)
    }

    #[tokio::test]
    async fn test_compactor_compress_does_not_send_thinking_disabled() {
        let prov = Arc::new(MockThinkingProvider {
            initial_thinking: String::new(),
            seen_thinking: Mutex::new(vec![]),
        });
        let c = Compactor::new(prov.clone(), "claude-sonnet-5-5");
        let (g, b, nodes) = sample_compaction_inputs();
        let got = c.compress(&LlmContext::background(), &g, &b, &nodes).await.unwrap();
        assert_eq!(got, "Consolidated summary (#10,#11).");
        let seen = prov.seen_thinking.lock().unwrap();
        assert_eq!(seen.as_slice(), &[""]);
    }

    #[tokio::test]
    async fn test_compactor_compress_retries_with_between_tools() {
        let prov = Arc::new(MockThinkingProvider {
            initial_thinking: "disabled".into(),
            seen_thinking: Mutex::new(vec![]),
        });
        let c = Compactor::new(prov.clone(), "claude-sonnet-5-5");
        let (g, b, nodes) = sample_compaction_inputs();
        let got = c.compress(&LlmContext::background(), &g, &b, &nodes).await.unwrap();
        assert_eq!(got, "Summary via between_tools (#10,#11).");
        let seen = prov.seen_thinking.lock().unwrap();
        assert_eq!(seen.as_slice(), &["disabled", "between_tools"]);
    }
}
