use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use crate::core::{default_sdk_tools, ApexCoreTool};

pub const TOOL_RAG_ENV: &str = "ARTEX_TOOL_RAG";
pub const TOOL_RAG_TOPK_ENV: &str = "ARTEX_TOOL_RAG_TOPK";
pub const TOOL_RAG_DEFAULT_K: usize = 12;
pub const TOOL_RAG_MIN_CATALOG: usize = 20;

pub type ToolScorer = fn(&str, &[Arc<dyn ApexCoreTool>]) -> anyhow::Result<Vec<f64>>;

pub fn tool_rag_core() -> HashSet<&'static str> {
    [
        "record_fact",
        "insert_assets",
        "report_finding",
        "list_findings",
        "graph_overview",
        "node_detail",
        "add_intent",
        "steer_work",
        "ask_operator",
        "prove_goal",
        "goal_met",
        "list_assets",
        "lease_status",
        "wait_for_lease",
        "task_brief",
    ]
    .into_iter()
    .collect()
}

pub fn project_tools(
    query: &str,
    tools: Vec<Arc<dyn ApexCoreTool>>,
    keep: &HashSet<String>,
    k: usize,
    score: ToolScorer,
) -> anyhow::Result<(Vec<Arc<dyn ApexCoreTool>>, bool)> {
    if query.trim().is_empty() || tools.len() < TOOL_RAG_MIN_CATALOG {
        return Ok((tools, false));
    }
    let cands: Vec<Arc<dyn ApexCoreTool>> = tools
        .iter()
        .filter(|t| !keep.contains(t.name()))
        .cloned()
        .collect();
    let ranked = rank_tools(query, &cands, score)?;
    let sel: HashSet<String> = ranked
        .into_iter()
        .take(k)
        .map(|t| t.name().to_string())
        .collect();
    let out: Vec<Arc<dyn ApexCoreTool>> = tools
        .into_iter()
        .filter(|t| keep.contains(t.name()) || sel.contains(t.name()))
        .collect();
    Ok((out, true))
}

pub fn rank_tools(
    query: &str,
    tools: &[Arc<dyn ApexCoreTool>],
    score: ToolScorer,
) -> anyhow::Result<Vec<Arc<dyn ApexCoreTool>>> {
    let scores = score(query, tools)?;
    if scores.len() != tools.len() {
        anyhow::bail!(
            "scorer returned {} scores for {} tools",
            scores.len(),
            tools.len()
        );
    }
    let mut idx: Vec<usize> = (0..tools.len()).collect();
    idx.sort_by(|&a, &b| {
        scores[b]
            .partial_cmp(&scores[a])
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| tools[a].name().cmp(tools[b].name()))
    });
    Ok(idx.into_iter().map(|i| tools[i].clone()).collect())
}

pub fn bm25_score(query: &str, tools: &[Arc<dyn ApexCoreTool>]) -> anyhow::Result<Vec<f64>> {
    const K1: f64 = 1.2;
    const B: f64 = 0.75;

    let mut docs: Vec<HashMap<String, usize>> = Vec::with_capacity(tools.len());
    let mut lens: Vec<f64> = Vec::with_capacity(tools.len());
    let mut df: HashMap<String, usize> = HashMap::new();
    let mut total = 0.0f64;

    for t in tools {
        let mut text = format!("{} {}", t.name(), t.description());
        if let Some(props) = t.input_schema().get("properties").and_then(|v| v.as_object()) {
            for p in props.keys() {
                text.push(' ');
                text.push_str(p);
            }
        }
        let mut tf: HashMap<String, usize> = HashMap::new();
        let mut doc_len = 0.0f64;
        for w in tokenize(&text) {
            *tf.entry(w).or_insert(0) += 1;
            doc_len += 1.0;
        }
        for w in tf.keys() {
            *df.entry(w.clone()).or_insert(0) += 1;
        }
        docs.push(tf);
        lens.push(doc_len);
        total += doc_len;
    }

    let n = tools.len() as f64;
    let avg = (total / n.max(1.0)).max(1.0);
    let mut scores = vec![0.0f64; tools.len()];
    let mut seen = HashSet::new();

    for q in tokenize(query) {
        if !seen.insert(q.clone()) {
            continue;
        }
        let Some(&doc_freq) = df.get(&q) else {
            continue;
        };
        if doc_freq == 0 {
            continue;
        }
        let df_f = doc_freq as f64;
        let idf = (1.0 + (n - df_f + 0.5) / (df_f + 0.5)).ln();
        for (i, tf) in docs.iter().enumerate() {
            if let Some(&freq) = tf.get(&q) {
                if freq > 0 {
                    let f = freq as f64;
                    scores[i] += idf * f * (K1 + 1.0) / (f + K1 * (1.0 - B + B * lens[i] / avg));
                }
            }
        }
    }
    Ok(scores)
}

pub fn tokenize(s: &str) -> Vec<String> {
    s.to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|tok| !tok.is_empty())
        .map(|tok| tok.to_string())
        .collect()
}

pub fn tool_rag_keep(deferred: &[String]) -> HashSet<String> {
    let mut keep = HashSet::new();
    keep.insert("Skill".to_string());
    for n in tool_rag_core() {
        keep.insert(n.to_string());
    }
    for t in default_sdk_tools() {
        keep.insert(t.name().to_string());
    }
    for n in deferred {
        keep.insert(n.clone());
    }
    keep
}

pub fn apply_tool_rag(
    query: &str,
    tools: Vec<Arc<dyn ApexCoreTool>>,
    deferred: &[String],
    score: ToolScorer,
) -> Vec<Arc<dyn ApexCoreTool>> {
    let enabled = matches!(
        std::env::var(TOOL_RAG_ENV)
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "true" | "on" | "yes"
    );
    if !enabled {
        return tools;
    }
    let k = std::env::var(TOOL_RAG_TOPK_ENV)
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(TOOL_RAG_DEFAULT_K);
    let keep = tool_rag_keep(deferred);
    match project_tools(query, tools.clone(), &keep, k, score) {
        Ok((out, _)) => out,
        Err(_) => tools,
    }
}
