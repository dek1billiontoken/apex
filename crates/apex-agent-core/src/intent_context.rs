use serde_json::{json, Value};

use crate::ctx::AgentContext;

pub const INTENT_CONTEXT_INSTRUCTION: &str = "These are the existing evidence/checkpoint nodes explicitly referenced by your assigned intent, fetched independently of the global graph window. Read their complete node_detail before relying on summaries. If a file Read is truncated, that is not proof the source is absent: use the referenced full graph evidence or an available authorized paginated reader. Do not guess alternate filenames, repeat the same truncated read, invent missing input, or broaden scope. Superseded/dismissed evidence needs current validation.";

#[derive(Debug, Clone, Default)]
pub struct IntentNode {
    pub id: i64,
    pub kind: String,
    pub summary: String,
    pub status: String,
    pub source_ids: Vec<i64>,
}

pub trait IntentContextStore: Send + Sync {
    fn get_node(&self, ctx: &AgentContext, id: i64) -> Result<Option<IntentNode>, String>;
    fn intent_reference_ids(
        &self,
        ctx: &AgentContext,
        intent_id: i64,
        before: i64,
        limit: usize,
    ) -> Result<(Vec<i64>, usize, bool), String>;
    fn get_node_with_sources(&self, ctx: &AgentContext, id: i64) -> Result<Option<IntentNode>, String>;
}

pub fn intent_context(
    store: &dyn IntentContextStore,
    ctx: &AgentContext,
    owner_node: i64,
    id: i64,
    before: i64,
    limit: usize,
) -> Result<Value, String> {
    let target_id = if id <= 0 { owner_node } else { id };
    let intent = store
        .get_node(ctx, target_id)?
        .ok_or_else(|| "intent_id must refer to an intent in this task".to_string())?;
    if intent.kind != "intent" {
        return Err("intent_id must refer to an intent in this task".to_string());
    }

    let (ids, total, more) = store.intent_reference_ids(ctx, target_id, before, limit)?;
    let mut refs = Vec::with_capacity(ids.len());
    for ref_id in &ids {
        match store.get_node_with_sources(ctx, *ref_id) {
            Ok(Some(n)) => refs.push(json!({
                "id": n.id,
                "kind": n.kind,
                "summary": n.summary,
                "status": n.status,
                "source_ids": n.source_ids,
            })),
            _ => refs.push(json!({
                "id": ref_id,
                "unavailable": true,
            })),
        }
    }

    let mut out = json!({
        "intent_id": target_id,
        "references": refs,
        "total": total,
        "has_more": more,
        "instruction": INTENT_CONTEXT_INSTRUCTION,
    });
    if more {
        if let Some(last) = ids.last() {
            out["next_before"] = json!(last);
        }
    }
    Ok(out)
}

pub fn render_intent_references(
    store: Option<&dyn IntentContextStore>,
    ctx: &AgentContext,
    id: i64,
) -> String {
    let Some(st) = store else {
        return String::new();
    };
    match intent_context(st, ctx, id, id, 0, 16) {
        Ok(out) => {
            let raw = serde_json::to_string(&out).unwrap_or_default();
            format!(
                "\n\n[Evidence explicitly handed to this intent; read without broadening your assigned work]:\n{}",
                raw
            )
        }
        Err(err) => format!(
            "\n\n[Referenced intent evidence unavailable: {}. Do not infer that the input is missing; retry get_intent_context before making that claim.]",
            err
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    struct MockIntentStore {
        nodes: HashMap<i64, IntentNode>,
        refs: Vec<i64>,
    }

    impl IntentContextStore for MockIntentStore {
        fn get_node(&self, _ctx: &AgentContext, id: i64) -> Result<Option<IntentNode>, String> {
            Ok(self.nodes.get(&id).cloned())
        }
        fn intent_reference_ids(
            &self,
            _ctx: &AgentContext,
            _intent_id: i64,
            before: i64,
            limit: usize,
        ) -> Result<(Vec<i64>, usize, bool), String> {
            let filtered: Vec<i64> = self
                .refs
                .iter()
                .copied()
                .filter(|&id| before == 0 || id < before)
                .collect();
            let total = self.refs.len();
            let lim = if limit == 0 { 16 } else { limit.min(50) };
            let more = filtered.len() > lim;
            let page = filtered.into_iter().take(lim).collect();
            Ok((page, total, more))
        }
        fn get_node_with_sources(&self, _ctx: &AgentContext, id: i64) -> Result<Option<IntentNode>, String> {
            Ok(self.nodes.get(&id).cloned())
        }
    }

    #[test]
    fn intent_context_pages_and_marks_unavailable() {
        let mut nodes = HashMap::new();
        nodes.insert(
            10,
            IntentNode {
                id: 10,
                kind: "intent".to_string(),
                ..Default::default()
            },
        );
        nodes.insert(
            5,
            IntentNode {
                id: 5,
                kind: "fact".to_string(),
                summary: "found endpoint".to_string(),
                status: "active".to_string(),
                source_ids: vec![1, 2],
            },
        );
        let store = MockIntentStore {
            nodes,
            refs: vec![5, 4],
        };
        let out = intent_context(&store, &AgentContext::background(), 10, 0, 0, 1).unwrap();
        assert_eq!(out["intent_id"], 10);
        assert_eq!(out["total"], 2);
        assert_eq!(out["has_more"], true);
        assert_eq!(out["next_before"], 5);
        assert_eq!(out["references"][0]["id"], 5);
    }
}
