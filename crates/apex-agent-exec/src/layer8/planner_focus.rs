use serde_json::{Map, Value, json};

use crate::core::ApexNode;
use crate::layer7::tools::{compact_node, ApexToolSet};

pub fn compact_planning_continuation(n: &ApexNode) -> Value {
    let mut val = compact_node(n);
    let Some(m) = val.as_object_mut() else {
        return val;
    };
    if let Some(payload) = n.payload.as_object() {
        for key in [
            "outcome",
            "checkpoint",
            "revisit_condition",
            "test_dimension",
            "supersedes",
        ] {
            if let Some(v) = payload.get(key) {
                m.insert(key.to_string(), v.clone());
            }
        }
    }
    for (key, limit) in [
        ("summary", 200usize),
        ("checkpoint", 800usize),
        ("revisit_condition", 400usize),
        ("test_dimension", 200usize),
    ] {
        if let Some(text) = m.get(key).and_then(|v| v.as_str()).map(str::to_string) {
            let chars: Vec<char> = text.chars().collect();
            if chars.len() > limit {
                let trunc: String = chars[..limit].iter().collect();
                m.insert(key.to_string(), json!(format!("{}…", trunc)));
                m.insert("truncated".to_string(), json!(true));
            }
        }
    }
    m.remove("tested_asset_ids");
    val
}

impl ApexToolSet {
    pub fn planning_continuations(
        &self,
        before: i64,
        limit: usize,
        q: &str,
    ) -> anyhow::Result<Value> {
        let Some(store) = self.exploration_store() else {
            anyhow::bail!("exploration store not initialized");
        };
        let (nodes, total, more) = store.planning_continuations(before, limit, q)?;
        let entries: Vec<Value> = nodes.iter().map(compact_planning_continuation).collect();
        let mut out = Map::new();
        out.insert("candidates".to_string(), Value::Array(entries));
        out.insert("total".to_string(), json!(total));
        out.insert("has_more".to_string(), json!(more));
        out.insert(
            "instruction".to_string(),
            json!("Older incomplete checkpoints/blockers across the full graph. Read relevant node_detail evidence and check open goals, newer evidence, paused/scheduled/running work before acting. A candidate is not proof that work remains or that waiting is justified. Do not repeat completed work."),
        );
        if more {
            if let Some(last) = nodes.last() {
                out.insert("next_before".to_string(), json!(last.id));
            }
        }
        Ok(Value::Object(out))
    }

    pub fn planning_focus_overview(&self, out: &mut Map<String, Value>) {
        let Some(store) = self.exploration_store() else {
            return;
        };
        match store.planning_goal_counts() {
            Ok((total, open)) => {
                out.insert("goals_total".to_string(), json!(total));
                out.insert("open_goals_total".to_string(), json!(open));
                out.insert(
                    "goals_order".to_string(),
                    json!("open goals first; if open_goals_total exceeds visible open entries, use list_goals with state=open and pagination"),
                );
            }
            Err(_) => {
                out.insert(
                    "goals_count_error".to_string(),
                    json!("Goal counts unavailable; do not infer completion from the recent window."),
                );
            }
        }
        match self.planning_continuations(0, 10, "") {
            Ok(focus) => {
                out.insert("planning_continuations".to_string(), focus);
            }
            Err(_) => {
                out.insert(
                    "planning_continuations_error".to_string(),
                    json!("Continuation candidates unavailable; a missing view is not completion."),
                );
            }
        }
    }
}
