//! Port of artex/server/llm_context.go: aggregated context-size telemetry.

use axum::extract::{Query, State};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

use crate::error::{ok_json, ApiResult};
use crate::Server;

#[derive(Deserialize, Default)]
pub struct ContextQuery {
    #[serde(default)]
    pub days: Option<String>,
    #[serde(default)]
    pub task: Option<String>,
    #[serde(default)]
    pub top: Option<String>,
}

fn atoi_default(s: Option<&str>, d: i32) -> i32 {
    s.and_then(|v| v.trim().parse().ok()).unwrap_or(d)
}

pub async fn llm_context_summary(State(srv): State<Arc<Server>>, Query(q): Query<ContextQuery>) -> ApiResult<Json<Value>> {
    let query = apex_db::llm_context::LLMContextQuery {
        days: atoi_default(q.days.as_deref(), 30),
        task_id: q.task.unwrap_or_default().trim().to_string(),
        top_tasks: atoi_default(q.top.as_deref(), 20),
    };
    let s = srv.db().llm_context_summary(&query).await?;
    ok_json(json!({
        "enabled": apex_llmrec::context_telemetry_enabled(),
        "by_worker_model": s.by_worker_model,
        "top_tasks": s.top_tasks,
    }))
}
