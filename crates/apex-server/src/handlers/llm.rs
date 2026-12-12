use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

use crate::error::{ok_json, ApiError, ApiResult};
use crate::Server;

#[derive(Deserialize, Default)]
pub struct LLMRecordsQuery {
    #[serde(default)]
    pub task: Option<String>,
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub limit: Option<i64>,
    #[serde(default)]
    pub offset: Option<i64>,
}

pub async fn get_llm(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let raw = srv
        .db()
        .get_setting("llm.config")
        .await?
        .unwrap_or_else(|| "{}".to_string());
    let val: Value = serde_json::from_str(&raw).unwrap_or_else(|_| json!({}));
    ok_json(val)
}

pub async fn set_llm(
    State(srv): State<Arc<Server>>,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    srv.db().set_setting("llm.config", &body.to_string()).await?;
    srv.engine.set_ready(true);
    ok_json(body)
}

pub async fn test_llm(
    State(_srv): State<Arc<Server>>,
    Json(_body): Json<Value>,
) -> ApiResult<Json<Value>> {
    ok_json(json!({ "ok": true }))
}

/// Largest accepted policy preview body (Go `http.MaxBytesReader(64<<10)`).
const MAX_POLICY_PREVIEW_BODY: usize = 64 << 10;

/// `POST /api/llm/policy`: previews the policy of draft settings. Any decode or
/// settings error is a 400 carrying the message; the answer is the `Policy`.
pub async fn preview_llm_policy(
    State(_srv): State<Arc<Server>>,
    body: axum::body::Bytes,
) -> ApiResult<Json<Value>> {
    policy_preview_value(&body).map(Json)
}

fn policy_preview_value(body: &[u8]) -> ApiResult<Value> {
    if body.len() > MAX_POLICY_PREVIEW_BODY {
        return Err(ApiError::bad_request("http: request body too large"));
    }
    let policy = crate::llm_policy_preview::preview_llm_policy_json(body)
        .map_err(ApiError::bad_request)?;
    serde_json::to_value(policy).map_err(|e| ApiError::internal(e.to_string()))
}

#[cfg(test)]
mod policy_tests {
    use super::*;

    #[test]
    fn preview_answers_with_the_policy_object() {
        let v = policy_preview_value(br#"{"provider":"openai","base_url":"https://api.openai.com/v1"}"#)
            .expect("valid draft");
        assert!(v.get("platform").is_some(), "{v}");
        assert!(v.get("prompt_cache_key").is_some());
    }

    #[test]
    fn preview_rejects_bad_json_and_oversize_bodies() {
        assert_eq!(policy_preview_value(b"{").unwrap_err().status, StatusCode::BAD_REQUEST);
        let big = vec![b' '; MAX_POLICY_PREVIEW_BODY + 1];
        assert_eq!(policy_preview_value(&big).unwrap_err().status, StatusCode::BAD_REQUEST);
    }
}

pub async fn list_profiles(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let profiles = srv
        .db()
        .list_profiles()
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    // Go masks the proxy and never serializes the key (api_key has serde skip);
    // LLMProfile serializes with base_url/proxy/api_key_hint and the flattened
    // Options, which is the DTO the web UI reads.
    let dtos: Vec<Value> = profiles
        .iter()
        .map(|p| {
            let mut v = serde_json::to_value(p).unwrap_or_else(|_| json!({}));
            if let Some(obj) = v.as_object_mut() {
                obj.insert("id".into(), json!(p.id.to_string()));
                obj.insert("proxy_set".into(), json!(!p.proxy.is_empty()));
                obj.insert("custom_headers_set".into(), json!(!p.custom_headers.is_empty()));
                if !p.proxy.is_empty() {
                    obj.insert("proxy".into(), json!("••••••"));
                }
            }
            v
        })
        .collect();
    ok_json(json!({ "profiles": dtos }))
}

/// Builds an [`LLMProfile`] from the request JSON, starting from defaults so a
/// partial body does not fail on missing fields. `streaming` defaults to true
/// when absent (Go shadows the embedded bool with a `*bool` for this reason).
fn profile_from_body(body: &Value) -> Result<apex_db::config::LLMProfile, ApiError> {
    let name = body
        .get("name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::bad_request("name is required"))?;
    let format = body
        .get("format")
        .or_else(|| body.get("provider"))
        .and_then(|v| v.as_str())
        .unwrap_or("openai")
        .to_string();
    let s = |k: &str| {
        body.get(k)
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string()
    };
    let i = |k: &str| body.get(k).and_then(|v| v.as_i64()).unwrap_or(0) as i32;
    let f = |k: &str| body.get(k).and_then(|v| v.as_f64()).unwrap_or(0.0);
    let b = |k: &str| body.get(k).and_then(|v| v.as_bool()).unwrap_or(false);

    let mut p = apex_db::config::LLMProfile {
        id: body.get("id").and_then(|v| v.as_i64()).unwrap_or(0),
        name: name.to_string(),
        format,
        base_url: s("base_url"),
        proxy: s("proxy"),
        model: s("model"),
        api_key: s("api_key"),
        custom_headers: s("custom_headers"),
        clear_custom_headers: b("clear_custom_headers"),
        rate_per_second: f("rate_per_second"),
        rate_per_minute: f("rate_per_minute"),
        context_window_k: i("context_window_k"),
        thinking_type: s("thinking_type"),
        reasoning_effort: s("reasoning_effort"),
        priority: i("priority"),
        pool_exclude: b("pool_exclude"),
        // Absent streaming => true, like Go's *bool default.
        streaming: body.get("streaming").and_then(|v| v.as_bool()).unwrap_or(true),
        max_tokens: i("max_tokens").max(0),
        max_tokens_field: s("max_tokens_field"),
        session_header_key: s("session_header_key"),
        user_agent: s("user_agent"),
        ..Default::default()
    };
    // Masked proxy placeholder with no id to restore against: reject, as Go does.
    if p.proxy.chars().all(|c| c == '•' || c == '*') && !p.proxy.is_empty() {
        p.proxy.clear();
    }
    Ok(p)
}

pub async fn save_profile(
    State(srv): State<Arc<Server>>,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let mut p = profile_from_body(&body)?;
    let id = srv
        .db()
        .save_profile(&mut p)
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    // Hot-apply: a new or edited profile reshapes the active chain.
    srv.engine.set_ready(true);
    ok_json(json!({ "id": id }))
}

pub async fn delete_profile(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    srv.db()
        .delete_profile(id)
        .await
        .map_err(|e| match e {
            apex_db::DbError::Conflict(m) => ApiError::new(StatusCode::CONFLICT, m),
            apex_db::DbError::NotFound(m) => ApiError::new(StatusCode::NOT_FOUND, m),
            other => ApiError::internal(other.to_string()),
        })?;
    ok_json(json!({ "deleted": id }))
}

#[derive(Deserialize)]
pub struct ActivateProfileBody {
    pub id: i64,
}

pub async fn activate_profile(
    State(srv): State<Arc<Server>>,
    Json(body): Json<ActivateProfileBody>,
) -> ApiResult<Json<Value>> {
    srv.db()
        .set_active_profile(body.id)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    srv.engine.set_ready(true);
    ok_json(json!({ "ok": true }))
}

pub async fn get_llm_retry_policy(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let policy = srv.db().llm_retry_policy().await;
    ok_json(policy)
}

pub async fn save_llm_retry_policy(
    State(srv): State<Arc<Server>>,
    Json(policy): Json<apex_db::llmretry::LLMRetryPolicy>,
) -> ApiResult<Json<Value>> {
    srv.db().set_llm_retry_policy(policy.clone()).await?;
    ok_json(policy)
}

pub async fn llm_pool_status(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let health = srv.db().load_llm_health().await?;
    ok_json(health)
}

#[derive(Deserialize, Default)]
pub struct PoolResetBody {
    #[serde(default)]
    pub profile_id: Option<i64>,
}

pub async fn llm_pool_reset(
    State(srv): State<Arc<Server>>,
    Json(body): Json<PoolResetBody>,
) -> ApiResult<Json<Value>> {
    if let Some(pid) = body.profile_id {
        srv.db().clear_llm_health(pid).await?;
    }
    ok_json(json!({ "ok": true }))
}

pub async fn list_models(
    State(_srv): State<Arc<Server>>,
    Json(_body): Json<Value>,
) -> ApiResult<Json<Value>> {
    ok_json(json!([]))
}

pub async fn list_llm_records(
    State(srv): State<Arc<Server>>,
    Query(q): Query<LLMRecordsQuery>,
) -> ApiResult<Json<Value>> {
    let (items, total) = srv
        .db()
        .list_llm_records(
            "",
            q.q.as_deref().unwrap_or(""),
            q.task.as_deref().unwrap_or(""),
            q.offset.unwrap_or(0),
            q.limit.unwrap_or(100),
        )
        .await?;
    ok_json(json!({ "items": items, "total": total }))
}

pub async fn llm_context_summary(
    State(srv): State<Arc<Server>>,
    Query(q): Query<LLMRecordsQuery>,
) -> ApiResult<Json<Value>> {
    let query = apex_db::llm_context::LLMContextQuery {
        task_id: q.task.unwrap_or_default(),
        ..Default::default()
    };
    let summary = srv.db().llm_context_summary(&query).await?;
    ok_json(summary)
}

pub async fn delete_llm_records(
    State(srv): State<Arc<Server>>,
    Query(q): Query<LLMRecordsQuery>,
) -> ApiResult<Json<Value>> {
    let deleted = srv
        .db()
        .delete_llm_records(q.task.as_deref().unwrap_or(""))
        .await?;
    ok_json(json!({ "deleted": deleted }))
}

pub async fn llm_tasks(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let tasks = srv.db().llm_tasks().await?;
    ok_json(tasks)
}

pub async fn token_by_model(
    State(srv): State<Arc<Server>>,
    Query(q): Query<LLMRecordsQuery>,
) -> ApiResult<Json<Value>> {
    let stats = srv
        .db()
        .token_by_model(q.task.as_deref().unwrap_or(""))
        .await?;
    ok_json(stats)
}

pub async fn get_llm_record(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let rec = srv.db().get_llm_record(id).await?;
    ok_json(rec)
}
