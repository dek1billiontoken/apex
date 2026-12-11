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
    let rows: Vec<(i64, String, String, String, bool)> = sqlx::query_as(
        "SELECT id, name, provider, model, COALESCE(active, false) FROM llm_profiles ORDER BY id",
    )
    .fetch_all(&srv.db().pool)
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?;
    let out: Vec<Value> = rows
        .into_iter()
        .map(|(id, name, provider, model, active)| {
            json!({ "id": id, "name": name, "provider": provider, "model": model, "active": active })
        })
        .collect();
    ok_json(out)
}

pub async fn save_profile(
    State(srv): State<Arc<Server>>,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let name = body
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ApiError::bad_request("name is required"))?;
    let provider = body
        .get("provider")
        .and_then(|v| v.as_str())
        .unwrap_or("openai");
    let model = body
        .get("model")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO llm_profiles (name, provider, model) VALUES ($1, $2, $3) RETURNING id",
    )
    .bind(name)
    .bind(provider)
    .bind(model)
    .fetch_one(&srv.db().pool)
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?;
    ok_json(json!({ "id": id, "name": name, "provider": provider, "model": model }))
}

pub async fn delete_profile(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    sqlx::query("DELETE FROM llm_profiles WHERE id = $1")
        .bind(id)
        .execute(&srv.db().pool)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct ActivateProfileBody {
    pub id: i64,
}

pub async fn activate_profile(
    State(srv): State<Arc<Server>>,
    Json(body): Json<ActivateProfileBody>,
) -> ApiResult<Json<Value>> {
    sqlx::query("UPDATE llm_profiles SET active = (id = $1)")
        .bind(body.id)
        .execute(&srv.db().pool)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    srv.engine.set_ready(true);
    ok_json(json!({ "ok": true, "active_id": body.id }))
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
