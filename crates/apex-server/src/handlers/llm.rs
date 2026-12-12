use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use crate::error::{ok_json, ApiError, ApiResult};
use crate::Server;

#[derive(Deserialize, Default, Debug, Clone)]
pub struct LLMRecordsQuery {
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub session: Option<String>,
    #[serde(default)]
    pub task: Option<String>,
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub page: Option<i64>,
    #[serde(default)]
    pub size: Option<i64>,
    #[serde(default)]
    pub limit: Option<i64>,
    #[serde(default)]
    pub offset: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ResolvedLLMRecordsQuery {
    model: String,
    session: String,
    task: String,
    page: i64,
    size: i64,
}

fn resolve_llm_records_query(q: &LLMRecordsQuery) -> ResolvedLLMRecordsQuery {
    let model = q.model.as_deref().unwrap_or("").trim().to_string();
    let session = q
        .session
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| q.q.as_deref().map(str::trim).filter(|s| !s.is_empty()))
        .unwrap_or("")
        .to_string();
    let task = q.task.as_deref().unwrap_or("").trim().to_string();
    let raw_size = q.size.or(q.limit).unwrap_or(50);
    let size = if raw_size <= 0 { 50 } else { raw_size };
    let page = if let Some(p) = q.page {
        p.max(0)
    } else if let Some(off) = q.offset {
        off.max(0) / size
    } else {
        0
    };
    ResolvedLLMRecordsQuery {
        model,
        session,
        task,
        page,
        size,
    }
}

fn parse_flexible_i64(v: Option<&Value>) -> Option<i64> {
    match v {
        Some(Value::Number(n)) => n.as_i64(),
        Some(Value::String(s)) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

fn parse_positive_id(v: Option<&Value>) -> Option<i64> {
    parse_flexible_i64(v).filter(|&id| id > 0)
}

fn is_masked_proxy(proxy: &str) -> bool {
    !proxy.is_empty() && proxy.chars().all(|c| c == '•' || c == '*')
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
    let f = |k: &str| {
        body.get(k)
            .and_then(|v| v.as_f64())
            .filter(|v| v.is_finite())
            .unwrap_or(0.0)
    };
    let b = |k: &str| body.get(k).and_then(|v| v.as_bool()).unwrap_or(false);

    let options = apex_llmpolicy::Options {
        session_header_mode: s("session_header_mode"),
        session_recovery_mode: s("session_recovery_mode"),
        prompt_cache_key_mode: s("prompt_cache_key_mode"),
    };

    let retry: apex_db::llmretry::RetryOverride = match body.get("retry") {
        Some(v) if !v.is_null() => serde_json::from_value::<apex_db::llmretry::RetryOverride>(
            v.clone(),
        )
        .map_err(|e| ApiError::bad_request(format!("invalid retry override: {e}")))?
        .clamped(),
        _ => apex_db::llmretry::RetryOverride::default(),
    };

    let mut p = apex_db::config::LLMProfile {
        options,
        id: parse_flexible_i64(body.get("id")).unwrap_or(0).max(0),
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
        price_input_per_m: f("price_input_per_m").max(0.0),
        price_output_per_m: f("price_output_per_m").max(0.0),
        price_cache_read_per_m: f("price_cache_read_per_m").max(0.0),
        price_cache_write_per_m: f("price_cache_write_per_m").max(0.0),
        retry,
        ..Default::default()
    };
    // Masked proxy placeholder with no id to restore against: clear so literal
    // mask characters are never persisted.
    if is_masked_proxy(&p.proxy) {
        p.proxy.clear();
    }
    Ok(p)
}

pub async fn save_profile(
    State(srv): State<Arc<Server>>,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let raw_proxy = body
        .get("proxy")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    let masked_proxy = is_masked_proxy(raw_proxy);

    let mut p = profile_from_body(&body)?;
    if masked_proxy && p.id > 0 {
        if let Ok(Some(existing)) = srv.db().profile_by_id(p.id).await {
            p.proxy = existing.proxy;
        }
    }
    let id = srv
        .db()
        .save_profile(&mut p)
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    if let Some(src) = srv.llm_source.get() {
        src.invalidate();
    }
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
    if let Some(src) = srv.llm_source.get() {
        src.invalidate();
    }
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
    if let Some(src) = srv.llm_source.get() {
        src.invalidate();
    }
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

async fn read_pool_flags(db: &apex_db::DB) -> (bool, bool) {
    let settings: Value = db
        .get_setting("app.settings")
        .await
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_else(|| json!({}));
    let enabled = match settings.get("llm_pool_enabled").and_then(Value::as_bool) {
        Some(v) => v,
        None => db.get_bool("llm_pool_enabled", false).await,
    };
    let bind_fallback = match settings
        .get("llm_pool_bind_fallback")
        .and_then(Value::as_bool)
    {
        Some(v) => v,
        None => db.get_bool("llm_pool_bind_fallback", false).await,
    };
    (enabled, bind_fallback)
}

fn build_pool_status_value(
    enabled: bool,
    bind_fallback: bool,
    profiles: &[apex_db::config::LLMProfile],
    health: &[apex_db::llmhealth::LLMHealth],
    now: DateTime<Utc>,
) -> Value {
    let health_by_id: HashMap<i64, &apex_db::llmhealth::LLMHealth> =
        health.iter().map(|h| (h.profile_id, h)).collect();

    let mut ordered: Vec<&apex_db::config::LLMProfile> = profiles.iter().collect();
    ordered.sort_by(|a, b| {
        b.is_default
            .cmp(&a.is_default)
            .then_with(|| a.pool_exclude.cmp(&b.pool_exclude))
            .then_with(|| b.priority.cmp(&a.priority))
            .then_with(|| a.id.cmp(&b.id))
    });

    let chain: Vec<Value> = ordered
        .into_iter()
        .map(|p| {
            let h = health_by_id.get(&p.id).copied();
            let fails = h.map(|x| x.fails).unwrap_or(0);
            let trips = h.map(|x| x.trips).unwrap_or(0);
            let cooldown_secs = h
                .and_then(|x| x.open_until)
                .map(|until| (until - now).num_seconds().max(0))
                .unwrap_or(0);
            let state = if cooldown_secs > 0 {
                "tripped"
            } else if fails > 0 {
                "degraded"
            } else {
                "ok"
            };
            let mut item = json!({
                "profile_id": p.id.to_string(),
                "name": p.name,
                "model": p.model,
                "format": p.format,
                "priority": p.priority,
                "active": p.is_default,
                "excluded": p.pool_exclude,
                "state": state,
                "fails": fails,
                "trips": trips,
                "cooldown_secs": cooldown_secs,
            });
            if let Some(h) = h {
                if let Some(obj) = item.as_object_mut() {
                    if !h.last_error.is_empty() {
                        obj.insert("last_error".into(), json!(h.last_error));
                    }
                    obj.insert("last_at".into(), json!(h.last_at.to_rfc3339()));
                }
            }
            item
        })
        .collect();

    json!({
        "enabled": enabled,
        "bind_fallback": bind_fallback,
        "chain": chain,
        "health": health,
    })
}

async fn load_pool_status_value(db: &apex_db::DB) -> ApiResult<Value> {
    let (enabled, bind_fallback) = read_pool_flags(db).await;
    let profiles = db
        .list_profiles()
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let health = db.load_llm_health().await?;
    Ok(build_pool_status_value(
        enabled,
        bind_fallback,
        &profiles,
        &health,
        Utc::now(),
    ))
}

pub async fn llm_pool_status(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let status = load_pool_status_value(srv.db()).await?;
    ok_json(status)
}

#[derive(Deserialize, Default, Debug)]
pub struct PoolResetBody {
    #[serde(default)]
    pub id: Option<Value>,
    #[serde(default)]
    pub profile_id: Option<Value>,
}

fn resolve_pool_reset_id(body: &PoolResetBody) -> Option<i64> {
    parse_positive_id(body.profile_id.as_ref()).or_else(|| parse_positive_id(body.id.as_ref()))
}

pub async fn llm_pool_reset(
    State(srv): State<Arc<Server>>,
    Json(body): Json<PoolResetBody>,
) -> ApiResult<Json<Value>> {
    if let Some(pid) = resolve_pool_reset_id(&body) {
        srv.db().clear_llm_health(pid).await?;
    } else {
        let health = srv.db().load_llm_health().await?;
        for h in health {
            srv.db().clear_llm_health(h.profile_id).await?;
        }
    }
    let mut status = load_pool_status_value(srv.db()).await?;
    if let Some(obj) = status.as_object_mut() {
        obj.insert("ok".into(), json!(true));
    }
    ok_json(status)
}

#[derive(Deserialize, Default, Debug)]
pub struct ListModelsBody {
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub api_key: Option<String>,
    #[serde(default)]
    pub proxy: Option<String>,
    #[serde(default)]
    pub profile_id: Option<Value>,
}

fn build_models_endpoint(format: &str, base_url: &str) -> (String, &'static str) {
    let fmt = format.trim().to_ascii_lowercase();
    let trimmed = base_url.trim().trim_end_matches('/');
    match fmt.as_str() {
        "ollama" => {
            let base = if trimmed.is_empty() {
                "http://localhost:11434"
            } else {
                trimmed
            };
            (format!("{base}/api/tags"), "ollama")
        }
        "anthropic" => {
            let base = if trimmed.is_empty() {
                "https://api.anthropic.com"
            } else {
                trimmed
            };
            let url = if base.ends_with("/v1") {
                format!("{base}/models")
            } else {
                format!("{base}/v1/models")
            };
            (url, "anthropic")
        }
        _ => {
            let base = if trimmed.is_empty() {
                "https://api.openai.com/v1"
            } else {
                trimmed
            };
            let url = if base.ends_with("/models") {
                base.to_string()
            } else {
                format!("{base}/models")
            };
            (url, "openai")
        }
    }
}

fn extract_model_ids(val: &Value) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(arr) = val.get("data").and_then(Value::as_array) {
        for item in arr {
            if let Some(id) = item
                .get("id")
                .or_else(|| item.get("name"))
                .and_then(Value::as_str)
            {
                let id = id.trim();
                if !id.is_empty() {
                    out.push(id.to_string());
                }
            }
        }
    } else if let Some(arr) = val.get("models").and_then(Value::as_array) {
        for item in arr {
            let id = item.as_str().or_else(|| {
                item.get("name")
                    .or_else(|| item.get("id"))
                    .and_then(Value::as_str)
            });
            if let Some(id) = id {
                let id = id.trim();
                if !id.is_empty() {
                    out.push(id.to_string());
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

fn models_ok_response(models: Vec<String>) -> Value {
    json!({
        "ok": true,
        "models": models,
    })
}

fn models_err_response(err: impl Into<String>) -> Value {
    json!({
        "ok": false,
        "error": err.into(),
        "models": [],
    })
}

pub async fn list_models(
    State(srv): State<Arc<Server>>,
    Json(body): Json<ListModelsBody>,
) -> ApiResult<Json<Value>> {
    let mut format = body
        .provider
        .as_deref()
        .or(body.format.as_deref())
        .unwrap_or("")
        .trim()
        .to_string();
    let mut base_url = body.base_url.as_deref().unwrap_or("").trim().to_string();
    let mut api_key = body.api_key.as_deref().unwrap_or("").trim().to_string();
    let mut proxy = body.proxy.as_deref().unwrap_or("").trim().to_string();
    let profile_id = parse_positive_id(body.profile_id.as_ref());

    if let Some(pid) = profile_id {
        if let Ok(Some(saved)) = srv.db().profile_by_id(pid).await {
            if format.is_empty() {
                format = saved.format;
            }
            if base_url.is_empty() {
                base_url = saved.base_url;
            }
            if api_key.is_empty() {
                api_key = saved.api_key;
            }
            if proxy.is_empty() || is_masked_proxy(&proxy) {
                proxy = saved.proxy;
            }
        }
    } else if is_masked_proxy(&proxy) {
        proxy.clear();
    }

    if format.is_empty() && base_url.is_empty() && api_key.is_empty() {
        return ok_json(models_ok_response(Vec::new()));
    }
    if format.is_empty() {
        format = "openai".to_string();
    }

    let (url, style) = build_models_endpoint(&format, &base_url);
    if style != "ollama" && api_key.is_empty() && base_url.is_empty() {
        return ok_json(models_err_response("api_key is required"));
    }

    let mut builder = reqwest::Client::builder().timeout(Duration::from_secs(10));
    if !proxy.is_empty() {
        match reqwest::Proxy::all(&proxy) {
            Ok(p) => builder = builder.proxy(p),
            Err(e) => return ok_json(models_err_response(format!("invalid proxy: {e}"))),
        }
    }
    let client = match builder.build() {
        Ok(c) => c,
        Err(e) => return ok_json(models_err_response(e.to_string())),
    };

    let mut req = client.get(&url);
    if style == "anthropic" {
        if !api_key.is_empty() {
            req = req.header("x-api-key", &api_key);
        }
        req = req.header("anthropic-version", "2023-06-01");
    } else if !api_key.is_empty() {
        req = req.bearer_auth(&api_key);
    }

    let resp = match req.send().await {
        Ok(r) => r,
        Err(e) => return ok_json(models_err_response(e.to_string())),
    };
    let status = resp.status();
    let payload: Value = match resp.json().await {
        Ok(v) => v,
        Err(e) => {
            return ok_json(models_err_response(format!(
                "HTTP {}: failed to decode models response: {e}",
                status.as_u16()
            )))
        }
    };
    if !status.is_success() {
        let msg = payload
            .pointer("/error/message")
            .or_else(|| payload.get("error"))
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .unwrap_or_else(|| format!("HTTP {}", status.as_u16()));
        return ok_json(models_err_response(msg));
    }
    let models = extract_model_ids(&payload);
    ok_json(models_ok_response(models))
}

pub async fn list_llm_records(
    State(srv): State<Arc<Server>>,
    Query(q): Query<LLMRecordsQuery>,
) -> ApiResult<Json<Value>> {
    let r = resolve_llm_records_query(&q);
    let (items, total) = srv
        .db()
        .list_llm_records(&r.model, &r.session, &r.task, r.page, r.size)
        .await?;
    ok_json(json!({
        "records": &items,
        "items": &items,
        "total": total,
        "page": r.page,
        "size": r.size,
    }))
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
    ok_json(json!({ "tasks": tasks }))
}

pub async fn token_by_model(
    State(srv): State<Arc<Server>>,
    Query(q): Query<LLMRecordsQuery>,
) -> ApiResult<Json<Value>> {
    let stats = srv
        .db()
        .token_by_model(q.task.as_deref().unwrap_or(""))
        .await?;
    ok_json(json!({ "models": stats }))
}

pub async fn get_llm_record(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let rec = srv.db().get_llm_record(id).await?;
    ok_json(rec)
}

#[cfg(test)]
mod tests {
    use super::*;
    use apex_db::config::LLMProfile;
    use apex_db::llmhealth::LLMHealth;
    use chrono::Duration as ChronoDuration;

    #[test]
    fn preview_answers_with_the_policy_object() {
        let v = policy_preview_value(
            br#"{"provider":"openai","base_url":"https://api.openai.com/v1"}"#,
        )
        .expect("valid draft");
        assert!(v.get("platform").is_some(), "{v}");
        assert!(v.get("prompt_cache_key").is_some());
    }

    #[test]
    fn preview_rejects_bad_json_and_oversize_bodies() {
        assert_eq!(
            policy_preview_value(b"{").unwrap_err().status,
            StatusCode::BAD_REQUEST
        );
        let big = vec![b' '; MAX_POLICY_PREVIEW_BODY + 1];
        assert_eq!(
            policy_preview_value(&big).unwrap_err().status,
            StatusCode::BAD_REQUEST
        );
    }

    #[test]
    fn llm_records_query_accepts_frontend_and_legacy_params() {
        let frontend: LLMRecordsQuery = serde_json::from_value(json!({
            "model": "gpt-5",
            "session": "main:1",
            "task": "42",
            "page": 2,
            "size": 25,
            "limit": 25,
            "offset": 50
        }))
        .unwrap();
        let resolved = resolve_llm_records_query(&frontend);
        assert_eq!(resolved.model, "gpt-5");
        assert_eq!(resolved.session, "main:1");
        assert_eq!(resolved.task, "42");
        assert_eq!(resolved.page, 2);
        assert_eq!(resolved.size, 25);

        // Legacy q/limit/offset fallback.
        let legacy: LLMRecordsQuery = serde_json::from_value(json!({
            "q": "worker-9",
            "limit": 20,
            "offset": 60
        }))
        .unwrap();
        let resolved_legacy = resolve_llm_records_query(&legacy);
        assert_eq!(resolved_legacy.model, "");
        assert_eq!(resolved_legacy.session, "worker-9");
        assert_eq!(resolved_legacy.page, 3);
        assert_eq!(resolved_legacy.size, 20);

        // Defaults when empty or invalid.
        let empty = resolve_llm_records_query(&LLMRecordsQuery {
            page: Some(-4),
            size: Some(0),
            ..Default::default()
        });
        assert_eq!(empty.page, 0);
        assert_eq!(empty.size, 50);
    }

    #[test]
    fn profile_from_body_preserves_pricing_affinity_and_retry() {
        let body = json!({
            "id": "17",
            "name": "Primary GPT",
            "format": "openai",
            "base_url": "https://api.openai.com/v1",
            "model": "gpt-5",
            "api_key": "sk-test",
            "price_input_per_m": 2.5,
            "price_output_per_m": 10.0,
            "price_cache_read_per_m": 0.25,
            "price_cache_write_per_m": 3.125,
            "session_header_mode": "custom",
            "session_header_key": "X-Session-Id",
            "session_recovery_mode": "auto",
            "prompt_cache_key_mode": "session",
            "retry": {
                "connect": { "attempts": 4, "interval_ms": 1500 },
                "empty": { "attempts": 2, "interval_ms": 500 },
                "stream": { "attempts": 3, "interval_ms": 2000 }
            }
        });
        let p = profile_from_body(&body).expect("valid profile");
        assert_eq!(p.id, 17);
        assert_eq!(p.price_input_per_m, 2.5);
        assert_eq!(p.price_output_per_m, 10.0);
        assert_eq!(p.price_cache_read_per_m, 0.25);
        assert_eq!(p.price_cache_write_per_m, 3.125);
        assert_eq!(p.options.session_header_mode, "custom");
        assert_eq!(p.options.session_recovery_mode, "auto");
        assert_eq!(p.options.prompt_cache_key_mode, "session");
        assert_eq!(p.retry.connect.attempts, 4);
        assert_eq!(p.retry.connect.interval_ms, 1500);
        assert_eq!(p.retry.empty.attempts, 2);
        assert_eq!(p.retry.stream.attempts, 3);
        assert_eq!(p.retry.stream.interval_ms, 2000);
        assert!(p.streaming);
    }

    #[test]
    fn pool_status_and_reset_body_normalization() {
        let now = Utc::now();
        let profiles = vec![
            LLMProfile {
                id: 2,
                name: "Backup".into(),
                format: "anthropic".into(),
                model: "claude-sonnet".into(),
                priority: 5,
                is_default: false,
                pool_exclude: false,
                ..Default::default()
            },
            LLMProfile {
                id: 1,
                name: "Active".into(),
                format: "openai".into(),
                model: "gpt-5".into(),
                priority: 1,
                is_default: true,
                pool_exclude: false,
                ..Default::default()
            },
            LLMProfile {
                id: 3,
                name: "Excluded".into(),
                format: "ollama".into(),
                model: "qwen3".into(),
                priority: 99,
                is_default: false,
                pool_exclude: true,
                ..Default::default()
            },
        ];
        let health = vec![LLMHealth {
            profile_id: 2,
            fails: 0,
            trips: 1,
            open_until: Some(now + ChronoDuration::seconds(120)),
            last_error: "429 rate limited".into(),
            last_at: now,
        }];

        let status = build_pool_status_value(true, true, &profiles, &health, now);
        assert_eq!(status["enabled"], json!(true));
        assert_eq!(status["bind_fallback"], json!(true));
        let chain = status["chain"].as_array().unwrap();
        assert_eq!(chain.len(), 3);
        // Active is chain head, then Backup, then Excluded last.
        assert_eq!(chain[0]["profile_id"], json!("1"));
        assert_eq!(chain[0]["active"], json!(true));
        assert_eq!(chain[0]["state"], json!("ok"));
        assert_eq!(chain[1]["profile_id"], json!("2"));
        assert_eq!(chain[1]["state"], json!("tripped"));
        assert_eq!(chain[1]["cooldown_secs"], json!(120));
        assert_eq!(chain[1]["last_error"], json!("429 rate limited"));
        assert_eq!(chain[2]["profile_id"], json!("3"));
        assert_eq!(chain[2]["excluded"], json!(true));

        let reset_by_id: PoolResetBody = serde_json::from_value(json!({ "id": 7 })).unwrap();
        assert_eq!(resolve_pool_reset_id(&reset_by_id), Some(7));

        let reset_by_str_id: PoolResetBody =
            serde_json::from_value(json!({ "id": "9" })).unwrap();
        assert_eq!(resolve_pool_reset_id(&reset_by_str_id), Some(9));

        let reset_by_profile_id: PoolResetBody =
            serde_json::from_value(json!({ "profile_id": 11 })).unwrap();
        assert_eq!(resolve_pool_reset_id(&reset_by_profile_id), Some(11));

        let reset_all: PoolResetBody = serde_json::from_value(json!({ "id": 0 })).unwrap();
        assert_eq!(resolve_pool_reset_id(&reset_all), None);
    }

    #[test]
    fn models_endpoint_and_response_shape() {
        let (url, style) = build_models_endpoint("openai", "https://api.example.com/v1/");
        assert_eq!(url, "https://api.example.com/v1/models");
        assert_eq!(style, "openai");

        let (url, style) = build_models_endpoint("ollama", "");
        assert_eq!(url, "http://localhost:11434/api/tags");
        assert_eq!(style, "ollama");

        let (url, style) = build_models_endpoint("anthropic", "https://api.anthropic.com");
        assert_eq!(url, "https://api.anthropic.com/v1/models");
        assert_eq!(style, "anthropic");

        let openai_models = extract_model_ids(&json!({
            "data": [{ "id": "gpt-5" }, { "id": "gpt-4.1" }, { "id": "gpt-5" }]
        }));
        assert_eq!(openai_models, vec!["gpt-4.1", "gpt-5"]);

        let ollama_models = extract_model_ids(&json!({
            "models": [{ "name": "qwen3:32b" }, { "name": "llama3:8b" }]
        }));
        assert_eq!(ollama_models, vec!["llama3:8b", "qwen3:32b"]);

        let resp = models_ok_response(openai_models);
        assert_eq!(resp["ok"], json!(true));
        assert_eq!(resp["models"], json!(["gpt-4.1", "gpt-5"]));

        let err = models_err_response("unauthorized");
        assert_eq!(err["ok"], json!(false));
        assert_eq!(err["error"], json!("unauthorized"));
        assert_eq!(err["models"], json!([]));
    }
}
