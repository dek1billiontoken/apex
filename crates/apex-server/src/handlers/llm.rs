use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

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

const LLM_PROBE_DEFAULT_TIMEOUT: Duration = Duration::from_secs(15);
const LLM_PROBE_MIN_TIMEOUT: Duration = Duration::from_millis(200);
const LLM_PROBE_MAX_TIMEOUT: Duration = Duration::from_secs(30);
const LLM_PROBE_MAX_REPLY_CHARS: usize = 256;
const LLM_PROBE_MAX_ERROR_CHARS: usize = 512;

fn is_masked_secret(secret: &str) -> bool {
    !secret.is_empty() && secret.chars().all(|c| c == '•' || c == '*')
}

fn clip_probe_text(s: &str, max_chars: usize) -> String {
    let trimmed = s.trim();
    let mut out = String::new();
    for (idx, ch) in trimmed.chars().enumerate() {
        if idx >= max_chars {
            out.push('…');
            break;
        }
        out.push(ch);
    }
    out
}

fn parse_probe_custom_headers(raw: &str) -> HashMap<String, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return HashMap::new();
    }
    if let Ok(map) = serde_json::from_str::<HashMap<String, String>>(raw) {
        return map
            .into_iter()
            .filter_map(|(k, v)| {
                let k = k.trim().to_string();
                let v = v.trim().to_string();
                if k.is_empty() { None } else { Some((k, v)) }
            })
            .collect();
    }
    raw.lines()
        .filter_map(|line| {
            let (k, v) = line.split_once(':')?;
            let k = k.trim();
            let v = v.trim();
            if k.is_empty() {
                None
            } else {
                Some((k.to_string(), v.to_string()))
            }
        })
        .collect()
}

#[derive(Deserialize, Default, Debug, Clone)]
pub struct TestLLMBody {
    #[serde(default)]
    pub id: Option<Value>,
    #[serde(default)]
    pub profile_id: Option<Value>,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub api_key: Option<String>,
    #[serde(default)]
    pub proxy: Option<String>,
    #[serde(default)]
    pub thinking_type: Option<String>,
    #[serde(default)]
    pub reasoning_effort: Option<String>,
    #[serde(default)]
    pub streaming: Option<bool>,
    #[serde(default)]
    pub session_header_key: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
    #[serde(default)]
    pub custom_headers: Option<String>,
    #[serde(default)]
    pub max_tokens_field: Option<String>,
    #[serde(default)]
    pub session_header_mode: Option<String>,
    #[serde(default)]
    pub session_recovery_mode: Option<String>,
    #[serde(default)]
    pub prompt_cache_key_mode: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone)]
struct ResolvedProbeParams {
    provider_format: apex_agent::provider::ProviderFormat,
    wire_format: apex_support::llm::Format,
    base_url: String,
    explicit_base_url: bool,
    model: String,
    api_key: String,
    proxy: String,
    thinking_type: String,
    reasoning_effort: String,
    user_agent: String,
    custom_headers: String,
    max_tokens_field: String,
    policy: Option<Value>,
    timeout: Duration,
}

fn resolve_probe_profile_id(body: &TestLLMBody) -> Option<i64> {
    parse_positive_id(body.id.as_ref()).or_else(|| parse_positive_id(body.profile_id.as_ref()))
}

fn resolve_probe_params(
    body: &TestLLMBody,
    saved: Option<&apex_db::config::LLMProfile>,
) -> ResolvedProbeParams {
    let pick_str = |inline: Option<&str>, fallback: Option<&str>| -> String {
        if let Some(s) = inline.map(str::trim).filter(|s| !s.is_empty()) {
            return s.to_string();
        }
        fallback.map(str::trim).unwrap_or("").to_string()
    };

    let format_raw = body
        .format
        .as_deref()
        .or(body.provider.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| {
            saved
                .map(|p| p.format.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "openai".to_string());

    let raw_base_url = pick_str(body.base_url.as_deref(), saved.map(|p| p.base_url.as_str()));
    let explicit_base_url = !raw_base_url.is_empty();
    let raw_model = pick_str(body.model.as_deref(), saved.map(|p| p.model.as_str()));

    let inline_key = body.api_key.as_deref().unwrap_or("").trim();
    let api_key = if !inline_key.is_empty() && !is_masked_secret(inline_key) {
        inline_key.to_string()
    } else {
        saved.map(|p| p.api_key.trim().to_string()).unwrap_or_default()
    };

    let inline_proxy = body.proxy.as_deref().unwrap_or("").trim();
    let proxy = if !inline_proxy.is_empty() && !is_masked_proxy(inline_proxy) {
        inline_proxy.to_string()
    } else {
        saved.map(|p| p.proxy.trim().to_string()).unwrap_or_default()
    };

    let inline_headers = body.custom_headers.as_deref().unwrap_or("").trim();
    let custom_headers = if !inline_headers.is_empty() && !is_masked_secret(inline_headers) {
        inline_headers.to_string()
    } else {
        saved
            .map(|p| p.custom_headers.trim().to_string())
            .unwrap_or_default()
    };

    let thinking_type = pick_str(
        body.thinking_type.as_deref(),
        saved.map(|p| p.thinking_type.as_str()),
    );
    let reasoning_effort = pick_str(
        body.reasoning_effort.as_deref(),
        saved.map(|p| p.reasoning_effort.as_str()),
    );
    let user_agent = pick_str(
        body.user_agent.as_deref(),
        saved.map(|p| p.user_agent.as_str()),
    );
    let max_tokens_field = pick_str(
        body.max_tokens_field.as_deref(),
        saved.map(|p| p.max_tokens_field.as_str()),
    );
    let session_header_key = match body.session_header_key.as_deref() {
        Some(v) => v.trim().to_string(),
        None => saved
            .map(|p| p.session_header_key.trim().to_string())
            .unwrap_or_default(),
    };

    let mut cfg = apex_agent::provider::ProviderConfig::config_from(
        &format_raw,
        &raw_model,
        &raw_base_url,
        &api_key,
        &proxy,
    );
    if cfg.base_url.is_empty() {
        cfg.base_url = match cfg.format {
            apex_agent::provider::ProviderFormat::Anthropic
            | apex_agent::provider::ProviderFormat::BedrockGateway => {
                "https://api.anthropic.com".to_string()
            }
            apex_agent::provider::ProviderFormat::OpenAI
            | apex_agent::provider::ProviderFormat::OpenAIResponses => {
                "https://api.openai.com/v1".to_string()
            }
            apex_agent::provider::ProviderFormat::Ollama => {
                apex_agent::provider::DEFAULT_OLLAMA_BASE_URL.to_string()
            }
        };
    }

    let policy_req = crate::llm_policy_preview::PolicyPreviewRequest {
        options: apex_support::llmpolicy::Options {
            session_header_mode: pick_str(
                body.session_header_mode.as_deref(),
                saved.map(|p| p.options.session_header_mode.as_str()),
            ),
            session_recovery_mode: pick_str(
                body.session_recovery_mode.as_deref(),
                saved.map(|p| p.options.session_recovery_mode.as_str()),
            ),
            prompt_cache_key_mode: pick_str(
                body.prompt_cache_key_mode.as_deref(),
                saved.map(|p| p.options.prompt_cache_key_mode.as_str()),
            ),
        },
        provider: cfg.format.as_str().to_string(),
        base_url: cfg.base_url.clone(),
        session_header_key,
    };
    let policy = crate::llm_policy_preview::preview_llm_policy(&policy_req)
        .ok()
        .and_then(|p| serde_json::to_value(p).ok());

    let timeout = body
        .timeout_ms
        .map(Duration::from_millis)
        .map(|d| d.clamp(LLM_PROBE_MIN_TIMEOUT, LLM_PROBE_MAX_TIMEOUT))
        .unwrap_or(LLM_PROBE_DEFAULT_TIMEOUT);

    ResolvedProbeParams {
        provider_format: cfg.format,
        wire_format: cfg.format.wire_format(),
        base_url: cfg.base_url,
        explicit_base_url,
        model: cfg.model,
        api_key: cfg.api_key,
        proxy: cfg.proxy,
        thinking_type,
        reasoning_effort,
        user_agent,
        custom_headers,
        max_tokens_field,
        policy,
        timeout,
    }
}

fn build_probe_wire_request(params: &ResolvedProbeParams) -> Result<(String, Value), String> {
    if params.wire_format == apex_support::llm::Format::OpenAIResponses {
        let url = apex_support::llm_wire::endpoint(
            apex_support::llm::Format::OpenAI,
            &params.base_url,
            "/responses",
        );
        let body = json!({
            "model": params.model,
            "input": "Reply with OK.",
            "max_output_tokens": 16,
        });
        return Ok((url, body));
    }

    let wire_cfg = apex_support::llm::Config {
        format: params.wire_format,
        base_url: params.base_url.clone(),
        api_key: params.api_key.clone(),
        model: params.model.clone(),
        custom_headers: parse_probe_custom_headers(&params.custom_headers),
        extra_body: HashMap::new(),
    };
    let req = apex_support::llm::CompletionRequest {
        model: params.model.clone(),
        messages: vec![apex_support::llm::user_text("Reply with OK.")],
        max_tokens: 16,
        thinking: params.thinking_type.clone(),
        reasoning_effort: params.reasoning_effort.clone(),
        ..Default::default()
    };
    let mut wire = apex_support::llm_wire::build_request(&wire_cfg, &params.model, &req)
        .map_err(|e| e.to_string())?;
    if params.wire_format == apex_support::llm::Format::OpenAI
        && params.max_tokens_field == "max_completion_tokens"
    {
        if let Some(obj) = wire.body.as_object_mut() {
            if let Some(max_val) = obj.remove("max_tokens") {
                obj.insert("max_completion_tokens".to_string(), max_val);
            }
        }
    }
    let url = apex_support::llm_wire::endpoint(params.wire_format, &params.base_url, &wire.path);
    Ok((url, wire.body))
}

fn probe_response_json(
    ok: bool,
    latency_ms: u64,
    model: &str,
    status: Option<u16>,
    error: Option<String>,
    reply: Option<String>,
    policy: Option<&Value>,
) -> Value {
    let mut obj = json!({
        "ok": ok,
        "latency_ms": latency_ms,
        "model": model,
        "status": status,
        "error": error,
    });
    if let Some(map) = obj.as_object_mut() {
        if let Some(r) = reply.filter(|s| !s.is_empty()) {
            map.insert("reply".into(), json!(r));
        }
        if let Some(p) = policy {
            map.insert("policy".into(), p.clone());
        }
    }
    obj
}

fn extract_probe_error_message(status: u16, body_text: &str) -> String {
    if let Ok(v) = serde_json::from_str::<Value>(body_text) {
        if let Some(msg) = v
            .pointer("/error/message")
            .or_else(|| v.get("error"))
            .or_else(|| v.get("message"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return clip_probe_text(msg, LLM_PROBE_MAX_ERROR_CHARS);
        }
    }
    let clipped = clip_probe_text(body_text, LLM_PROBE_MAX_ERROR_CHARS);
    if clipped.is_empty() {
        format!("HTTP {status}")
    } else {
        format!("HTTP {status}: {clipped}")
    }
}

fn parse_probe_reply(
    wire_format: apex_support::llm::Format,
    payload: &Value,
) -> Result<(String, Option<String>), String> {
    let resp_model = payload
        .get("model")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    if wire_format == apex_support::llm::Format::OpenAIResponses {
        if let Some(err) = payload.get("error").filter(|e| !e.is_null()) {
            let msg = err
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("provider error");
            return Err(msg.to_string());
        }
        let text = payload
            .get("output_text")
            .and_then(Value::as_str)
            .or_else(|| {
                payload
                    .pointer("/output/0/content/0/text")
                    .and_then(Value::as_str)
            })
            .unwrap_or("");
        return Ok((clip_probe_text(text, LLM_PROBE_MAX_REPLY_CHARS), resp_model));
    }

    let (msg, _, _) =
        apex_support::llm_wire::parse_response(wire_format, payload).map_err(|e| e.to_string())?;
    let mut text = msg.text();
    if text.trim().is_empty() {
        for block in &msg.content {
            if !block.thinking.trim().is_empty() {
                text = block.thinking.clone();
                break;
            }
        }
    }
    Ok((clip_probe_text(&text, LLM_PROBE_MAX_REPLY_CHARS), resp_model))
}

async fn execute_llm_probe(params: &ResolvedProbeParams) -> Value {
    let policy = params.policy.as_ref();

    if params.provider_format != apex_agent::provider::ProviderFormat::Ollama
        && params.api_key.is_empty()
        && !params.explicit_base_url
    {
        return probe_response_json(
            false,
            0,
            &params.model,
            None,
            Some("api_key is required".to_string()),
            None,
            policy,
        );
    }

    let (url, wire_body) = match build_probe_wire_request(params) {
        Ok(pair) => pair,
        Err(err) => {
            return probe_response_json(false, 0, &params.model, None, Some(err), None, policy);
        }
    };

    let mut builder = reqwest::Client::builder().timeout(params.timeout);
    if !params.proxy.is_empty() {
        match reqwest::Proxy::all(&params.proxy) {
            Ok(p) => builder = builder.proxy(p),
            Err(e) => {
                return probe_response_json(
                    false,
                    0,
                    &params.model,
                    None,
                    Some(format!("invalid proxy: {e}")),
                    None,
                    policy,
                );
            }
        }
    }
    let client = match builder.build() {
        Ok(c) => c,
        Err(e) => {
            return probe_response_json(
                false,
                0,
                &params.model,
                None,
                Some(e.to_string()),
                None,
                policy,
            );
        }
    };

    let mut req = client.post(&url).json(&wire_body);
    match params.wire_format {
        apex_support::llm::Format::Anthropic => {
            if !params.api_key.is_empty() {
                req = req.header("x-api-key", &params.api_key);
            }
            req = req.header("anthropic-version", "2023-06-01");
        }
        apex_support::llm::Format::OpenAI | apex_support::llm::Format::OpenAIResponses => {
            if !params.api_key.is_empty() {
                req = req.bearer_auth(&params.api_key);
            }
        }
    }
    if !params.user_agent.is_empty() {
        req = req.header(reqwest::header::USER_AGENT, &params.user_agent);
    }
    for (k, v) in parse_probe_custom_headers(&params.custom_headers) {
        req = req.header(k, v);
    }

    let started = Instant::now();
    let resp = match req.send().await {
        Ok(r) => r,
        Err(e) => {
            let latency_ms = started.elapsed().as_millis() as u64;
            return probe_response_json(
                false,
                latency_ms,
                &params.model,
                None,
                Some(clip_probe_text(&e.to_string(), LLM_PROBE_MAX_ERROR_CHARS)),
                None,
                policy,
            );
        }
    };

    let status = resp.status();
    let status_code = status.as_u16();
    let body_text = match resp.text().await {
        Ok(t) => t,
        Err(e) => {
            let latency_ms = started.elapsed().as_millis() as u64;
            return probe_response_json(
                false,
                latency_ms,
                &params.model,
                Some(status_code),
                Some(clip_probe_text(&e.to_string(), LLM_PROBE_MAX_ERROR_CHARS)),
                None,
                policy,
            );
        }
    };
    let latency_ms = started.elapsed().as_millis() as u64;

    if !status.is_success() {
        let msg = extract_probe_error_message(status_code, &body_text);
        return probe_response_json(
            false,
            latency_ms,
            &params.model,
            Some(status_code),
            Some(msg),
            None,
            policy,
        );
    }

    let payload: Value = match serde_json::from_str(&body_text) {
        Ok(v) => v,
        Err(e) => {
            return probe_response_json(
                false,
                latency_ms,
                &params.model,
                Some(status_code),
                Some(format!("failed to decode provider response: {e}")),
                None,
                policy,
            );
        }
    };

    match parse_probe_reply(params.wire_format, &payload) {
        Ok((reply, resp_model)) => {
            let model_out = resp_model.as_deref().unwrap_or(&params.model);
            probe_response_json(
                true,
                latency_ms,
                model_out,
                Some(status_code),
                None,
                Some(reply),
                policy,
            )
        }
        Err(err) => probe_response_json(
            false,
            latency_ms,
            &params.model,
            Some(status_code),
            Some(clip_probe_text(&err, LLM_PROBE_MAX_ERROR_CHARS)),
            None,
            policy,
        ),
    }
}

pub async fn test_llm(
    State(srv): State<Arc<Server>>,
    Json(body): Json<TestLLMBody>,
) -> ApiResult<Json<Value>> {
    let saved = if let Some(pid) = resolve_probe_profile_id(&body) {
        match srv
            .db()
            .profile_by_id(pid)
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?
        {
            Some(profile) => Some(profile),
            None => {
                let model = body.model.as_deref().unwrap_or("").trim();
                return ok_json(probe_response_json(
                    false,
                    0,
                    model,
                    Some(StatusCode::NOT_FOUND.as_u16()),
                    Some("LLM profile not found".to_string()),
                    None,
                    None,
                ));
            }
        }
    } else {
        None
    };

    let params = resolve_probe_params(&body, saved.as_ref());
    ok_json(execute_llm_probe(&params).await)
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

    #[test]
    fn probe_params_unmask_stored_profile_secrets_and_honor_inline_overrides() {
        let saved = LLMProfile {
            id: 42,
            name: "Saved Anthropic".into(),
            format: "anthropic".into(),
            base_url: "https://api.anthropic.com".into(),
            proxy: "http://127.0.0.1:8080".into(),
            model: "claude-sonnet-4-5".into(),
            api_key: "sk-ant-real-secret".into(),
            custom_headers: "X-Org: apex".into(),
            ..Default::default()
        };

        // Empty/masked inline fields keep the stored decrypted secrets.
        let body: TestLLMBody = serde_json::from_value(json!({
            "id": "42",
            "api_key": "••••••",
            "proxy": "••••••",
            "custom_headers": ""
        }))
        .unwrap();
        assert_eq!(resolve_probe_profile_id(&body), Some(42));
        let resolved = resolve_probe_params(&body, Some(&saved));
        assert_eq!(resolved.api_key, "sk-ant-real-secret");
        assert_eq!(resolved.proxy, "http://127.0.0.1:8080");
        assert_eq!(resolved.custom_headers, "X-Org: apex");
        assert_eq!(resolved.model, "claude-sonnet-4-5");
        assert_eq!(resolved.wire_format, apex_support::llm::Format::Anthropic);

        // Explicit inline overrides take precedence over saved values.
        let override_body: TestLLMBody = serde_json::from_value(json!({
            "profile_id": 42,
            "format": "openai",
            "base_url": "http://127.0.0.1:9999/v1",
            "model": "gpt-5-mini",
            "api_key": "sk-inline-override",
            "max_tokens_field": "max_completion_tokens"
        }))
        .unwrap();
        assert_eq!(resolve_probe_profile_id(&override_body), Some(42));
        let resolved_override = resolve_probe_params(&override_body, Some(&saved));
        assert_eq!(resolved_override.api_key, "sk-inline-override");
        assert_eq!(resolved_override.model, "gpt-5-mini");
        assert_eq!(resolved_override.base_url, "http://127.0.0.1:9999/v1");
        let (url, wire_body) = build_probe_wire_request(&resolved_override).unwrap();
        assert_eq!(url, "http://127.0.0.1:9999/v1/chat/completions");
        assert_eq!(wire_body["max_completion_tokens"], json!(16));
        assert!(wire_body.get("max_tokens").is_none());
    }

    #[tokio::test]
    async fn probe_loopback_openai_anthropic_error_and_timeout() {
        use axum::http::HeaderMap;
        use axum::routing::post;
        use axum::Router;

        let app = Router::new()
            .route(
                "/v1/chat/completions",
                post(|headers: HeaderMap, Json(payload): Json<Value>| async move {
                    let auth = headers
                        .get(axum::http::header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if auth != "Bearer sk-loopback-ok" {
                        return (
                            StatusCode::UNAUTHORIZED,
                            Json(json!({ "error": { "message": "invalid api key" } })),
                        );
                    }
                    let model = payload
                        .get("model")
                        .and_then(Value::as_str)
                        .unwrap_or("gpt-loopback");
                    (
                        StatusCode::OK,
                        Json(json!({
                            "id": "chatcmpl-test",
                            "model": model,
                            "choices": [{
                                "index": 0,
                                "finish_reason": "stop",
                                "message": { "role": "assistant", "content": "OK" }
                            }],
                            "usage": { "prompt_tokens": 4, "completion_tokens": 1 }
                        })),
                    )
                }),
            )
            .route(
                "/v1/messages",
                post(|headers: HeaderMap, Json(payload): Json<Value>| async move {
                    let key = headers
                        .get("x-api-key")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    let ver = headers
                        .get("anthropic-version")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if key != "sk-ant-loopback" || ver != "2023-06-01" {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(json!({ "error": { "message": "missing anthropic auth" } })),
                        );
                    }
                    let model = payload
                        .get("model")
                        .and_then(Value::as_str)
                        .unwrap_or("claude-loopback");
                    (
                        StatusCode::OK,
                        Json(json!({
                            "id": "msg_test",
                            "type": "message",
                            "model": model,
                            "content": [{ "type": "text", "text": "OK" }],
                            "stop_reason": "end_turn",
                            "usage": { "input_tokens": 3, "output_tokens": 1 }
                        })),
                    )
                }),
            )
            .route(
                "/slow/v1/chat/completions",
                post(|| async {
                    tokio::time::sleep(Duration::from_millis(600)).await;
                    (StatusCode::OK, Json(json!({})))
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // 1. OpenAI success against loopback server.
        let openai_params = resolve_probe_params(
            &serde_json::from_value(json!({
                "format": "openai",
                "base_url": format!("http://{addr}/v1"),
                "model": "gpt-test-1",
                "api_key": "sk-loopback-ok"
            }))
            .unwrap(),
            None,
        );
        let ok_res = execute_llm_probe(&openai_params).await;
        assert_eq!(ok_res["ok"], json!(true), "{ok_res}");
        assert_eq!(ok_res["status"], json!(200));
        assert_eq!(ok_res["model"], json!("gpt-test-1"));
        assert_eq!(ok_res["reply"], json!("OK"));
        assert!(ok_res["latency_ms"].is_u64());
        assert!(ok_res["error"].is_null());

        // 2. Anthropic success using stored profile secret unmasking.
        let saved_ant = LLMProfile {
            id: 9,
            format: "anthropic".into(),
            base_url: format!("http://{addr}"),
            model: "claude-test-1".into(),
            api_key: "sk-ant-loopback".into(),
            ..Default::default()
        };
        let ant_params = resolve_probe_params(
            &serde_json::from_value(json!({ "id": 9 })).unwrap(),
            Some(&saved_ant),
        );
        let ant_res = execute_llm_probe(&ant_params).await;
        assert_eq!(ant_res["ok"], json!(true), "{ant_res}");
        assert_eq!(ant_res["status"], json!(200));
        assert_eq!(ant_res["model"], json!("claude-test-1"));
        assert_eq!(ant_res["reply"], json!("OK"));
        assert!(ant_res["error"].is_null());

        // 3. HTTP 401 failure returns ok=false, status=401, and extracted error.
        let bad_auth_params = resolve_probe_params(
            &serde_json::from_value(json!({
                "format": "openai",
                "base_url": format!("http://{addr}/v1"),
                "model": "gpt-test-1",
                "api_key": "wrong-key"
            }))
            .unwrap(),
            None,
        );
        let err_res = execute_llm_probe(&bad_auth_params).await;
        assert_eq!(err_res["ok"], json!(false));
        assert_eq!(err_res["status"], json!(401));
        assert_eq!(err_res["error"], json!("invalid api key"));
        assert_eq!(err_res["model"], json!("gpt-test-1"));

        // 4. Bounded timeout triggers cleanly on slow provider.
        let slow_params = resolve_probe_params(
            &serde_json::from_value(json!({
                "format": "openai",
                "base_url": format!("http://{addr}/slow/v1"),
                "model": "gpt-slow",
                "api_key": "sk-loopback-ok",
                "timeout_ms": 200
            }))
            .unwrap(),
            None,
        );
        let timeout_res = execute_llm_probe(&slow_params).await;
        assert_eq!(timeout_res["ok"], json!(false), "{timeout_res}");
        assert!(timeout_res["status"].is_null());
        assert!(
            timeout_res["error"].as_str().is_some_and(|s| !s.is_empty()),
            "{timeout_res}"
        );

        server_task.abort();
    }
}
