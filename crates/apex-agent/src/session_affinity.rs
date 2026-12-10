use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use apex_support::llm::{CompletionRequest, Context, Format, LlmError, Message, Provider, StreamResult, Usage};
use apex_support::llmpolicy;
use async_trait::async_trait;
use parking_lot::Mutex;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::provider::{HttpRequest, HttpResponse, HttpTransport, ProviderConfig, ProviderFormat, DEFAULT_OLLAMA_BASE_URL};

pub const MAX_AFFINITY_BINDINGS: usize = 4096;
pub const AFFINITY_IDLE_TTL: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Debug, Default)]
pub struct AffinityBudget {
    pub used: AtomicBool,
}

tokio::task_local! {
    static AFFINITY_BUDGET_LOCAL: Arc<AffinityBudget>;
    static AFFINITY_SID_LOCAL: String;
}

pub async fn with_affinity_session_id<F, R>(sid: String, fut: F) -> R
where
    F: std::future::Future<Output = R>,
{
    AFFINITY_SID_LOCAL.scope(sid, fut).await
}

pub struct AffinityProvider {
    pub inner: Arc<dyn Provider>,
}

#[async_trait]
impl Provider for AffinityProvider {
    async fn stream(&self, ctx: &Context, req: CompletionRequest) -> StreamResult {
        let budget = Arc::new(AffinityBudget::default());
        AFFINITY_BUDGET_LOCAL
            .scope(budget, self.inner.stream(ctx, req))
            .await
    }

    async fn complete(
        &self,
        ctx: &Context,
        req: CompletionRequest,
    ) -> Result<(Message, String, Usage), LlmError> {
        let budget = Arc::new(AffinityBudget::default());
        AFFINITY_BUDGET_LOCAL
            .scope(budget, self.inner.complete(ctx, req))
            .await
    }
}

#[derive(Clone)]
struct RouteBinding {
    id: String,
    expires: Instant,
}

pub struct AffinityTransport {
    pub base: Arc<dyn HttpTransport>,
    pub format: String,
    pub header: String,
    pub options: llmpolicy::Options,
    routes: Mutex<HashMap<String, RouteBinding>>,
    seq: std::sync::atomic::AtomicU64,
}

impl AffinityTransport {
    pub fn new(
        base: Arc<dyn HttpTransport>,
        format: String,
        header: String,
        options: llmpolicy::Options,
    ) -> Self {
        Self {
            base,
            format,
            header,
            options,
            routes: Mutex::new(HashMap::new()),
            seq: std::sync::atomic::AtomicU64::new(1),
        }
    }

    pub fn route(&self, key: &str, sid: &str) -> String {
        let mut map = self.routes.lock();
        let now = Instant::now();
        if let Some(b) = map.get_mut(key) {
            if now < b.expires {
                b.expires = now + AFFINITY_IDLE_TTL;
                return b.id.clone();
            }
            map.remove(key);
        }
        sid.to_string()
    }

    pub fn rotate(&self, key: &str, previous: &str) -> String {
        let mut map = self.routes.lock();
        let now = Instant::now();
        if let Some(b) = map.get(key) {
            if b.id != previous && now < b.expires {
                return b.id.clone();
            }
        }
        if map.len() >= MAX_AFFINITY_BINDINGS {
            if let Some(oldest) = map
                .iter()
                .min_by_key(|(_, b)| b.expires)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest);
            }
        }
        let n = self.seq.fetch_add(1, Ordering::Relaxed);
        let id = format!("apex-{}-{}", std::process::id(), n);
        map.insert(
            key.to_string(),
            RouteBinding {
                id: id.clone(),
                expires: now + AFFINITY_IDLE_TTL,
            },
        );
        id
    }
}

#[async_trait]
impl HttpTransport for AffinityTransport {
    async fn round_trip(&self, req: HttpRequest) -> Result<HttpResponse, String> {
        let policy = llmpolicy::resolve(&req.url, &self.format, &self.header, &self.options)?;
        let sid = AFFINITY_SID_LOCAL.try_with(|s| s.clone()).unwrap_or_default();
        if sid.is_empty() || !generation_request(&req, &self.format) {
            return self.base.round_trip(req).await;
        }
        let mut outgoing = req.clone();
        if policy.prompt_cache_key {
            outgoing = with_prompt_cache_key(&req, &sid)?;
        }
        if policy.session_header.is_empty() {
            return self.base.round_trip(outgoing).await;
        }
        let key = format!("{}\x00{}", url_origin(&req.url).to_ascii_lowercase(), sid);
        let route = if policy.recover_session {
            self.route(&key, &sid)
        } else {
            sid.clone()
        };
        outgoing.headers.insert(policy.session_header.clone(), route.clone());
        let resp = self.base.round_trip(outgoing.clone()).await?;
        if resp.status != 410 || !policy.recover_session {
            return Ok(resp);
        }
        let budget = AFFINITY_BUDGET_LOCAL.try_with(|b| b.clone()).ok();
        let Some(budget) = budget else {
            return Ok(resp);
        };
        if budget.used.load(Ordering::SeqCst) {
            return Ok(resp);
        }
        const MAX_ERROR_BODY: usize = 64 << 10;
        if resp.body.len() > MAX_ERROR_BODY {
            return Ok(resp);
        }
        if !tokenhub_session_expired(&resp.body)
            || budget
                .used
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
        {
            return Ok(resp);
        }
        let next = self.rotate(&key, &route);
        let mut retry = outgoing;
        retry.headers.insert(policy.session_header, next);
        tracing::info!("[llm-affinity] platform=tokenhub status=410 code=410001 recovery_attempt=1");
        self.base.round_trip(retry).await
    }
}

fn url_origin(raw: &str) -> String {
    let Some((scheme, rest)) = raw.split_once("://") else {
        return String::new();
    };
    let host = rest.split('/').next().unwrap_or("");
    format!("{}://{}", scheme, host)
}

fn url_path(raw: &str) -> &str {
    let Some((_, rest)) = raw.split_once("://") else {
        return "";
    };
    match rest.find('/') {
        Some(i) => rest[i..].split(['?', '#']).next().unwrap_or(""),
        None => "",
    }
}

pub fn with_prompt_cache_key(req: &HttpRequest, sid: &str) -> Result<HttpRequest, String> {
    let mut fields: serde_json::Map<String, Value> = serde_json::from_slice(&req.body)
        .map_err(|_| "cache affinity requires a JSON object".to_string())?;
    let mut hasher = Sha256::new();
    hasher.update(sid.as_bytes());
    let sum = hex::encode(hasher.finalize());
    fields.insert("prompt_cache_key".to_string(), Value::String(sum));
    let data = serde_json::to_vec(&fields).map_err(|e| e.to_string())?;
    let mut out = req.clone();
    out.body = data;
    out.headers.retain(|k, _| !k.eq_ignore_ascii_case("Content-Length"));
    Ok(out)
}

pub fn tokenhub_session_expired(body: &[u8]) -> bool {
    let Ok(v) = serde_json::from_slice::<Value>(body) else {
        return false;
    };
    let code = v
        .get("code")
        .or_else(|| v.get("error").and_then(|e| e.get("code")));
    match code {
        Some(Value::Number(n)) => n.as_i64() == Some(410001),
        Some(Value::String(s)) => s.trim() == "410001",
        _ => false,
    }
}

pub fn generation_request(req: &HttpRequest, format: &str) -> bool {
    if !req.method.eq_ignore_ascii_case("POST") {
        return false;
    }
    let suffix = match format {
        "openai" => "/chat/completions",
        "openai-responses" => "/responses",
        "anthropic" => "/messages",
        _ => return false,
    };
    url_path(&req.url).trim_end_matches('/').ends_with(suffix)
}

pub fn affinity_base_url(format: Format, base: &str) -> String {
    if !base.is_empty() {
        return base.to_string();
    }
    let (env, fallback) = match format {
        Format::Anthropic => ("ANTHROPIC_BASE_URL", "https://api.anthropic.com"),
        _ => ("OPENAI_BASE_URL", "https://api.openai.com/v1"),
    };
    if let Ok(v) = std::env::var(env) {
        if !v.is_empty() {
            return v;
        }
    }
    fallback.to_string()
}

impl ProviderConfig {
    pub fn cache_policy(&self) -> Result<llmpolicy::Policy, String> {
        let mut format = self.format.wire_format();
        let mut base = self.base_url.clone();
        if self.format == ProviderFormat::Ollama {
            format = Format::OpenAI;
            if base.trim().is_empty() {
                base = DEFAULT_OLLAMA_BASE_URL.to_string();
            }
        }
        if self.format == ProviderFormat::BedrockGateway {
            format = Format::Anthropic;
        }
        let effective = affinity_base_url(format, &base);
        let mut options = self.options.clone();
        if options == llmpolicy::Options::default() {
            options = llmpolicy::Options {
                session_header_mode: llmpolicy::OFF.to_string(),
                session_recovery_mode: llmpolicy::OFF.to_string(),
                prompt_cache_key_mode: llmpolicy::OFF.to_string(),
            };
            if !self.session_header_key.trim().is_empty() {
                options.session_header_mode = llmpolicy::CUSTOM.to_string();
            }
        }
        let fmt_str = match format {
            Format::Anthropic => "anthropic",
            Format::OpenAI => "openai",
            Format::OpenAIResponses => "openai-responses",
        };
        llmpolicy::resolve(&effective, fmt_str, &self.session_header_key, &options)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn tokenhub_session_expired_cases() {
        assert!(tokenhub_session_expired(br#"{"code":410001}"#));
        assert!(tokenhub_session_expired(br#"{"error":{"code":"410001"}}"#));
        assert!(!tokenhub_session_expired(br#"{"code":400}"#));
        assert!(!tokenhub_session_expired(b"not json"));
    }

    #[test]
    fn generation_request_matches_format_suffix() {
        let req = HttpRequest {
            method: "POST".to_string(),
            url: "https://api.openai.com/v1/chat/completions".to_string(),
            ..Default::default()
        };
        assert!(generation_request(&req, "openai"));
        assert!(!generation_request(&req, "anthropic"));
    }

    #[test]
    fn prompt_cache_key_injects_sha256_of_session_id() {
        let req = HttpRequest {
            method: "POST".to_string(),
            url: "https://api.openai.com/v1/chat/completions".to_string(),
            body: br#"{"model":"gpt-4o"}"#.to_vec(),
            ..Default::default()
        };
        let out = with_prompt_cache_key(&req, "sess-123").unwrap();
        let v: Value = serde_json::from_slice(&out.body).unwrap();
        let key = v["prompt_cache_key"].as_str().unwrap();
        assert_eq!(key.len(), 64);
    }

    struct RecoveryMock {
        calls: AtomicUsize,
    }

    #[async_trait]
    impl HttpTransport for RecoveryMock {
        async fn round_trip(&self, req: HttpRequest) -> Result<HttpResponse, String> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                Ok(HttpResponse {
                    status: 410,
                    status_text: "Gone".to_string(),
                    headers: HashMap::new(),
                    body: br#"{"code":410001}"#.to_vec(),
                })
            } else {
                assert_ne!(req.headers.get("X-Session-ID").map(String::as_str), Some("sid-1"));
                Ok(HttpResponse {
                    status: 200,
                    status_text: "OK".to_string(),
                    headers: HashMap::new(),
                    body: br#"{"ok":true}"#.to_vec(),
                })
            }
        }
    }

    #[tokio::test]
    async fn affinity_transport_recovers_once_on_tokenhub_410() {
        let mock = Arc::new(RecoveryMock {
            calls: AtomicUsize::new(0),
        });
        let transport = AffinityTransport::new(
            mock.clone(),
            "openai".to_string(),
            String::new(),
            llmpolicy::Options {
                session_header_mode: llmpolicy::AUTO.to_string(),
                session_recovery_mode: llmpolicy::AUTO.to_string(),
                prompt_cache_key_mode: llmpolicy::AUTO.to_string(),
            },
        );
        let budget = Arc::new(AffinityBudget::default());
        let resp = with_affinity_session_id(
            "sid-1".to_string(),
            AFFINITY_BUDGET_LOCAL.scope(budget, async {
                transport
                    .round_trip(HttpRequest {
                        method: "POST".to_string(),
                        url: "https://tokenhub.tencentmaas.com/v1/chat/completions".to_string(),
                        body: br#"{"model":"m"}"#.to_vec(),
                        ..Default::default()
                    })
                    .await
            }),
        )
        .await
        .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(mock.calls.load(Ordering::SeqCst), 2);
    }
}
