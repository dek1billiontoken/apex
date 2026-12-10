use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use apex_support::compaction::Config as CompactionConfig;
use apex_support::llm::{
    CompletionRequest, Context, Format, LlmError, Message, Provider, StreamEvent,
    StreamEventType, StreamResult, Usage,
};
use apex_support::llmpolicy;
use async_trait::async_trait;
use futures::stream::StreamExt;
use parking_lot::Mutex;

pub const DEFAULT_WINDOW_K: i32 = 200;
pub const MIN_WINDOW_K: i32 = 32;
pub const MAX_WINDOW_K: i32 = 1000;

pub const DEFAULT_OLLAMA_BASE_URL: &str = "http://127.0.0.1:11434/v1";
pub const OLLAMA_PLACEHOLDER_KEY: &str = "ollama";
pub const DEFAULT_OPENAI_RESPONSES_MODEL: &str = "gpt-6.2-sol";
pub const MAX_USER_AGENT_LEN: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProviderFormat {
    #[default]
    Anthropic,
    OpenAI,
    OpenAIResponses,
    Ollama,
    BedrockGateway,
}

impl ProviderFormat {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Anthropic => "anthropic",
            Self::OpenAI => "openai",
            Self::OpenAIResponses => "openai-responses",
            Self::Ollama => "ollama",
            Self::BedrockGateway => "bedrock-gateway",
        }
    }

    pub fn wire_format(&self) -> Format {
        match self {
            Self::Anthropic | Self::BedrockGateway => Format::Anthropic,
            Self::OpenAI | Self::Ollama => Format::OpenAI,
            Self::OpenAIResponses => Format::OpenAIResponses,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RetryConfig {
    pub connect_attempts: i32,
    pub connect_interval: Duration,
    pub empty_attempts: i32,
    pub empty_interval: Duration,
    pub stream_attempts: i32,
    pub stream_interval: Duration,
}

#[derive(Debug, Clone, Default)]
pub struct HttpRequest {
    pub method: String,
    pub url: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, Default)]
pub struct HttpResponse {
    pub status: u16,
    pub status_text: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

#[async_trait]
pub trait HttpTransport: Send + Sync {
    async fn round_trip(&self, req: HttpRequest) -> Result<HttpResponse, String>;
}

pub trait RedirectPolicy: Send + Sync {
    fn check_redirect(&self, next_url: &str, via_urls: &[String]) -> Result<(), String>;
}

#[derive(Clone)]
pub struct ProviderConfig {
    pub options: llmpolicy::Options,
    pub format: ProviderFormat,
    pub base_url: String,
    pub api_key: String,
    pub model: String,
    pub proxy: String,
    pub rate_per_second: f64,
    pub rate_per_minute: f64,
    pub context_window_k: i32,
    pub thinking_type: String,
    pub reasoning_effort: String,
    pub stream: bool,
    pub max_tokens: i32,
    pub max_tokens_field: String,
    pub session_header_key: String,
    pub user_agent: String,
    pub custom_headers: String,
    pub retry: RetryConfig,
    pub http_transport: Option<Arc<dyn HttpTransport>>,
    pub redirect_policy: Option<Arc<dyn RedirectPolicy>>,
}

impl Default for ProviderConfig {
    fn default() -> Self {
        Self {
            options: llmpolicy::Options::default(),
            format: ProviderFormat::Anthropic,
            base_url: String::new(),
            api_key: String::new(),
            model: String::new(),
            proxy: String::new(),
            rate_per_second: 0.0,
            rate_per_minute: 0.0,
            context_window_k: 0,
            thinking_type: String::new(),
            reasoning_effort: String::new(),
            stream: true,
            max_tokens: 0,
            max_tokens_field: String::new(),
            session_header_key: String::new(),
            user_agent: String::new(),
            custom_headers: String::new(),
            retry: RetryConfig::default(),
            http_transport: None,
            redirect_policy: None,
        }
    }
}

pub fn normalize_ollama_base_url(raw: &str) -> String {
    let b = raw.trim().trim_end_matches("/chat/completions").trim_end_matches('/');
    if b.is_empty() {
        return DEFAULT_OLLAMA_BASE_URL.to_string();
    }
    if !b.ends_with("/v1") {
        return format!("{}/v1", b);
    }
    b.to_string()
}

pub fn is_falsy(s: &str) -> bool {
    matches!(
        s.trim().to_ascii_lowercase().as_str(),
        "0" | "false" | "off" | "no"
    )
}

impl ProviderConfig {
    pub fn needs_api_key(&self) -> bool {
        self.format != ProviderFormat::Ollama
    }

    pub fn provider(&self) -> &'static str {
        self.format.as_str()
    }

    pub fn compaction_window(&self) -> usize {
        let mut k = self.context_window_k;
        if k <= 0 {
            k = DEFAULT_WINDOW_K;
        }
        if k < MIN_WINDOW_K {
            k = MIN_WINDOW_K;
        }
        if k > MAX_WINDOW_K {
            k = MAX_WINDOW_K;
        }
        (k as usize) * 1000
    }

    pub fn context_window_tokens(&self) -> usize {
        let mut k = self.context_window_k;
        if k <= 0 {
            k = DEFAULT_WINDOW_K;
        }
        if k > MAX_WINDOW_K {
            k = MAX_WINDOW_K;
        }
        (k as usize) * 1000
    }

    pub fn from_env() -> Option<Self> {
        let mut prov = std::env::var("APEX_LLM_PROVIDER")
            .or_else(|_| std::env::var("ARTEX_LLM_PROVIDER"))
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        let anth_key = std::env::var("ANTHROPIC_API_KEY").unwrap_or_default();
        let oai_key = std::env::var("OPENAI_API_KEY").unwrap_or_default();

        if prov.is_empty() {
            if !anth_key.is_empty() {
                prov = "anthropic".to_string();
            } else if !oai_key.is_empty() {
                prov = "openai".to_string();
            } else {
                return None;
            }
        }

        let base_url = std::env::var("APEX_LLM_BASE_URL")
            .or_else(|_| std::env::var("ARTEX_LLM_BASE_URL"))
            .unwrap_or_default();
        let model = std::env::var("APEX_LLM_MODEL")
            .or_else(|_| std::env::var("ARTEX_LLM_MODEL"))
            .unwrap_or_default();
        let proxy = std::env::var("APEX_LLM_PROXY")
            .or_else(|_| std::env::var("ARTEX_LLM_PROXY"))
            .unwrap_or_default()
            .trim()
            .to_string();
        let stream_env = std::env::var("APEX_LLM_STREAM")
            .or_else(|_| std::env::var("ARTEX_LLM_STREAM"))
            .unwrap_or_default();

        let mut c = Self {
            base_url,
            model,
            proxy,
            stream: !is_falsy(&stream_env),
            ..Default::default()
        };

        match prov.as_str() {
            "openai" => {
                c.format = ProviderFormat::OpenAI;
                c.api_key = oai_key;
                if c.model.is_empty() {
                    c.model = "gpt-4o".to_string();
                }
            }
            "openai-responses" => {
                c.format = ProviderFormat::OpenAIResponses;
                c.api_key = oai_key;
                if c.model.is_empty() {
                    c.model = DEFAULT_OPENAI_RESPONSES_MODEL.to_string();
                }
            }
            "ollama" => {
                c.format = ProviderFormat::Ollama;
                c.base_url = normalize_ollama_base_url(&c.base_url);
                if c.model.is_empty() {
                    c.model = "llama3.2".to_string();
                }
            }
            "bedrock-gateway" => {
                c.format = ProviderFormat::BedrockGateway;
                c.api_key = std::env::var("APEX_LLM_API_KEY")
                    .or_else(|_| std::env::var("ARTEX_LLM_API_KEY"))
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                c.custom_headers = std::env::var("APEX_LLM_CUSTOM_HEADERS")
                    .or_else(|_| std::env::var("ARTEX_LLM_CUSTOM_HEADERS"))
                    .unwrap_or_default();
                if c.base_url.is_empty() || c.model.is_empty() {
                    return None;
                }
            }
            _ => {
                c.format = ProviderFormat::Anthropic;
                c.api_key = anth_key;
                if c.model.is_empty() {
                    c.model = "claude-opus-4-8".to_string();
                }
            }
        }

        if c.api_key.is_empty() && c.needs_api_key() {
            return None;
        }
        Some(c)
    }

    pub fn config_from(
        provider: &str,
        model: &str,
        base_url: &str,
        api_key: &str,
        proxy: &str,
    ) -> Self {
        let mut c = Self {
            model: model.trim().to_string(),
            base_url: base_url.trim().trim_end_matches('/').to_string(),
            api_key: api_key.trim().to_string(),
            proxy: proxy.trim().to_string(),
            stream: true,
            ..Default::default()
        };
        match provider.trim() {
            "openai" => {
                c.format = ProviderFormat::OpenAI;
                c.base_url = c
                    .base_url
                    .trim_end_matches("/chat/completions")
                    .trim_end_matches('/')
                    .to_string();
                if c.model.is_empty() {
                    c.model = "gpt-4o".to_string();
                }
            }
            "openai-responses" => {
                c.format = ProviderFormat::OpenAIResponses;
                c.base_url = c
                    .base_url
                    .trim_end_matches("/responses")
                    .trim_end_matches('/')
                    .to_string();
                if c.model.is_empty() {
                    c.model = DEFAULT_OPENAI_RESPONSES_MODEL.to_string();
                }
            }
            "ollama" => {
                c.format = ProviderFormat::Ollama;
                c.base_url = normalize_ollama_base_url(&c.base_url);
                if c.model.is_empty() {
                    c.model = "llama3.2".to_string();
                }
            }
            "bedrock-gateway" => {
                c.format = ProviderFormat::BedrockGateway;
                c.base_url = c
                    .base_url
                    .trim_end_matches("/invoke-with-response-stream")
                    .trim_end_matches("/invoke")
                    .trim_end_matches('/')
                    .to_string();
            }
            _ => {
                c.format = ProviderFormat::Anthropic;
                c.base_url = c
                    .base_url
                    .trim_end_matches("/v1/messages")
                    .trim_end_matches('/')
                    .to_string();
                if c.model.is_empty() {
                    c.model = "claude-opus-4-8".to_string();
                }
            }
        }
        c
    }
}

pub fn compaction_config(window_tokens: usize) -> CompactionConfig {
    let w = if window_tokens == 0 {
        (DEFAULT_WINDOW_K as usize) * 1000
    } else {
        window_tokens
    };
    CompactionConfig { context_window: w }
}

pub fn validate_proxy_url(proxy: &str) -> Result<Option<String>, String> {
    let p = proxy.trim();
    if p.is_empty() {
        return Ok(None);
    }
    let Some((scheme, rest)) = p.split_once("://") else {
        return Err("llm: proxy address is missing a scheme (use http://, https://, or socks5://)".to_string());
    };
    match scheme {
        "http" | "https" | "socks5" => {}
        "" => {
            return Err("llm: proxy address is missing a scheme (use http://, https://, or socks5://)".to_string());
        }
        _ => {
            return Err("llm: unsupported proxy scheme (use http, https, or socks5)".to_string());
        }
    }
    let authority = rest.split('/').next().unwrap_or("");
    let host = authority.split('@').last().unwrap_or("");
    if host.is_empty() {
        return Err("llm: proxy address is missing a host".to_string());
    }
    Ok(Some(p.to_string()))
}

pub fn same_origin_redirect(next_url: &str, via_urls: &[String]) -> Result<(), String> {
    if via_urls.is_empty() {
        return Ok(());
    }
    if via_urls.len() >= 10 {
        return Err("stopped after 10 redirects".to_string());
    }
    let (next_scheme, next_host) = url_scheme_host(next_url);
    let (orig_scheme, orig_host) = url_scheme_host(&via_urls[0]);
    if !next_scheme.eq_ignore_ascii_case(orig_scheme) || !next_host.eq_ignore_ascii_case(orig_host) {
        return Err("cross-origin redirect blocked".to_string());
    }
    Ok(())
}

fn url_scheme_host(raw: &str) -> (&str, &str) {
    let Some((scheme, rest)) = raw.split_once("://") else {
        return ("", "");
    };
    let authority = rest.split('/').next().unwrap_or("");
    let host = authority.split('@').last().unwrap_or("");
    (scheme, host)
}

fn contains_word_ci(hay: &str, word: &str) -> bool {
    let mut start = 0;
    while let Some(pos) = hay[start..].find(word) {
        let abs = start + pos;
        let before_ok = abs == 0 || !hay.as_bytes()[abs - 1].is_ascii_alphanumeric();
        let after = abs + word.len();
        let after_ok = after >= hay.len() || !hay.as_bytes()[after].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

fn is_non_failover_http_status(msg: &str) -> bool {
    for kw in ["status code", "http status", "status", "http"] {
        let mut idx = 0;
        while let Some(pos) = msg[idx..].find(kw) {
            let after = &msg[idx + pos + kw.len()..];
            let trimmed = after.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == '=' || c == ':');
            if trimmed.len() >= 3 {
                let code = &trimmed[..3];
                let boundary = trimmed.len() == 3 || !trimmed.as_bytes()[3].is_ascii_alphanumeric();
                if boundary
                    && (code == "401"
                        || code == "403"
                        || (code.as_bytes()[0] == b'5'
                            && code.as_bytes()[1].is_ascii_digit()
                            && code.as_bytes()[2].is_ascii_digit()))
                {
                    return true;
                }
            }
            idx += pos + kw.len();
        }
    }
    false
}

fn is_transient_quota_limit(msg: &str) -> bool {
    for w in ["rpm", "tpm", "rpd", "qps"] {
        if contains_word_ci(msg, w) {
            return true;
        }
    }
    for phrase in [
        "quota_metric",
        "quota metric",
        "quota-metric",
        "rate_limit",
        "rate limit",
        "rate-limit",
        "too many requests",
        "requests per second",
        "requests per minute",
        "request per second",
        "request per minute",
        "requests/second",
        "requests/minute",
        "tokens per second",
        "tokens per minute",
        "token per second",
        "token per minute",
        "tokens/second",
        "tokens/minute",
        "per second requests",
        "per minute requests",
        "per second tokens",
        "per minute tokens",
        "generaterequestsperminute",
        "generate_requests_per_minute",
        "generate_requests_per_second",
        "tokens_per_minute",
        "tokens_per_second",
    ] {
        if msg.contains(phrase) {
            return true;
        }
    }
    false
}

pub fn is_quota_exhausted_message(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    if is_non_failover_http_status(&lower) {
        return false;
    }
    if is_transient_quota_limit(&lower) {
        return false;
    }
    const MARKERS: &[&str] = &[
        "insufficient_quota",
        "quota_exceeded",
        "quota exceeded",
        "quota exhausted",
        "quota has been exhausted",
        "exceeded your current quota",
        "billing_hard_limit_reached",
        "billing hard limit",
        "billing_not_active",
        "credit balance",
        "insufficient credit",
        "insufficient balance",
        "balance is too low",
        "payment required",
        "status 402",
        "insufficient funds",
        "out of credit",
        "credit used up",
        "in arrears",
    ];
    if MARKERS.iter().any(|m| lower.contains(m)) {
        return true;
    }
    lower.contains("resource_exhausted")
        && !lower.contains("rate limit")
        && !lower.contains("too many requests")
}

pub struct QuotaAwareTransport {
    pub base: Arc<dyn HttpTransport>,
    pub session_header_key: String,
    pub user_agent: String,
    pub session_id: String,
}

#[async_trait]
impl HttpTransport for QuotaAwareTransport {
    async fn round_trip(&self, mut req: HttpRequest) -> Result<HttpResponse, String> {
        if !self.session_header_key.is_empty() && !self.session_id.is_empty() {
            req.headers
                .insert(self.session_header_key.clone(), self.session_id.clone());
        }
        if !self.user_agent.is_empty() {
            req.headers
                .insert("User-Agent".to_string(), self.user_agent.clone());
        }
        let mut resp = self.base.round_trip(req).await?;
        if resp.status == 429 {
            let body_str = String::from_utf8_lossy(&resp.body);
            if is_quota_exhausted_message(&body_str) {
                resp.status = 402;
                resp.status_text = "402 Payment Required".to_string();
            }
        }
        Ok(resp)
    }
}

pub fn validate_user_agent(raw: &str) -> Result<String, String> {
    let ua = raw.trim();
    if ua.is_empty() {
        return Ok(String::new());
    }
    if ua.len() > MAX_USER_AGENT_LEN {
        return Err(format!(
            "user agent too long: {} bytes (max {})",
            ua.len(),
            MAX_USER_AGENT_LEN
        ));
    }
    if ua.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("user agent contains a control character".to_string());
    }
    Ok(ua.to_string())
}

pub fn clip_body(s: &str) -> String {
    let s = s
        .trim()
        .replace("\r\n", " ")
        .replace('\n', " ")
        .replace('\r', " ");
    if s.is_empty() {
        return "(empty)".to_string();
    }
    const MAX: usize = 4096;
    if s.len() > MAX {
        let mut end = MAX;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        return format!("{}…(truncated, {} bytes total)", &s[..end], s.len());
    }
    s
}

pub fn is_tool_call_stop_reason(stop_reason: &str) -> bool {
    matches!(
        stop_reason.trim().to_ascii_lowercase().as_str(),
        "tool_use" | "tool_calls"
    )
}

#[derive(Default)]
struct ConnTestState {
    saw_tool_call: bool,
    saw_thinking: bool,
    stop_reason: String,
}

pub struct ConnTestProvider {
    inner: Arc<dyn Provider>,
    state: Arc<Mutex<ConnTestState>>,
}

impl ConnTestProvider {
    pub fn new(inner: Arc<dyn Provider>) -> Self {
        Self {
            inner,
            state: Arc::new(Mutex::new(ConnTestState::default())),
        }
    }

    pub fn saw_tool_call(&self) -> bool {
        self.state.lock().saw_tool_call
    }

    pub fn saw_thinking(&self) -> bool {
        self.state.lock().saw_thinking
    }

    pub fn stop_reason(&self) -> String {
        self.state.lock().stop_reason.clone()
    }

    pub fn empty_reply_error(&self) -> String {
        let st = self.state.lock();
        let reason = st.stop_reason.trim();
        if st.saw_thinking {
            return match reason {
                "max_tokens" | "length" => format!(
                    "the model returned reasoning and no visible content (finish_reason={:?}); the token budget was consumed before it wrote a reply",
                    reason
                ),
                "" => "the model returned reasoning and no visible content".to_string(),
                _ => format!(
                    "the model returned reasoning and no visible content (finish_reason={:?})",
                    reason
                ),
            };
        }
        if !reason.is_empty() {
            return format!("the model returned no content (finish_reason={:?})", reason);
        }
        "the model returned no content (the request went through, but no text was returned)"
            .to_string()
    }
}

#[async_trait]
impl Provider for ConnTestProvider {
    async fn stream(&self, ctx: &Context, req: CompletionRequest) -> StreamResult {
        let mut s = self.inner.stream(ctx, req).await;
        let state = self.state.clone();
        Box::pin(async_stream_map(move || async move {
            let mut items = Vec::new();
            while let Some(item) = s.next().await {
                if let Ok(ref ev) = item {
                    let mut st = state.lock();
                    if ev.event_type == StreamEventType::ToolUseStart {
                        st.saw_tool_call = true;
                    }
                    if ev.event_type == StreamEventType::ThinkingDelta && !ev.thinking.is_empty() {
                        st.saw_thinking = true;
                    }
                    if !ev.stop_reason.is_empty() {
                        st.stop_reason = ev.stop_reason.clone();
                    }
                }
                items.push(item);
            }
            items
        }))
    }

    async fn complete(
        &self,
        ctx: &Context,
        req: CompletionRequest,
    ) -> Result<(Message, String, Usage), LlmError> {
        let (msg, stop_reason, usage) = self.inner.complete(ctx, req).await?;
        let mut st = self.state.lock();
        if msg
            .content
            .iter()
            .any(|b| b.block_type == apex_support::llm::BlockType::ToolUse)
        {
            st.saw_tool_call = true;
        }
        if msg
            .content
            .iter()
            .any(|b| b.block_type == apex_support::llm::BlockType::Thinking && !b.thinking.is_empty())
        {
            st.saw_thinking = true;
        }
        if !stop_reason.is_empty() {
            st.stop_reason = stop_reason.clone();
        }
        Ok((msg, stop_reason, usage))
    }
}

fn async_stream_map<F, Fut>(f: F) -> impl futures::Stream<Item = Result<StreamEvent, LlmError>> + Send + 'static
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Vec<Result<StreamEvent, LlmError>>> + Send + 'static,
{
    futures::stream::once(f()).flat_map(futures::stream::iter)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn context_window_tokens_does_not_apply_compaction_floor() {
        let cases = [
            (0, 200_000, 200_000),
            (-1, 200_000, 200_000),
            (8, 8_000, 32_000),
            (16, 16_000, 32_000),
            (31, 31_000, 32_000),
            (32, 32_000, 32_000),
            (200, 200_000, 200_000),
            (1000, 1_000_000, 1_000_000),
            (2000, 1_000_000, 1_000_000),
        ];
        for (k, want_tokens, want_compaction) in cases {
            let cfg = ProviderConfig {
                context_window_k: k,
                ..Default::default()
            };
            assert_eq!(cfg.context_window_tokens(), want_tokens);
            assert_eq!(cfg.compaction_window(), want_compaction);
        }
    }

    #[test]
    fn is_quota_exhausted_message_cases() {
        let positive = [
            r#"{"error":{"code":"insufficient_quota"}}"#,
            "RESOURCE_EXHAUSTED",
            "You exceeded your current quota, please check your plan and billing details.",
            "billing_not_active",
            "credit balance is too low",
            "insufficient funds, please top up",
            "Your daily usage quota has been exhausted.",
        ];
        for msg in positive {
            assert!(is_quota_exhausted_message(msg), "expected true for {:?}", msg);
        }

        let negative = [
            "status 429: rate limit exceeded",
            "model_cooldown: all credentials for this model are cooling down",
            "RESOURCE_EXHAUSTED: rate limit exceeded",
            "too many requests per minute",
            "quota exceeded for quota metric GenerateRequestsPerMinutePerProjectPerBaseModel",
            "RESOURCE_EXHAUSTED: TPM quota exceeded",
            "tokens per minute quota exceeded",
            "rate_limit_exceeded: requests per second",
            "status 401: invalid api key",
            "status 401: insufficient_quota",
            "HTTP 403: billing_hard_limit_reached",
            "status 500: internal server error",
            "status=503: insufficient_quota",
            "context length exceeded",
        ];
        for msg in negative {
            assert!(!is_quota_exhausted_message(msg), "expected false for {:?}", msg);
        }
    }

    struct MockTransport {
        status: u16,
        body: String,
    }

    #[async_trait]
    impl HttpTransport for MockTransport {
        async fn round_trip(&self, _req: HttpRequest) -> Result<HttpResponse, String> {
            Ok(HttpResponse {
                status: self.status,
                status_text: String::new(),
                headers: HashMap::new(),
                body: self.body.as_bytes().to_vec(),
            })
        }
    }

    #[tokio::test]
    async fn quota_aware_transport_only_normalizes_explicit_quota_429() {
        let cases = [
            (429, r#"{"code":"insufficient_quota"}"#, 402),
            (429, r#"{"message":"rate limit exceeded"}"#, 429),
            (500, "insufficient_quota", 500),
        ];
        for (status, body, want) in cases {
            let t = QuotaAwareTransport {
                base: Arc::new(MockTransport {
                    status,
                    body: body.to_string(),
                }),
                session_header_key: String::new(),
                user_agent: String::new(),
                session_id: String::new(),
            };
            let resp = t
                .round_trip(HttpRequest {
                    method: "POST".to_string(),
                    url: "https://example.invalid".to_string(),
                    ..Default::default()
                })
                .await
                .unwrap();
            assert_eq!(resp.status, want);
            assert_eq!(String::from_utf8_lossy(&resp.body), body);
        }
    }

    #[test]
    fn validate_proxy_url_cases() {
        assert!(validate_proxy_url("").unwrap().is_none());
        assert!(validate_proxy_url("http://127.0.0.1:8080").is_ok());
        assert!(validate_proxy_url("socks5://user:pass@127.0.0.1:1080").is_ok());
        assert!(validate_proxy_url("ftp://127.0.0.1:21").is_err());
        assert!(validate_proxy_url("127.0.0.1:8080").is_err());
        assert!(validate_proxy_url("http://").is_err());
    }

    #[test]
    fn validate_user_agent_cases() {
        assert_eq!(validate_user_agent("  ").unwrap(), "");
        assert_eq!(validate_user_agent("  Apex/1.0  ").unwrap(), "Apex/1.0");
        assert!(validate_user_agent("bad\r\nheader").is_err());
        let long = "a".repeat(MAX_USER_AGENT_LEN + 1);
        assert!(validate_user_agent(&long).is_err());
    }

    #[test]
    fn same_origin_redirect_blocks_cross_origin() {
        let via = vec!["https://api.example.com/v1/messages".to_string()];
        assert!(same_origin_redirect("https://api.example.com/v2/messages", &via).is_ok());
        assert!(same_origin_redirect("https://evil.example.com/steal", &via).is_err());
        assert!(same_origin_redirect("http://api.example.com/downgrade", &via).is_err());
    }
}
