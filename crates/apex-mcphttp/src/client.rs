//! Remote Streamable HTTP and legacy SSE MCP clients.
//!
//! Adapts an HTTP/JSON-RPC MCP server to the `CoreTool` shape (`mcp__server__tool`).
//! Implements the MCP "Streamable HTTP" transport (JSON-RPC over HTTP POST, with
//! responses as `application/json` or `text/event-stream`) as well as the legacy
//! `GET /sse` + `POST /message` transport.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use futures::StreamExt;
use reqwest::redirect::Policy;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt};
use tokio::sync::{Mutex, oneshot};
use url::Url;

use crate::ssrf::{SsrfError, new_ssrf_resolver};

pub const PROTOCOL_VERSION: &str = "2025-11-25";
pub const LEGACY_SSE_PROTOCOL_VERSION: &str = "2024-11-05";

/// Largest JSON-RPC response (JSON body or SSE data payload) the client will buffer.
pub const MCP_MAX_RPC_BYTES: usize = 8 << 20;

/// Mirrors `mcp.ToolName` so remote tools share the `mcp__server__tool` scheme.
pub fn tool_name(server: &str, name: &str) -> String {
    format!("mcp__{server}__{name}")
}

#[derive(Debug, Error)]
pub enum McpError {
    #[error("mcp rpc error {code}: {message}")]
    Rpc { code: i64, message: String },
    #[error("mcp url: {0}")]
    Url(String),
    #[error("invalid HTTP header name {0:?}")]
    InvalidHeader(String),
    #[error("mcp http {status}: {snippet}")]
    HttpStatus { status: u16, snippet: String },
    #[error("mcp sse http {status}: {snippet}")]
    SseHttpStatus { status: u16, snippet: String },
    #[error("mcp sse endpoint: {0}")]
    SseEndpoint(String),
    #[error("mcp sse stream: {0}")]
    SseStream(String),
    #[error("mcp: {0}")]
    Protocol(String),
    #[error(transparent)]
    Ssrf(#[from] SsrfError),
    #[error("http transport error: {0}")]
    Transport(#[from] reqwest::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcRequest {
    pub jsonrpc: String,
    #[serde(skip_serializing_if = "is_zero_id", default)]
    pub id: i64,
    pub method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
}

fn is_zero_id(id: &i64) -> bool {
    *id == 0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcResponse {
    pub jsonrpc: String,
    #[serde(default)]
    pub id: i64,
    #[serde(default)]
    pub result: Option<Value>,
    #[serde(default)]
    pub error: Option<RpcError>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Error)]
#[error("mcp rpc error {code}: {message}")]
pub struct RpcError {
    pub code: i64,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PermissionDecision {
    Allow,
    Deny(String),
    AskUser(String),
}

#[derive(Debug, Clone, Default)]
pub struct PermissionContext {
    pub session_id: String,
}

#[derive(Debug, Clone, Default)]
pub struct ToolContext {
    pub max_output_chars: Option<usize>,
    pub tool_output_dir: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContentBlock {
    #[serde(rename = "type")]
    pub kind: String,
    pub text: String,
}

impl ContentBlock {
    pub fn text(text: impl Into<String>) -> Self {
        Self {
            kind: "text".to_string(),
            text: text.into(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ToolResult {
    pub content: Vec<ContentBlock>,
    pub is_error: bool,
}

impl ToolResult {
    pub fn error(msg: impl Into<String>) -> Self {
        Self {
            content: vec![ContentBlock::text(msg)],
            is_error: true,
        }
    }
}

pub fn capture_output(tc: Option<&ToolContext>, text: String) -> String {
    let max_chars = tc.and_then(|c| c.max_output_chars).unwrap_or(30_000);
    if text.chars().count() <= max_chars {
        return text;
    }
    let truncated: String = text.chars().take(max_chars).collect();
    format!("{truncated}\n...[truncated]")
}

#[async_trait]
pub trait CoreTool: Send + Sync {
    fn name(&self) -> &str;
    fn description(&self) -> &str;
    fn schema(&self) -> &Value;
    fn permissions(&self, input: &Value, ctx: &PermissionContext) -> PermissionDecision;
    async fn run(&self, input: Value, tc: Option<&ToolContext>) -> Result<ToolResult, McpError>;
}

#[derive(Debug, Clone, Deserialize)]
struct RemoteTool {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(rename = "inputSchema", default)]
    input_schema: Option<Value>,
}

struct RemoteCoreTool {
    client: Arc<Client>,
    remote_name: String,
    full_name: String,
    description: String,
    schema: Value,
}

#[async_trait]
impl CoreTool for RemoteCoreTool {
    fn name(&self) -> &str {
        &self.full_name
    }

    fn description(&self) -> &str {
        &self.description
    }

    fn schema(&self) -> &Value {
        &self.schema
    }

    fn permissions(&self, _input: &Value, _ctx: &PermissionContext) -> PermissionDecision {
        PermissionDecision::AskUser(format!("call MCP tool {}?", self.full_name))
    }

    async fn run(&self, input: Value, tc: Option<&ToolContext>) -> Result<ToolResult, McpError> {
        let args = if input.is_null() { None } else { Some(input) };
        let raw = match self
            .client
            .call_rpc(
                "tools/call",
                Some(json!({
                    "name": self.remote_name,
                    "arguments": args,
                })),
            )
            .await
        {
            Ok(r) => r,
            Err(e) => return Ok(ToolResult::error(format!("Error: {e}"))),
        };

        #[derive(Deserialize)]
        struct CallResult {
            #[serde(default)]
            content: Vec<ContentBlock>,
            #[serde(rename = "isError", default)]
            is_error: bool,
        }

        let res: CallResult = match serde_json::from_value(raw) {
            Ok(r) => r,
            Err(e) => return Ok(ToolResult::error(format!("Error: bad MCP response: {e}"))),
        };

        let mut text = String::new();
        for blk in res.content {
            text.push_str(&blk.text);
            if text.len() > MCP_MAX_RPC_BYTES {
                break;
            }
        }
        let captured = capture_output(tc, text);
        Ok(ToolResult {
            content: vec![ContentBlock::text(captured)],
            is_error: res.is_error,
        })
    }
}

struct ClientState {
    next_id: i64,
    session_id: String,
    initialized: bool,
    protocol: String,
}

/// Connection to one remote MCP server.
/// `Client::new` uses Streamable HTTP; `Client::new_sse` uses the legacy `GET /sse` + `POST /message` transport.
pub struct Client {
    server: String,
    url: String,
    headers: HashMap<String, String>,
    http: reqwest::Client,
    state: Mutex<ClientState>,

    legacy_sse: bool,
    message_url: String,
    legacy_mu: Mutex<()>,
    pending: Arc<Mutex<HashMap<i64, oneshot::Sender<RpcResponse>>>>,
    stream_cancel: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    stream_done: Mutex<Option<tokio::task::JoinHandle<()>>>,
    stream_err: Arc<Mutex<Option<String>>>,
}

pub fn normalize_headers(
    headers: Option<&HashMap<String, String>>,
) -> Result<HashMap<String, String>, McpError> {
    let mut out = HashMap::new();
    if let Some(h) = headers {
        for (key, value) in h {
            let clean = key.trim();
            if clean.is_empty() || clean.contains('\r') || clean.contains('\n') {
                return Err(McpError::InvalidHeader(key.clone()));
            }
            out.insert(clean.to_string(), value.clone());
        }
    }
    Ok(out)
}

/// Returns the scheme, host and effective port of `u`, in a form two URLs can be compared with.
/// Empty string means `u` is not an absolute http(s) URL with a host.
pub fn origin_key(u: &Url) -> String {
    let scheme = u.scheme().to_ascii_lowercase();
    let default_port: u16 = match scheme.as_str() {
        "http" => 80,
        "https" => 443,
        _ => return String::new(),
    };
    let host = match u.host_str() {
        Some(h) if !h.is_empty() => h.to_ascii_lowercase(),
        _ => return String::new(),
    };
    let port = u.port().unwrap_or(default_port);
    if host.contains(':') {
        format!("{scheme}://[{host}]:{port}")
    } else {
        format!("{scheme}://{host}:{port}")
    }
}

/// Reports whether `u` has the same scheme, host and effective port as `base`.
pub fn same_origin(base: &Url, u: &Url) -> bool {
    let key = origin_key(base);
    !key.is_empty() && key == origin_key(u)
}

/// Redirect policy refusing any redirect that leaves the origin of the configured endpoint.
pub fn redirect_policy(base: Url) -> Policy {
    Policy::custom(move |attempt| {
        if attempt.previous().len() >= 10 {
            return attempt.error("mcp: stopped after 10 redirects");
        }
        if !same_origin(&base, attempt.url()) {
            let redir_url = attempt.url().to_string();
            return attempt.error(format!(
                "mcp: refusing a redirect to another origin: {redir_url}"
            ));
        }
        if let Some(host) = attempt.url().host_str() {
            if let Ok(ip) = host.trim_matches(&['[', ']'][..]).parse::<std::net::IpAddr>() {
                let port = attempt.url().port_or_known_default().unwrap_or(80);
                if let Err(e) = crate::ssrf::block_internal_dial(std::net::SocketAddr::new(ip, port)) {
                    return attempt.error(e.to_string());
                }
            }
        }
        attempt.follow()
    })
}

/// Parses and validates a configured MCP endpoint URL.
pub fn parse_mcp_url(raw: &str) -> Result<Url, McpError> {
    let lower = raw.to_ascii_lowercase();
    if lower.starts_with("http:///") || lower.starts_with("https:///") {
        return Err(McpError::Url(format!(
            "mcp url must be an absolute http or https URL with a host: {raw:?}"
        )));
    }
    let u = Url::parse(raw).map_err(|e| McpError::Url(e.to_string()))?;
    if origin_key(&u).is_empty() {
        return Err(McpError::Url(format!(
            "mcp url must be an absolute http or https URL with a host: {raw:?}"
        )));
    }
    Ok(u)
}

fn build_http_client(
    base: Url,
    insecure: bool,
    timeout: Option<Duration>,
) -> Result<reqwest::Client, McpError> {
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .dns_resolver(new_ssrf_resolver())
        .redirect(redirect_policy(base))
        .danger_accept_invalid_certs(insecure);
    if let Some(t) = timeout {
        builder = builder.timeout(t);
    }
    Ok(builder.build()?)
}

impl Client {
    /// Connects to a remote MCP endpoint via Streamable HTTP and performs the initialize handshake.
    pub async fn new(
        server: impl Into<String>,
        url_str: impl Into<String>,
        headers: Option<&HashMap<String, String>>,
        insecure: bool,
        timeout_seconds: u64,
    ) -> Result<Arc<Self>, McpError> {
        let server = server.into();
        let url_str = url_str.into();
        let clean_headers = normalize_headers(headers)?;
        let timeout = if timeout_seconds > 0 {
            Duration::from_secs(timeout_seconds)
        } else {
            Duration::from_secs(120)
        };
        let base = parse_mcp_url(&url_str)?;
        if let Some(host) = base.host_str() {
            let port = base.port_or_known_default().unwrap_or(80);
            crate::ssrf::resolve_and_check_host(host.trim_matches(&['[', ']'][..]), port).await?;
        }
        let hc = build_http_client(base, insecure, Some(timeout))?;
        let client = Arc::new(Self {
            server,
            url: url_str,
            headers: clean_headers,
            http: hc,
            state: Mutex::new(ClientState {
                next_id: 0,
                session_id: String::new(),
                initialized: false,
                protocol: PROTOCOL_VERSION.to_string(),
            }),
            legacy_sse: false,
            message_url: String::new(),
            legacy_mu: Mutex::new(()),
            pending: Arc::new(Mutex::new(HashMap::new())),
            stream_cancel: Mutex::new(None),
            stream_done: Mutex::new(None),
            stream_err: Arc::new(Mutex::new(None)),
        });
        client.initialize().await?;
        Ok(client)
    }

    /// Connects to the legacy MCP SSE transport (`GET /sse` + `POST /message`).
    pub async fn new_sse(
        server: impl Into<String>,
        sse_url: impl Into<String>,
        headers: Option<&HashMap<String, String>>,
        insecure: bool,
    ) -> Result<Arc<Self>, McpError> {
        let server = server.into();
        let sse_url = sse_url.into();
        let clean_headers = normalize_headers(headers)?;
        let base = parse_mcp_url(&sse_url)?;
        if let Some(host) = base.host_str() {
            let port = base.port_or_known_default().unwrap_or(80);
            crate::ssrf::resolve_and_check_host(host.trim_matches(&['[', ']'][..]), port).await?;
        }
        let hc = build_http_client(base.clone(), insecure, None)?;

        let mut req = hc.get(&sse_url).header("Accept", "text/event-stream");
        for (k, v) in &clean_headers {
            req = req.header(k, v);
        }
        let resp = req.send().await?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.bytes().await.unwrap_or_default();
            let snippet = read_snippet(&body);
            return Err(McpError::SseHttpStatus {
                status: status.as_u16(),
                snippet,
            });
        }

        let byte_stream = resp
            .bytes_stream()
            .map(|res| res.map_err(std::io::Error::other));
        let stream_reader = tokio_util::io::StreamReader::new(byte_stream);
        let mut reader = tokio::io::BufReader::new(stream_reader);

        let endpoint = read_sse_endpoint(&mut reader, &base).await?;

        let pending = Arc::new(Mutex::new(HashMap::<i64, oneshot::Sender<RpcResponse>>::new()));
        let stream_err = Arc::new(Mutex::new(None::<String>));
        let (cancel_tx, mut cancel_rx) = oneshot::channel::<()>();

        let pending_clone = Arc::clone(&pending);
        let err_clone = Arc::clone(&stream_err);
        let handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut cancel_rx => {
                        break;
                    }
                    line_res = read_limited_line(&mut reader, MCP_MAX_RPC_BYTES) => {
                        match line_res {
                            Ok(None) => {
                                let mut e = err_clone.lock().await;
                                if e.is_none() {
                                    *e = Some("unexpected EOF".to_string());
                                }
                                break;
                            }
                            Ok(Some(line)) => {
                                let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
                                if let Some(rest) = trimmed.strip_prefix("data:") {
                                    let payload = rest.trim();
                                    if let Ok(resp) = serde_json::from_str::<RpcResponse>(payload) {
                                        if resp.id != 0 {
                                            let tx = {
                                                let mut p = pending_clone.lock().await;
                                                p.remove(&resp.id)
                                            };
                                            if let Some(tx) = tx {
                                                let _ = tx.send(resp);
                                            }
                                        }
                                    }
                                }
                            }
                            Err(e) => {
                                let mut err_guard = err_clone.lock().await;
                                if err_guard.is_none() {
                                    *err_guard = Some(e.to_string());
                                }
                                break;
                            }
                        }
                    }
                }
            }
        });

        let client = Arc::new(Self {
            server,
            url: sse_url,
            headers: clean_headers,
            http: hc,
            state: Mutex::new(ClientState {
                next_id: 0,
                session_id: String::new(),
                initialized: false,
                protocol: LEGACY_SSE_PROTOCOL_VERSION.to_string(),
            }),
            legacy_sse: true,
            message_url: endpoint,
            legacy_mu: Mutex::new(()),
            pending,
            stream_cancel: Mutex::new(Some(cancel_tx)),
            stream_done: Mutex::new(Some(handle)),
            stream_err,
        });

        if let Err(e) = client.initialize().await {
            let _ = client.close().await;
            return Err(e);
        }
        Ok(client)
    }

    pub async fn protocol(&self) -> String {
        self.state.lock().await.protocol.clone()
    }

    pub fn server_name(&self) -> &str {
        &self.server
    }

    async fn initialize(&self) -> Result<(), McpError> {
        let versions: &[&str] = if self.legacy_sse {
            &[LEGACY_SSE_PROTOCOL_VERSION]
        } else {
            &[PROTOCOL_VERSION, "2025-06-18"]
        };

        for (i, &version) in versions.iter().enumerate() {
            {
                let mut st = self.state.lock().await;
                st.protocol = version.to_string();
            }
            let result = self
                .call_rpc(
                    "initialize",
                    Some(json!({
                        "protocolVersion": version,
                        "capabilities": {},
                        "clientInfo": { "name": "apex", "version": "0.2" }
                    })),
                )
                .await;

            match result {
                Ok(val) => {
                    #[derive(Deserialize)]
                    struct Negotiated {
                        #[serde(rename = "protocolVersion", default)]
                        protocol_version: String,
                    }
                    let mut st = self.state.lock().await;
                    if let Ok(neg) = serde_json::from_value::<Negotiated>(val) {
                        if !neg.protocol_version.is_empty() {
                            st.protocol = neg.protocol_version;
                        }
                    }
                    st.initialized = true;
                    drop(st);
                    return self.notify("notifications/initialized", Some(json!({}))).await;
                }
                Err(e) => {
                    if i + 1 < versions.len() && is_unsupported_version(&e) {
                        continue;
                    }
                    return Err(e);
                }
            }
        }
        Err(McpError::Protocol(
            "no supported protocol version".to_string(),
        ))
    }

    /// Lists the server's tools and adapts them to `CoreTool`s.
    pub async fn tools(self: &Arc<Self>) -> Result<Vec<Arc<dyn CoreTool>>, McpError> {
        let raw = self.call_rpc("tools/list", Some(json!({}))).await?;
        #[derive(Deserialize)]
        struct ListResult {
            #[serde(default)]
            tools: Vec<RemoteTool>,
        }
        let res: ListResult = serde_json::from_value(raw)?;
        let out = res
            .tools
            .into_iter()
            .map(|rt| {
                let schema = rt
                    .input_schema
                    .unwrap_or_else(|| json!({"type": "object"}));
                let full_name = tool_name(&self.server, &rt.name);
                Arc::new(RemoteCoreTool {
                    client: Arc::clone(self),
                    remote_name: rt.name,
                    full_name,
                    description: rt.description,
                    schema,
                }) as Arc<dyn CoreTool>
            })
            .collect();
        Ok(out)
    }

    /// Invokes one tool and returns the concatenated text of its content blocks.
    pub async fn call(&self, tool: &str, args: Option<Value>) -> Result<String, McpError> {
        let raw = self
            .call_rpc(
                "tools/call",
                Some(json!({
                    "name": tool,
                    "arguments": args,
                })),
            )
            .await?;

        #[derive(Deserialize)]
        struct CallResult {
            #[serde(default)]
            content: Vec<ContentBlock>,
            #[serde(rename = "isError", default)]
            is_error: bool,
        }
        let res: CallResult = serde_json::from_value(raw)
            .map_err(|e| McpError::Protocol(format!("bad MCP response: {e}")))?;

        let mut text = String::new();
        for blk in res.content {
            text.push_str(&blk.text);
        }
        if res.is_error {
            return Err(McpError::Protocol(format!(
                "mcp tool {tool:?} error: {text}"
            )));
        }
        Ok(text)
    }

    /// Terminates the MCP session best-effort.
    pub async fn close(&self) -> Result<(), McpError> {
        if self.legacy_sse {
            if let Some(tx) = self.stream_cancel.lock().await.take() {
                let _ = tx.send(());
            }
            if let Some(handle) = self.stream_done.lock().await.take() {
                let _ = tokio::time::timeout(Duration::from_secs(1), handle).await;
            }
            return Ok(());
        }
        let sid = self.state.lock().await.session_id.clone();
        if sid.is_empty() {
            return Ok(());
        }
        let mut req = self.http.delete(&self.url).header("Mcp-Session-Id", sid);
        for (k, v) in &self.headers {
            req = req.header(k, v);
        }
        let _ = req.send().await;
        Ok(())
    }

    async fn call_rpc(&self, method: &str, params: Option<Value>) -> Result<Value, McpError> {
        let id = {
            let mut st = self.state.lock().await;
            st.next_id += 1;
            st.next_id
        };
        let req = RpcRequest {
            jsonrpc: "2.0".to_string(),
            id,
            method: method.to_string(),
            params,
        };
        let resp = self
            .round_trip(req, true)
            .await?
            .ok_or_else(|| McpError::Protocol(format!("empty response for {method}")))?;
        if let Some(err) = resp.error {
            return Err(McpError::Rpc {
                code: err.code,
                message: err.message,
            });
        }
        Ok(resp.result.unwrap_or(Value::Null))
    }

    async fn notify(&self, method: &str, params: Option<Value>) -> Result<(), McpError> {
        let req = RpcRequest {
            jsonrpc: "2.0".to_string(),
            id: 0,
            method: method.to_string(),
            params,
        };
        let _ = self.round_trip(req, false).await?;
        Ok(())
    }

    async fn round_trip(
        &self,
        body: RpcRequest,
        expect_resp: bool,
    ) -> Result<Option<RpcResponse>, McpError> {
        if self.legacy_sse {
            return self.legacy_round_trip(body, expect_resp).await;
        }
        let want_id = body.id;
        let data = serde_json::to_vec(&body)?;
        let (sid, initialized, version) = {
            let st = self.state.lock().await;
            (st.session_id.clone(), st.initialized, st.protocol.clone())
        };

        let mut req = self
            .http
            .post(&self.url)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json, text/event-stream")
            .body(data);
        if initialized && !version.is_empty() {
            req = req.header("MCP-Protocol-Version", version);
        }
        for (k, v) in &self.headers {
            req = req.header(k, v);
        }
        if !sid.is_empty() {
            req = req.header("Mcp-Session-Id", &sid);
        }

        let resp = req.send().await?;
        if sid.is_empty() {
            if let Some(got) = resp
                .headers()
                .get("Mcp-Session-Id")
                .and_then(|v| v.to_str().ok())
            {
                if !got.is_empty() {
                    self.state.lock().await.session_id = got.to_string();
                }
            }
        }

        let status = resp.status();
        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();

        if !status.is_success() {
            let body_bytes = resp.bytes().await.unwrap_or_default();
            return Err(McpError::HttpStatus {
                status: status.as_u16(),
                snippet: read_snippet(&body_bytes),
            });
        }
        if !expect_resp {
            return Ok(None);
        }
        if content_type.starts_with("text/event-stream") {
            let byte_stream = resp
                .bytes_stream()
                .map(|res| res.map_err(std::io::Error::other));
            let reader = tokio_util::io::StreamReader::new(byte_stream);
            let parsed = parse_sse(reader, want_id).await?;
            return Ok(Some(parsed));
        }
        let body_bytes = resp.bytes().await?;
        let parsed = decode_rpc(&body_bytes[..]).await?;
        Ok(Some(parsed))
    }

    async fn legacy_round_trip(
        &self,
        body: RpcRequest,
        expect_resp: bool,
    ) -> Result<Option<RpcResponse>, McpError> {
        let _guard = self.legacy_mu.lock().await;
        let data = serde_json::to_vec(&body)?;
        let req_id = body.id;

        let mut rx_opt = None;
        if expect_resp {
            let (tx, rx) = oneshot::channel();
            self.pending.lock().await.insert(req_id, tx);
            rx_opt = Some(rx);
        }

        let mut req = self
            .http
            .post(&self.message_url)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json")
            .body(data);
        for (k, v) in &self.headers {
            req = req.header(k, v);
        }

        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                if expect_resp {
                    self.pending.lock().await.remove(&req_id);
                }
                return Err(e.into());
            }
        };

        let status = resp.status();
        if !status.is_success() {
            if expect_resp {
                self.pending.lock().await.remove(&req_id);
            }
            let body_bytes = resp.bytes().await.unwrap_or_default();
            return Err(McpError::SseHttpStatus {
                status: status.as_u16(),
                snippet: read_snippet(&body_bytes),
            });
        }

        if !expect_resp {
            return Ok(None);
        }

        let rx = rx_opt.expect("rx_opt set when expect_resp is true");
        match rx.await {
            Ok(r) => Ok(Some(r)),
            Err(_) => {
                let err_msg = self
                    .stream_err
                    .lock()
                    .await
                    .clone()
                    .unwrap_or_else(|| "channel closed".to_string());
                Err(McpError::SseStream(err_msg))
            }
        }
    }
}

pub fn is_unsupported_version(err: &McpError) -> bool {
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("unsupported protocol version") || msg.contains("unsupported_protocol_version")
}

/// Reads one line, delimiter included, and refuses a line longer than `max`.
/// Returns `Ok(None)` on clean EOF with no trailing bytes.
pub async fn read_limited_line<R: AsyncBufRead + Unpin>(
    r: &mut R,
    max: usize,
) -> Result<Option<String>, McpError> {
    let mut buf = Vec::new();
    loop {
        let available = r.fill_buf().await?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            let s = String::from_utf8_lossy(&buf).into_owned();
            return Ok(Some(s));
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let chunk_len = pos + 1;
            if buf.len() + chunk_len > max {
                return Err(McpError::Protocol(format!(
                    "mcp sse line exceeds {max} bytes"
                )));
            }
            buf.extend_from_slice(&available[..chunk_len]);
            r.consume(chunk_len);
            let s = String::from_utf8_lossy(&buf).into_owned();
            return Ok(Some(s));
        }
        let avail_len = available.len();
        if buf.len() + avail_len > max {
            return Err(McpError::Protocol(format!(
                "mcp sse line exceeds {max} bytes"
            )));
        }
        buf.extend_from_slice(available);
        r.consume(avail_len);
    }
}

/// Reads the message endpoint announced by the SSE stream, enforcing same-origin.
pub async fn read_sse_endpoint<R: AsyncBufRead + Unpin>(
    r: &mut R,
    base: &Url,
) -> Result<String, McpError> {
    loop {
        let line = match read_limited_line(r, MCP_MAX_RPC_BYTES).await {
            Ok(Some(l)) => l,
            Ok(None) => return Err(McpError::SseEndpoint("unexpected EOF".to_string())),
            Err(e) => return Err(McpError::SseEndpoint(e.to_string())),
        };
        let line = line.trim_end_matches(&['\r', '\n'][..]);
        let Some(rest) = line.strip_prefix("data:") else {
            continue;
        };
        let candidate = rest.trim();
        if candidate.is_empty() {
            continue;
        }
        let abs = base
            .join(candidate)
            .map_err(|e| McpError::SseEndpoint(format!("URL: {e}")))?;
        if !abs.username().is_empty() || abs.password().is_some() {
            return Err(McpError::SseEndpoint(
                "mcp sse endpoint must not carry userinfo".to_string(),
            ));
        }
        if !same_origin(base, &abs) {
            return Err(McpError::SseEndpoint(format!(
                "mcp sse endpoint {:?} is not on the configured origin",
                abs.as_str()
            )));
        }
        return Ok(abs.to_string());
    }
}

/// Reads one JSON-RPC response, refusing a body larger than `MCP_MAX_RPC_BYTES`.
pub async fn decode_rpc<R: AsyncRead + Unpin>(r: R) -> Result<RpcResponse, McpError> {
    let mut limited = r.take((MCP_MAX_RPC_BYTES + 1) as u64);
    let mut data = Vec::new();
    limited.read_to_end(&mut data).await?;
    if data.len() > MCP_MAX_RPC_BYTES {
        return Err(McpError::Protocol(format!(
            "json response exceeds {MCP_MAX_RPC_BYTES} bytes"
        )));
    }
    let out: RpcResponse = serde_json::from_slice(&data)
        .map_err(|e| McpError::Protocol(format!("decode json response: {e}")))?;
    Ok(out)
}

/// Reads an SSE stream and returns the first data frame that is a JSON-RPC response matching `want_id`.
pub async fn parse_sse<R: AsyncRead + Unpin>(
    r: R,
    want_id: i64,
) -> Result<RpcResponse, McpError> {
    let mut reader = tokio::io::BufReader::new(r);
    let mut data_buf = String::new();

    let flush = |buf: &mut String| -> Option<RpcResponse> {
        if buf.is_empty() {
            return None;
        }
        let payload = std::mem::take(buf);
        let out: RpcResponse = serde_json::from_str(&payload).ok()?;
        if out.id != want_id {
            return None;
        }
        Some(out)
    };

    loop {
        let line = match read_limited_line(&mut reader, MCP_MAX_RPC_BYTES).await? {
            Some(l) => l,
            None => break,
        };
        let line = line.trim_end_matches(&['\r', '\n'][..]);
        if line.is_empty() {
            if let Some(resp) = flush(&mut data_buf) {
                return Ok(resp);
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("data:") {
            data_buf.push_str(rest.trim());
            if data_buf.len() > MCP_MAX_RPC_BYTES {
                return Err(McpError::Protocol(format!(
                    "sse payload exceeds {MCP_MAX_RPC_BYTES} bytes"
                )));
            }
        }
    }

    if let Some(resp) = flush(&mut data_buf) {
        return Ok(resp);
    }
    Err(McpError::Protocol(
        "no matching response in event stream".to_string(),
    ))
}

/// Returns the start of an error response body, quoted: the body is remote input
/// and ends up in log lines and health status, where raw CR or LF would let the
/// server forge a line.
pub fn read_snippet(data: &[u8]) -> String {
    let slice = if data.len() > 2048 {
        &data[..2048]
    } else {
        data
    };
    let s = String::from_utf8_lossy(slice);
    let trimmed = s.trim();
    format!("{trimmed:?}")
}
