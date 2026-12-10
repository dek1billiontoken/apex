//! `apex-mcp-bridge` runs under Docker's init in a task's dedicated MCP container. Its
//! task-private Unix socket carries calls; no TCP listener or Docker access.

use apex_sandbox::{MAX_TIMEOUT_MS, MCPMaxBytes, MCPProfile, MCPRequest, MCPResponse, MCPTool};
use async_trait::async_trait;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::post;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::env;
use std::io::{self, Write as _};
use std::os::unix::fs::PermissionsExt;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::{Mutex, Semaphore};

const SOCKET: &str = "/tmp/apex-mcp.sock";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ToolResult {
    #[serde(default)]
    pub content: Vec<Value>,
    #[serde(default, rename = "isError")]
    pub is_error: bool,
    #[serde(skip)]
    pub extra: Option<Value>,
}

impl ToolResult {
    pub fn text(s: impl Into<String>) -> Self {
        Self {
            content: vec![json!({ "type": "text", "text": s.into() })],
            is_error: false,
            extra: None,
        }
    }

    pub fn error(s: impl Into<String>) -> Self {
        Self {
            content: vec![json!({ "type": "text", "text": s.into() })],
            is_error: true,
            extra: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ToolContext {
    pub working_dir: String,
    pub output_dir: String,
    pub max_output_chars: usize,
}

#[async_trait]
pub trait CoreTool: Send + Sync {
    fn name(&self) -> &str;
    fn description(&self) -> &str;
    fn input_schema(&self) -> Value;
    async fn call(
        &self,
        input: Value,
        ctx: &ToolContext,
    ) -> Result<ToolResult, String>;
}

#[async_trait]
pub trait ProbeFn: Send + Sync {
    async fn probe(&self) -> Result<(), String>;
}

struct StdioMcpClient {
    inner: Mutex<StdioMcpInner>,
    next_id: AtomicI64,
}

struct StdioMcpInner {
    _child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl StdioMcpClient {
    async fn connect(
        command: &str,
        env_vars: &HashMap<String, String>,
        args: &[String],
    ) -> Result<Arc<Self>, String> {
        let mut cmd = Command::new(command);
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        for (k, v) in env_vars {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().map_err(|e| format!("spawn mcp: {e}"))?;
        let stdin = child.stdin.take().ok_or("missing stdin")?;
        let stdout = BufReader::new(child.stdout.take().ok_or("missing stdout")?);
        let client = Arc::new(Self {
            inner: Mutex::new(StdioMcpInner {
                _child: child,
                stdin,
                stdout,
            }),
            next_id: AtomicI64::new(1),
        });
        let _ = client
            .rpc(
                "initialize",
                json!({
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": { "name": "apex-mcp-bridge", "version": "0.1.0" }
                }),
            )
            .await?;
        client.notify("notifications/initialized", json!({})).await?;
        Ok(client)
    }

    async fn notify(&self, method: &str, params: Value) -> Result<(), String> {
        let msg = json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        });
        let mut line = serde_json::to_string(&msg).map_err(|e| e.to_string())?;
        line.push('\n');
        let mut guard = self.inner.lock().await;
        guard
            .stdin
            .write_all(line.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        guard.stdin.flush().await.map_err(|e| e.to_string())?;
        Ok(())
    }

    async fn rpc(&self, method: &str, params: Value) -> Result<Value, String> {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let msg = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let mut line = serde_json::to_string(&msg).map_err(|e| e.to_string())?;
        line.push('\n');
        let mut guard = self.inner.lock().await;
        guard
            .stdin
            .write_all(line.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        guard.stdin.flush().await.map_err(|e| e.to_string())?;

        let mut buf = String::new();
        loop {
            buf.clear();
            let n = guard
                .stdout
                .read_line(&mut buf)
                .await
                .map_err(|e| e.to_string())?;
            if n == 0 {
                return Err("mcp server closed stdout".to_string());
            }
            let Ok(v) = serde_json::from_str::<Value>(&buf) else {
                continue;
            };
            if v.get("id").and_then(|x| x.as_i64()) == Some(id) {
                if let Some(err) = v.get("error") {
                    return Err(err.to_string());
                }
                return Ok(v.get("result").cloned().unwrap_or(Value::Null));
            }
        }
    }

    async fn list_tools(&self) -> Result<Vec<MCPTool>, String> {
        let res = self.rpc("tools/list", json!({})).await?;
        let arr = res
            .get("tools")
            .and_then(|t| t.as_array())
            .ok_or("missing tools array")?;
        let mut out = Vec::with_capacity(arr.len());
        for t in arr {
            let name = t
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let description = t
                .get("description")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let schema = t
                .get("inputSchema")
                .cloned()
                .unwrap_or_else(|| json!({"type": "object"}));
            out.push(MCPTool {
                name,
                description,
                schema,
            });
        }
        Ok(out)
    }

    async fn call_tool(&self, name: &str, input: Value) -> Result<ToolResult, String> {
        let res = self
            .rpc(
                "tools/call",
                json!({
                    "name": name,
                    "arguments": input,
                }),
            )
            .await?;
        let tr: ToolResult = serde_json::from_value(res).map_err(|e| e.to_string())?;
        Ok(tr)
    }
}

struct StdioTool {
    client: Arc<StdioMcpClient>,
    desc: MCPTool,
}

#[async_trait]
impl CoreTool for StdioTool {
    fn name(&self) -> &str {
        &self.desc.name
    }
    fn description(&self) -> &str {
        &self.desc.description
    }
    fn input_schema(&self) -> Value {
        self.desc.schema.clone()
    }
    async fn call(&self, input: Value, _ctx: &ToolContext) -> Result<ToolResult, String> {
        self.client.call_tool(&self.desc.name, input).await
    }
}

struct StdioProbe(Arc<StdioMcpClient>);

#[async_trait]
impl ProbeFn for StdioProbe {
    async fn probe(&self) -> Result<(), String> {
        let _ = self.0.list_tools().await?;
        Ok(())
    }
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let res = match args.as_slice() {
        [flag, name, rest @ ..] if flag == "--serve" && !rest.is_empty() => {
            serve(name, &rest.join("")).await
        }
        [flag, rest @ ..] if flag == "--call" && !rest.is_empty() => call(&rest.join("")).await,
        _ => Err("invalid invocation".to_string()),
    };
    if res.is_err() {
        // Transport errors/configuration may contain credentials. The runner
        // reports a reset and exit code; never echo configuration or tool input.
        eprintln!("MCP bridge failed");
        std::process::exit(1);
    }
}

fn decode<T: serde::de::DeserializeOwned>(encoded: &str) -> Result<T, String> {
    let raw = URL_SAFE_NO_PAD
        .decode(encoded.as_bytes())
        .map_err(|e| e.to_string())?;
    serde_json::from_slice(&raw).map_err(|e| e.to_string())
}

async fn call(encoded: &str) -> Result<(), String> {
    let req: MCPRequest = decode(encoded)?;
    if req.timeout_ms < 1 || req.timeout_ms > MAX_TIMEOUT_MS {
        return Err("invalid timeout".to_string());
    }
    let timeout = Duration::from_millis(req.timeout_ms as u64);
    let deadline = Instant::now() + timeout;

    let stream = loop {
        match UnixStream::connect(SOCKET).await {
            Ok(s) => break s,
            Err(_) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
            Err(e) => return Err(e.to_string()),
        }
    };

    let res = tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), async {
        let io = TokioIo::new(stream);
        let (mut sender, conn) = http1::handshake(io)
            .await
            .map_err(|e| e.to_string())?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let body_bytes = serde_json::to_vec(&req).map_err(|e| e.to_string())?;
        let http_req = Request::builder()
            .method("POST")
            .uri("http://mcp/rpc")
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(body_bytes)))
            .map_err(|e| e.to_string())?;

        let resp = sender.send_request(http_req).await.map_err(|e| e.to_string())?;
        if resp.status() != StatusCode::OK {
            return Err("invalid MCP response".to_string());
        }
        let collected = resp.into_body().collect().await.map_err(|e| e.to_string())?;
        let b = collected.to_bytes();
        if b.len() > MCPMaxBytes {
            return Err("invalid MCP response".to_string());
        }
        io::stdout().write_all(&b).map_err(|e| e.to_string())?;
        Ok::<(), String>(())
    })
    .await
    .map_err(|_| "timeout".to_string())?;

    res
}

async fn serve(name: &str, encoded: &str) -> Result<(), String> {
    let profile: MCPProfile = decode(encoded)?;
    let client = tokio::time::timeout(
        Duration::from_secs(90),
        StdioMcpClient::connect(&profile.command, &profile.env, &profile.args),
    )
    .await
    .map_err(|_| "init timeout".to_string())??;

    let descriptors = tokio::time::timeout(Duration::from_secs(30), client.list_tools())
        .await
        .map_err(|_| "tools timeout".to_string())??;

    let mut lookup: HashMap<String, Arc<dyn CoreTool>> = HashMap::new();
    for desc in &descriptors {
        lookup.insert(
            desc.name.clone(),
            Arc::new(StdioTool {
                client: Arc::clone(&client),
                desc: desc.clone(),
            }),
        );
    }

    let _ = std::fs::remove_file(SOCKET);
    let listener = UnixListener::bind(SOCKET).map_err(|e| e.to_string())?;
    std::fs::set_permissions(SOCKET, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| e.to_string())?;

    let app = bridge_router(
        name.to_string(),
        descriptors,
        lookup,
        Some(Arc::new(StdioProbe(Arc::clone(&client)))),
    );

    axum::serve(listener, app)
        .await
        .map_err(|e| e.to_string())?;
    let _ = std::fs::remove_file(SOCKET);
    Ok(())
}

#[derive(Clone)]
struct BridgeState {
    name: String,
    descriptors: Vec<MCPTool>,
    lookup: HashMap<String, Arc<dyn CoreTool>>,
    probe: Option<Arc<dyn ProbeFn>>,
    gate: Arc<Semaphore>,
}

fn bridge_router(
    name: String,
    descriptors: Vec<MCPTool>,
    lookup: HashMap<String, Arc<dyn CoreTool>>,
    probe: Option<Arc<dyn ProbeFn>>,
) -> Router {
    let state = Arc::new(BridgeState {
        name,
        descriptors,
        lookup,
        probe,
        gate: Arc::new(Semaphore::new(1)),
    });
    Router::new()
        .route("/rpc", post(handle_rpc))
        .layer(DefaultBodyLimit::max(MCPMaxBytes))
        .with_state(state)
}

async fn handle_rpc(State(state): State<Arc<BridgeState>>, body: Bytes) -> impl IntoResponse {
    if body.len() > MCPMaxBytes {
        return (StatusCode::BAD_REQUEST, "invalid request").into_response();
    }
    let Ok(req) = serde_json::from_slice::<MCPRequest>(&body) else {
        return (StatusCode::BAD_REQUEST, "invalid request").into_response();
    };
    if req.server != state.name || req.timeout_ms < 1 || req.timeout_ms > MAX_TIMEOUT_MS {
        return (StatusCode::BAD_REQUEST, "invalid request").into_response();
    }

    let timeout = Duration::from_millis(req.timeout_ms as u64);
    let _permit = match tokio::time::timeout(timeout, state.gate.acquire()).await {
        Ok(Ok(p)) => p,
        _ => return (StatusCode::REQUEST_TIMEOUT, "").into_response(),
    };

    let work = async {
        let mut out = MCPResponse::default();
        match req.method.as_str() {
            "list" => {
                out.tools = state.descriptors.clone();
            }
            "call" => {
                if let Some(tool) = state.lookup.get(&req.name) {
                    let ctx = ToolContext {
                        working_dir: "/workspace".to_string(),
                        output_dir: "/workspace/.apex-mcp-output".to_string(),
                        max_output_chars: 30000,
                    };
                    let input = req.input.clone().unwrap_or(Value::Null);
                    match tool.call(input, &ctx).await {
                        Ok(mut result) => {
                            result.extra = None;
                            if result.is_error
                                && let Some(probe) = &state.probe
                                && probe.probe().await.is_err()
                            {
                                out.error =
                                    "MCP connection or call failed; session was reset".to_string();
                                out.reset = true;
                            } else {
                                out.result = serde_json::to_value(&result).ok();
                            }
                        }
                        Err(_) => {
                            out.error =
                                "MCP connection or call failed; session was reset".to_string();
                            out.reset = true;
                        }
                    }
                } else {
                    out.error = "unknown MCP tool".to_string();
                }
            }
            _ => {
                out.error = "unknown method".to_string();
            }
        }
        out
    };

    let out = match tokio::time::timeout(timeout, work).await {
        Ok(res) => res,
        Err(_) => MCPResponse {
            error: "MCP deadline or cancellation; session was reset".to_string(),
            reset: true,
            ..Default::default()
        },
    };

    let Ok(bytes) = serde_json::to_vec(&out) else {
        return (StatusCode::BAD_GATEWAY, "MCP response exceeds limit").into_response();
    };
    if bytes.len() > MCPMaxBytes {
        return (StatusCode::BAD_GATEWAY, "MCP response exceeds limit").into_response();
    }

    (
        StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        bytes,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    struct FixtureTool {
        call_fn: Arc<
            dyn Fn(Duration) -> futures::future::BoxFuture<'static, Result<ToolResult, String>>
                + Send
                + Sync,
        >,
    }

    #[async_trait]
    impl CoreTool for FixtureTool {
        fn name(&self) -> &str {
            "fixture"
        }
        fn description(&self) -> &str {
            "test"
        }
        fn input_schema(&self) -> Value {
            json!({ "type": "object" })
        }
        async fn call(&self, _input: Value, _ctx: &ToolContext) -> Result<ToolResult, String> {
            (self.call_fn)(Duration::from_millis(0)).await
        }
    }

    struct FixedProbe(Result<(), String>);

    #[async_trait]
    impl ProbeFn for FixedProbe {
        async fn probe(&self) -> Result<(), String> {
            self.0.clone()
        }
    }

    async fn post_rpc(state: Arc<BridgeState>, body: &str) -> (StatusCode, Vec<u8>) {
        let resp = handle_rpc(State(state), Bytes::from(body.to_owned()))
            .await
            .into_response();
        let status = resp.status();
        let bytes = resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec();
        (status, bytes)
    }

    #[tokio::test]
    async fn test_bridge_requests_and_session_reset() {
        struct Case {
            name: &'static str,
            call_fn: Arc<
                dyn Fn(
                        Duration,
                    )
                        -> futures::future::BoxFuture<'static, Result<ToolResult, String>>
                    + Send
                    + Sync,
            >,
            probe: Result<(), String>,
            reset: bool,
            status: StatusCode,
        }

        let cases = vec![
            Case {
                name: "success",
                call_fn: Arc::new(|_| Box::pin(async { Ok(ToolResult::text("ok")) })),
                probe: Ok(()),
                reset: false,
                status: StatusCode::OK,
            },
            Case {
                name: "tool error keeps session",
                call_fn: Arc::new(|_| Box::pin(async { Ok(ToolResult::error("invalid input")) })),
                probe: Ok(()),
                reset: false,
                status: StatusCode::OK,
            },
            Case {
                name: "dead connection",
                call_fn: Arc::new(|_| Box::pin(async { Ok(ToolResult::error("disconnected")) })),
                probe: Err("dead".to_string()),
                reset: true,
                status: StatusCode::OK,
            },
            Case {
                name: "call failure",
                call_fn: Arc::new(|_| {
                    Box::pin(async { Err("secret must not escape".to_string()) })
                }),
                probe: Ok(()),
                reset: true,
                status: StatusCode::OK,
            },
            Case {
                name: "deadline",
                call_fn: Arc::new(|_| {
                    Box::pin(async {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        Ok(ToolResult::text("late"))
                    })
                }),
                probe: Ok(()),
                reset: true,
                status: StatusCode::OK,
            },
            Case {
                name: "oversized",
                call_fn: Arc::new(|_| {
                    Box::pin(async { Ok(ToolResult::text("x".repeat(MCPMaxBytes + 1))) })
                }),
                probe: Ok(()),
                reset: false,
                status: StatusCode::BAD_GATEWAY,
            },
        ];

        for tc in cases {
            let timeout = if tc.name == "deadline" { 20 } else { 5000 };
            let mut lookup: HashMap<String, Arc<dyn CoreTool>> = HashMap::new();
            lookup.insert(
                "fixture".to_string(),
                Arc::new(FixtureTool {
                    call_fn: tc.call_fn,
                }),
            );
            let state = Arc::new(BridgeState {
                name: "server".to_string(),
                descriptors: vec![],
                lookup,
                probe: Some(Arc::new(FixedProbe(tc.probe))),
                gate: Arc::new(Semaphore::new(1)),
            });
            let req_body = format!(
                r#"{{"server":"server","method":"call","name":"fixture","input":{{}},"timeout_ms":{timeout}}}"#
            );
            let (status, body) = post_rpc(state, &req_body).await;
            assert_eq!(status, tc.status, "{}", tc.name);
            let body_str = String::from_utf8_lossy(&body);
            if status == StatusCode::OK {
                let out: MCPResponse = serde_json::from_slice(&body).unwrap();
                assert_eq!(out.reset, tc.reset, "{}: {body_str}", tc.name);
            }
            assert!(
                !body_str.contains("secret must not escape"),
                "{}: leaked transport error",
                tc.name
            );
        }

        let state = Arc::new(BridgeState {
            name: "server".to_string(),
            descriptors: vec![MCPTool {
                name: "fixture".to_string(),
                description: String::new(),
                schema: Value::Null,
            }],
            lookup: HashMap::new(),
            probe: None,
            gate: Arc::new(Semaphore::new(1)),
        });

        for bad in [
            "invalid",
            r#"{"server":"other","method":"list","timeout_ms":20}"#,
            r#"{"server":"server","method":"list","timeout_ms":0}"#,
        ] {
            let (status, _) = post_rpc(Arc::clone(&state), bad).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "accepted invalid: {bad}");
        }

        let (status, body) = post_rpc(
            state,
            r#"{"server":"server","method":"list","timeout_ms":20}"#,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(String::from_utf8_lossy(&body).contains("fixture"));
        let _ = AtomicBool::new(false);
    }
}
