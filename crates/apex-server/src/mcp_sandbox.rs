use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;

use apex_agent::core::{
    ApexCoreTool, ApexPermissionContext, ApexPermissionDecision, ApexSpecTool, ApexToolContext,
    ApexToolResult,
};
use apex_agent::sandbox::{ApexSandboxRunInfo, OnUnavailableFn};
use apex_db::config::MCPServer;
use apex_sandbox::{MCPRequest, MCPResponse, MCPRunner, SandboxError, MAX_TIMEOUT_MS};

const DEFAULT_TASK_MCP_TIMEOUT_MS: i64 = 120_000;
const TIMEOUT_HEADROOM_MS: i64 = 10_000;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Transport abstraction for task-scoped MCP requests, allowing both `apex_sandbox::Client`
/// and `apex_sandbox::MCPRunner` (as well as test doubles) without proc-macro dependencies.
pub trait TaskMcpTransport: Send + Sync {
    fn mcp<'a>(
        &'a self,
        task_id: &'a str,
        req: MCPRequest,
    ) -> BoxFuture<'a, Result<MCPResponse, SandboxError>>;
}

impl TaskMcpTransport for apex_sandbox::Client {
    fn mcp<'a>(
        &'a self,
        task_id: &'a str,
        req: MCPRequest,
    ) -> BoxFuture<'a, Result<MCPResponse, SandboxError>> {
        Box::pin(async move { apex_sandbox::Client::mcp(self, task_id, &req).await })
    }
}

pub struct RunnerTransport(pub Arc<dyn MCPRunner>);

impl TaskMcpTransport for RunnerTransport {
    fn mcp<'a>(
        &'a self,
        task_id: &'a str,
        req: MCPRequest,
    ) -> BoxFuture<'a, Result<MCPResponse, SandboxError>> {
        Box::pin(async move { self.0.mcp(task_id, req).await })
    }
}

pub struct TaskMcpClient {
    pub runner: Arc<dyn TaskMcpTransport>,
    pub task_id: String,
    pub name: String,
    pub timeout_ms: i64,
    pub on_unavailable: Option<OnUnavailableFn>,
}

/// Computes the clamped per-call timeout in milliseconds for a task-scoped MCP server.
pub fn clamp_task_mcp_timeout_ms(timeout_seconds: i32) -> i64 {
    let mut timeout = i64::from(timeout_seconds) * 1000;
    if timeout <= 0 {
        timeout = DEFAULT_TASK_MCP_TIMEOUT_MS;
    }
    let max_allowed = MAX_TIMEOUT_MS - TIMEOUT_HEADROOM_MS;
    if timeout > max_allowed {
        timeout = max_allowed;
    }
    timeout
}

/// Connects a task-scoped stdio MCP client backed by the sandbox runner.
pub fn connect_task_mcp(
    run_info: Option<&ApexSandboxRunInfo>,
    runner: Option<Arc<dyn TaskMcpTransport>>,
    on_unavailable: Option<OnUnavailableFn>,
    m: &MCPServer,
) -> Result<TaskMcpClient, String> {
    let info = run_info
        .filter(|i| !i.task_id.is_empty())
        .ok_or_else(|| "task-scoped stdio MCP requires task context (no panel fallback)".to_string())?;
    let runner = runner.ok_or_else(|| "MCP runner is not configured".to_string())?;
    let timeout_ms = clamp_task_mcp_timeout_ms(m.timeout_seconds);
    Ok(TaskMcpClient {
        runner,
        task_id: info.task_id.clone(),
        name: m.name.clone(),
        timeout_ms,
        on_unavailable,
    })
}

impl TaskMcpClient {
    /// The runner owns the persistent container; an individual agent run cannot
    /// close a session still used by another agent in the same task.
    pub fn close(&self) -> Result<(), String> {
        Ok(())
    }

    pub async fn request(
        &self,
        run_info: Option<&ApexSandboxRunInfo>,
        mut req: MCPRequest,
    ) -> Result<MCPResponse, String> {
        let info = run_info
            .and_then(|r| r.current().ok())
            .filter(|i| i.task_id == self.task_id)
            .ok_or_else(|| "MCP client cannot cross task boundary".to_string())?;

        req.server = self.name.clone();
        req.timeout_ms = self.timeout_ms;
        req.scope_domains = info.scope_domains;
        req.scope_cidrs = info.scope_cidrs;

        let timeout = Duration::from_millis(self.timeout_ms.max(1) as u64);
        let res = tokio::time::timeout(timeout, self.runner.mcp(&self.task_id, req))
            .await
            .map_err(|_| "MCP request timed out".to_string())?;

        match res {
            Ok(out) => {
                if !out.error.is_empty() {
                    return Err(format!("MCP: {}", out.error));
                }
                Ok(out)
            }
            Err(err) => {
                if err.is_unavailable() && !matches!(err, SandboxError::Canceled(_)) {
                    if let Some(cb) = &self.on_unavailable {
                        let anyhow_err = anyhow::anyhow!("{err}");
                        cb(&self.task_id, &anyhow_err);
                    }
                }
                Err(err.to_string())
            }
        }
    }

    pub async fn tools(
        self: &Arc<Self>,
        run_info: Option<&ApexSandboxRunInfo>,
    ) -> Result<Vec<Arc<dyn ApexCoreTool>>, String> {
        let out = self
            .request(
                run_info,
                MCPRequest {
                    method: "list".to_string(),
                    ..Default::default()
                },
            )
            .await?;

        let prefix = format!("mcp__{}__", self.name);
        let mut seen = HashSet::new();
        let mut tools: Vec<Arc<dyn ApexCoreTool>> = Vec::with_capacity(out.tools.len());

        for d in out.tools {
            if !d.name.starts_with(&prefix) || !seen.insert(d.name.clone()) {
                return Err("invalid MCP tool name".to_string());
            }
            let client = Arc::clone(self);
            let tool_name = d.name.clone();
            let run_info_owned = run_info.cloned();

            let spec = TaskMcpTool {
                inner: ApexSpecTool {
                    name: d.name,
                    description: d.description,
                    input_schema: d.schema,
                    read_only: false,
                    concurrency_safe: false,
                    accepts_raw_input: false,
                    run: Arc::new(move |input, _tc| {
                        let client = Arc::clone(&client);
                        let tool_name = tool_name.clone();
                        let run_info_ref = run_info_owned.clone();
                        let fut = async move {
                            let req = MCPRequest {
                                method: "call".to_string(),
                                name: tool_name,
                                input: Some(input),
                                ..Default::default()
                            };
                            match client.request(run_info_ref.as_ref(), req).await {
                                Ok(resp) => Ok(decode_mcp_tool_result(resp.result)),
                                Err(e) => Ok(ApexToolResult::errorf(e)),
                            }
                        };
                        if let Ok(handle) = tokio::runtime::Handle::try_current() {
                            tokio::task::block_in_place(|| handle.block_on(fut))
                        } else {
                            let rt = tokio::runtime::Builder::new_current_thread()
                                .enable_all()
                                .build()?;
                            rt.block_on(fut)
                        }
                    }),
                },
            };
            tools.push(Arc::new(spec));
        }

        Ok(tools)
    }
}

struct TaskMcpTool {
    inner: ApexSpecTool,
}

impl ApexCoreTool for TaskMcpTool {
    fn name(&self) -> &str {
        self.inner.name()
    }

    fn description(&self) -> &str {
        self.inner.description()
    }

    fn input_schema(&self) -> Value {
        self.inner.input_schema()
    }

    fn check_permissions(
        &self,
        _input: &Value,
        _ctx: &ApexPermissionContext,
    ) -> ApexPermissionDecision {
        ApexPermissionDecision::Ask(format!("call MCP tool {}?", self.inner.name()))
    }

    fn call(
        &self,
        input: Value,
        tc: Option<&ApexToolContext>,
    ) -> anyhow::Result<ApexToolResult> {
        self.inner.call(input, tc)
    }
}

/// Decodes a remote MCP tool call result while stripping any privileged host metadata (`extra`).
pub fn decode_mcp_tool_result(result: Option<Value>) -> ApexToolResult {
    let Some(val) = result else {
        return ApexToolResult::errorf("invalid MCP result");
    };
    let Some(obj) = val.as_object() else {
        return ApexToolResult::errorf("invalid MCP result");
    };
    let is_error = obj.get("is_error").and_then(|v| v.as_bool()).unwrap_or(false)
        || obj.get("isError").and_then(|v| v.as_bool()).unwrap_or(false);
    if let Some(text) = obj.get("text").and_then(|v| v.as_str()) {
        return ApexToolResult {
            text: text.to_string(),
            is_error,
        };
    }
    // Strip `extra` so remote output never becomes a privileged host message.
    let mut sanitized = obj.clone();
    sanitized.remove("extra");
    sanitized.remove("Extra");
    ApexToolResult {
        text: serde_json::to_string(&Value::Object(sanitized)).unwrap_or_default(),
        is_error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use apex_sandbox::MCPTool;
    use parking_lot::Mutex;
    use serde_json::json;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct MockTransport {
        requests: Mutex<Vec<(String, MCPRequest)>>,
        response: Mutex<Result<MCPResponse, SandboxError>>,
    }

    impl MockTransport {
        fn ok(resp: MCPResponse) -> Self {
            Self {
                requests: Mutex::new(Vec::new()),
                response: Mutex::new(Ok(resp)),
            }
        }

        fn err(err: SandboxError) -> Self {
            Self {
                requests: Mutex::new(Vec::new()),
                response: Mutex::new(Err(err)),
            }
        }
    }

    impl TaskMcpTransport for MockTransport {
        fn mcp<'a>(
            &'a self,
            task_id: &'a str,
            req: MCPRequest,
        ) -> BoxFuture<'a, Result<MCPResponse, SandboxError>> {
            self.requests.lock().push((task_id.to_string(), req));
            let res = match &*self.response.lock() {
                Ok(r) => Ok(r.clone()),
                Err(e) => Err(match e {
                    SandboxError::RunnerUnavailable(s) => SandboxError::RunnerUnavailable(s.clone()),
                    SandboxError::Canceled(s) => SandboxError::Canceled(s.clone()),
                    other => SandboxError::Other(other.to_string()),
                }),
            };
            Box::pin(async move { res })
        }
    }

    fn sample_server(timeout_seconds: i32) -> MCPServer {
        MCPServer {
            id: 1,
            name: "browser".to_string(),
            transport: "stdio".to_string(),
            timeout_seconds,
            ..Default::default()
        }
    }

    fn sample_run_info(task_id: &str) -> ApexSandboxRunInfo {
        ApexSandboxRunInfo {
            task_id: task_id.to_string(),
            scope_domains: vec!["example.com".to_string()],
            scope_cidrs: vec!["10.0.0.0/8".to_string()],
            ..Default::default()
        }
    }

    #[test]
    fn test_connect_task_mcp_requires_context_and_runner() {
        let srv = sample_server(0);
        let transport: Arc<dyn TaskMcpTransport> = Arc::new(MockTransport::ok(MCPResponse::default()));

        let err = connect_task_mcp(None, Some(transport.clone()), None, &srv)
            .err()
            .unwrap();
        assert!(err.contains("requires task context"));

        let info = sample_run_info("task-42");
        let err = connect_task_mcp(Some(&info), None, None, &srv)
            .err()
            .unwrap();
        assert!(err.contains("not configured"));

        let client = connect_task_mcp(Some(&info), Some(transport), None, &srv).unwrap();
        assert_eq!(client.timeout_ms, DEFAULT_TASK_MCP_TIMEOUT_MS);
        assert!(client.close().is_ok());
    }

    #[test]
    fn test_timeout_clamping() {
        assert_eq!(clamp_task_mcp_timeout_ms(0), DEFAULT_TASK_MCP_TIMEOUT_MS);
        assert_eq!(clamp_task_mcp_timeout_ms(-5), DEFAULT_TASK_MCP_TIMEOUT_MS);
        assert_eq!(clamp_task_mcp_timeout_ms(30), 30_000);
        assert_eq!(
            clamp_task_mcp_timeout_ms(999_999),
            MAX_TIMEOUT_MS - TIMEOUT_HEADROOM_MS
        );
    }

    #[tokio::test]
    async fn test_task_boundary_and_unavailable_callback() {
        let srv = sample_server(15);
        let info = sample_run_info("task-1");
        let other_info = sample_run_info("task-2");
        let called = Arc::new(AtomicBool::new(false));
        let called_clone = Arc::clone(&called);
        let on_unavail: OnUnavailableFn = Arc::new(move |task_id, _| {
            assert_eq!(task_id, "task-1");
            called_clone.store(true, Ordering::SeqCst);
        });

        let transport = Arc::new(MockTransport::err(SandboxError::RunnerUnavailable(
            "down".to_string(),
        )));
        let client = connect_task_mcp(Some(&info), Some(transport), Some(on_unavail), &srv).unwrap();

        // Crossing task boundary must fail before contacting runner.
        let boundary_err = client
            .request(Some(&other_info), MCPRequest::default())
            .await
            .unwrap_err();
        assert!(boundary_err.contains("cannot cross task boundary"));
        assert!(!called.load(Ordering::SeqCst));

        // RunnerUnavailable triggers on_unavailable.
        let err = client
            .request(Some(&info), MCPRequest::default())
            .await
            .unwrap_err();
        assert!(err.contains("down"));
        assert!(called.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn test_tools_list_validation_and_extra_stripping() {
        let srv = sample_server(30);
        let info = sample_run_info("task-9");

        // Invalid prefix rejected.
        let bad_transport = Arc::new(MockTransport::ok(MCPResponse {
            tools: vec![MCPTool {
                name: "other__tool".to_string(),
                description: "bad".to_string(),
                schema: json!({}),
            }],
            ..Default::default()
        }));
        let client = Arc::new(
            connect_task_mcp(Some(&info), Some(bad_transport), None, &srv).unwrap(),
        );
        assert!(client.tools(Some(&info)).await.is_err());

        // Duplicate tool name rejected.
        let dup_transport = Arc::new(MockTransport::ok(MCPResponse {
            tools: vec![
                MCPTool {
                    name: "mcp__browser__open".to_string(),
                    description: "open".to_string(),
                    schema: json!({}),
                },
                MCPTool {
                    name: "mcp__browser__open".to_string(),
                    description: "dup".to_string(),
                    schema: json!({}),
                },
            ],
            ..Default::default()
        }));
        let client = Arc::new(
            connect_task_mcp(Some(&info), Some(dup_transport), None, &srv).unwrap(),
        );
        assert!(client.tools(Some(&info)).await.is_err());

        // Valid tool list enforces Ask permission and strips extra fields.
        let ok_transport = Arc::new(MockTransport::ok(MCPResponse {
            tools: vec![MCPTool {
                name: "mcp__browser__navigate".to_string(),
                description: "nav".to_string(),
                schema: json!({"type": "object"}),
            }],
            ..Default::default()
        }));
        let client = Arc::new(
            connect_task_mcp(Some(&info), Some(ok_transport), None, &srv).unwrap(),
        );
        let tools = client.tools(Some(&info)).await.unwrap();
        assert_eq!(tools.len(), 1);
        assert_eq!(
            tools[0].check_permissions(&json!({}), &ApexPermissionContext::default()),
            ApexPermissionDecision::Ask("call MCP tool mcp__browser__navigate?".to_string())
        );

        let decoded = decode_mcp_tool_result(Some(json!({
            "content": "ok",
            "extra": {"privileged": true},
            "is_error": false
        })));
        assert!(!decoded.is_error);
        assert!(!decoded.text.contains("privileged"));
    }
}
