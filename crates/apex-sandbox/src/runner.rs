use std::sync::Arc;

use async_trait::async_trait;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use serde::Serialize;
use serde_json::json;
use subtle::ConstantTimeEq;

use crate::mcp::{MCP_NAME_RE, MCPMaxBytes, MCPRequest, MCPRunner};
use crate::types::{
    DeleteResponse, ExecRequest, ExecResponse, HealthResponse, KillResponse, MAX_TIMEOUT_MS,
    SandboxError,
};
use crate::validate::{validate_exec_request, validate_task_id};

#[async_trait]
pub trait Backend: Send + Sync {
    async fn ping(&self) -> Result<(), SandboxError>;
    async fn recover(&self) -> Result<usize, SandboxError>;
    fn worker_count(&self) -> usize;
    async fn exec(&self, task_id: &str, req: ExecRequest) -> Result<ExecResponse, SandboxError>;
    async fn kill(&self, task_id: &str) -> Result<(), SandboxError>;
    async fn delete(&self, task_id: &str) -> Result<(), SandboxError>;
    fn as_mcp_runner(&self) -> Option<&dyn MCPRunner> {
        None
    }
}

pub struct RunnerServer {
    token: String,
    version: String,
    backend: Arc<dyn Backend>,
}

impl RunnerServer {
    pub fn new(
        token: &str,
        version: &str,
        backend: Arc<dyn Backend>,
    ) -> Result<Arc<Self>, SandboxError> {
        let token = token.trim().to_string();
        if token.is_empty() {
            return Err(SandboxError::BadRequest(
                "APEX_RUNNER_TOKEN is required".to_string(),
            ));
        }
        let version = if version.is_empty() {
            "dev".to_string()
        } else {
            version.to_string()
        };
        Ok(Arc::new(Self {
            token,
            version,
            backend,
        }))
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/v1/health", get(handle_health))
            .route("/v1/tasks/{id}/exec", post(handle_exec))
            .route("/v1/tasks/{id}/kill", post(handle_kill))
            .route("/v1/tasks/{id}", delete(handle_delete))
            .route("/v1/tasks/{id}/mcp", post(handle_mcp))
            .layer(DefaultBodyLimit::max(1 << 20))
            .with_state(self)
    }

    fn check_auth(&self, headers: &HeaderMap) -> Result<(), Response> {
        let auth = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let Some(got) = auth.strip_prefix("Bearer ") else {
            return Err(err_json(StatusCode::UNAUTHORIZED, "missing bearer token"));
        };
        let a = got.as_bytes();
        let b = self.token.as_bytes();
        if a.len() != b.len() || a.ct_eq(b).unwrap_u8() != 1 {
            return Err(err_json(StatusCode::UNAUTHORIZED, "invalid bearer token"));
        }
        Ok(())
    }
}

fn ok_json<T: Serialize>(code: StatusCode, val: &T) -> Response {
    (code, axum::Json(val)).into_response()
}

fn err_json(code: StatusCode, msg: &str) -> Response {
    (code, axum::Json(json!({ "error": msg }))).into_response()
}

fn write_backend_err(err: SandboxError) -> Response {
    match &err {
        SandboxError::BadRequest(_) => err_json(StatusCode::BAD_REQUEST, &err.to_string()),
        SandboxError::NotFound(_) => err_json(StatusCode::NOT_FOUND, &err.to_string()),
        SandboxError::DockerUnavailable(_) => err_json(StatusCode::CONFLICT, &err.to_string()),
        _ => err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("runner error: {err}"),
        ),
    }
}

async fn handle_health(State(rs): State<Arc<RunnerServer>>, headers: HeaderMap) -> Response {
    if let Err(r) = rs.check_auth(&headers) {
        return r;
    }
    let docker_ok = rs.backend.ping().await.is_ok();
    let workers = rs.backend.worker_count();
    let resp = HealthResponse {
        ok: docker_ok,
        docker: docker_ok,
        workers,
        version: rs.version.clone(),
    };
    let status = if docker_ok {
        StatusCode::OK
    } else {
        StatusCode::CONFLICT
    };
    ok_json(status, &resp)
}

async fn handle_exec(
    State(rs): State<Arc<RunnerServer>>,
    headers: HeaderMap,
    Path(task_id): Path<String>,
    body: Bytes,
) -> Response {
    if let Err(r) = rs.check_auth(&headers) {
        return r;
    }
    if let Err(e) = validate_task_id(&task_id) {
        return err_json(StatusCode::BAD_REQUEST, &e.to_string());
    }
    let mut req: ExecRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return err_json(StatusCode::BAD_REQUEST, &format!("invalid json: {e}")),
    };
    if let Err(e) = validate_exec_request(&mut req) {
        return err_json(StatusCode::BAD_REQUEST, &e.to_string());
    }
    match rs.backend.exec(&task_id, req).await {
        Ok(res) => ok_json(StatusCode::OK, &res),
        Err(e) => write_backend_err(e),
    }
}

async fn handle_kill(
    State(rs): State<Arc<RunnerServer>>,
    headers: HeaderMap,
    Path(task_id): Path<String>,
) -> Response {
    if let Err(r) = rs.check_auth(&headers) {
        return r;
    }
    if let Err(e) = validate_task_id(&task_id) {
        return err_json(StatusCode::BAD_REQUEST, &e.to_string());
    }
    match rs.backend.kill(&task_id).await {
        Ok(()) => ok_json(StatusCode::OK, &KillResponse { killed: true }),
        Err(e) => write_backend_err(e),
    }
}

async fn handle_delete(
    State(rs): State<Arc<RunnerServer>>,
    headers: HeaderMap,
    Path(task_id): Path<String>,
) -> Response {
    if let Err(r) = rs.check_auth(&headers) {
        return r;
    }
    if let Err(e) = validate_task_id(&task_id) {
        return err_json(StatusCode::BAD_REQUEST, &e.to_string());
    }
    match rs.backend.delete(&task_id).await {
        Ok(()) => ok_json(StatusCode::OK, &DeleteResponse { deleted: true }),
        Err(e) => write_backend_err(e),
    }
}

async fn handle_mcp(
    State(rs): State<Arc<RunnerServer>>,
    headers: HeaderMap,
    Path(task_id): Path<String>,
    body: Bytes,
) -> Response {
    if let Err(r) = rs.check_auth(&headers) {
        return r;
    }
    if let Err(e) = validate_task_id(&task_id) {
        return err_json(StatusCode::BAD_REQUEST, &e.to_string());
    }
    if body.len() > MCPMaxBytes {
        return err_json(StatusCode::BAD_REQUEST, "invalid MCP request");
    }
    let mut req: MCPRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(_) => return err_json(StatusCode::BAD_REQUEST, "invalid MCP request"),
    };
    if !MCP_NAME_RE.is_match(&req.server)
        || (req.method != "list" && req.method != "call")
        || req.timeout_ms < 1
        || req.timeout_ms > MAX_TIMEOUT_MS - 10_000
    {
        return err_json(StatusCode::BAD_REQUEST, "invalid MCP request");
    }
    let mut scope = ExecRequest {
        argv: vec!["true".to_string()],
        scope_domains: req.scope_domains,
        scope_cidrs: req.scope_cidrs,
        ..Default::default()
    };
    if validate_exec_request(&mut scope).is_err() {
        return err_json(StatusCode::BAD_REQUEST, "invalid MCP scope");
    }
    req.scope_domains = scope.scope_domains;
    req.scope_cidrs = scope.scope_cidrs;

    let Some(mcp_runner) = rs.backend.as_mcp_runner() else {
        return err_json(
            StatusCode::BAD_REQUEST,
            "task-scoped stdio MCP requires the Docker backend",
        );
    };
    match mcp_runner.mcp(&task_id, req).await {
        Ok(out) => ok_json(StatusCode::OK, &out),
        Err(SandboxError::Canceled(_)) => {
            let out = crate::mcp::MCPResponse {
                error: "MCP request canceled or timed out".to_string(),
                ..Default::default()
            };
            ok_json(StatusCode::OK, &out)
        }
        Err(e) => write_backend_err(e),
    }
}
