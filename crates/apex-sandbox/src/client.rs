use std::time::Duration;

use reqwest::StatusCode;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::mcp::{MCPRequest, MCPResponse};
use crate::types::{
    DeleteResponse, ExecRequest, ExecResponse, HealthResponse, KillResponse, SandboxError,
};
use crate::validate::validate_task_id;

/// Panel-side HTTP client for `apex-runner`.
pub struct Client {
    base_url: String,
    token: String,
    http: reqwest::Client,
}

impl Client {
    /// Constructs a runner client. Ambient `HTTP_PROXY` is explicitly disabled
    /// (`no_proxy`) so panel->runner calls on runner-net are never proxied.
    pub fn new(base_url: &str, token: &str) -> Self {
        let http = reqwest::Client::builder()
            .no_proxy()
            .pool_max_idle_per_host(16)
            .pool_idle_timeout(Duration::from_secs(60))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            base_url: base_url.trim().trim_end_matches('/').to_string(),
            token: token.trim().to_string(),
            http,
        }
    }

    async fn do_json<B: Serialize, O: DeserializeOwned>(
        &self,
        method: reqwest::Method,
        path: &str,
        req_body: Option<&B>,
    ) -> Result<O, SandboxError> {
        if self.base_url.is_empty() {
            return Err(SandboxError::RunnerUnavailable(
                "runner URL is empty".to_string(),
            ));
        }
        let url = format!("{}{}", self.base_url, path);
        let mut builder = self.http.request(method, &url);
        if let Some(b) = req_body {
            builder = builder.json(b);
        }
        if !self.token.is_empty() {
            builder = builder.bearer_auth(&self.token);
        }
        let resp = builder
            .send()
            .await
            .map_err(|e| SandboxError::RunnerUnavailable(e.to_string()))?;

        let status = resp.status();
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| SandboxError::RunnerUnavailable(format!("read response: {e}")))?;

        let capped = if bytes.len() > (4 << 20) {
            &bytes[..4 << 20]
        } else {
            &bytes[..]
        };

        if status.as_u16() >= 400 {
            let msg = String::from_utf8_lossy(capped).trim().to_string();
            return match status {
                StatusCode::BAD_REQUEST => Err(SandboxError::BadRequest(msg)),
                StatusCode::UNAUTHORIZED => Err(SandboxError::Unauthorized(msg)),
                StatusCode::NOT_FOUND => Err(SandboxError::NotFound(msg)),
                StatusCode::CONFLICT => Err(SandboxError::DockerUnavailable(msg)),
                _ => Err(SandboxError::RunnerUnavailable(format!(
                    "HTTP {}: {}",
                    status.as_u16(),
                    msg
                ))),
            };
        }

        serde_json::from_slice(capped)
            .map_err(|e| SandboxError::Other(format!("decode runner response: {e}")))
    }

    pub async fn health(&self) -> Result<HealthResponse, SandboxError> {
        self.do_json::<(), HealthResponse>(reqwest::Method::GET, "/v1/health", None)
            .await
    }

    pub async fn exec(
        &self,
        task_id: &str,
        req: &ExecRequest,
    ) -> Result<ExecResponse, SandboxError> {
        validate_task_id(task_id)?;
        let encoded = url::form_urlencoded::byte_serialize(task_id.as_bytes()).collect::<String>();
        self.do_json(
            reqwest::Method::POST,
            &format!("/v1/tasks/{encoded}/exec"),
            Some(req),
        )
        .await
    }

    pub async fn kill(&self, task_id: &str) -> Result<KillResponse, SandboxError> {
        validate_task_id(task_id)?;
        let encoded = url::form_urlencoded::byte_serialize(task_id.as_bytes()).collect::<String>();
        self.do_json::<(), KillResponse>(
            reqwest::Method::POST,
            &format!("/v1/tasks/{encoded}/kill"),
            None,
        )
        .await
    }

    pub async fn delete(&self, task_id: &str) -> Result<DeleteResponse, SandboxError> {
        validate_task_id(task_id)?;
        let encoded = url::form_urlencoded::byte_serialize(task_id.as_bytes()).collect::<String>();
        self.do_json::<(), DeleteResponse>(
            reqwest::Method::DELETE,
            &format!("/v1/tasks/{encoded}"),
            None,
        )
        .await
    }

    pub async fn mcp(
        &self,
        task_id: &str,
        req: &MCPRequest,
    ) -> Result<MCPResponse, SandboxError> {
        validate_task_id(task_id)?;
        let encoded = url::form_urlencoded::byte_serialize(task_id.as_bytes()).collect::<String>();
        self.do_json(
            reqwest::Method::POST,
            &format!("/v1/tasks/{encoded}/mcp"),
            Some(req),
        )
        .await
    }
}
