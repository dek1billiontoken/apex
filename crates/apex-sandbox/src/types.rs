use std::collections::HashMap;
use thiserror::Error;

pub const MODE_REQUIRED: &str = "required";
pub const MODE_OFF: &str = "off";

pub const ENV_SANDBOX_MODE: &str = "APEX_SANDBOX";
pub const ENV_RUNNER_URL: &str = "APEX_RUNNER_URL";
pub const ENV_RUNNER_TOKEN: &str = "APEX_RUNNER_TOKEN";
pub const ENV_WORKER_IMAGE: &str = "APEX_WORKER_IMAGE";
pub const ENV_PROXY_IMAGE: &str = "APEX_EGRESS_PROXY_IMAGE";
pub const ENV_WORKSPACE_ROOT: &str = "APEX_WORKSPACE_ROOT";
pub const ENV_AUDIT_ROOT: &str = "APEX_AUDIT_ROOT";
pub const ENV_TASK_NET_PREFIX: &str = "APEX_TASK_NET_PREFIX";
pub const ENV_EGRESS_NET: &str = "APEX_EGRESS_NET";
pub const ENV_RUNNER_BACKEND: &str = "APEX_RUNNER_BACKEND";

pub const BACKEND_DOCKER: &str = "docker";
pub const BACKEND_KUBERNETES: &str = "kubernetes";
pub const BACKEND_BWRAP: &str = "bwrap";
pub const ENV_SANDBOX_BACKEND: &str = "APEX_SANDBOX_BACKEND";
pub const ENV_BWRAP_BIN: &str = "APEX_BWRAP_BIN";

pub const DEFAULT_RUNNER_URL: &str = "http://apex-runner:8789";
pub const DEFAULT_RUNNER_ADDR: &str = ":8789";
pub const DEFAULT_WORKER_IMAGE: &str = "apex-worker:local";
pub const DEFAULT_PROXY_IMAGE: &str = "apex-egress-proxy:local";
pub const DEFAULT_WORKSPACE_ROOT: &str = "/app/data/tasks";
pub const DEFAULT_AUDIT_ROOT: &str = "/app/data/egress-audit";
pub const DEFAULT_TASK_NET_PREFIX: &str = "apex-task-";
pub const DEFAULT_EGRESS_NET: &str = "egress-net";

pub const DEFAULT_PROXY_PORT: u16 = 3128;
pub const DEFAULT_SOCKS_PORT: u16 = 1080;

pub const DEFAULT_TIMEOUT_MS: i64 = 600_000;
pub const MAX_TIMEOUT_MS: i64 = 3_600_000;
pub const MAX_OUTPUT_BYTES: usize = 1 << 20; // 1 MiB per stream
pub const MAX_ENV_VALUE_BYTES: usize = 8192;

pub const LABEL_TASK: &str = "apex.task";
pub const LABEL_COMPONENT: &str = "apex.component";
pub const LABEL_MANAGED_BY: &str = "apex.managed_by";

pub const COMPONENT_WORKER: &str = "worker";
pub const COMPONENT_PROXY: &str = "egress-proxy";
pub const MANAGED_BY_RUNNER: &str = "apex-runner";

pub const WORKER_UID: u32 = 10001;
pub const WORKER_GID: u32 = 10001;

/// Prebuilt by Dockerfile.worker on the read-only rootfs.
pub const WORKER_PYCACHE_PREFIX: &str = "/usr/local/lib/apex-pycache";

#[derive(Debug, Error)]
pub enum SandboxError {
    #[error("sandbox runner unavailable: {0}")]
    RunnerUnavailable(String),
    #[error("sandbox runner unauthorized: {0}")]
    Unauthorized(String),
    #[error("sandbox runner invalid request: {0}")]
    BadRequest(String),
    #[error("sandbox task not found: {0}")]
    NotFound(String),
    #[error("sandbox runner cannot reach docker: {0}")]
    DockerUnavailable(String),
    #[error("missing sandbox execution context")]
    MissingSandboxContext,
    #[error("runner request canceled: {0}")]
    Canceled(String),
    #[error("{0}")]
    Other(String),
}

impl SandboxError {
    pub fn is_unavailable(&self) -> bool {
        matches!(
            self,
            SandboxError::RunnerUnavailable(_) | SandboxError::DockerUnavailable(_)
        )
    }

    pub fn is_bad_request(&self) -> bool {
        matches!(self, SandboxError::BadRequest(_))
    }

    pub fn is_not_found(&self) -> bool {
        matches!(self, SandboxError::NotFound(_))
    }

    pub fn is_unauthorized(&self) -> bool {
        matches!(self, SandboxError::Unauthorized(_))
    }
}

pub fn is_unavailable(err: &SandboxError) -> bool {
    err.is_unavailable()
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct ExecRequest {
    pub argv: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub workdir: String,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub timeout_ms: i64,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub env: HashMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scope_domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scope_cidrs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub block_domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub block_cidrs: Vec<String>,
    #[serde(skip)]
    pub dropped_scope: Vec<String>,
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct ExecResponse {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
    pub timed_out: bool,
    pub duration_ms: i64,
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct KillResponse {
    pub killed: bool,
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct DeleteResponse {
    pub deleted: bool,
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct HealthResponse {
    pub ok: bool,
    pub docker: bool,
    pub workers: usize,
    pub version: String,
}

#[derive(Debug, Clone, Default)]
pub struct PanelConfig {
    pub mode: String,
    pub runner_url: String,
    pub runner_token: String,
}

fn parse_mode(raw: &str) -> Result<String, SandboxError> {
    let raw = raw.trim().to_ascii_lowercase();
    match raw.as_str() {
        "" | MODE_REQUIRED => Ok(MODE_REQUIRED.to_string()),
        MODE_OFF => Ok(MODE_OFF.to_string()),
        _ => Err(SandboxError::BadRequest(format!(
            "invalid {ENV_SANDBOX_MODE}={raw:?} (want {MODE_REQUIRED:?} or {MODE_OFF:?})"
        ))),
    }
}

pub fn mode_from_env() -> Result<String, SandboxError> {
    let raw = std::env::var(ENV_SANDBOX_MODE).unwrap_or_default();
    parse_mode(&raw)
}

pub fn panel_config_from_env() -> Result<PanelConfig, SandboxError> {
    let mode = mode_from_env()?;
    let u = std::env::var(ENV_RUNNER_URL)
        .unwrap_or_default()
        .trim()
        .to_string();
    let runner_url = if u.is_empty() {
        DEFAULT_RUNNER_URL.to_string()
    } else {
        u.trim_end_matches('/').to_string()
    };
    let runner_token = std::env::var(ENV_RUNNER_TOKEN)
        .unwrap_or_default()
        .trim()
        .to_string();
    Ok(PanelConfig {
        mode,
        runner_url,
        runner_token,
    })
}

#[cfg(test)]
mod mode_tests {
    use super::*;

    #[test]
    fn unset_or_blank_sandbox_mode_defaults_to_required() {
        assert_eq!(parse_mode("").unwrap(), MODE_REQUIRED);
        assert_eq!(parse_mode("  \t ").unwrap(), MODE_REQUIRED);
        assert_eq!(parse_mode("REQUIRED").unwrap(), MODE_REQUIRED);
        assert_eq!(parse_mode(" off ").unwrap(), MODE_OFF);
        assert!(parse_mode("disabled").is_err());
    }
}
