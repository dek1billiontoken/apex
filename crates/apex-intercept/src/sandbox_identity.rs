use crate::context::InterceptContext;
use crate::db::{canonical_intercept_domain, canonical_intercept_ip};
use std::net::IpAddr;
use std::sync::Arc;

pub const ENV_SANDBOX_MODE: &str = "APEX_SANDBOX";

#[derive(Clone)]
pub struct SandboxIdentity {
    pub task_id: String,
    pub resolve: Option<Arc<dyn Fn(&str) -> Result<Vec<IpAddr>, String> + Send + Sync>>,
}

impl std::fmt::Debug for SandboxIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SandboxIdentity")
            .field("task_id", &self.task_id)
            .field("has_resolve", &self.resolve.is_some())
            .finish()
    }
}

pub fn sandbox_required() -> bool {
    let mode = std::env::var(ENV_SANDBOX_MODE)
        .or_else(|_| std::env::var("ARTEX_SANDBOX"))
        .unwrap_or_default();
    mode.trim().eq_ignore_ascii_case("required")
}

pub fn with_sandbox_identity(ctx: InterceptContext, id: SandboxIdentity) -> InterceptContext {
    ctx.with_sandbox_identity(id)
}

pub fn sandbox_identity_from_context(ctx: &InterceptContext) -> Option<&SandboxIdentity> {
    ctx.sandbox_identity.as_ref().filter(|id| !id.task_id.is_empty())
}

pub fn canonical_host_port(host: &str, port: i32) -> (String, i32) {
    let clean = host.trim().trim_matches(|c| c == '[' || c == ']');
    if let Some(ip) = canonical_intercept_ip(clean) {
        return (ip, port);
    }
    (canonical_intercept_domain(clean), port)
}
