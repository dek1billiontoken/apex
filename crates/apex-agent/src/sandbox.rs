use std::sync::{Arc, RwLock};

use serde_json::{Map, Value, json};

use crate::core::{
    ApexAssetInterceptRule, ApexCoreTool, ApexEgressPolicy, ApexExecRequest, ApexExecResponse,
    ApexSandboxRunner, ApexToolContext, ApexToolResult, SANDBOX_MODE_REQUIRED,
};

pub type NetworkAccessRuleReader = Arc<dyn Fn() -> anyhow::Result<Vec<ApexAssetInterceptRule>> + Send + Sync>;
pub type ResolveScopeFn = Arc<dyn Fn() -> (Vec<String>, Vec<String>) + Send + Sync>;
pub type RefreshScopeFn = Arc<dyn Fn() -> anyhow::Result<(Vec<String>, Vec<String>)> + Send + Sync>;
pub type OnUnavailableFn = Arc<dyn Fn(&str, &anyhow::Error) + Send + Sync>;

#[derive(Clone)]
pub struct ApexSandboxExecutor {
    pub mode: String,
    pub runner: Option<Arc<dyn ApexSandboxRunner>>,
    pub on_unavailable: Option<OnUnavailableFn>,
}

static ACTIVE_SANDBOX_EXECUTOR: RwLock<Option<Arc<ApexSandboxExecutor>>> = RwLock::new(None);

pub fn set_sandbox_executor(ex: Option<Arc<ApexSandboxExecutor>>) {
    *ACTIVE_SANDBOX_EXECUTOR.write().unwrap() = ex;
}

pub fn current_sandbox_executor() -> Option<Arc<ApexSandboxExecutor>> {
    ACTIVE_SANDBOX_EXECUTOR.read().unwrap().clone()
}

pub fn sandbox_required() -> bool {
    ACTIVE_SANDBOX_EXECUTOR
        .read()
        .unwrap()
        .as_ref()
        .is_some_and(|ex| ex.mode == SANDBOX_MODE_REQUIRED)
}

#[derive(Clone, Default)]
pub struct ApexSandboxRunInfo {
    pub task_id: String,
    pub task_dir: String,
    pub scope_domains: Vec<String>,
    pub scope_cidrs: Vec<String>,
    pub resolve_scope: Option<ResolveScopeFn>,
    pub refresh_scope: Option<RefreshScopeFn>,
    pub network_access_rules: Option<NetworkAccessRuleReader>,
}

impl ApexSandboxRunInfo {
    pub fn current(&self) -> anyhow::Result<Self> {
        if self.task_id.is_empty() {
            anyhow::bail!("missing task sandbox context");
        }
        let mut out = self.clone();
        if let Some(refresh) = &self.refresh_scope {
            let (domains, cidrs) = refresh()
                .map_err(|e| anyhow::anyhow!("NETWORK_POLICY_UNAVAILABLE: cannot read task scope: {}", e))?;
            out.scope_domains = domains;
            out.scope_cidrs = cidrs;
        } else if let Some(resolve) = &self.resolve_scope {
            let (domains, cidrs) = resolve();
            out.scope_domains = domains;
            out.scope_cidrs = cidrs;
        }
        Ok(out)
    }

    pub fn egress_policy(&self) -> ApexEgressPolicy {
        ApexEgressPolicy::new(&self.task_id, self.scope_domains.clone(), self.scope_cidrs.clone())
            .unwrap_or_else(|_| ApexEgressPolicy {
                task_id: self.task_id.clone(),
                ..Default::default()
            })
    }
}

pub fn container_workdir(task_dir: &str, working_dir: &str) -> String {
    let wd = working_dir.trim();
    let td = task_dir.trim();
    if wd.is_empty() || td.is_empty() {
        return "/workspace".to_string();
    }
    let td_clean = std::path::Path::new(td);
    let wd_clean = std::path::Path::new(wd);
    let Ok(rel) = wd_clean.strip_prefix(td_clean) else {
        return "/workspace".to_string();
    };
    let rel_str = rel.to_string_lossy().replace('\\', "/");
    if rel_str.is_empty() || rel_str == "." || rel_str.starts_with("..") {
        return "/workspace".to_string();
    }
    format!("/workspace/{}", rel_str.trim_start_matches('/'))
}

/// Drops env entries the sandbox must not receive (invalid names, forbidden or
/// reserved names, HOME/XDG_CACHE_HOME, oversized or NUL-bearing values), as Go's
/// `ExecInSandbox` does with `sandbox.FilterPanelEnv`. Output is sorted `KEY=value`.
pub fn filter_panel_env_vec(env: &[String]) -> Vec<String> {
    let mut out: Vec<String> = apex_sandbox::validate::filter_panel_env(env)
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect();
    out.sort();
    out
}

pub fn exec_in_sandbox(
    info: Option<&ApexSandboxRunInfo>,
    argv: Vec<String>,
    working_dir: &str,
    timeout_ms: i32,
    env: Vec<String>,
) -> anyhow::Result<ApexExecResponse> {
    let ex = current_sandbox_executor()
        .ok_or_else(|| anyhow::anyhow!("sandbox executor not in required mode"))?;
    if ex.mode != SANDBOX_MODE_REQUIRED {
        anyhow::bail!("sandbox executor not in required mode");
    }
    let info = info.ok_or_else(|| {
        anyhow::anyhow!("missing sandbox context: no task sandbox run info in context (no local fallback)")
    })?;
    if info.task_id.is_empty() {
        anyhow::bail!("missing sandbox context: no task sandbox run info in context (no local fallback)");
    }
    let fresh = info.current()?;
    let Some(runner) = &ex.runner else {
        let err = anyhow::anyhow!("runner unavailable: runner client is not configured");
        if let Some(cb) = &ex.on_unavailable {
            cb(&fresh.task_id, &err);
        }
        return Err(err);
    };
    let req = ApexExecRequest {
        argv,
        workdir: container_workdir(&fresh.task_dir, working_dir),
        timeout_ms,
        env: filter_panel_env_vec(&env),
        scope_domains: fresh.scope_domains,
        scope_cidrs: fresh.scope_cidrs,
    };
    match runner.exec(&fresh.task_id, req) {
        Ok(resp) => Ok(resp),
        Err(err) => {
            if let Some(cb) = &ex.on_unavailable {
                cb(&fresh.task_id, &err);
            }
            Err(err)
        }
    }
}

pub fn format_sandbox_exec_result(
    resp: &ApexExecResponse,
    tc: Option<&ApexToolContext>,
) -> ApexToolResult {
    let mut out = String::new();
    if !resp.stdout.is_empty() {
        out.push_str(&resp.stdout);
    }
    if !resp.stderr.is_empty() {
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&resp.stderr);
    }
    if resp.truncated {
        out.push_str("\n[output truncated at 1 MiB]");
    }
    if let Some(ctx) = tc {
        out = ctx.capture(&out);
    }
    if resp.timed_out {
        return ApexToolResult::errorf(format!(
            "{}\n\n[command timed out (exit code {})]",
            out, resp.exit_code
        ));
    }
    if resp.exit_code != 0 {
        if out.trim().is_empty() {
            out = "(no output)".to_string();
        }
        return ApexToolResult::errorf(format!("{}\n\n[exit code {}]", out, resp.exit_code));
    }
    if out.trim().is_empty() {
        out = "(command produced no output)".to_string();
    }
    ApexToolResult::text(out)
}

pub struct ApexSandboxBashTool {
    pub inner: Arc<dyn ApexCoreTool>,
    pub run_info: Option<ApexSandboxRunInfo>,
}

impl ApexCoreTool for ApexSandboxBashTool {
    fn name(&self) -> &str {
        self.inner.name()
    }
    fn description(&self) -> &str {
        self.inner.description()
    }
    fn input_schema(&self) -> Value {
        self.inner.input_schema()
    }
    fn is_read_only(&self) -> bool {
        self.inner.is_read_only()
    }
    fn is_concurrency_safe(&self) -> bool {
        self.inner.is_concurrency_safe()
    }
    fn accepts_raw_input(&self) -> bool {
        self.inner.accepts_raw_input()
    }
    fn call(
        &self,
        input: Value,
        tc: Option<&ApexToolContext>,
    ) -> anyhow::Result<ApexToolResult> {
        if !sandbox_required() {
            return self.inner.call(input, tc);
        }
        let command = input
            .get("command")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if command.is_empty() {
            return Ok(ApexToolResult::errorf("Error: command is required"));
        }
        let timeout_ms = input
            .get("timeout_ms")
            .and_then(|v| v.as_i64())
            .unwrap_or(0) as i32;
        let work_dir = tc.map(|c| c.working_dir.as_str()).unwrap_or("");
        let env = tc.map(|c| c.env.clone()).unwrap_or_default();
        match exec_in_sandbox(
            self.run_info.as_ref(),
            vec!["bash".to_string(), "-c".to_string(), command],
            work_dir,
            timeout_ms,
            env,
        ) {
            Ok(resp) => Ok(format_sandbox_exec_result(&resp, tc)),
            Err(e) => {
                let msg = e.to_string();
                if msg.contains("missing sandbox context") {
                    Ok(ApexToolResult::errorf(
                        "Error: Bash cannot run here: this standalone conversation has no sandbox execution context, and ARTEX_SANDBOX=required allows no local fallback. Do not retry Bash in this conversation; ask the operator to run this work as a task (or set ARTEX_SANDBOX=off).",
                    ))
                } else {
                    Ok(ApexToolResult::errorf(format!(
                        "Error: sandbox execution failed (ARTEX_SANDBOX=required, no local fallback): {}",
                        msg
                    )))
                }
            }
        }
    }
}

pub fn sandbox_scope_webfetch_check(
    policy: Option<&ApexEgressPolicy>,
    input: &Value,
) -> Option<ApexToolResult> {
    if !sandbox_required() {
        return None;
    }
    let raw_url = input.get("url").and_then(|v| v.as_str()).unwrap_or("");
    let Some(pol) = policy else {
        return Some(ApexToolResult::errorf(
            "Error: sandbox WebFetch blocked: missing task egress policy",
        ));
    };
    if let Err(e) = pol.check_url(raw_url) {
        return Some(ApexToolResult::errorf(format!(
            "Error: sandbox WebFetch blocked: {}",
            e
        )));
    }
    None
}

pub fn sandbox_webfetch_schema_placeholder() -> Value {
    let mut props = Map::new();
    props.insert(
        "url".to_string(),
        json!({ "type": "string", "description": "URL to fetch" }),
    );
    json!({ "type": "object", "properties": props, "required": ["url"] })
}

#[cfg(test)]
mod filter_env_tests {
    use super::filter_panel_env_vec;

    #[test]
    fn exec_env_is_filtered_like_go() {
        let got = filter_panel_env_vec(&[
            "FOO=bar".into(),
            "HOME=/root".into(),
            "XDG_CACHE_HOME=/x".into(),
            "1BAD=x".into(),
            "noequals".into(),
            "NUL=a\0b".into(),
            "ZED=1".into(),
        ]);
        assert!(got.contains(&"FOO=bar".to_string()));
        assert!(got.contains(&"ZED=1".to_string()));
        assert!(!got.iter().any(|e| e.starts_with("HOME=") || e.starts_with("XDG_CACHE_HOME=")));
        assert!(!got.iter().any(|e| e.starts_with("1BAD") || e.starts_with("NUL=") || e == "noequals"));
    }
}
