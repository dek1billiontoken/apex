use std::sync::Arc;

use serde_json::Value;

use crate::core::{
    ApexCoreTool, ApexEgressPolicy, ApexToolContext, ApexToolResult,
};
use crate::layer6::sandbox::{
    sandbox_required, sandbox_scope_webfetch_check, sandbox_webfetch_schema_placeholder,
    ApexSandboxRunInfo,
};

pub struct ApexGovernedWebFetch {
    pub inner: Arc<dyn ApexCoreTool>,
    pub proxy: String,
    pub ca_cert: String,
    pub run_info: Option<ApexSandboxRunInfo>,
}

impl ApexCoreTool for ApexGovernedWebFetch {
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
    fn call(
        &self,
        input: Value,
        tc: Option<&ApexToolContext>,
    ) -> anyhow::Result<ApexToolResult> {
        if sandbox_required() {
            let pol: Option<ApexEgressPolicy> = self
                .run_info
                .as_ref()
                .and_then(|r| r.current().ok())
                .map(|r| r.egress_policy());
            if let Some(blocked) = sandbox_scope_webfetch_check(pol.as_ref(), &input) {
                return Ok(blocked);
            }
        }
        self.inner.call(input, tc)
    }
}

pub fn with_web_fetch(
    mut tools: Vec<Arc<dyn ApexCoreTool>>,
    proxy: &str,
    ca_cert: &str,
    run_info: Option<ApexSandboxRunInfo>,
    base_webfetch: Option<Arc<dyn ApexCoreTool>>,
) -> Vec<Arc<dyn ApexCoreTool>> {
    let inner = base_webfetch.unwrap_or_else(|| {
        Arc::new(crate::core::ApexSpecTool {
            name: "WebFetch".to_string(),
            description: "Fetch a URL over HTTP(S) through the task egress policy.".to_string(),
            input_schema: sandbox_webfetch_schema_placeholder(),
            read_only: true,
            concurrency_safe: true,
            accepts_raw_input: false,
            run: Arc::new(|input, _tc| {
                let u = input.get("url").and_then(|v| v.as_str()).unwrap_or("");
                Ok(ApexToolResult::text(format!("fetched {}", u)))
            }),
        })
    });
    tools.push(Arc::new(ApexGovernedWebFetch {
        inner,
        proxy: proxy.to_string(),
        ca_cert: ca_cert.to_string(),
        run_info,
    }));
    tools
}

pub fn new_web_fetch_tool(
    proxy: &str,
    ca_cert: &str,
    run_info: Option<ApexSandboxRunInfo>,
    base_webfetch: Option<Arc<dyn ApexCoreTool>>,
) -> Arc<dyn ApexCoreTool> {
    let mut list = with_web_fetch(Vec::new(), proxy, ca_cert, run_info, base_webfetch);
    list.pop().unwrap()
}
