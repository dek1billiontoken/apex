use std::sync::Arc;

use serde_json::{Value, json};

use crate::core::{
    ApexCoreTool, ApexEgressPolicy, ApexToolContext, ApexToolResult,
};
use crate::sandbox::{
    sandbox_required, sandbox_scope_webfetch_check, ApexSandboxRunInfo,
};

/// Canonical descriptor for the `WebFetch` tool.
pub fn web_fetch_tool_spec() -> (&'static str, &'static str, Value) {
    (
        "WebFetch",
        "Fetch a URL over HTTP or HTTPS (GET or HEAD) through the configured proxy and task egress/SSRF policy. Strips HTML boilerplate into clean readable text by default (set `raw: true` for raw body text) with bounded response size and timeout.",
        json!({
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "The http:// or https:// URL to fetch."
                },
                "method": {
                    "type": "string",
                    "enum": ["GET", "HEAD"],
                    "description": "HTTP method to use (default GET)."
                },
                "headers": {
                    "type": "object",
                    "additionalProperties": { "type": "string" },
                    "description": "Optional HTTP request headers as string key/value pairs."
                },
                "timeout": {
                    "type": "integer",
                    "description": "Request timeout in seconds (default 30, max 120)."
                },
                "max_bytes": {
                    "type": "integer",
                    "description": "Maximum response body bytes to read (default 524288, max 1048576)."
                },
                "raw": {
                    "type": "boolean",
                    "description": "Return raw body text instead of extracting readable text from HTML (default false)."
                },
                "prompt": {
                    "type": "string",
                    "description": "Optional hint describing what information to focus on in the fetched page."
                }
            },
            "required": ["url"]
        }),
    )
}

/// Canonical descriptor for the `web_search` tool.
pub fn web_search_tool_spec() -> (&'static str, &'static str, Value) {
    (
        "web_search",
        "Search the web for public advisories, CVEs, documentation, or references. Returns structured JSON results (title, url, snippet) with optional domain allow/block filters.",
        json!({
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Search query string."
                },
                "max_results": {
                    "type": "integer",
                    "description": "Maximum number of results to return (default 5, max 10)."
                },
                "allowed_domains": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Optional list of domains to include (e.g. [\"nvd.nist.gov\", \"github.com\"])."
                },
                "blocked_domains": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Optional list of domains to exclude."
                }
            },
            "required": ["query"]
        }),
    )
}

/// Look up a canonical built-in web tool descriptor by exact tool name.
pub fn builtin_web_tool_descriptor(name: &str) -> Option<(String, String, Value)> {
    let (n, d, s) = match name {
        "WebFetch" => web_fetch_tool_spec(),
        "web_search" => web_search_tool_spec(),
        _ => return None,
    };
    Some((n.to_string(), d.to_string(), s))
}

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
        let (name, desc, schema) = web_fetch_tool_spec();
        Arc::new(crate::core::ApexSpecTool {
            name: name.to_string(),
            description: desc.to_string(),
            input_schema: schema,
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
