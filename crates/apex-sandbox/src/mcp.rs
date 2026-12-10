use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::LazyLock;

use async_trait::async_trait;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::types::SandboxError;
use crate::validate::validate_env;

#[allow(non_upper_case_globals)]
pub const MCPBridge: &str = "/usr/local/bin/apex-mcp-bridge";
#[allow(non_upper_case_globals)]
pub const MCPMaxBytes: usize = 900 << 10;
pub const COMPONENT_MCP: &str = "mcp";
pub const LABEL_MCP_NAME: &str = "apex.mcp";
pub const LABEL_MCP_CONFIG: &str = "apex.mcp_config";

pub static MCP_NAME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-zA-Z0-9_-]{1,64}$").unwrap());

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MCPProfile {
    pub image: String,
    pub command: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub env: HashMap<String, String>,
    pub memory_mib: i64,
}

fn has_control_or_format_char(s: &str) -> bool {
    s.chars().any(|c| c.is_control() || c == '\u{200B}' || c == '\u{200C}' || c == '\u{200D}' || c == '\u{FEFF}')
}

pub fn load_mcp_profiles(path: &str) -> Result<HashMap<String, MCPProfile>, SandboxError> {
    if path.is_empty() {
        return Ok(HashMap::new());
    }
    let f = File::open(path).map_err(|e| SandboxError::Other(e.to_string()))?;
    let mut raw = Vec::new();
    f.take((1 << 20) + 1)
        .read_to_end(&mut raw)
        .map_err(|e| SandboxError::Other(e.to_string()))?;

    let profiles: HashMap<String, MCPProfile> = serde_json::from_slice(&raw)
        .map_err(|_| SandboxError::BadRequest("invalid MCP profiles file".to_string()))?;

    if profiles.len() > 16 {
        return Err(SandboxError::BadRequest(
            "at most 16 MCP profiles are supported".to_string(),
        ));
    }

    for (name, p) in &profiles {
        if !MCP_NAME_RE.is_match(name)
            || p.image.is_empty()
            || !Path::new(&p.command).is_absolute()
            || p.memory_mib < 128
            || p.memory_mib > 32768
        {
            return Err(SandboxError::BadRequest(
                "invalid MCP profile: require name, image, absolute command and memory_mib (128..32768)"
                    .to_string(),
            ));
        }
        for val in std::iter::once(&p.image)
            .chain(std::iter::once(&p.command))
            .chain(p.args.iter())
        {
            if has_control_or_format_char(val) {
                return Err(SandboxError::BadRequest(
                    "MCP profile contains control characters".to_string(),
                ));
            }
        }
        validate_env(&p.env).map_err(|e| SandboxError::BadRequest(format!("MCP profile {name}: {e}")))?;
    }

    Ok(profiles)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MCPRequest {
    pub server: String,
    pub method: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input: Option<Value>,
    pub timeout_ms: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scope_domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scope_cidrs: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MCPTool {
    pub name: String,
    pub description: String,
    pub schema: Value,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MCPResponse {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<MCPTool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub reset: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[async_trait]
pub trait MCPRunner: Send + Sync {
    async fn mcp(&self, task_id: &str, req: MCPRequest) -> Result<MCPResponse, SandboxError>;
}
