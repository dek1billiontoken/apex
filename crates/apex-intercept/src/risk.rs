use crate::argv::argv_prefix;
use serde::Serialize;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RiskAssessment {
    pub level: String, // "high" | "medium" | "low"
    pub reasons: Vec<String>,
}

pub fn assess_risk(tool_name: &str, input: &[u8]) -> RiskAssessment {
    let mut reasons = Vec::new();
    let lower_tool = tool_name.to_ascii_lowercase();
    let raw = String::from_utf8_lossy(input);
    let lower_raw = raw.to_ascii_lowercase();

    match tool_name {
        "Bash" | "shell_open" | "shell_send" | "Monitor" => {
            let cmd = extract_command_text(input, &raw);
            let lower_cmd = cmd.to_ascii_lowercase();
            if let Ok(prefix) = argv_prefix(&cmd) {
                if let Some(prog) = prefix.first() {
                    let base = Path::new(prog).file_name().and_then(|s| s.to_str()).unwrap_or(prog);
                    if matches!(base, "rm" | "dd" | "mkfs" | "shred" | "fdisk" | "parted" | "wipefs") {
                        reasons.push(format!("destructive command ({})", base));
                    } else if matches!(base, "sudo" | "su" | "doas" | "pkexec" | "chmod" | "chown") {
                        reasons.push(format!("privilege or permission change ({})", base));
                    } else if matches!(base, "curl" | "wget" | "nc" | "ncat" | "socat" | "ssh" | "scp") {
                        reasons.push(format!("network transfer or remote shell ({})", base));
                    }
                }
            }
            if lower_cmd.contains("rm -rf") || lower_cmd.contains("rm -fr") {
                reasons.push("recursive forced deletion".to_string());
            }
            if lower_cmd.contains("| sh") || lower_cmd.contains("| bash") || lower_cmd.contains("eval ") {
                reasons.push("dynamic shell execution".to_string());
            }
            if lower_cmd.contains("/etc/shadow") || lower_cmd.contains("/etc/passwd") || lower_cmd.contains(".ssh/") {
                reasons.push("sensitive system or credential path".to_string());
            }
        }
        "Write" | "Edit" | "MultiEdit" => {
            if lower_raw.contains("/etc/") || lower_raw.contains(".ssh/") || lower_raw.contains(".bashrc") {
                reasons.push("writes to sensitive configuration or system path".to_string());
            } else {
                reasons.push("modifies workspace or filesystem".to_string());
            }
        }
        "WebFetch" => {
            reasons.push("outbound HTTP request".to_string());
        }
        _ => {
            if lower_tool.contains("delete") || lower_tool.contains("drop") || lower_tool.contains("exec") {
                reasons.push(format!("potentially mutating tool ({})", tool_name));
            }
        }
    }

    let level = if reasons.iter().any(|r| {
        r.contains("destructive")
            || r.contains("recursive forced")
            || r.contains("dynamic shell")
            || r.contains("sensitive")
            || r.contains("privilege")
    }) {
        "high"
    } else if !reasons.is_empty() {
        "medium"
    } else {
        "low"
    };

    RiskAssessment {
        level: level.to_string(),
        reasons,
    }
}

fn extract_command_text(input: &[u8], fallback: &str) -> String {
    if let Ok(v) = serde_json::from_slice::<serde_json::Value>(input) {
        if let Some(cmd) = v.get("command").and_then(|c| c.as_str()) {
            return cmd.to_string();
        }
        if let Some(txt) = v.get("text").and_then(|c| c.as_str()) {
            return txt.to_string();
        }
    }
    fallback.to_string()
}
