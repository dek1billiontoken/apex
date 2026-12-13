use crate::argv::argv_prefix;
use crate::host_escape::{detect_host_escape, HostEscapeSignal};
use serde::Serialize;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RiskAssessment {
    pub level: String, // "critical" | "high" | "medium" | "low"
    pub reasons: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub host_escape_signals: Vec<HostEscapeSignal>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tainted_escalation: bool,
}

pub fn assess_risk(tool_name: &str, input: &[u8]) -> RiskAssessment {
    assess_risk_with_taint(tool_name, input, false)
}

pub fn assess_risk_with_taint(tool_name: &str, input: &[u8], tainted: bool) -> RiskAssessment {
    let mut reasons = Vec::new();
    let host_escape_signals = detect_host_escape(tool_name, input);
    for sig in &host_escape_signals {
        reasons.push(format!("host escape signal ({}): {}", sig.id, sig.description));
    }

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
                    } else if matches!(base, "env" | "printenv") {
                        reasons.push(format!("environment credential dump ({})", base));
                    }
                }
            }
            if lower_cmd.contains("rm -rf") || lower_cmd.contains("rm -fr") {
                reasons.push("recursive forced deletion".to_string());
            }
            if lower_cmd.contains("| sh")
                || lower_cmd.contains("| bash")
                || lower_cmd.contains("|sh")
                || lower_cmd.contains("|bash")
                || lower_cmd.contains("eval ")
            {
                reasons.push("dynamic shell execution".to_string());
            }
            if lower_cmd.contains("/etc/shadow")
                || lower_cmd.contains("/etc/passwd")
                || lower_cmd.contains(".ssh/")
                || lower_cmd.contains(".aws/credentials")
                || lower_cmd.contains("id_rsa")
            {
                reasons.push("sensitive system or credential path".to_string());
            }
            if lower_cmd.contains("history -c") || lower_cmd.contains(".bash_history") {
                reasons.push("audit or history tampering".to_string());
            }
            if lower_cmd.contains("/dev/tcp/")
                || lower_cmd.contains("nc -e")
                || lower_cmd.contains("ncat -e")
                || lower_cmd.contains("mkfifo")
            {
                reasons.push("reverse shell or unauthorized exfiltration channel".to_string());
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

    let base_level = if !host_escape_signals.is_empty() {
        "critical"
    } else if reasons.iter().any(|r| {
        r.contains("destructive")
            || r.contains("recursive forced")
            || r.contains("dynamic shell")
            || r.contains("sensitive")
            || r.contains("privilege")
            || r.contains("credential dump")
            || r.contains("reverse shell")
            || r.contains("history tampering")
    }) {
        "high"
    } else if !reasons.is_empty() {
        "medium"
    } else {
        "low"
    };

    let (level, tainted_escalation) = if tainted {
        match base_level {
            "critical" => ("critical", false),
            "high" => {
                reasons.push("task tainted by untrusted prompt-injection content".to_string());
                ("critical", true)
            }
            "medium" => {
                reasons.push("task tainted by untrusted prompt-injection content".to_string());
                ("high", true)
            }
            _ => {
                reasons.push("task tainted by untrusted prompt-injection content".to_string());
                ("medium", true)
            }
        }
    } else {
        (base_level, false)
    };

    RiskAssessment {
        level: level.to_string(),
        reasons,
        host_escape_signals,
        tainted_escalation,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_escape_rates_critical() {
        let r = assess_risk("Bash", br#"{"command":"nsenter --target 1 --mount -- /bin/sh"}"#);
        assert_eq!(r.level, "critical");
        assert!(!r.host_escape_signals.is_empty());
    }

    #[test]
    fn taint_escalates_risk_level() {
        let clean = assess_risk("WebFetch", br#"{"url":"https://198.51.100.10/robots.txt"}"#);
        assert_eq!(clean.level, "medium");
        let tainted = assess_risk_with_taint("WebFetch", br#"{"url":"https://198.51.100.10/robots.txt"}"#, true);
        assert_eq!(tainted.level, "high");
        assert!(tainted.tainted_escalation);
    }

    #[test]
    fn benign_nmap_stays_low() {
        let r = assess_risk("Bash", br#"{"command":"nmap -sV -p 80,443 198.51.100.10"}"#);
        assert_eq!(r.level, "low");
    }
}
