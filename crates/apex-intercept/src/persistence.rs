use crate::alwaysallow_denylist::{is_denylisted_command, is_denylisted_tool};
use crate::argv::{argv_prefix, check_argv_allow, format_argv_pattern, parse_argv_pattern};
use crate::db::InterceptRule;
use crate::intercept::CompiledRule;
use regex::Regex;
use std::collections::HashSet;
use std::sync::LazyLock;

static ALWAYS_ALLOW_DENYLIST_SUBSTRINGS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    HashSet::from([
        "rm ", "rm\t", "chmod", "chown", "curl", "wget", "ssh", "scp", "nc ", "ncat", "python",
        "bash", "sh ", "eval", "exec", "sudo", "dd ", "mkfs", "tee ",
    ])
});

pub fn persistence_decision(r: &CompiledRule) -> crate::intercept::Decision {
    let msg = if r.rule.message.is_empty() {
        crate::intercept::default_message(&r.rule.action, &r.rule.name)
    } else {
        r.rule.message.clone()
    };
    crate::intercept::Decision {
        rule_name: r.rule.name.clone(),
        config_digest: r.config_digest.clone(),
        action: r.rule.action.clone(),
        message: msg,
        rule_id: r.rule.id,
        timeout_enabled: r.rule.timeout_enabled,
        timeout_seconds: r.rule.timeout_seconds,
        timeout_action: r.rule.timeout_action.clone(),
        ..Default::default()
    }
}

pub fn validate_allow_rule(r: &InterceptRule) -> Result<(), String> {
    if r.action != "allow" {
        return Ok(());
    }
    match r.match_type.as_str() {
        "argv" => {
            if r.match_target != "tool_input" {
                return Err("argv allow rules must target tool_input".to_string());
            }
            let tokens = parse_argv_pattern(&r.pattern)?;
            check_argv_allow(&tokens)
        }
        "string" => {
            if r.match_target == "tool_name" {
                if is_denylisted_tool(&r.pattern) {
                    return Err(format!("tool {:?} is on the always-allow denylist", r.pattern));
                }
                return Ok(());
            }
            let lower = r.pattern.to_ascii_lowercase();
            for sub in ALWAYS_ALLOW_DENYLIST_SUBSTRINGS.iter() {
                if lower.contains(sub) {
                    return Err(format!(
                        "allow string pattern {:?} contains denylisted token {:?}",
                        r.pattern, sub
                    ));
                }
            }
            Ok(())
        }
        "regex" => {
            Regex::new(&r.pattern).map_err(|e| format!("invalid regex: {}", e))?;
            Ok(())
        }
        other => Err(format!("unsupported match_type: {}", other)),
    }
}

pub fn can_persist_always_allow_bash(cmd: &str) -> Result<Vec<String>, String> {
    let prefix = argv_prefix(cmd)?;
    check_argv_allow(&prefix)?;
    if let Some(first) = prefix.first() {
        if is_denylisted_command(first) {
            return Err(format!("command {:?} is on the always-allow denylist", first));
        }
    }
    Ok(prefix)
}

pub fn format_always_allow_argv_pattern(tokens: &[String]) -> String {
    format_argv_pattern(tokens)
}
