use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::LazyLock;

use ipnet::{IpNet, Ipv4Net};
use regex::Regex;

use crate::never::unmap_ip;
use crate::types::{
    DEFAULT_TIMEOUT_MS, ExecRequest, MAX_ENV_VALUE_BYTES, MAX_TIMEOUT_MS, SandboxError,
};

pub const MAX_SCOPE_ENTRIES: usize = 8192;
pub const MAX_SCOPE_BYTES: usize = 120 << 10;

static SCOPE_DOMAIN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(\*\.)?[\p{L}\p{N}_-]+(\.[\p{L}\p{N}_-]+)*\.?$").unwrap());

pub fn is_valid_task_id(id: &str) -> bool {
    let b = id.as_bytes();
    if b.is_empty() || b.len() > 64 {
        return false;
    }
    if !b[0].is_ascii_alphanumeric() {
        return false;
    }
    for i in 1..b.len() {
        let c = b[i];
        if !(c.is_ascii_alphanumeric() || c == b'_' || c == b'.' || c == b'-') {
            return false;
        }
        if c == b'.' && b[i - 1] == b'.' {
            return false;
        }
    }
    true
}

pub fn is_valid_env_name(k: &str) -> bool {
    let b = k.as_bytes();
    if b.is_empty() || b.len() > 128 {
        return false;
    }
    if !(b[0].is_ascii_alphabetic() || b[0] == b'_') {
        return false;
    }
    for &c in &b[1..] {
        if !(c.is_ascii_alphanumeric() || c == b'_') {
            return false;
        }
    }
    true
}

pub fn validate_task_id(id: &str) -> Result<(), SandboxError> {
    let trimmed = id.trim();
    if !is_valid_task_id(trimmed) {
        return Err(SandboxError::BadRequest(format!(
            "invalid task id {trimmed:?}"
        )));
    }
    Ok(())
}

/// Reports whether `name` matches any forbidden secret/cloud/DB pattern:
/// `APEX_*`, `ARTEX_*`, `*_KEY`, `*_TOKEN`, `*_PASSWORD`, `*_SECRET`, `PG*`, `AWS_*`, `GCP_*`, `AZURE_*`.
pub fn is_forbidden_env_name(name: &str) -> bool {
    let u = name.trim().to_ascii_uppercase();
    if u.is_empty() {
        return true;
    }
    if u.starts_with("APEX_")
        || u.starts_with("ARTEX_")
        || u.starts_with("PG")
        || u.starts_with("AWS_")
        || u.starts_with("GCP_")
        || u.starts_with("AZURE_")
    {
        return true;
    }
    u.ends_with("_KEY")
        || u.ends_with("_TOKEN")
        || u.ends_with("_PASSWORD")
        || u.ends_with("_SECRET")
}

pub fn is_reserved_env_name(name: &str) -> bool {
    let u = name.to_ascii_uppercase();
    matches!(
        u.as_str(),
        "PATH"
            | "HTTP_PROXY"
            | "HTTPS_PROXY"
            | "ALL_PROXY"
            | "NO_PROXY"
            | "PYTHONPYCACHEPREFIX"
            | "PYTHONDONTWRITEBYTECODE"
            | "PYTHONNOUSERSITE"
            | "BASH_ENV"
            | "ENV"
            | "SHELLOPTS"
            | "BASHOPTS"
            | "PS4"
            | "IFS"
            | "PROMPT_COMMAND"
            | "GCONV_PATH"
            | "GLIBC_TUNABLES"
            | "PYTHONPATH"
            | "PYTHONSTARTUP"
            | "PYTHONHOME"
            | "NODE_OPTIONS"
            | "PERL5OPT"
            | "PERL5LIB"
            | "RUBYOPT"
            | "JAVA_TOOL_OPTIONS"
            | "GIT_SSH_COMMAND"
            | "GIT_CONFIG_PARAMETERS"
    ) || u.starts_with("LD_")
}

pub fn validate_env(env: &HashMap<String, String>) -> Result<(), SandboxError> {
    for (k, v) in env {
        if !is_valid_env_name(k) {
            return Err(SandboxError::BadRequest(format!(
                "invalid env variable name {k:?}"
            )));
        }
        if is_forbidden_env_name(k) || is_reserved_env_name(k) {
            return Err(SandboxError::BadRequest(format!(
                "forbidden env variable {k:?}"
            )));
        }
        if v.len() > MAX_ENV_VALUE_BYTES {
            return Err(SandboxError::BadRequest(format!(
                "env variable {k:?} exceeds {MAX_ENV_VALUE_BYTES} bytes"
            )));
        }
        if v.as_bytes().contains(&0) {
            return Err(SandboxError::BadRequest(format!(
                "env variable {k:?} contains NUL byte"
            )));
        }
    }
    Ok(())
}

pub fn filter_panel_env(kvs: &[String]) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for kv in kvs {
        let Some((k, v)) = kv.split_once('=') else {
            continue;
        };
        if !is_valid_env_name(k)
            || is_forbidden_env_name(k)
            || is_reserved_env_name(k)
            || v.len() > MAX_ENV_VALUE_BYTES
            || v.as_bytes().contains(&0)
        {
            continue;
        }
        let u = k.to_ascii_uppercase();
        if u == "HOME" || u == "XDG_CACHE_HOME" {
            continue;
        }
        out.insert(k.to_string(), v.to_string());
    }
    out
}

fn clean_posix_path(p: &str) -> String {
    let is_abs = p.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if !parts.is_empty() && parts.last() != Some(&"..") {
                    parts.pop();
                } else if !is_abs {
                    parts.push("..");
                }
            }
            s => parts.push(s),
        }
    }
    if is_abs {
        if parts.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", parts.join("/"))
        }
    } else if parts.is_empty() {
        ".".to_string()
    } else {
        parts.join("/")
    }
}

pub fn validate_exec_request(req: &mut ExecRequest) -> Result<(), SandboxError> {
    if req.argv.is_empty() || req.argv[0].trim().is_empty() {
        return Err(SandboxError::BadRequest(
            "argv must be non-empty".to_string(),
        ));
    }
    for (i, arg) in req.argv.iter().enumerate() {
        if arg.contains('\0') {
            return Err(SandboxError::BadRequest(format!(
                "argv[{i}] contains NUL byte"
            )));
        }
    }
    if req.timeout_ms < 0 || req.timeout_ms > MAX_TIMEOUT_MS {
        return Err(SandboxError::BadRequest(format!(
            "timeout_ms must be between 0 and {MAX_TIMEOUT_MS}"
        )));
    }
    if req.timeout_ms == 0 {
        req.timeout_ms = DEFAULT_TIMEOUT_MS;
    }
    if req.workdir.trim().is_empty() {
        req.workdir = "/workspace".to_string();
    } else {
        let clean = clean_posix_path(&req.workdir);
        if clean != "/workspace" && !clean.starts_with("/workspace/") {
            return Err(SandboxError::BadRequest(format!(
                "workdir must stay inside /workspace (got {:?})",
                req.workdir
            )));
        }
        req.workdir = clean;
    }
    if req.scope_domains.len() > MAX_SCOPE_ENTRIES || req.scope_cidrs.len() > MAX_SCOPE_ENTRIES {
        return Err(SandboxError::BadRequest(format!(
            "more than {MAX_SCOPE_ENTRIES} scope entries"
        )));
    }
    let (kept_domains, d1) = filter_scope(&req.scope_domains, canon_scope_domain);
    let (kept_cidrs, d2) = filter_scope(&req.scope_cidrs, canon_scope_cidr);
    req.scope_domains = kept_domains;
    req.scope_cidrs = kept_cidrs;
    req.dropped_scope = [d1, d2].concat();
    if joined_len(&req.scope_domains) > MAX_SCOPE_BYTES
        || joined_len(&req.scope_cidrs) > MAX_SCOPE_BYTES
    {
        return Err(SandboxError::BadRequest(format!(
            "scope lists longer than {MAX_SCOPE_BYTES} bytes"
        )));
    }
    validate_env(&req.env)
}

fn filter_scope<F>(entries: &[String], canon: F) -> (Vec<String>, Vec<String>)
where
    F: Fn(&str) -> Option<String>,
{
    let mut kept = Vec::with_capacity(entries.len());
    let mut dropped = Vec::new();
    for e in entries {
        if let Some(c) = canon(e) {
            kept.push(c);
        } else {
            dropped.push(e.clone());
        }
    }
    (kept, dropped)
}

fn joined_len(entries: &[String]) -> usize {
    entries.iter().map(|e| e.len() + 1).sum()
}

pub fn canon_scope_domain(d: &str) -> Option<String> {
    if d.is_empty() || d.len() > 253 {
        return None;
    }
    let mut s = d.strip_prefix("*.").unwrap_or(d);
    if s.is_empty() {
        return None;
    }
    s = s.strip_suffix('.').unwrap_or(s);
    if s.is_empty() {
        return None;
    }
    let mut label_len = 0usize;
    for b in s.bytes() {
        if b >= 0x80 {
            return if SCOPE_DOMAIN_RE.is_match(d) {
                Some(d.to_string())
            } else {
                None
            };
        }
        if b == b'.' {
            if label_len == 0 {
                return None;
            }
            label_len = 0;
            continue;
        }
        if !(b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
            return None;
        }
        label_len += 1;
    }
    if label_len > 0 {
        Some(d.to_string())
    } else {
        None
    }
}

pub fn canon_scope_cidr(c: &str) -> Option<String> {
    if c.contains('/') {
        let p: IpNet = c.parse().ok()?;
        let p = match p {
            IpNet::V6(v6) if v6.addr().to_ipv4_mapped().is_some() && v6.prefix_len() >= 96 => {
                let v4 = v6.addr().to_ipv4_mapped().unwrap();
                IpNet::V4(Ipv4Net::new(v4, v6.prefix_len() - 96).ok()?)
            }
            other => other,
        };
        return Some(p.trunc().to_string());
    }
    // Reject IPv6 zone IDs (like fe80::1%eth0)
    if c.contains('%') {
        return None;
    }
    let a: IpAddr = c.parse().ok()?;
    Some(unmap_ip(a).to_string())
}
