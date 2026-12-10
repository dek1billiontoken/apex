//! Partial port of artex/server/target_fingerprint.go: the pure helpers and the
//! TargetFingerprint record. The network probe (FingerprintTarget) is not yet ported.

use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::LazyLock;
use url::Url;

pub static HTML_TITLE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<title[^>]*>(.*?)</title>").unwrap());
pub static HTML_CANONICAL_LINK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)<link[^>]+rel=["']?canonical["']?[^>]+href=["']([^"'>\s]+)["']"#).unwrap()
});
pub static HTML_LINK_HREF_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?is)(?:href|src|action)=["']([^"'>\s]+)["']"#).unwrap());
static RAW_HTTP_LINK_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)https?://[^\s"'<>\\)\]]+"#).unwrap());
static FINGERPRINT_CTF_CONSOLE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(ctf|capture\s+(?:the\s+)?flag|flag\s*[1-9#]|flags\b|gablewrick|bb\s+arena|console|control\s+plane)\b").unwrap()
});

pub fn allow_fingerprint_extra_probes(goal: &str, desc: &str) -> bool {
    let env = std::env::var("ARTEX_FINGERPRINT_PROBES").unwrap_or_default();
    match env.trim().to_lowercase().as_str() {
        "1" | "true" | "on" | "yes" => return true,
        "0" | "false" | "off" | "no" => return false,
        _ => {}
    }
    FINGERPRINT_CTF_CONSOLE_RE.is_match(&format!("{goal} {desc}"))
}

pub fn same_target_scope(base: Option<&Url>, next: Option<&Url>) -> bool {
    let (Some(b), Some(n)) = (base, next) else { return false };
    b.scheme().eq_ignore_ascii_case(n.scheme())
        && normalized_host_port(b).eq_ignore_ascii_case(&normalized_host_port(n))
}

pub fn normalized_host_port(u: &Url) -> String {
    let host = u.host_str().unwrap_or("").trim_matches(['[', ']']).to_lowercase();
    // url::Url drops default ports; fall back to the scheme default like Go.
    let port = match u.port() {
        Some(p) => p.to_string(),
        None => match u.scheme().to_lowercase().as_str() {
            "https" => "443".into(),
            "http" => "80".into(),
            _ => String::new(),
        },
    };
    if port.is_empty() { host } else { format!("{host}:{port}") }
}

/// Matches Go's url.String(): a bare host keeps no trailing slash.
pub fn first_goal_url(text: &str) -> String {
    for m in RAW_HTTP_LINK_RE.find_iter(text).take(4) {
        let trimmed = m.as_str().trim_end_matches(['.', ',', ';', ':', '\'', '"', ')']);
        if let Ok(u) = Url::parse(trimmed) {
            if matches!(u.scheme(), "http" | "https") && u.host_str().is_some_and(|h| !h.is_empty()) {
                let mut out = u.to_string();
                if u.path() == "/" && u.query().is_none() && u.fragment().is_none() {
                    let after_scheme = &trimmed[trimmed.find("://").map_or(0, |i| i + 3)..];
                    if !after_scheme.contains('/') {
                        out.pop();
                    }
                }
                return out;
            }
        }
    }
    String::new()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct TargetFingerprint {
    pub url: String,
    pub final_url: String,
    pub status: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub content_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub title: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub server: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redirects: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<String>,
    pub probe_paths: BTreeMap<String, i32>,
    pub probe_exists: BTreeMap<String, bool>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub canonical_host: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_and_goal_url() {
        let a = Url::parse("https://Example.com/x").unwrap();
        let b = Url::parse("https://example.com:443/y").unwrap();
        let c = Url::parse("http://example.com/").unwrap();
        assert!(same_target_scope(Some(&a), Some(&b)));
        assert!(!same_target_scope(Some(&a), Some(&c)));
        assert!(!same_target_scope(None, Some(&c)));
        assert_eq!(normalized_host_port(&c), "example.com:80");
        assert_eq!(first_goal_url("test (https://t.io/app)."), "https://t.io/app");
        assert_eq!(first_goal_url("no url"), "");
        assert_eq!(first_goal_url("go http://h.io now"), "http://h.io");
        assert_eq!(first_goal_url("go http://h.io/ now"), "http://h.io/");
    }
}
