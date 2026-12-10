use serde::{Deserialize, Serialize};
use url::Url;

pub const AUTO: &str = "auto";
pub const OFF: &str = "off";
pub const CUSTOM: &str = "custom";
pub const SESSION: &str = "session";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Options {
    #[serde(default)]
    pub session_header_mode: String,
    #[serde(default)]
    pub session_recovery_mode: String,
    #[serde(default)]
    pub prompt_cache_key_mode: String,
}

impl Options {
    pub fn normalize(&self, header: &str) -> Result<Options, String> {
        let mut o = self.clone();
        if o.session_header_mode.is_empty() {
            o.session_header_mode = OFF.to_string();
            if !header.trim().is_empty() {
                o.session_header_mode = CUSTOM.to_string();
            }
        }
        if o.session_recovery_mode.is_empty() {
            o.session_recovery_mode = OFF.to_string();
        }
        if o.prompt_cache_key_mode.is_empty() {
            o.prompt_cache_key_mode = OFF.to_string();
        }
        if !matches!(o.session_header_mode.as_str(), AUTO | CUSTOM | OFF) {
            return Err(format!(
                "invalid session_header_mode {:?}",
                o.session_header_mode
            ));
        }
        if !matches!(o.session_recovery_mode.as_str(), AUTO | OFF) {
            return Err(format!(
                "invalid session_recovery_mode {:?}",
                o.session_recovery_mode
            ));
        }
        if !matches!(o.prompt_cache_key_mode.as_str(), AUTO | SESSION | OFF) {
            return Err(format!(
                "invalid prompt_cache_key_mode {:?}",
                o.prompt_cache_key_mode
            ));
        }
        if o.session_header_mode == CUSTOM {
            let h = header.trim();
            if !valid_header_field_name(h) {
                return Err("invalid session header name".to_string());
            }
            match h.to_ascii_lowercase().as_str() {
                "authorization"
                | "proxy-authorization"
                | "x-api-key"
                | "api-key"
                | "host"
                | "cookie"
                | "content-type"
                | "content-length"
                | "transfer-encoding"
                | "connection" => {
                    return Err(format!("session header cannot replace {}", h));
                }
                _ => {}
            }
        }
        Ok(o)
    }
}

fn valid_header_field_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            matches!(
                b,
                b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^'
                    | b'_' | b'`' | b'|' | b'~' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z'
            )
        })
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    pub platform: String,
    pub session_header: String,
    pub header_source: String,
    pub prompt_cache_key: bool,
    pub cache_key_source: String,
    pub recover_session: bool,
}

struct Endpoint {
    platform: &'static str,
    host: &'static str,
    path: &'static str,
    formats: &'static str,
    header: &'static str,
    cache_key: bool,
    recovery: bool,
}

const ENDPOINTS: &[Endpoint] = &[
    Endpoint {
        platform: "tokenhub",
        host: "tokenhub.tencentmaas.com",
        path: "/v1",
        formats: "openai",
        header: "X-Session-ID",
        cache_key: true,
        recovery: true,
    },
    Endpoint {
        platform: "openrouter",
        host: "openrouter.ai",
        path: "/api",
        formats: "openai|openai-responses|anthropic",
        header: "x-session-id",
        cache_key: false,
        recovery: false,
    },
    Endpoint {
        platform: "fireworks",
        host: "api.fireworks.ai",
        path: "/inference/v1",
        formats: "openai",
        header: "x-session-affinity",
        cache_key: false,
        recovery: false,
    },
    Endpoint {
        platform: "huawei-maas",
        host: "api.modelarts-maas.com",
        path: "",
        formats: "openai|anthropic",
        header: "X-Session-ID",
        cache_key: false,
        recovery: false,
    },
    Endpoint {
        platform: "huawei-maas",
        host: "api-ap-southeast-1.modelarts-maas.com",
        path: "",
        formats: "openai|anthropic",
        header: "X-Session-ID",
        cache_key: false,
        recovery: false,
    },
    Endpoint {
        platform: "opencode",
        host: "opencode.ai",
        path: "/inference/openai",
        formats: "openai|openai-responses",
        header: "x-opencode-session",
        cache_key: false,
        recovery: false,
    },
    Endpoint {
        platform: "opencode",
        host: "opencode.ai",
        path: "/inference/go/openai",
        formats: "openai|openai-responses",
        header: "x-opencode-session",
        cache_key: false,
        recovery: false,
    },
    Endpoint {
        platform: "opencode",
        host: "opencode.ai",
        path: "/inference/anthropic",
        formats: "anthropic",
        header: "x-opencode-session",
        cache_key: false,
        recovery: false,
    },
    Endpoint {
        platform: "opencode",
        host: "opencode.ai",
        path: "/inference/go/anthropic",
        formats: "anthropic",
        header: "x-opencode-session",
        cache_key: false,
        recovery: false,
    },
    Endpoint {
        platform: "ark",
        host: "ark.cn-beijing.volces.com",
        path: "/api/v3",
        formats: "openai|openai-responses",
        header: "",
        cache_key: true,
        recovery: false,
    },
    Endpoint {
        platform: "openai",
        host: "api.openai.com",
        path: "/v1",
        formats: "openai|openai-responses",
        header: "",
        cache_key: false,
        recovery: false,
    },
];

pub fn resolve(raw_url: &str, format: &str, header: &str, options: &Options) -> Result<Policy, String> {
    let o = options.normalize(header)?;
    if o.prompt_cache_key_mode == SESSION && format != "openai" && format != "openai-responses" {
        return Err("prompt_cache_key requires Chat Completions or Responses".to_string());
    }
    let mut p = Policy {
        platform: "unknown".to_string(),
        session_header: String::new(),
        header_source: o.session_header_mode.clone(),
        prompt_cache_key: false,
        cache_key_source: o.prompt_cache_key_mode.clone(),
        recover_session: false,
    };
    let u = Url::parse(raw_url).map_err(|e| format!("invalid LLM endpoint: {}", e))?;
    let mut matched: Option<&Endpoint> = None;
    let mut best: isize = -1;
    let path = u.path().trim_end_matches('/');
    let host = u.host_str().unwrap_or("");
    let port_ok = u.port().is_none() || u.port() == Some(443);

    for e in ENDPOINTS {
        if u.scheme() != "https" || !host.eq_ignore_ascii_case(e.host) || !port_ok {
            continue;
        }
        if path != e.path && !path.starts_with(&format!("{}/", e.path)) {
            continue;
        }
        let format_needle = format!("|{}|", format);
        let format_hay = format!("|{}|", e.formats);
        if (e.path.len() as isize) > best && format_hay.contains(&format_needle) {
            matched = Some(e);
            best = e.path.len() as isize;
        }
    }

    if let Some(m) = matched {
        p.platform = m.platform.to_string();
    }
    match o.session_header_mode.as_str() {
        AUTO => {
            if let Some(m) = matched {
                p.session_header = m.header.to_string();
            }
        }
        CUSTOM => {
            p.session_header = header.trim().to_string();
        }
        _ => {}
    }
    p.prompt_cache_key = o.prompt_cache_key_mode == SESSION
        || (o.prompt_cache_key_mode == AUTO && matched.is_some_and(|m| m.cache_key));
    p.recover_session = matched.is_some_and(|m| m.recovery)
        && o.session_recovery_mode == AUTO
        && p.session_header.eq_ignore_ascii_case("X-Session-ID");
    Ok(p)
}
