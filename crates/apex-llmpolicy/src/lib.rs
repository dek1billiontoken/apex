//! Package llmpolicy resolves endpoint-specific defaults without making requests.
//! Protocol compatibility alone does not establish support for routing hints.

use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

pub const AUTO: &str = "auto";
pub const OFF: &str = "off";
pub const CUSTOM: &str = "custom";
pub const SESSION: &str = "session";

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("invalid session_header_mode {0:?}")]
    InvalidSessionHeaderMode(String),
    #[error("invalid session_recovery_mode {0:?}")]
    InvalidSessionRecoveryMode(String),
    #[error("invalid prompt_cache_key_mode {0:?}")]
    InvalidPromptCacheKeyMode(String),
    #[error("invalid session header name")]
    InvalidSessionHeaderName,
    #[error("session header cannot replace {0}")]
    ForbiddenSessionHeader(String),
    #[error("prompt_cache_key requires Chat Completions or Responses")]
    UnsupportedPromptCacheKeyProtocol,
    #[error("invalid LLM endpoint: {0}")]
    InvalidEndpoint(#[from] url::ParseError),
}

/// Options stores user intent. Resolved platform capabilities are never persisted.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Options {
    #[serde(default)]
    pub session_header_mode: String,
    #[serde(default)]
    pub session_recovery_mode: String,
    #[serde(default)]
    pub prompt_cache_key_mode: String,
}

fn is_valid_http_header_name(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    name.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            )
    })
}

impl Options {
    pub fn normalize(&self, header: &str) -> Result<Options, PolicyError> {
        let mut o = self.clone();
        if o.session_header_mode.is_empty() {
            o.session_header_mode = if !header.trim().is_empty() {
                CUSTOM.to_string()
            } else {
                OFF.to_string()
            };
        }
        if o.session_recovery_mode.is_empty() {
            o.session_recovery_mode = OFF.to_string();
        }
        if o.prompt_cache_key_mode.is_empty() {
            o.prompt_cache_key_mode = OFF.to_string();
        }
        if o.session_header_mode != AUTO
            && o.session_header_mode != CUSTOM
            && o.session_header_mode != OFF
        {
            return Err(PolicyError::InvalidSessionHeaderMode(o.session_header_mode));
        }
        if o.session_recovery_mode != AUTO && o.session_recovery_mode != OFF {
            return Err(PolicyError::InvalidSessionRecoveryMode(
                o.session_recovery_mode,
            ));
        }
        if o.prompt_cache_key_mode != AUTO
            && o.prompt_cache_key_mode != SESSION
            && o.prompt_cache_key_mode != OFF
        {
            return Err(PolicyError::InvalidPromptCacheKeyMode(
                o.prompt_cache_key_mode,
            ));
        }
        if o.session_header_mode == CUSTOM {
            let trimmed = header.trim();
            if !is_valid_http_header_name(trimmed) {
                return Err(PolicyError::InvalidSessionHeaderName);
            }
            match trimmed.to_ascii_lowercase().as_str() {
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
                    return Err(PolicyError::ForbiddenSessionHeader(trimmed.to_string()));
                }
                _ => {}
            }
        }
        Ok(o)
    }
}

/// Policy is safe to expose in connection-test diagnostics: it contains no values
/// of session identifiers, credentials, prompts, or private endpoint URLs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    pub platform: String,
    pub session_header: String,
    pub header_source: String,
    pub prompt_cache_key: bool,
    pub cache_key_source: String,
    pub recover_session: bool,
}

#[derive(Clone, Copy)]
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

/// Resolve uses parsed hostnames and path segment boundaries. Unknown endpoints
/// receive no automatic hints. Explicit options still support private gateways.
pub fn resolve(
    raw_url: &str,
    format: &str,
    header: &str,
    options: &Options,
) -> Result<Policy, PolicyError> {
    let o = options.normalize(header)?;
    if o.prompt_cache_key_mode == SESSION && format != "openai" && format != "openai-responses" {
        return Err(PolicyError::UnsupportedPromptCacheKeyProtocol);
    }
    let mut p = Policy {
        platform: "unknown".to_string(),
        session_header: String::new(),
        header_source: o.session_header_mode.clone(),
        prompt_cache_key: false,
        cache_key_source: o.prompt_cache_key_mode.clone(),
        recover_session: false,
    };
    let u = Url::parse(raw_url)?;
    let mut best: isize = -1;
    let mut matched: Option<Endpoint> = None;
    let path = u.path().trim_end_matches('/');
    let hostname = u.host_str().unwrap_or("");
    let port = u.port();

    for &e in ENDPOINTS {
        if u.scheme() != "https"
            || !hostname.eq_ignore_ascii_case(e.host)
            || port.is_some_and(|p| p != 443)
        {
            continue;
        }
        let prefix = format!("{}/", e.path);
        if path != e.path && !path.starts_with(&prefix) {
            continue;
        }
        let needle = format!("|{format}|");
        let haystack = format!("|{}|", e.formats);
        if (e.path.len() as isize) > best && haystack.contains(&needle) {
            matched = Some(e);
            best = e.path.len() as isize;
        }
    }

    if let Some(m) = matched {
        p.platform = m.platform.to_string();
        if o.session_header_mode == AUTO {
            p.session_header = m.header.to_string();
        }
        p.prompt_cache_key =
            o.prompt_cache_key_mode == SESSION || (o.prompt_cache_key_mode == AUTO && m.cache_key);
        p.recover_session = m.recovery && o.session_recovery_mode == AUTO;
    } else {
        p.prompt_cache_key = o.prompt_cache_key_mode == SESSION;
    }

    if o.session_header_mode == CUSTOM {
        p.session_header = header.trim().to_string();
    }
    p.recover_session =
        p.recover_session && p.session_header.eq_ignore_ascii_case("X-Session-ID");

    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_endpoint_defaults_and_overrides() {
        let auto = Options {
            session_header_mode: AUTO.into(),
            session_recovery_mode: AUTO.into(),
            prompt_cache_key_mode: AUTO.into(),
        };
        let cases = [
            ("tokenhub", "https://tokenhub.tencentmaas.com/v1", "openai", "", &auto, "tokenhub", "X-Session-ID", true, true),
            ("full endpoint", "https://TOKENHUB.TENCENTMAAS.COM:443/v1/chat/completions", "openai", "", &auto, "tokenhub", "X-Session-ID", true, true),
            ("tokenhub unverified responses", "https://tokenhub.tencentmaas.com/v1", "openai-responses", "", &auto, "unknown", "", false, false),
            ("openrouter messages", "https://openrouter.ai/api", "anthropic", "", &auto, "openrouter", "x-session-id", false, false),
            ("fireworks", "https://api.fireworks.ai/inference/v1", "openai", "", &auto, "fireworks", "x-session-affinity", false, false),
            ("ark", "https://ark.cn-beijing.volces.com/api/v3", "openai-responses", "", &auto, "ark", "", true, false),
            ("opencode", "https://opencode.ai/inference/go/anthropic", "anthropic", "", &auto, "opencode", "x-opencode-session", false, false),
            ("legacy opencode deferred", "https://opencode.ai/zen/v1", "openai", "", &auto, "unknown", "", false, false),
            ("path boundary", "https://openrouter.ai/api-other", "openai", "", &auto, "unknown", "", false, false),
            ("suffix spoof", "https://openrouter.ai.example.org/api", "openai", "", &auto, "unknown", "", false, false),
            ("path spoof", "https://example.org/openrouter.ai/api", "openai", "", &auto, "unknown", "", false, false),
            ("userinfo spoof", "https://openrouter.ai@example.org/api", "openai", "", &auto, "unknown", "", false, false),
            ("port", "https://openrouter.ai:8443/api", "openai", "", &auto, "unknown", "", false, false),
        ];
        for (name, url, fmt, hdr, opts, plat, want_hdr, key, rec) in cases {
            let p = resolve(url, fmt, hdr, opts).unwrap();
            assert_eq!(p.platform, plat, "{name}");
            assert_eq!(p.session_header, want_hdr, "{name}");
            assert_eq!(p.prompt_cache_key, key, "{name}");
            assert_eq!(p.recover_session, rec, "{name}");
        }

        let extra_cases = [
            ("private explicit", "http://localhost:9000/v1", "openai", "X-Custom", Options { prompt_cache_key_mode: SESSION.into(), ..Default::default() }, "unknown", "X-Custom", true, false),
            ("off independent", "https://tokenhub.tencentmaas.com/v1", "openai", "", Options { session_header_mode: OFF.into(), prompt_cache_key_mode: AUTO.into(), ..Default::default() }, "tokenhub", "", true, false),
            ("cache off independent", "https://tokenhub.tencentmaas.com/v1", "openai", "X-Session-ID", Options { prompt_cache_key_mode: OFF.into(), ..Default::default() }, "tokenhub", "X-Session-ID", false, false),
            ("recovery off", "https://tokenhub.tencentmaas.com/v1", "openai", "", Options { session_header_mode: AUTO.into(), session_recovery_mode: OFF.into(), prompt_cache_key_mode: AUTO.into() }, "tokenhub", "X-Session-ID", true, false),
            ("custom override", "https://tokenhub.tencentmaas.com/v1", "openai", "X-Other", Options { session_recovery_mode: AUTO.into(), prompt_cache_key_mode: AUTO.into(), ..Default::default() }, "tokenhub", "X-Other", true, false),
            ("auto ignores retained name", "https://tokenhub.tencentmaas.com/v1", "openai", "X-Other", auto.clone(), "tokenhub", "X-Session-ID", true, true),
            ("zero options", "https://tokenhub.tencentmaas.com/v1", "openai", "", Options::default(), "tokenhub", "", false, false),
            ("cache off only", "https://tokenhub.tencentmaas.com/v1", "openai", "", Options { prompt_cache_key_mode: OFF.into(), ..Default::default() }, "tokenhub", "", false, false),
            ("cache auto only", "https://tokenhub.tencentmaas.com/v1", "openai", "", Options { prompt_cache_key_mode: AUTO.into(), ..Default::default() }, "tokenhub", "", true, false),
            ("header auto only", "https://tokenhub.tencentmaas.com/v1", "openai", "", Options { session_header_mode: AUTO.into(), ..Default::default() }, "tokenhub", "X-Session-ID", false, false),
            ("recovery auto only", "https://tokenhub.tencentmaas.com/v1", "openai", "", Options { session_recovery_mode: AUTO.into(), ..Default::default() }, "tokenhub", "", false, false),
        ];
        for (name, url, fmt, hdr, opts, plat, want_hdr, key, rec) in extra_cases {
            let p = resolve(url, fmt, hdr, &opts).unwrap();
            assert_eq!(p.platform, plat, "{name}");
            assert_eq!(p.session_header, want_hdr, "{name}");
            assert_eq!(p.prompt_cache_key, key, "{name}");
            assert_eq!(p.recover_session, rec, "{name}");
        }
    }

    #[test]
    fn test_invalid_settings() {
        for h in ["", "bad header", "Authorization", "X-Api-Key", "Host", "Content-Length"] {
            assert!(
                Options {
                    session_header_mode: CUSTOM.into(),
                    ..Default::default()
                }
                .normalize(h)
                .is_err(),
                "accepted custom header {h:?}"
            );
        }
        assert!(resolve(
            "https://example.org",
            "anthropic",
            "",
            &Options {
                prompt_cache_key_mode: SESSION.into(),
                ..Default::default()
            }
        )
        .is_err());
    }
}
