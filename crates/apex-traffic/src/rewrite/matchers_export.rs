use super::engine::{header_values, HeaderMap, Request, Response, State, BODY_DEPENDENT_HEADERS};
use super::rule::{
    body_allowed_for_status, header_target, header_value, parse_path_query, valid_token,
    CompiledRule, Matchers, Phase,
};
use super::trace::{fingerprint_keyed, sha256_hex_digest};
use crate::crypto_util::canonical_header_key;

#[derive(Debug, Clone)]
pub struct CompiledMatchers {
    r: CompiledRule,
}

impl CompiledMatchers {
    pub fn compile(phase: Phase, m: &Matchers) -> Result<Self, String> {
        let mut r = CompiledRule {
            id: 0,
            phase,
            snapshot: String::new(),
            methods: None,
            host: String::new(),
            host_glob: false,
            url_re: None,
            headers: Vec::new(),
            body_re: None,
            status: Vec::new(),
            resp_headers: Vec::new(),
            resp_body_re: None,
            actions: Vec::new(),
            req_body: false,
            resp_body: false,
        };
        r.compile_matchers(m)?;
        Ok(Self { r })
    }

    pub fn match_head(&self, req: &Request, resp: &Response) -> bool {
        self.r.match_head(&State {
            req: req.clone(),
            resp: resp.clone(),
        })
    }

    pub fn match_body(&self, req: &Request, resp: &Response) -> bool {
        self.r.match_body(&State {
            req: req.clone(),
            resp: resp.clone(),
        })
    }
}

pub fn validate_header_target(name: &str) -> Result<String, String> {
    header_target(name)
}

pub fn validate_header_value(v: &str) -> Result<(), String> {
    header_value(v)
}

pub fn is_valid_token(s: &str) -> bool {
    valid_token(s)
}

pub fn is_valid_path_query(s: &str) -> bool {
    parse_path_query(s)
}

pub fn is_body_allowed_for_status(status: i32) -> bool {
    body_allowed_for_status(status)
}

pub fn body_dependent_headers() -> &'static [&'static str] {
    BODY_DEPENDENT_HEADERS
}

pub fn sha256_hex(b: &[u8]) -> String {
    sha256_hex_digest(b)
}

pub fn fingerprint(key: &[u8], b: &[u8]) -> String {
    fingerprint_keyed(key, b)
}

pub fn has_connection_header(h: &HeaderMap, canonical_name: &str) -> bool {
    for v in header_values(h, "Connection") {
        for part in v.split(',') {
            let trimmed = part.trim_matches(|c| c == ' ' || c == '\t');
            if !trimmed.is_empty() && canonical_header_key(trimmed) == canonical_name {
                return true;
            }
        }
    }
    false
}
