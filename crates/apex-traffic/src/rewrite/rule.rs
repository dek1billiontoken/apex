use std::collections::HashSet;

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::crypto_util::canonical_header_key;
use super::trace::rule_snapshot;

pub const MAX_BODY_SIZE: usize = 1 << 20;
pub const MAX_PATTERN_SIZE: usize = 1 << 10;
pub const MAX_VALUE_SIZE: usize = 1 << 20;
pub const MAX_EXPANSION: usize = 1 << 20;
pub const SNAPSHOT_VALUE_MAX: usize = 4 << 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    #[default]
    Request,
    Response,
}

impl Phase {
    pub fn as_str(&self) -> &'static str {
        match self {
            Phase::Request => "request",
            Phase::Response => "response",
        }
    }
}

pub const ACTION_SET_METHOD: &str = "set_method";
pub const ACTION_SET_PATH_QUERY: &str = "set_path_query";
pub const ACTION_REPLACE_URL: &str = "replace_url";
pub const ACTION_DELETE_HEADER: &str = "delete_header";
pub const ACTION_SET_HEADER: &str = "set_header";
pub const ACTION_REPLACE_HEADER: &str = "replace_header";
pub const ACTION_SET_BODY: &str = "set_body";
pub const ACTION_REPLACE_BODY: &str = "replace_body";
pub const ACTION_SET_STATUS: &str = "set_status";

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct HeaderMatcher {
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub value_regex: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Matchers {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub url_regex: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<HeaderMatcher>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub body_regex: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub status: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resp_headers: Vec<HeaderMatcher>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub resp_body_regex: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Action {
    #[serde(rename = "type")]
    pub typ: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub regex: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub value: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sensitive: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Rule {
    pub id: i64,
    pub name: String,
    pub enabled: bool,
    pub phase: Phase,
    pub priority: i32,
    pub matchers: Matchers,
    pub actions: Vec<Action>,
    #[serde(default)]
    pub note: String,
}

pub fn validate(r: &Rule) -> Result<(), String> {
    compile_rule(r).map(|_| ())
}

#[derive(Debug, Clone)]
pub(crate) struct CompiledHeaderMatcher {
    pub name: String,
    pub re: Option<Regex>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct StatusRange {
    pub lo: i32,
    pub hi: i32,
}

#[derive(Debug, Clone)]
pub(crate) struct CompiledAction {
    pub typ: String,
    pub name: String,
    pub re: Option<Regex>,
    pub value: String,
    pub status: i32,
    pub sensitive: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct CompiledRule {
    pub id: i64,
    pub phase: Phase,
    pub snapshot: String,
    pub methods: Option<HashSet<String>>,
    pub host: String,
    pub host_glob: bool,
    pub url_re: Option<Regex>,
    pub headers: Vec<CompiledHeaderMatcher>,
    pub body_re: Option<Regex>,
    pub status: Vec<StatusRange>,
    pub resp_headers: Vec<CompiledHeaderMatcher>,
    pub resp_body_re: Option<Regex>,
    pub actions: Vec<CompiledAction>,
    pub req_body: bool,
    pub resp_body: bool,
}

pub(crate) const CLASS_TARGET: u8 = 0;
pub(crate) const CLASS_DELETE_HEADER: u8 = 1;
pub(crate) const CLASS_HEADER: u8 = 2;
pub(crate) const CLASS_BODY: u8 = 3;
pub(crate) const CLASS_STATUS: u8 = 4;

pub(crate) fn action_class(typ: &str) -> u8 {
    match typ {
        ACTION_SET_METHOD | ACTION_SET_PATH_QUERY | ACTION_REPLACE_URL => CLASS_TARGET,
        ACTION_DELETE_HEADER => CLASS_DELETE_HEADER,
        ACTION_SET_HEADER | ACTION_REPLACE_HEADER => CLASS_HEADER,
        ACTION_SET_BODY | ACTION_REPLACE_BODY => CLASS_BODY,
        _ => CLASS_STATUS,
    }
}

pub(crate) fn compile_rule(r: &Rule) -> Result<CompiledRule, String> {
    if r.name.trim().is_empty() {
        return Err("name cannot be empty".to_string());
    }
    let mut c = CompiledRule {
        id: r.id,
        phase: r.phase,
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
    c.compile_matchers(&r.matchers)?;
    if r.actions.is_empty() {
        return Err("a rule needs at least one action".to_string());
    }
    let mut body_action = false;
    for (i, a) in r.actions.iter().enumerate() {
        let ca = compile_action(r.phase, a)
            .map_err(|e| format!("action {} ({}): {e}", i + 1, a.typ))?;
        if action_class(&ca.typ) == CLASS_BODY {
            body_action = true;
        }
        c.actions.push(ca);
    }
    c.actions.sort_by_key(|a| action_class(&a.typ));
    if r.phase == Phase::Request {
        c.req_body = c.body_re.is_some() || body_action;
    } else {
        c.req_body = c.body_re.is_some();
        c.resp_body = c.resp_body_re.is_some() || body_action;
    }
    c.snapshot = rule_snapshot(r);
    Ok(c)
}

impl CompiledRule {
    pub(crate) fn compile_matchers(&mut self, m: &Matchers) -> Result<(), String> {
        if self.phase == Phase::Request
            && (!m.status.is_empty() || !m.resp_headers.is_empty() || !m.resp_body_regex.is_empty())
        {
            return Err("status, resp_headers and resp_body_regex are response-phase matchers".to_string());
        }
        if !m.methods.is_empty() {
            let mut set = HashSet::new();
            for method in &m.methods {
                if !valid_token(method) {
                    return Err("methods: invalid method".to_string());
                }
                set.insert(method.to_ascii_uppercase());
            }
            self.methods = Some(set);
        }
        if !m.host.is_empty() {
            let (h, glob) = compile_host(&m.host)?;
            self.host = h;
            self.host_glob = glob;
        }
        self.url_re = compile_pattern("url_regex", &m.url_regex)?;
        self.headers = compile_header_matchers("headers", &m.headers)?;
        self.body_re = compile_pattern("body_regex", &m.body_regex)?;
        for s in &m.status {
            let sr = parse_status(s)
                .ok_or_else(|| format!("status: {:?} is neither a code (404) nor a class (4xx)", s))?;
            self.status.push(sr);
        }
        self.resp_headers = compile_header_matchers("resp_headers", &m.resp_headers)?;
        self.resp_body_re = compile_pattern("resp_body_regex", &m.resp_body_regex)?;
        Ok(())
    }
}

fn compile_host(h: &str) -> Result<(String, bool), String> {
    let mut h = h.trim().to_ascii_lowercase();
    let mut glob = false;
    if let Some(rest) = h.strip_prefix("*.") {
        h = format!(".{rest}");
        glob = true;
    }
    let bare = h.strip_prefix('.').unwrap_or(&h);
    if bare.is_empty() || h.contains('*') || h.contains('/') || h.contains(' ') || h.contains('\t') {
        return Err("host: use an exact host name or a suffix glob such as *.example.com".to_string());
    }
    if has_host_port(&h) {
        return Err("host: a host name without port is expected".to_string());
    }
    Ok((h, glob))
}

fn has_host_port(h: &str) -> bool {
    if h.starts_with('[') {
        return h.contains("]:");
    }
    if let Some(colon) = h.rfind(':') {
        return !h[..colon].contains(':');
    }
    false
}

fn compile_pattern(field: &str, expr: &str) -> Result<Option<Regex>, String> {
    if expr.is_empty() {
        return Ok(None);
    }
    if expr.len() > MAX_PATTERN_SIZE {
        return Err(format!("{field}: pattern longer than {MAX_PATTERN_SIZE} bytes"));
    }
    Regex::new(expr).map(Some).map_err(|e| format!("{field}: {e}"))
}

fn compile_header_matchers(field: &str, input: &[HeaderMatcher]) -> Result<Vec<CompiledHeaderMatcher>, String> {
    let mut out = Vec::with_capacity(input.len());
    for h in input {
        if !valid_token(&h.name) {
            return Err(format!("{field}: invalid header name"));
        }
        let re = compile_pattern(field, &h.value_regex)?;
        out.push(CompiledHeaderMatcher {
            name: canonical_header_key(&h.name),
            re,
        });
    }
    Ok(out)
}

fn parse_status(s: &str) -> Option<StatusRange> {
    let s = s.trim().to_ascii_lowercase();
    let b = s.as_bytes();
    if b.len() != 3 || b[0] < b'1' || b[0] > b'5' {
        return None;
    }
    if &b[1..] == b"xx" {
        let lo = ((b[0] - b'0') as i32) * 100;
        return Some(StatusRange { lo, hi: lo + 100 });
    }
    let n: i32 = s.parse().ok()?;
    Some(StatusRange { lo: n, hi: n + 1 })
}

fn compile_action(phase: Phase, a: &Action) -> Result<CompiledAction, String> {
    let mut ca = CompiledAction {
        typ: a.typ.clone(),
        name: String::new(),
        re: None,
        value: a.value.clone(),
        status: 0,
        sensitive: a.sensitive,
    };
    if a.value.len() > MAX_VALUE_SIZE {
        return Err(format!("value longer than {MAX_VALUE_SIZE} bytes"));
    }
    match a.typ.as_str() {
        ACTION_SET_METHOD | ACTION_SET_PATH_QUERY | ACTION_REPLACE_URL => {
            if phase != Phase::Request {
                return Err("request-phase action".to_string());
            }
        }
        ACTION_SET_STATUS => {
            if phase != Phase::Response {
                return Err("response-phase action".to_string());
            }
        }
        _ => {}
    }
    match a.typ.as_str() {
        ACTION_SET_METHOD => {
            if !valid_token(&a.value) || a.value.eq_ignore_ascii_case("CONNECT") {
                return Err("value must be an HTTP method other than CONNECT".to_string());
            }
        }
        ACTION_SET_PATH_QUERY => {
            if !parse_path_query(&a.value) {
                return Err("value must start with / and be a valid request URI".to_string());
            }
        }
        ACTION_REPLACE_URL | ACTION_REPLACE_BODY => {
            ca.re = required_pattern(&a.regex)?;
        }
        ACTION_DELETE_HEADER => {
            ca.name = header_target(&a.name)?;
        }
        ACTION_SET_HEADER => {
            ca.name = header_target(&a.name)?;
            header_value(&a.value)?;
        }
        ACTION_REPLACE_HEADER => {
            ca.name = header_target(&a.name)?;
            ca.re = required_pattern(&a.regex)?;
            header_value(&a.value)?;
        }
        ACTION_SET_BODY => {}
        ACTION_SET_STATUS => {
            let n: i32 = a
                .value
                .parse()
                .map_err(|_| "value must be a status from 200 to 599, except 204 and 304".to_string())?;
            if !(200..=599).contains(&n) || !body_allowed_for_status(n) {
                return Err("value must be a status from 200 to 599, except 204 and 304".to_string());
            }
            ca.status = n;
        }
        _ => return Err("unknown action type".to_string()),
    }
    Ok(ca)
}

fn required_pattern(expr: &str) -> Result<Option<Regex>, String> {
    if expr.is_empty() {
        return Err("regex cannot be empty".to_string());
    }
    compile_pattern("regex", expr)
}

pub fn header_target(name: &str) -> Result<String, String> {
    if !valid_token(name) {
        return Err("invalid header name".to_string());
    }
    let c = canonical_header_key(name);
    match c.as_str() {
        "Host" | "Content-Length" | "Transfer-Encoding" | "Connection" | "Keep-Alive" | "Te"
        | "Trailer" | "Expect" | "Upgrade" => {
            return Err(format!("header {c} cannot be rewritten"));
        }
        _ => {}
    }
    if c.starts_with("Proxy-") {
        return Err(format!("header {c} cannot be rewritten"));
    }
    Ok(c)
}

pub fn header_value(v: &str) -> Result<(), String> {
    if v.contains('\r') || v.contains('\n') || v.contains('\0') {
        return Err("value contains a line break or a NUL byte".to_string());
    }
    Ok(())
}

pub fn valid_token(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    s.bytes().all(|c| {
        c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c)
    })
}

pub fn parse_path_query(s: &str) -> bool {
    if !s.starts_with('/') {
        return false;
    }
    if s.contains('\r') || s.contains('\n') || s.contains('\0') || s.contains(' ') {
        return false;
    }
    url::Url::parse(&format!("http://example.invalid{s}")).is_ok()
}

pub fn body_allowed_for_status(status: i32) -> bool {
    !(100..=199).contains(&status) && status != 204 && status != 304
}
