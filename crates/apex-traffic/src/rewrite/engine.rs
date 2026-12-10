use std::collections::{BTreeMap, HashMap, HashSet};

use regex::Regex;

use crate::crypto_util::canonical_header_key;
use super::compile::Set;
use super::rule::{
    action_class, body_allowed_for_status, parse_path_query, CompiledAction, CompiledHeaderMatcher,
    CompiledRule, Phase, ACTION_DELETE_HEADER, ACTION_REPLACE_BODY, ACTION_REPLACE_HEADER,
    ACTION_REPLACE_URL, ACTION_SET_BODY, ACTION_SET_HEADER, ACTION_SET_METHOD,
    ACTION_SET_PATH_QUERY, ACTION_SET_STATUS, CLASS_BODY, CLASS_DELETE_HEADER, CLASS_HEADER,
    CLASS_TARGET, MAX_BODY_SIZE, MAX_EXPANSION,
};
use super::trace::{
    fingerprint_keyed, sha256_hex_digest, TraceLine, ERR_CLASS_EXPANSION, ERR_CLASS_INVALID_URL,
    ERR_CLASS_PANIC, OUTCOME_APPLIED, OUTCOME_ERROR, OUTCOME_SKIPPED, REASON_BINARY,
    REASON_BODY_TOO_LARGE, REASON_CONNECTION_HEADER, REASON_CONTENT_ENCODING,
    REASON_NO_BODY_ALLOWED, REASON_STREAM,
};

pub type HeaderMap = BTreeMap<String, Vec<String>>;

pub fn header_values<'a>(h: &'a HeaderMap, name: &str) -> Vec<&'a str> {
    let ck = canonical_header_key(name);
    if let Some(vs) = h.get(&ck) {
        return vs.iter().map(|s| s.as_str()).collect();
    }
    for (k, vs) in h {
        if k.eq_ignore_ascii_case(name) {
            return vs.iter().map(|s| s.as_str()).collect();
        }
    }
    Vec::new()
}

pub fn header_get(h: &HeaderMap, name: &str) -> String {
    header_values(h, name).into_iter().next().unwrap_or("").to_string()
}

pub fn header_set(h: &mut HeaderMap, name: &str, val: String) {
    let ck = canonical_header_key(name);
    h.retain(|k, _| !k.eq_ignore_ascii_case(&ck));
    h.insert(ck, vec![val]);
}

pub fn header_del(h: &mut HeaderMap, name: &str) {
    h.retain(|k, _| !k.eq_ignore_ascii_case(name));
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct Request {
    pub method: String,
    pub url: String,
    pub host: String,
    pub path_query: String,
    pub header: HeaderMap,
    pub body: Vec<u8>,
}

impl Request {
    pub fn request_uri(&self) -> String {
        if !self.path_query.is_empty() {
            return self.path_query.clone();
        }
        if let Ok(u) = url::Url::parse(&self.url) {
            let mut uri = u.path().to_string();
            if let Some(q) = u.query() {
                uri.push('?');
                uri.push_str(q);
            }
            return uri;
        }
        "/".to_string()
    }

    pub fn hostname(&self) -> String {
        if !self.host.is_empty() {
            return self.host.clone();
        }
        if let Ok(u) = url::Url::parse(&self.url) {
            return u.host_str().unwrap_or("").to_string();
        }
        String::new()
    }

    pub fn set_request_uri(&mut self, pq: &str) {
        self.path_query = pq.to_string();
        if let Ok(mut u) = url::Url::parse(&self.url) {
            if let Some((p, q)) = pq.split_once('?') {
                u.set_path(p);
                u.set_query(Some(q));
            } else {
                u.set_path(pq);
                u.set_query(None);
            }
            self.url = u.to_string();
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Response {
    pub status: i32,
    pub header: HeaderMap,
    pub body: Vec<u8>,
}

pub struct Input {
    pub request: Request,
    pub response: Response,
    pub stream: bool,
    pub is_binary: Option<Box<dyn Fn(&str, &[u8]) -> bool + Send + Sync>>,
}

impl Default for Input {
    fn default() -> Self {
        Self {
            request: Request::default(),
            response: Response::default(),
            stream: false,
            is_binary: None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Result {
    pub request: Request,
    pub response: Response,
    pub changed: bool,
    pub lines: Vec<TraceLine>,
    pub tainted: HashMap<String, bool>,
}

const FIELD_METHOD: &str = "method";
const FIELD_URL: &str = "url";
const FIELD_BODY: &str = "body";
const FIELD_STATUS: &str = "status";

pub const BODY_DEPENDENT_HEADERS: &[&str] =
    &["Content-Length", "Etag", "Content-Md5", "Content-Encoding"];

#[derive(Clone)]
pub(crate) struct State {
    pub req: Request,
    pub resp: Response,
}

struct Run<'a> {
    set: &'a Set,
    phase: Phase,
    input: &'a Input,
    st: State,
    tainted: HashMap<String, bool>,
    seen: HashSet<i64>,
    lines: Vec<TraceLine>,
    changed: bool,
}

impl Set {
    pub fn apply(&self, phase: Phase, input: Input) -> Result {
        let mut res = Result {
            request: input.request.clone(),
            response: input.response.clone(),
            ..Default::default()
        };
        if self.len(phase) == 0 {
            return res;
        }
        let mut x = Run {
            set: self,
            phase,
            input: &input,
            st: State {
                req: input.request.clone(),
                resp: input.response.clone(),
            },
            tainted: HashMap::new(),
            seen: HashSet::new(),
            lines: Vec::new(),
            changed: false,
        };
        let upgrade = !header_values(&input.request.header, "Upgrade").is_empty();
        for r in self.rules(phase) {
            x.apply_rule(r, upgrade);
        }
        let mut last = None;
        for (i, l) in x.lines.iter().enumerate() {
            if l.field == FIELD_BODY && l.outcome == OUTCOME_APPLIED {
                last = Some(i);
            }
        }
        for (i, l) in x.lines.iter_mut().enumerate() {
            if l.field == FIELD_BODY && Some(i) != last {
                l.after = None;
            }
        }
        res.lines = x.lines;
        res.tainted = x.tainted;
        if x.changed {
            res.changed = true;
            res.request = x.st.req;
            res.response = x.st.resp;
        }
        res
    }
}

impl<'a> Run<'a> {
    fn apply_rule(&mut self, r: &CompiledRule, upgrade: bool) {
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if !r.match_head(&self.st) {
                return Ok(());
            }
            if upgrade {
                self.skip(r, REASON_STREAM);
                return Ok(());
            }
            if let Some(reason) = self.ineligible(r) {
                self.skip(r, reason);
                return Ok(());
            }
            if !r.match_body(&self.st) {
                return Ok(());
            }
            if r.writes_connection_header(self.cur_header(&self.st)) {
                self.skip(r, REASON_CONNECTION_HEADER);
                return Ok(());
            }
            let mut w = Work {
                set: self.set,
                phase: self.phase,
                tainted: &self.tainted,
                st: self.st.clone(),
                lines: Vec::new(),
                taint: Vec::new(),
            };
            for a in &r.actions {
                if let Err(class) = w.exec(a) {
                    return Err((a.typ.clone(), a.field(), class));
                }
            }
            if w.lines.is_empty() {
                return Ok(());
            }
            let w_st = w.st;
            let w_taint = w.taint;
            let w_lines = w.lines;
            self.st = w_st;
            self.changed = true;
            for f in w_taint {
                self.tainted.insert(f, true);
            }
            for l in w_lines {
                self.emit(r, l);
            }
            Ok(())
        }));
        match outcome {
            Ok(Ok(())) => {}
            Ok(Err((act, fld, class))) => self.fail(r, &act, &fld, class),
            Err(_) => self.fail(r, "", "", ERR_CLASS_PANIC),
        }
    }

    fn cur_header<'b>(&self, st: &'b State) -> &'b HeaderMap {
        match self.phase {
            Phase::Request => &st.req.header,
            Phase::Response => &st.resp.header,
        }
    }

    fn skip(&mut self, r: &CompiledRule, reason: &str) {
        self.emit(
            r,
            TraceLine {
                outcome: OUTCOME_SKIPPED.to_string(),
                reason: reason.to_string(),
                ..Default::default()
            },
        );
    }

    fn fail(&mut self, r: &CompiledRule, action: &str, field: &str, class: &str) {
        if let Some(ref log) = self.set.errors {
            log.record(r.id, class);
        }
        self.emit(
            r,
            TraceLine {
                action: action.to_string(),
                field: field.to_string(),
                outcome: OUTCOME_ERROR.to_string(),
                reason: class.to_string(),
                ..Default::default()
            },
        );
    }

    fn emit(&mut self, r: &CompiledRule, mut l: TraceLine) {
        l.phase = self.phase;
        l.rule_id = r.id;
        if self.seen.insert(r.id) {
            l.rule_snapshot = r.snapshot.clone();
        }
        self.lines.push(l);
    }

    fn ineligible(&self, r: &CompiledRule) -> Option<&'static str> {
        if r.resp_body {
            if self.input.stream {
                return Some(REASON_STREAM);
            }
            if self.st.req.method == "HEAD" || !body_allowed_for_status(self.st.resp.status) {
                return Some(REASON_NO_BODY_ALLOWED);
            }
            if let Some(reason) = self.body_ineligible(&self.st.resp.header, &self.st.resp.body) {
                return Some(reason);
            }
        }
        if r.req_body {
            return self.body_ineligible(&self.st.req.header, &self.st.req.body);
        }
        None
    }

    fn body_ineligible(&self, h: &HeaderMap, body: &[u8]) -> Option<&'static str> {
        if body.len() > MAX_BODY_SIZE {
            return Some(REASON_BODY_TOO_LARGE);
        }
        let ce = header_get(h, "Content-Encoding");
        let ce = ce.trim();
        if !ce.is_empty() && !ce.eq_ignore_ascii_case("identity") {
            return Some(REASON_CONTENT_ENCODING);
        }
        let ct = header_get(h, "Content-Type");
        let is_bin = match self.input.is_binary {
            Some(ref f) => f(&ct, body),
            None => nul_in_head(&ct, body),
        };
        if is_bin {
            return Some(REASON_BINARY);
        }
        None
    }
}

fn nul_in_head(_ct: &str, body: &[u8]) -> bool {
    let n = body.len().min(512);
    body[..n].contains(&0)
}

impl CompiledRule {
    pub(crate) fn match_head(&self, st: &State) -> bool {
        if let Some(ref methods) = self.methods {
            if !methods.contains(&st.req.method.to_ascii_uppercase()) {
                return false;
            }
        }
        if !self.host.is_empty() {
            let h = st.req.hostname().to_ascii_lowercase();
            if self.host_glob {
                if h.len() == self.host.len() || !h.ends_with(&self.host) {
                    return false;
                }
            } else if h != self.host {
                return false;
            }
        }
        if !self.status.is_empty()
            && !self
                .status
                .iter()
                .any(|s| st.resp.status >= s.lo && st.resp.status < s.hi)
        {
            return false;
        }
        if !match_headers(&self.headers, &st.req.header)
            || !match_headers(&self.resp_headers, &st.resp.header)
        {
            return false;
        }
        match self.url_re {
            Some(ref re) => re.is_match(&st.req.request_uri()),
            None => true,
        }
    }

    pub(crate) fn match_body(&self, st: &State) -> bool {
        if let Some(ref re) = self.body_re {
            let s = String::from_utf8_lossy(&st.req.body);
            if !re.is_match(&s) {
                return false;
            }
        }
        if let Some(ref re) = self.resp_body_re {
            let s = String::from_utf8_lossy(&st.resp.body);
            if !re.is_match(&s) {
                return false;
            }
        }
        true
    }

    fn writes_connection_header(&self, h: &HeaderMap) -> bool {
        for v in header_values(h, "Connection") {
            for token in v.split(',') {
                let name = canonical_header_key(token.trim());
                if !name.is_empty() && self.actions.iter().any(|a| a.name == name) {
                    return true;
                }
            }
        }
        false
    }
}

fn match_headers(ms: &[CompiledHeaderMatcher], h: &HeaderMap) -> bool {
    for m in ms {
        let values = header_values(h, &m.name);
        if values.is_empty() {
            return false;
        }
        if let Some(ref re) = m.re {
            if !values.iter().any(|v| re.is_match(v)) {
                return false;
            }
        }
    }
    true
}

impl CompiledAction {
    fn field(&self) -> String {
        match action_class(&self.typ) {
            CLASS_TARGET => {
                if self.typ == ACTION_SET_METHOD {
                    FIELD_METHOD.to_string()
                } else {
                    FIELD_URL.to_string()
                }
            }
            CLASS_DELETE_HEADER | CLASS_HEADER => format!("header:{}", self.name),
            CLASS_BODY => FIELD_BODY.to_string(),
            _ => FIELD_STATUS.to_string(),
        }
    }
}

struct Work<'a> {
    set: &'a Set,
    phase: Phase,
    tainted: &'a HashMap<String, bool>,
    st: State,
    lines: Vec<TraceLine>,
    taint: Vec<String>,
}

impl<'a> Work<'a> {
    fn exec(&mut self, a: &CompiledAction) -> std::result::Result<(), &'static str> {
        match a.typ.as_str() {
            ACTION_SET_METHOD => {
                let old = self.st.req.method.clone();
                if old != a.value {
                    self.note(a, old.as_bytes(), true, a.value.as_bytes(), true);
                    self.st.req.method = a.value.clone();
                }
            }
            ACTION_SET_PATH_QUERY | ACTION_REPLACE_URL => {
                let before = self.st.req.request_uri();
                let after = if a.typ == ACTION_REPLACE_URL {
                    let re = a.re.as_ref().unwrap();
                    let out = expand_replace(re, before.as_bytes(), &a.value)
                        .ok_or(ERR_CLASS_EXPANSION)?;
                    String::from_utf8_lossy(&out).to_string()
                } else {
                    a.value.clone()
                };
                if after == before {
                    return Ok(());
                }
                if !parse_path_query(&after) {
                    return Err(ERR_CLASS_INVALID_URL);
                }
                self.st.req.set_request_uri(&after);
                let new_uri = self.st.req.request_uri();
                self.note(a, before.as_bytes(), true, new_uri.as_bytes(), true);
            }
            ACTION_DELETE_HEADER | ACTION_SET_HEADER | ACTION_REPLACE_HEADER => {
                let old: Vec<String> = {
                    let h = self.cur_header();
                    header_values(h, &a.name).into_iter().map(|s| s.to_string()).collect()
                };
                let mut next: Vec<String> = Vec::new();
                match a.typ.as_str() {
                    ACTION_SET_HEADER => next.push(a.value.clone()),
                    ACTION_REPLACE_HEADER => {
                        let re = a.re.as_ref().unwrap();
                        for v in &old {
                            let out = expand_replace(re, v.as_bytes(), &a.value)
                                .ok_or(ERR_CLASS_EXPANSION)?;
                            next.push(String::from_utf8_lossy(&out).to_string());
                        }
                    }
                    _ => {}
                }
                if old == next {
                    return Ok(());
                }
                let before_s = old.join("\n");
                let after_s = next.join("\n");
                self.note(
                    a,
                    before_s.as_bytes(),
                    !old.is_empty(),
                    after_s.as_bytes(),
                    !next.is_empty(),
                );
                let h = self.cur_header_mut();
                if next.is_empty() {
                    header_del(h, &a.name);
                } else {
                    h.retain(|k, _| !k.eq_ignore_ascii_case(&a.name));
                    h.insert(a.name.clone(), next);
                }
            }
            ACTION_SET_BODY | ACTION_REPLACE_BODY => {
                let body_before = self.cur_body().to_vec();
                let next = if a.typ == ACTION_REPLACE_BODY {
                    let re = a.re.as_ref().unwrap();
                    expand_replace(re, &body_before, &a.value).ok_or(ERR_CLASS_EXPANSION)?
                } else {
                    a.value.as_bytes().to_vec()
                };
                if body_before == next {
                    return Ok(());
                }
                self.note(a, &body_before, true, &next, true);
                *self.cur_body_mut() = next;
                let h = self.cur_header_mut();
                for name in BODY_DEPENDENT_HEADERS {
                    header_del(h, name);
                }
            }
            ACTION_SET_STATUS => {
                let old = self.st.resp.status;
                if old != a.status {
                    let old_s = old.to_string();
                    self.note(a, old_s.as_bytes(), true, a.value.as_bytes(), true);
                    self.st.resp.status = a.status;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn cur_header(&self) -> &HeaderMap {
        match self.phase {
            Phase::Request => &self.st.req.header,
            Phase::Response => &self.st.resp.header,
        }
    }

    fn cur_header_mut(&mut self) -> &mut HeaderMap {
        match self.phase {
            Phase::Request => &mut self.st.req.header,
            Phase::Response => &mut self.st.resp.header,
        }
    }

    fn cur_body(&self) -> &[u8] {
        match self.phase {
            Phase::Request => &self.st.req.body,
            Phase::Response => &self.st.resp.body,
        }
    }

    fn cur_body_mut(&mut self) -> &mut Vec<u8> {
        match self.phase {
            Phase::Request => &mut self.st.req.body,
            Phase::Response => &mut self.st.resp.body,
        }
    }

    fn hash(&self, b: &[u8], secret: bool) -> String {
        if secret {
            fingerprint_keyed(&self.set.trace_key, b)
        } else {
            sha256_hex_digest(b)
        }
    }

    fn note(
        &mut self,
        a: &CompiledAction,
        before: &[u8],
        had_before: bool,
        after: &[u8],
        has_after: bool,
    ) {
        let field = a.field();
        let tainted = self.tainted.get(&field).copied().unwrap_or(false)
            || self.taint.iter().any(|f| f == &field);
        let secret = tainted || a.sensitive;
        let mut l = TraceLine {
            action: a.typ.clone(),
            field: field.clone(),
            outcome: OUTCOME_APPLIED.to_string(),
            ..Default::default()
        };
        if had_before {
            l.before_hash = self.hash(before, tainted);
        }
        if has_after {
            l.after_hash = self.hash(after, secret);
            if !secret {
                l.after = Some(after.to_vec());
            }
        }
        if a.sensitive && !tainted {
            self.taint.push(field);
        }
        self.lines.push(l);
    }
}

fn expand_replace(re: &Regex, src: &[u8], template: &str) -> Option<Vec<u8>> {
    let src_str = String::from_utf8_lossy(src);
    let mut out = String::new();
    let mut last = 0usize;
    let mut matched = false;
    for caps in re.captures_iter(&src_str) {
        matched = true;
        let m = caps.get(0).unwrap();
        out.push_str(&src_str[last..m.start()]);
        caps.expand(template, &mut out);
        last = m.end();
        if out.len() > MAX_EXPANSION {
            return None;
        }
    }
    if !matched {
        return Some(src.to_vec());
    }
    out.push_str(&src_str[last..]);
    if out.len() > MAX_EXPANSION {
        return None;
    }
    Some(out.into_bytes())
}
