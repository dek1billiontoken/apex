use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::hookvm::{self, Program, RunOptions};
use crate::rewrite::{
    self, body_dependent_headers, fingerprint, has_connection_header, header_del, header_set,
    header_values, is_body_allowed_for_status, is_valid_path_query, is_valid_token, sha256_hex,
    validate_header_target, validate_header_value, CompiledMatchers, HeaderMap, Matchers, Phase,
    TraceLine, OUTCOME_APPLIED, OUTCOME_ERROR, OUTCOME_SKIPPED, REASON_BINARY,
    REASON_BODY_TOO_LARGE, REASON_CONNECTION_HEADER, REASON_CONTENT_ENCODING,
    REASON_NO_BODY_ALLOWED, REASON_STREAM, SOURCE_KIND_HOOK,
};
use crate::store::is_binary_body;

pub const DEFAULT_HOOK_TIMEOUT: Duration = Duration::from_millis(50);

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HookSpec {
    pub id: i64,
    pub name: String,
    pub enabled: bool,
    pub phase: Phase,
    pub priority: i32,
    pub version: i32,
    pub matchers: Matchers,
    pub code: String,
    #[serde(default)]
    pub sensitive: bool,
}

#[derive(Debug, Clone)]
pub struct CompiledHook {
    pub spec: HookSpec,
    pub matchers: CompiledMatchers,
    pub program: Program,
    pub snapshot: String,
}

#[derive(Debug, Clone, Default)]
pub struct HookSet {
    pub request: Vec<Arc<CompiledHook>>,
    pub response: Vec<Arc<CompiledHook>>,
    pub load_errors: HashMap<i64, String>,
    pub trace_key: Vec<u8>,
}

impl HookSet {
    pub fn compile(specs: &[HookSpec], trace_key: Vec<u8>) -> Self {
        let mut hs = Self {
            request: Vec::new(),
            response: Vec::new(),
            load_errors: HashMap::new(),
            trace_key,
        };
        let mut enabled: Vec<HookSpec> = specs.iter().filter(|s| s.enabled).cloned().collect();
        enabled.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
        for spec in enabled {
            match compile_hook(&spec) {
                Err(e) => {
                    hs.load_errors.insert(spec.id, e);
                }
                Ok(ch) => {
                    let ch = Arc::new(ch);
                    match spec.phase {
                        Phase::Request => hs.request.push(ch),
                        Phase::Response => hs.response.push(ch),
                    }
                }
            }
        }
        hs
    }

    pub fn apply_request(
        &self,
        req: &mut rewrite::Request,
        stream: bool,
        tainted: &mut HashMap<String, bool>,
    ) -> (bool, Vec<TraceLine>) {
        if self.request.is_empty() {
            return (false, Vec::new());
        }
        let mut lines = Vec::new();
        let mut changed = false;
        let upgrade = !header_values(&req.header, "Upgrade").is_empty();
        for h in &self.request {
            let dummy_resp = rewrite::Response::default();
            if !h.matchers.match_head(req, &dummy_resp) {
                continue;
            }
            if upgrade || stream {
                lines.push(skip_line(h, REASON_STREAM));
                continue;
            }
            if !h.matchers.match_body(req, &dummy_resp) {
                continue;
            }
            if req.body.len() > rewrite::MAX_BODY_SIZE {
                lines.push(skip_line(h, REASON_BODY_TOO_LARGE));
                continue;
            }
            let ce = crate::rewrite::header_get(&req.header, "Content-Encoding");
            if !ce.trim().is_empty() && !ce.trim().eq_ignore_ascii_case("identity") {
                lines.push(skip_line(h, REASON_CONTENT_ENCODING));
                continue;
            }
            let ct = crate::rewrite::header_get(&req.header, "Content-Type");
            if is_binary_body(&ct, &req.body) {
                lines.push(skip_line(h, REASON_BINARY));
                continue;
            }
            let mut vm_req = to_vm_request(req);
            if let Err(e) = h.program.run_request(&mut vm_req, RunOptions::default()) {
                lines.push(err_line(h, &e.to_string()));
                continue;
            }
            if apply_vm_request_diff(h, req, &vm_req, &self.trace_key, tainted, &mut lines) {
                changed = true;
            }
        }
        (changed, lines)
    }

    pub fn apply_response(
        &self,
        req: &rewrite::Request,
        resp: &mut rewrite::Response,
        stream: bool,
        tainted: &mut HashMap<String, bool>,
    ) -> (bool, Vec<TraceLine>) {
        if self.response.is_empty() {
            return (false, Vec::new());
        }
        let mut lines = Vec::new();
        let mut changed = false;
        let upgrade = !header_values(&req.header, "Upgrade").is_empty();
        for h in &self.response {
            if !h.matchers.match_head(req, resp) {
                continue;
            }
            if upgrade || stream {
                lines.push(skip_line(h, REASON_STREAM));
                continue;
            }
            if req.method == "HEAD" || !is_body_allowed_for_status(resp.status) {
                lines.push(skip_line(h, REASON_NO_BODY_ALLOWED));
                continue;
            }
            if !h.matchers.match_body(req, resp) {
                continue;
            }
            let vm_req = to_vm_request(req);
            let mut vm_resp = hookvm::Response {
                status: resp.status,
                headers: resp.header.clone(),
                body: resp.body.clone(),
            };
            if let Err(e) = h
                .program
                .run_response(&vm_req, &mut vm_resp, RunOptions::default())
            {
                lines.push(err_line(h, &e.to_string()));
                continue;
            }
            if apply_vm_response_diff(h, resp, &vm_resp, &self.trace_key, tainted, &mut lines) {
                changed = true;
            }
        }
        (changed, lines)
    }
}

fn compile_hook(spec: &HookSpec) -> Result<CompiledHook, String> {
    if spec.name.trim().is_empty() {
        return Err("hook name cannot be empty".to_string());
    }
    let matchers = CompiledMatchers::compile(spec.phase, &spec.matchers)?;
    let program = hookvm::compile(spec.phase.as_str(), &spec.code)?;
    let snapshot = serde_json::json!({
        "id": spec.id,
        "name": spec.name,
        "phase": spec.phase,
        "priority": spec.priority,
        "version": spec.version,
        "sensitive": spec.sensitive,
    })
    .to_string();
    Ok(CompiledHook {
        spec: spec.clone(),
        matchers,
        program,
        snapshot,
    })
}

fn to_vm_request(req: &rewrite::Request) -> hookvm::Request {
    let parsed = url::Url::parse(&req.url).ok();
    let scheme = parsed
        .as_ref()
        .map(|u| u.scheme().to_string())
        .unwrap_or_default();
    let host = req.hostname();
    let port = parsed
        .as_ref()
        .and_then(|u| u.port())
        .map(|p| p.to_string())
        .unwrap_or_default();
    let pq = req.request_uri();
    let (path, raw_query) = pq
        .split_once('?')
        .map(|(p, q)| (p.to_string(), q.to_string()))
        .unwrap_or((pq, String::new()));
    hookvm::Request {
        scheme,
        host,
        port,
        method: req.method.clone(),
        path,
        raw_query,
        headers: req.header.clone(),
        body: req.body.clone(),
        ..Default::default()
    }
}

fn hash_val(key: &[u8], b: &[u8], secret: bool) -> String {
    if secret {
        fingerprint(key, b)
    } else {
        sha256_hex(b)
    }
}

fn apply_vm_request_diff(
    h: &CompiledHook,
    req: &mut rewrite::Request,
    vm_req: &hookvm::Request,
    trace_key: &[u8],
    tainted: &mut HashMap<String, bool>,
    lines: &mut Vec<TraceLine>,
) -> bool {
    let mut changed = false;
    let mut first = true;
    #[allow(clippy::too_many_arguments)]
    fn push_line(
        h: &CompiledHook,
        trace_key: &[u8],
        tainted: &mut HashMap<String, bool>,
        lines: &mut Vec<TraceLine>,
        first: &mut bool,
        changed: &mut bool,
        action: &str,
        field: &str,
        before: &[u8],
        after: &[u8],
    ) {
        let t = tainted.get(field).copied().unwrap_or(false);
        let secret = t || h.spec.sensitive;
        let l = TraceLine {
            phase: h.spec.phase,
            source_kind: SOURCE_KIND_HOOK.to_string(),
            hook_id: h.spec.id,
            hook_version: h.spec.version,
            rule_snapshot: if *first {
                *first = false;
                h.snapshot.clone()
            } else {
                String::new()
            },
            action: action.to_string(),
            field: field.to_string(),
            outcome: OUTCOME_APPLIED.to_string(),
            before_hash: hash_val(trace_key, before, t),
            after_hash: hash_val(trace_key, after, secret),
            after: if secret { None } else { Some(after.to_vec()) },
            ..Default::default()
        };
        if h.spec.sensitive {
            tainted.insert(field.to_string(), true);
        }
        lines.push(l);
        *changed = true;
    }

    if vm_req.method != req.method && is_valid_token(&vm_req.method) && !vm_req.method.eq_ignore_ascii_case("CONNECT") {
        let old = req.method.clone();
        req.method = vm_req.method.clone();
        push_line(h, trace_key, tainted, lines, &mut first, &mut changed, "hook_set_method", "method", old.as_bytes(), req.method.as_bytes());
    }
    let new_pq = if vm_req.raw_query.is_empty() {
        vm_req.path.clone()
    } else {
        format!("{}?{}", vm_req.path, vm_req.raw_query)
    };
    let old_pq = req.request_uri();
    if new_pq != old_pq && is_valid_path_query(&new_pq) {
        req.set_request_uri(&new_pq);
        push_line(h, trace_key, tainted, lines, &mut first, &mut changed, "hook_set_url", "url", old_pq.as_bytes(), new_pq.as_bytes());
    }
    if apply_header_diff(h, &mut req.header, &vm_req.headers, trace_key, tainted, lines, &mut first) {
        changed = true;
    }
    if vm_req.body != req.body {
        let old = req.body.clone();
        req.body = vm_req.body.clone();
        for dep in body_dependent_headers() {
            header_del(&mut req.header, dep);
        }
        push_line(h, trace_key, tainted, lines, &mut first, &mut changed, "hook_set_body", "body", &old, &req.body);
    }
    changed
}

fn apply_vm_response_diff(
    h: &CompiledHook,
    resp: &mut rewrite::Response,
    vm_resp: &hookvm::Response,
    trace_key: &[u8],
    tainted: &mut HashMap<String, bool>,
    lines: &mut Vec<TraceLine>,
) -> bool {
    let mut changed = false;
    let mut first = true;
    if vm_resp.status != resp.status && (200..=599).contains(&vm_resp.status) && is_body_allowed_for_status(vm_resp.status) {
        let old = resp.status.to_string();
        let new = vm_resp.status.to_string();
        resp.status = vm_resp.status;
        let t = tainted.get("status").copied().unwrap_or(false);
        let secret = t || h.spec.sensitive;
        lines.push(TraceLine {
            phase: h.spec.phase,
            source_kind: SOURCE_KIND_HOOK.to_string(),
            hook_id: h.spec.id,
            hook_version: h.spec.version,
            rule_snapshot: if first {
                first = false;
                h.snapshot.clone()
            } else {
                String::new()
            },
            action: "hook_set_status".to_string(),
            field: "status".to_string(),
            outcome: OUTCOME_APPLIED.to_string(),
            before_hash: hash_val(trace_key, old.as_bytes(), t),
            after_hash: hash_val(trace_key, new.as_bytes(), secret),
            after: if secret { None } else { Some(new.into_bytes()) },
            ..Default::default()
        });
        changed = true;
    }
    if apply_header_diff(h, &mut resp.header, &vm_resp.headers, trace_key, tainted, lines, &mut first) {
        changed = true;
    }
    if vm_resp.body != resp.body {
        let old = resp.body.clone();
        resp.body = vm_resp.body.clone();
        for dep in body_dependent_headers() {
            header_del(&mut resp.header, dep);
        }
        let t = tainted.get("body").copied().unwrap_or(false);
        let secret = t || h.spec.sensitive;
        lines.push(TraceLine {
            phase: h.spec.phase,
            source_kind: SOURCE_KIND_HOOK.to_string(),
            hook_id: h.spec.id,
            hook_version: h.spec.version,
            rule_snapshot: if first { h.snapshot.clone() } else { String::new() },
            action: "hook_set_body".to_string(),
            field: "body".to_string(),
            outcome: OUTCOME_APPLIED.to_string(),
            before_hash: hash_val(trace_key, &old, t),
            after_hash: hash_val(trace_key, &resp.body, secret),
            after: if secret { None } else { Some(resp.body.clone()) },
            ..Default::default()
        });
        changed = true;
    }
    changed
}

fn apply_header_diff(
    h: &CompiledHook,
    dst: &mut HeaderMap,
    vm_hdrs: &HeaderMap,
    trace_key: &[u8],
    tainted: &mut HashMap<String, bool>,
    lines: &mut Vec<TraceLine>,
    first: &mut bool,
) -> bool {
    let mut changed = false;
    let orig_keys: Vec<String> = dst.keys().cloned().collect();
    for k in orig_keys {
        if !vm_hdrs.contains_key(&k) {
            if let Ok(canon) = validate_header_target(&k) {
                if has_connection_header(dst, &canon) {
                    lines.push(skip_line(h, REASON_CONNECTION_HEADER));
                    continue;
                }
                let old_val = dst.get(&k).map(|v| v.join("\n")).unwrap_or_default();
                header_del(dst, &canon);
                let field = format!("header:{canon}");
                let t = tainted.get(&field).copied().unwrap_or(false);
                lines.push(TraceLine {
                    phase: h.spec.phase,
                    source_kind: SOURCE_KIND_HOOK.to_string(),
                    hook_id: h.spec.id,
                    hook_version: h.spec.version,
                    rule_snapshot: if *first { *first = false; h.snapshot.clone() } else { String::new() },
                    action: "hook_delete_header".to_string(),
                    field,
                    outcome: OUTCOME_APPLIED.to_string(),
                    before_hash: hash_val(trace_key, old_val.as_bytes(), t),
                    ..Default::default()
                });
                changed = true;
            }
        }
    }
    for (k, vs) in vm_hdrs {
        let Ok(canon) = validate_header_target(k) else {
            continue;
        };
        if vs.iter().any(|v| validate_header_value(v).is_err()) {
            continue;
        }
        let old_vs: Vec<String> = header_values(dst, &canon).into_iter().map(|s| s.to_string()).collect();
        if old_vs == *vs {
            continue;
        }
        if has_connection_header(dst, &canon) {
            lines.push(skip_line(h, REASON_CONNECTION_HEADER));
            continue;
        }
        let old_s = old_vs.join("\n");
        let new_s = vs.join("\n");
        if let Some(v0) = vs.first() {
            header_set(dst, &canon, v0.clone());
            if vs.len() > 1 {
                dst.insert(canon.clone(), vs.clone());
            }
        }
        let field = format!("header:{canon}");
        let t = tainted.get(&field).copied().unwrap_or(false);
        let secret = t || h.spec.sensitive;
        lines.push(TraceLine {
            phase: h.spec.phase,
            source_kind: SOURCE_KIND_HOOK.to_string(),
            hook_id: h.spec.id,
            hook_version: h.spec.version,
            rule_snapshot: if *first { *first = false; h.snapshot.clone() } else { String::new() },
            action: "hook_set_header".to_string(),
            field: field.clone(),
            outcome: OUTCOME_APPLIED.to_string(),
            before_hash: if old_s.is_empty() { String::new() } else { hash_val(trace_key, old_s.as_bytes(), t) },
            after_hash: hash_val(trace_key, new_s.as_bytes(), secret),
            after: if secret { None } else { Some(new_s.into_bytes()) },
            ..Default::default()
        });
        if h.spec.sensitive {
            tainted.insert(field, true);
        }
        changed = true;
    }
    changed
}

fn skip_line(h: &CompiledHook, reason: &str) -> TraceLine {
    TraceLine {
        phase: h.spec.phase,
        source_kind: SOURCE_KIND_HOOK.to_string(),
        hook_id: h.spec.id,
        hook_version: h.spec.version,
        rule_snapshot: h.snapshot.clone(),
        outcome: OUTCOME_SKIPPED.to_string(),
        reason: reason.to_string(),
        ..Default::default()
    }
}

fn err_line(h: &CompiledHook, reason: &str) -> TraceLine {
    TraceLine {
        phase: h.spec.phase,
        source_kind: SOURCE_KIND_HOOK.to_string(),
        hook_id: h.spec.id,
        hook_version: h.spec.version,
        rule_snapshot: h.snapshot.clone(),
        outcome: OUTCOME_ERROR.to_string(),
        reason: reason.to_string(),
        ..Default::default()
    }
}
