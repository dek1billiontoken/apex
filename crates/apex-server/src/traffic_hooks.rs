use axum::extract::{Path, State};
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use tracing::warn;

use apex_db::secrets::traffic_trace_key;
use apex_db::traffic_tamper_hooks::{TrafficTamperHook, TrafficTamperHookVersion};
use apex_traffic::crypto_util::canonical_header_key;
use apex_traffic::hookvm;
use apex_traffic::rewrite::{
    CompiledMatchers, HeaderMap, LastError, Matchers, Phase, Request as RewriteRequest,
    Response as RewriteResponse, TraceLine,
};
use apex_traffic::rewrite_hooks::{HookSet, HookSpec};

use crate::error::{ok_json, ApiError, ApiResult};
use crate::manager::Manager;
use crate::Server;

pub const TAMPER_HOOKS_ENABLED_ENV: &str = "ARTEX_TAMPER_HOOKS_ENABLED";
pub const APEX_TAMPER_HOOKS_ENABLED_ENV: &str = "APEX_TAMPER_HOOKS_ENABLED";

fn tamper_hooks_enabled_from_values(apex: Option<&str>, artex: Option<&str>) -> bool {
    let raw = apex
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .or_else(|| artex.map(str::trim).filter(|v| !v.is_empty()));
    raw == Some("1")
}

pub fn tamper_hooks_enabled_from_env() -> bool {
    let apex = std::env::var(APEX_TAMPER_HOOKS_ENABLED_ENV).ok();
    let artex = std::env::var(TAMPER_HOOKS_ENABLED_ENV).ok();
    tamper_hooks_enabled_from_values(apex.as_deref(), artex.as_deref())
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct TamperHookReq {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub phase: Phase,
    #[serde(default)]
    pub priority: i32,
    #[serde(default)]
    pub matchers: Matchers,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct TamperHookDto {
    pub id: i64,
    pub name: String,
    pub enabled: bool,
    pub phase: String,
    pub priority: i32,
    pub matchers: Matchers,
    pub source: String,
    pub source_sha256: String,
    pub version: i32,
    pub note: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub load_error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<LastError>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TamperHookVersionDto {
    pub id: i64,
    pub hook_id: i64,
    pub version: i32,
    pub name: String,
    pub phase: String,
    pub priority: i32,
    pub matchers: Matchers,
    pub source: String,
    pub source_sha256: String,
    pub note: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct TamperDryRunHttpReq {
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub headers: HashMap<String, Vec<String>>,
    #[serde(default)]
    pub body: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct TamperDryRunHttpResp {
    #[serde(default)]
    pub status: i32,
    #[serde(default)]
    pub headers: HashMap<String, Vec<String>>,
    #[serde(default)]
    pub body: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct TamperDryRunReq {
    #[serde(default)]
    pub hook_id: i64,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub phase: Phase,
    #[serde(default)]
    pub matchers: Matchers,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub request: TamperDryRunHttpReq,
    #[serde(default)]
    pub response: TamperDryRunHttpResp,
}

#[derive(Debug, Clone, Serialize)]
pub struct TamperDryRunHttpOut {
    pub method: String,
    pub url: String,
    pub headers: BTreeMap<String, Vec<String>>,
    pub body: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct TamperDryRunRespOut {
    pub status: i32,
    pub headers: BTreeMap<String, Vec<String>>,
    pub body: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct TamperDryRunResult {
    pub changed: bool,
    pub request: TamperDryRunHttpOut,
    pub response: TamperDryRunRespOut,
    pub lines: Vec<TraceLine>,
}

pub fn validate_hook_def(
    name: &str,
    phase: Phase,
    source: &str,
    matchers: &Matchers,
) -> Result<(), String> {
    if name.trim().is_empty() {
        return Err("hook name cannot be empty".to_string());
    }
    CompiledMatchers::compile(phase, matchers)?;
    hookvm::compile(phase.as_str(), source).map(|_| ())
}

fn parse_phase(s: &str) -> Result<Phase, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "request" | "" => Ok(Phase::Request),
        "response" => Ok(Phase::Response),
        other => Err(format!("invalid hook phase {other:?}")),
    }
}

pub fn decode_tamper_hook_row(row: &TrafficTamperHook) -> Result<HookSpec, String> {
    let matchers: Matchers = if row.matchers.is_null() {
        Matchers::default()
    } else {
        serde_json::from_value(row.matchers.clone())
            .map_err(|e| format!("decode matchers: {e}"))?
    };
    let phase = parse_phase(&row.phase)?;
    Ok(HookSpec {
        id: row.id,
        name: row.name.clone(),
        enabled: row.enabled,
        phase,
        priority: row.priority,
        version: row.version,
        matchers,
        code: row.source.clone(),
        sensitive: false,
    })
}

pub fn tamper_hook_dto(
    row: &TrafficTamperHook,
    load_errs: &HashMap<i64, String>,
) -> TamperHookDto {
    let matchers: Matchers = serde_json::from_value(row.matchers.clone()).unwrap_or_default();
    let load_error = load_errs.get(&row.id).cloned().unwrap_or_default();
    TamperHookDto {
        id: row.id,
        name: row.name.clone(),
        enabled: row.enabled,
        phase: row.phase.clone(),
        priority: row.priority,
        matchers,
        source: row.source.clone(),
        source_sha256: row.source_sha256.clone(),
        version: row.version,
        note: row.note.clone(),
        created_at: row.created_at,
        updated_at: row.updated_at,
        load_error,
        last_error: None,
    }
}

pub fn tamper_hook_version_dto(v: &TrafficTamperHookVersion) -> TamperHookVersionDto {
    let matchers: Matchers = serde_json::from_value(v.matchers.clone()).unwrap_or_default();
    TamperHookVersionDto {
        id: v.id,
        hook_id: v.hook_id,
        version: v.version,
        name: v.name.clone(),
        phase: v.phase.clone(),
        priority: v.priority,
        matchers,
        source: v.source.clone(),
        source_sha256: v.source_sha256.clone(),
        note: v.note.clone(),
        created_at: v.created_at,
    }
}

pub fn dry_run_hook(
    mut spec: HookSpec,
    req_in: &TamperDryRunHttpReq,
    resp_in: &TamperDryRunHttpResp,
    trace_key: Vec<u8>,
) -> Result<TamperDryRunResult, String> {
    spec.enabled = true;
    validate_hook_def(&spec.name, spec.phase, &spec.code, &spec.matchers)?;

    let raw_url = if req_in.url.is_empty() {
        "https://example.test/"
    } else {
        req_in.url.as_str()
    };
    let parsed_url =
        url::Url::parse(raw_url).map_err(|e| format!("invalid request.url: {e}"))?;
    let method = if req_in.method.is_empty() {
        "GET".to_string()
    } else {
        req_in.method.clone()
    };
    let status = if resp_in.status == 0 {
        200
    } else {
        resp_in.status
    };

    let mut req_hdr: HeaderMap = BTreeMap::new();
    for (k, vs) in &req_in.headers {
        req_hdr.insert(canonical_header_key(k), vs.clone());
    }
    let mut resp_hdr: HeaderMap = BTreeMap::new();
    for (k, vs) in &resp_in.headers {
        resp_hdr.insert(canonical_header_key(k), vs.clone());
    }

    let host = parsed_url.host_str().unwrap_or("").to_string();
    let mut path_query = parsed_url.path().to_string();
    if path_query.is_empty() {
        path_query = "/".to_string();
    }
    if let Some(q) = parsed_url.query() {
        path_query.push('?');
        path_query.push_str(q);
    }
    let mut rw_req = RewriteRequest {
        method,
        url: parsed_url.to_string(),
        host,
        path_query,
        header: req_hdr,
        body: req_in.body.as_bytes().to_vec(),
    };
    let mut rw_resp = RewriteResponse {
        status,
        header: resp_hdr,
        body: resp_in.body.as_bytes().to_vec(),
    };

    let hs = HookSet::compile(&[spec.clone()], trace_key);
    if let Some(err) = hs.load_errors.get(&spec.id) {
        return Err(err.clone());
    }

    let mut tainted = HashMap::new();
    let (changed, lines) = match spec.phase {
        Phase::Request => hs.apply_request(&mut rw_req, false, &mut tainted),
        Phase::Response => hs.apply_response(&rw_req, &mut rw_resp, false, &mut tainted),
    };

    Ok(TamperDryRunResult {
        changed,
        request: TamperDryRunHttpOut {
            method: rw_req.method,
            url: rw_req.url,
            headers: rw_req.header,
            body: String::from_utf8_lossy(&rw_req.body).into_owned(),
        },
        response: TamperDryRunRespOut {
            status: rw_resp.status,
            headers: rw_resp.header,
            body: String::from_utf8_lossy(&rw_resp.body).into_owned(),
        },
        lines,
    })
}

/// Compiles enabled hooks into an immutable snapshot and swaps it onto the
/// capture proxy. When `ARTEX_TAMPER_HOOKS_ENABLED` is off (default), zero
/// hooks are loaded and the proxy receives `None`.
pub async fn reload_tamper_hooks(mgr: &Manager) {
    if !tamper_hooks_enabled_from_env() {
        if let Some(tr) = mgr.traffic() {
            tr.set_tamper_hooks(None);
        }
        return;
    }
    let rows = match mgr.pg().list_traffic_tamper_hooks().await {
        Ok(r) => r,
        Err(e) => {
            warn!(err = %e, "[traffic] tampering hooks not reloaded");
            return;
        }
    };
    let mut specs = Vec::with_capacity(rows.len());
    for row in &rows {
        match decode_tamper_hook_row(row) {
            Ok(s) => specs.push(s),
            Err(e) => {
                if row.enabled {
                    warn!(hook_id = row.id, err = %e, "[traffic] tampering hook cannot be decoded");
                }
            }
        }
    }
    let trace_key = traffic_trace_key().unwrap_or_default();
    let hs = HookSet::compile(&specs, trace_key);
    for (id, msg) in &hs.load_errors {
        warn!(hook_id = *id, msg = %msg, "[traffic] tampering hook not loaded");
    }
    if let Some(tr) = mgr.traffic() {
        tr.set_tamper_hooks(Some(Arc::new(hs)));
    }
}

pub async fn tamper_list_hooks(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let rows = srv.db().list_traffic_tamper_hooks().await?;
    let load_errs = srv
        .mgr
        .traffic()
        .and_then(|t| t.tamper_hooks())
        .map(|hs| hs.load_errors.clone())
        .unwrap_or_default();
    let hooks: Vec<TamperHookDto> = rows
        .iter()
        .map(|r| tamper_hook_dto(r, &load_errs))
        .collect();
    ok_json(json!({
        "hooks": hooks,
        "enabled_by_env": tamper_hooks_enabled_from_env(),
    }))
}

pub async fn tamper_create_hook(
    State(srv): State<Arc<Server>>,
    Json(req): Json<TamperHookReq>,
) -> ApiResult<Json<Value>> {
    validate_hook_def(&req.name, req.phase, &req.source, &req.matchers)
        .map_err(|e| ApiError::bad_request(format!("invalid tampering hook: {e}")))?;
    let matchers_val = serde_json::to_value(&req.matchers)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let row = srv
        .db()
        .create_traffic_tamper_hook(TrafficTamperHook {
            name: req.name,
            enabled: false,
            phase: req.phase.as_str().to_string(),
            priority: req.priority,
            matchers: matchers_val,
            source: req.source,
            note: req.note,
            ..Default::default()
        })
        .await?;
    reload_tamper_hooks(&srv.mgr).await;
    ok_json(tamper_hook_dto(&row, &HashMap::new()))
}

pub async fn tamper_update_hook(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(req): Json<TamperHookReq>,
) -> ApiResult<Json<Value>> {
    if id <= 0 {
        return Err(ApiError::bad_request("invalid hook id"));
    }
    validate_hook_def(&req.name, req.phase, &req.source, &req.matchers)
        .map_err(|e| ApiError::bad_request(format!("invalid tampering hook: {e}")))?;
    let matchers_val = serde_json::to_value(&req.matchers)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let updated = srv
        .db()
        .update_traffic_tamper_hook(id, move |_| {
            Ok(TrafficTamperHook {
                name: req.name,
                enabled: req.enabled,
                phase: req.phase.as_str().to_string(),
                priority: req.priority,
                matchers: matchers_val,
                source: req.source,
                note: req.note,
                ..Default::default()
            })
        })
        .await?;
    reload_tamper_hooks(&srv.mgr).await;
    ok_json(tamper_hook_dto(&updated, &HashMap::new()))
}

pub async fn tamper_delete_hook(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    if id <= 0 {
        return Err(ApiError::bad_request("invalid hook id"));
    }
    srv.db().delete_traffic_tamper_hook(id).await?;
    reload_tamper_hooks(&srv.mgr).await;
    ok_json(json!({ "deleted": true }))
}

#[derive(Deserialize)]
pub struct TamperToggleBody {
    pub enabled: bool,
}

pub async fn tamper_toggle_hook(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(body): Json<TamperToggleBody>,
) -> ApiResult<Json<Value>> {
    if id <= 0 {
        return Err(ApiError::bad_request("invalid hook id"));
    }
    srv.db()
        .toggle_traffic_tamper_hook(id, body.enabled)
        .await?;
    let row = srv.db().get_traffic_tamper_hook(id).await?;
    reload_tamper_hooks(&srv.mgr).await;
    ok_json(tamper_hook_dto(&row, &HashMap::new()))
}

pub async fn tamper_list_hook_versions(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    if id <= 0 {
        return Err(ApiError::bad_request("invalid hook id"));
    }
    let _ = srv.db().get_traffic_tamper_hook(id).await?;
    let vers = srv.db().list_traffic_tamper_hook_versions(id).await?;
    let out: Vec<TamperHookVersionDto> = vers.iter().map(tamper_hook_version_dto).collect();
    ok_json(json!({ "versions": out }))
}

#[derive(Deserialize)]
pub struct TamperRollbackBody {
    pub version: i32,
}

pub async fn tamper_rollback_hook(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(body): Json<TamperRollbackBody>,
) -> ApiResult<Json<Value>> {
    if id <= 0 {
        return Err(ApiError::bad_request("invalid hook id"));
    }
    if body.version <= 0 {
        return Err(ApiError::bad_request("version must be > 0"));
    }
    let row = srv
        .db()
        .rollback_traffic_tamper_hook(id, body.version)
        .await?;
    reload_tamper_hooks(&srv.mgr).await;
    ok_json(tamper_hook_dto(&row, &HashMap::new()))
}

pub async fn tamper_dry_run_hook(
    State(srv): State<Arc<Server>>,
    Json(req): Json<TamperDryRunReq>,
) -> ApiResult<Json<Value>> {
    let spec = if req.hook_id > 0 {
        let row = srv.db().get_traffic_tamper_hook(req.hook_id).await?;
        decode_tamper_hook_row(&row)
            .map_err(|_| ApiError::bad_request("stored hook cannot be decoded"))?
    } else {
        let name = if req.name.is_empty() {
            "dry-run".to_string()
        } else {
            req.name.clone()
        };
        HookSpec {
            id: 0,
            name,
            enabled: true,
            phase: req.phase,
            priority: 0,
            version: 1,
            matchers: req.matchers.clone(),
            code: req.source.clone(),
            sensitive: false,
        }
    };
    let trace_key = traffic_trace_key().unwrap_or_default();
    let res = dry_run_hook(spec, &req.request, &req.response, trace_key)
        .map_err(|e| ApiError::bad_request(format!("invalid tampering hook: {e}")))?;
    ok_json(res)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_hook_def_rejects_empty_name_and_invalid_syntax() {
        let m = Matchers::default();
        assert!(validate_hook_def("", Phase::Request, "func OnRequest(req *Request) error { return nil }", &m).is_err());
        assert!(validate_hook_def("bad", Phase::Request, "not valid code {{{", &m).is_err());
        assert!(validate_hook_def(
            "bad-import",
            Phase::Request,
            r#"package hook; import "os/exec"; func OnRequest(req *Request) error { return nil }"#,
            &m
        )
        .is_err());
    }

    #[test]
    fn dry_run_hook_mutates_request_and_emits_trace() {
        let spec = HookSpec {
            id: 1,
            name: "add-header".to_string(),
            enabled: true,
            phase: Phase::Request,
            priority: 1,
            version: 1,
            matchers: Matchers {
                host: "api.example.test".to_string(),
                ..Default::default()
            },
            code: r#"package hook
func OnRequest(req *Request) error {
    req.SetHeader("X-Tamper", "1")
    return nil
}"#
            .to_string(),
            sensitive: false,
        };
        let req_in = TamperDryRunHttpReq {
            method: "GET".to_string(),
            url: "https://api.example.test/v1/items".to_string(),
            headers: HashMap::new(),
            body: String::new(),
        };
        let resp_in = TamperDryRunHttpResp::default();
        let res = dry_run_hook(spec, &req_in, &resp_in, vec![1, 2, 3, 4]).unwrap();
        assert!(res.changed);
        assert_eq!(
            res.request.headers.get("X-Tamper").unwrap(),
            &vec!["1".to_string()]
        );
        assert!(!res.lines.is_empty());
    }

    #[test]
    fn decode_tamper_hook_row_parses_phase_and_matchers() {
        let row = TrafficTamperHook {
            id: 42,
            name: "h1".to_string(),
            enabled: true,
            phase: "response".to_string(),
            priority: 5,
            matchers: json!({ "host": "example.test" }),
            source: "package hook\nfunc OnResponse(req *Request, resp *Response) error { return nil }".to_string(),
            version: 3,
            ..Default::default()
        };
        let spec = decode_tamper_hook_row(&row).unwrap();
        assert_eq!(spec.id, 42);
        assert_eq!(spec.phase, Phase::Response);
        assert_eq!(spec.matchers.host, "example.test");
    }

    #[test]
    fn tamper_hooks_env_prefers_apex_and_falls_back_to_artex() {
        assert!(!tamper_hooks_enabled_from_values(None, None));
        assert!(tamper_hooks_enabled_from_values(None, Some("1")));
        assert!(tamper_hooks_enabled_from_values(Some(""), Some(" 1 ")));
        assert!(tamper_hooks_enabled_from_values(Some("1"), None));
        assert!(!tamper_hooks_enabled_from_values(Some("0"), Some("1")));
        assert!(!tamper_hooks_enabled_from_values(Some("true"), Some("1")));
    }
}
