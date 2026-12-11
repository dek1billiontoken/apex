use axum::extract::{Path, State};
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;
use tracing::warn;

use apex_db::proxy_pool::{
    normalize_proxy_address, ProxyPoolEdit, ProxyPoolEntry, GLOBAL_PROXY_SETTING,
};
use apex_db::DbError;

use crate::error::{ok_json, ApiError, ApiResult};
use crate::Server;

pub const MASKED_SECRET_PREFIX: &str = "__masked__";
pub const APPLY_OK: &str = "ok";
pub const APPLY_FAILED: &str = "failed";
pub const APPLY_SKIPPED: &str = "skipped";

/// Reports how a global proxy change was propagated across runtime subsystems.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobalProxyApply {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub recorder: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub browser_mcp: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub agents: String,
}

/// Public DTO for a proxy pool entry. Raw proxy addresses are never returned;
/// `address` is always masked and `address_set` indicates whether one is stored.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyPoolDto {
    pub id: i64,
    pub label: String,
    pub address: String,
    pub address_set: bool,
    pub enabled: bool,
    pub active: bool,
    pub egress_ip: Option<String>,
    pub last_check_at: Option<DateTime<Utc>>,
    pub last_check_ok: Option<bool>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied: Option<GlobalProxyApply>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProxyPoolCreateReq {
    pub label: String,
    pub address: String,
    #[serde(default)]
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ProxyPoolPatchReq {
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobalProxyEntryRef {
    pub id: i64,
    pub label: String,
}

/// Masks a secret string so only a short trailing hint is visible.
pub fn masked_secret(secret: &str) -> String {
    if secret.is_empty() {
        return String::new();
    }
    let char_count = secret.chars().count();
    if char_count <= 6 {
        return MASKED_SECRET_PREFIX.to_string();
    }
    let tail: String = secret.chars().skip(char_count - 6).collect();
    format!("{MASKED_SECRET_PREFIX}:…{tail}")
}

/// Reports whether `v` is a masked secret placeholder rather than a new secret.
pub fn is_masked_secret(v: &str) -> bool {
    let t = v.trim();
    t.starts_with(MASKED_SECRET_PREFIX)
        || (!t.is_empty() && t.chars().all(|c| c == '•' || c == '*'))
}

/// Returns `None` when the incoming optional field is absent or still masked,
/// preserving the stored secret on PATCH updates.
pub fn keep_if_masked(v: Option<String>) -> Option<String> {
    match v {
        Some(s) if !is_masked_secret(&s) => Some(s),
        _ => None,
    }
}

/// Validates and normalizes a proxy URL (`http://`, `https://`, `socks5://`).
pub fn validate_proxy_url(raw: &str) -> Result<String, ApiError> {
    normalize_proxy_address(raw).map_err(|e| ApiError::bad_request(e.to_string()))
}

/// Selects the effective proxy pool entry: prefers `preferred_id` if present and
/// enabled, otherwise the currently active enabled entry, otherwise the first
/// enabled entry.
pub fn select_proxy_entry<'a>(
    entries: &'a [ProxyPoolEntry],
    preferred_id: Option<i64>,
) -> Option<&'a ProxyPoolEntry> {
    if let Some(pid) = preferred_id {
        if let Some(found) = entries.iter().find(|e| e.id == pid && e.enabled) {
            return Some(found);
        }
    }
    entries
        .iter()
        .find(|e| e.active && e.enabled)
        .or_else(|| entries.iter().find(|e| e.enabled))
}

pub fn proxy_pool_entry_dto(e: &ProxyPoolEntry) -> ProxyPoolDto {
    ProxyPoolDto {
        id: e.id,
        label: e.label.clone(),
        address: masked_secret(&e.address),
        address_set: !e.address.is_empty(),
        enabled: e.enabled,
        active: e.active,
        egress_ip: e.egress_ip.clone(),
        last_check_at: e.last_check_at,
        last_check_ok: e.last_check_ok,
        created_at: e.created_at,
        updated_at: e.updated_at,
        applied: None,
    }
}

/// Maps database errors from proxy pool mutations to HTTP status codes without
/// leaking sealed credential or store internals.
pub fn map_proxy_pool_err(err: DbError) -> ApiError {
    match err {
        DbError::NotFound(_) | DbError::Sqlx(sqlx::Error::RowNotFound) => {
            ApiError::not_found("proxy pool entry not found")
        }
        DbError::InvalidArgument(msg) => ApiError::bad_request(msg),
        DbError::Conflict(msg) => ApiError::conflict(msg),
        other => {
            warn!(err = %other, "[proxy-pool] store error");
            ApiError::internal("proxy pool store error")
        }
    }
}

pub fn rebuild_agents_for_proxy(srv: &Server) -> String {
    if !srv.engine.ready() {
        return APPLY_SKIPPED.to_string();
    }
    APPLY_OK.to_string()
}

pub async fn proxy_pool_list(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let entries = srv
        .db()
        .list_proxy_pool()
        .await
        .map_err(map_proxy_pool_err)?;
    let out: Vec<ProxyPoolDto> = entries.iter().map(proxy_pool_entry_dto).collect();
    ok_json(json!({ "entries": out }))
}

pub async fn proxy_pool_create(
    State(srv): State<Arc<Server>>,
    Json(req): Json<ProxyPoolCreateReq>,
) -> ApiResult<Json<Value>> {
    if is_masked_secret(&req.address) {
        return Err(ApiError::bad_request(
            "send the proxy address: nothing is stored for a new entry",
        ));
    }
    let enabled = req.enabled.unwrap_or(true);
    let entry = srv
        .db()
        .create_proxy_pool_entry(&req.label, &req.address, enabled)
        .await
        .map_err(map_proxy_pool_err)?;
    ok_json(proxy_pool_entry_dto(&entry))
}

pub async fn proxy_pool_update(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(req): Json<ProxyPoolPatchReq>,
) -> ApiResult<Json<Value>> {
    if id <= 0 {
        return Err(ApiError::bad_request("bad proxy pool entry id"));
    }
    let addr_changed_candidate = keep_if_masked(req.address);
    let had_new_addr = addr_changed_candidate.is_some();
    let edit = ProxyPoolEdit {
        label: req.label,
        address: addr_changed_candidate,
        enabled: req.enabled,
    };
    let entry = srv
        .db()
        .update_proxy_pool_entry(id, edit)
        .await
        .map_err(map_proxy_pool_err)?;
    let mut dto = proxy_pool_entry_dto(&entry);
    if entry.active && had_new_addr {
        dto.applied = Some(GlobalProxyApply {
            agents: rebuild_agents_for_proxy(&srv),
            ..Default::default()
        });
    }
    ok_json(dto)
}

pub async fn proxy_pool_activate(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    if id <= 0 {
        return Err(ApiError::bad_request("bad proxy pool entry id"));
    }
    let entry = srv
        .db()
        .activate_proxy_pool_entry(id, |addr| normalize_proxy_address(addr).map(|_| ()))
        .await
        .map_err(map_proxy_pool_err)?;
    let mut dto = proxy_pool_entry_dto(&entry);
    dto.applied = Some(GlobalProxyApply {
        agents: rebuild_agents_for_proxy(&srv),
        ..Default::default()
    });
    ok_json(dto)
}

pub async fn proxy_pool_delete(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    if id <= 0 {
        return Err(ApiError::bad_request("bad proxy pool entry id"));
    }
    srv.db()
        .delete_proxy_pool_entry(id)
        .await
        .map_err(map_proxy_pool_err)?;
    ok_json(json!({ "deleted": id }))
}

/// Returns the current global proxy setting and the active pool entry's
/// `(id, label)` without exposing the address.
pub async fn global_proxy_view(srv: &Server) -> (String, Option<GlobalProxyEntryRef>) {
    let proxy = srv
        .db()
        .get_setting(GLOBAL_PROXY_SETTING)
        .await
        .ok()
        .flatten()
        .unwrap_or_default();
    let entry = srv
        .db()
        .active_proxy_pool_entry_label()
        .await
        .ok()
        .flatten()
        .map(|(id, label)| GlobalProxyEntryRef { id, label });
    (proxy, entry)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;

    fn sample_entry(id: i64, label: &str, addr: &str, enabled: bool, active: bool) -> ProxyPoolEntry {
        let now = Utc::now();
        ProxyPoolEntry {
            id,
            label: label.to_string(),
            address: addr.to_string(),
            enabled,
            active,
            egress_ip: None,
            last_check_at: None,
            last_check_ok: None,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn secret_masking_and_keep_if_masked() {
        assert_eq!(masked_secret(""), "");
        assert_eq!(masked_secret("short"), MASKED_SECRET_PREFIX);
        let masked = masked_secret("socks5://user:pass@10.0.0.1:1080");
        assert!(masked.starts_with(MASKED_SECRET_PREFIX));
        assert!(masked.ends_with("1:1080"));
        assert!(!masked.contains("pass"));

        assert!(is_masked_secret(&masked));
        assert!(is_masked_secret("••••••••"));
        assert!(is_masked_secret("****"));
        assert!(!is_masked_secret("http://127.0.0.1:8080"));

        assert_eq!(keep_if_masked(None), None);
        assert_eq!(keep_if_masked(Some(masked)), None);
        assert_eq!(keep_if_masked(Some("••••••••".to_string())), None);
        assert_eq!(
            keep_if_masked(Some("http://127.0.0.1:8080".to_string())),
            Some("http://127.0.0.1:8080".to_string())
        );
    }

    #[test]
    fn dto_hides_raw_address() {
        let entry = sample_entry(7, "egress-eu", "http://alice:s3cr3t@10.1.2.3:8080", true, true);
        let dto = proxy_pool_entry_dto(&entry);
        assert_eq!(dto.id, 7);
        assert_eq!(dto.label, "egress-eu");
        assert!(dto.address_set);
        assert!(is_masked_secret(&dto.address));
        assert!(!dto.address.contains("s3cr3t"));

        let empty_entry = sample_entry(8, "empty", "", false, false);
        let empty_dto = proxy_pool_entry_dto(&empty_entry);
        assert!(!empty_dto.address_set);
        assert_eq!(empty_dto.address, "");
    }

    #[test]
    fn proxy_url_validation_normalizes_and_rejects_bad_urls() {
        assert_eq!(
            validate_proxy_url("  HTTP://Proxy.Example.COM/ ").unwrap(),
            "http://proxy.example.com:80"
        );
        assert_eq!(
            validate_proxy_url("socks5://u:p@127.0.0.1").unwrap(),
            "socks5://u:p@127.0.0.1:1080"
        );
        assert!(validate_proxy_url("ftp://127.0.0.1:21").is_err());
        assert!(validate_proxy_url("http://127.0.0.1:8080/path").is_err());
        assert!(validate_proxy_url("not-a-url").is_err());
    }

    #[test]
    fn proxy_pool_selection_prefers_requested_then_active_then_first_enabled() {
        let entries = vec![
            sample_entry(1, "disabled", "http://10.0.0.1:8080", false, false),
            sample_entry(2, "standby", "http://10.0.0.2:8080", true, false),
            sample_entry(3, "active", "http://10.0.0.3:8080", true, true),
        ];

        assert_eq!(select_proxy_entry(&entries, Some(2)).map(|e| e.id), Some(2));
        // Disabled preferred_id falls back to active enabled entry.
        assert_eq!(select_proxy_entry(&entries, Some(1)).map(|e| e.id), Some(3));
        assert_eq!(select_proxy_entry(&entries, None).map(|e| e.id), Some(3));

        let no_active = vec![
            sample_entry(1, "disabled", "http://10.0.0.1:8080", false, false),
            sample_entry(2, "standby", "http://10.0.0.2:8080", true, false),
        ];
        assert_eq!(select_proxy_entry(&no_active, None).map(|e| e.id), Some(2));
    }

    #[test]
    fn map_proxy_pool_err_redacts_internal_errors() {
        let not_found = map_proxy_pool_err(DbError::Sqlx(sqlx::Error::RowNotFound));
        assert_eq!(not_found.status, StatusCode::NOT_FOUND);

        let invalid = map_proxy_pool_err(DbError::InvalidArgument("bad url".into()));
        assert_eq!(invalid.status, StatusCode::BAD_REQUEST);

        let conflict = map_proxy_pool_err(DbError::Conflict("already active".into()));
        assert_eq!(conflict.status, StatusCode::CONFLICT);

        let internal = map_proxy_pool_err(DbError::Other("secret://leak@db:5432".into()));
        assert_eq!(internal.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(internal.message, "proxy pool store error");
    }
}
