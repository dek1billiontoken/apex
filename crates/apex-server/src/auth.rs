use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use hmac::{Hmac, Mac};
use ipnet::IpNet;
use std::net::SocketAddr;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::Sha256;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicI32, AtomicI64, Ordering};
use std::sync::Arc;
use subtle::ConstantTimeEq;
use tracing::{info, warn};

use crate::error::{ok_json, ApiError, ApiResult};
use crate::Server;

type HmacSha256 = Hmac<Sha256>;

pub const JWT_KEY_FILENAME: &str = "jwt.key";
pub const AUTH_PASS_KEY: &str = "auth.password_hash";
pub const AUTH_PWD_VERSION_KEY: &str = "auth.password_version";
pub const APEX_USERNAME: &str = "APEX";
pub const JWT_ISSUER: &str = "apex";
pub const JWT_AUDIENCE: &str = "apex-api";
pub const JWT_TTL_SECS: i64 = 7 * 24 * 3600;
pub const MIN_PASSWORD_RUNES: usize = 12;
pub const MAX_PASSWORD_BYTES: usize = 72;
pub const USER_AGENT_MAX_BYTES: usize = 256;

const KEY_CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

pub const PWD_UNREAD: i32 = 0;
pub const PWD_READY: i32 = 1;
pub const PWD_UNREADABLE: i32 = 2;

pub use crate::login_limit::{
    client_ip, is_trusted_ip, parse_trusted_proxies, LoginLimiter, LOGIN_BASE_BLOCK,
    LOGIN_MAX_ATTEMPTS, LOGIN_MAX_BLOCK, LOGIN_MAX_ENTRIES, LOGIN_SWEEP_EVERY, LOGIN_WINDOW,
};

pub fn validate_password(pw: &str) -> Option<String> {
    if pw.chars().count() < MIN_PASSWORD_RUNES {
        return Some(format!(
            "Password must be at least {MIN_PASSWORD_RUNES} characters"
        ));
    }
    if pw.len() > MAX_PASSWORD_BYTES {
        return Some(format!(
            "Password must not exceed {MAX_PASSWORD_BYTES} bytes"
        ));
    }
    None
}

/// PBKDF2-HMAC-SHA256 password hash (`$pbkdf2-sha256$<iters>$<salt_b64>$<dk_b64>`).
pub fn hash_password(pw: &str) -> String {
    let mut salt = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt);
    let iters: u32 = 100_000;
    let dk = pbkdf2_hmac_sha256(pw.as_bytes(), &salt, iters);
    format!(
        "$pbkdf2-sha256${}${}${}",
        iters,
        URL_SAFE_NO_PAD.encode(salt),
        URL_SAFE_NO_PAD.encode(dk)
    )
}

pub fn verify_password(pw: &str, stored: &str) -> bool {
    let parts: Vec<&str> = stored.split('$').collect();
    if parts.len() == 5 && parts[1] == "pbkdf2-sha256" {
        let Ok(iters) = parts[2].parse::<u32>() else {
            return false;
        };
        let Ok(salt) = URL_SAFE_NO_PAD.decode(parts[3]) else {
            return false;
        };
        let Ok(expected) = URL_SAFE_NO_PAD.decode(parts[4]) else {
            return false;
        };
        let actual = pbkdf2_hmac_sha256(pw.as_bytes(), &salt, iters);
        return bool::from(actual.ct_eq(&expected));
    }
    false
}

fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(password).expect("hmac accepts any key len");
    mac.update(salt);
    mac.update(&1u32.to_be_bytes());
    let mut u = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&u);
    for _ in 1..iterations {
        let mut m = HmacSha256::new_from_slice(password).expect("hmac accepts any key len");
        m.update(&u);
        u = m.finalize().into_bytes();
        for (o, b) in out.iter_mut().zip(u.iter()) {
            *o ^= *b;
        }
    }
    out
}

pub fn load_or_create_jwt_key(key_dir: &Path, data_dir: &Path) -> Result<Vec<u8>, String> {
    fs::create_dir_all(key_dir).map_err(|e| format!("create jwt key dir: {e}"))?;
    fs::set_permissions(key_dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod jwt key dir: {e}"))?;

    let path = key_dir.join(JWT_KEY_FILENAME);
    if !path.exists() {
        migrate_jwt_key(&path, data_dir)?;
    }

    if path.exists() {
        let raw = fs::read_to_string(&path).map_err(|e| format!("read jwt key: {e}"))?;
        let trimmed = raw.trim();
        if trimmed.len() < 32 {
            return Err(format!(
                "jwt key {} is shorter than 32 bytes; fix or remove it (it is never overwritten)",
                path.display()
            ));
        }
        return Ok(trimmed.as_bytes().to_vec());
    }

    let mut buf = vec![0u8; 32];
    let mut rng = rand::thread_rng();
    for b in &mut buf {
        let mut r = [0u8; 1];
        rng.fill_bytes(&mut r);
        *b = KEY_CHARS[(r[0] as usize) % KEY_CHARS.len()];
    }
    write_new_jwt_key(&path, &buf)?;
    info!(path = %path.display(), "[auth] new JWT key written");
    Ok(buf)
}

fn migrate_jwt_key(dst: &Path, data_dir: &Path) -> Result<(), String> {
    let candidates = [
        data_dir.join(JWT_KEY_FILENAME),
        apex_config::base_dir().join(JWT_KEY_FILENAME),
    ];
    for src in candidates {
        if src == dst || !src.exists() {
            continue;
        }
        match fs::read(&src) {
            Ok(data) => {
                write_new_jwt_key(dst, &data)?;
                let _ = fs::remove_file(&src);
                info!(src = %src.display(), dst = %dst.display(), "[auth] JWT key migrated");
                return Ok(());
            }
            Err(e) => {
                warn!(src = %src.display(), err = %e, "[auth] cannot read legacy JWT key");
            }
        }
    }
    Ok(())
}

fn write_new_jwt_key(path: &Path, data: &[u8]) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("create jwt key {}: {e}", path.display()))?;
    f.write_all(data)
        .map_err(|e| format!("write jwt key {}: {e}", path.display()))?;
    Ok(())
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SessionClaims {
    pub pwd: i64,
    #[serde(default)]
    pub iss: String,
    #[serde(default)]
    pub aud: Vec<String>,
    #[serde(default)]
    pub sub: String,
    #[serde(default)]
    pub jti: String,
    pub exp: i64,
    #[serde(default)]
    pub iat: i64,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub uid: i64,
    #[serde(default)]
    pub epoch: i64,
}

impl SessionClaims {
    /// Resolves the effective RBAC role for this session. Legacy tokens without
    /// a `role` claim default to `Admin` for the break-glass `APEX` account and
    /// `Operator` for any other legacy subject; unknown explicit roles fail
    /// closed to `Viewer`.
    pub fn effective_role(&self) -> crate::rbac::Role {
        let trimmed = self.role.trim();
        if !trimmed.is_empty() {
            return crate::rbac::Role::parse(trimmed).unwrap_or(crate::rbac::Role::Viewer);
        }
        if self.sub.is_empty() || self.sub.eq_ignore_ascii_case(APEX_USERNAME) {
            crate::rbac::Role::Admin
        } else {
            crate::rbac::Role::Operator
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn sign_user_session_jwt(
    key: &[u8],
    version: i64,
    jti: &str,
    username: &str,
    user_id: i64,
    role: &str,
    token_epoch: i64,
    exp: DateTime<Utc>,
) -> Result<String, String> {
    if jti.is_empty() {
        return Err("session token without a session id".to_string());
    }
    let header_b64 = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let claims = SessionClaims {
        pwd: version,
        iss: JWT_ISSUER.to_string(),
        aud: vec![JWT_AUDIENCE.to_string()],
        sub: username.to_string(),
        jti: jti.to_string(),
        exp: exp.timestamp(),
        iat: Utc::now().timestamp(),
        role: role.to_string(),
        uid: user_id,
        epoch: token_epoch,
    };
    let payload_json = serde_json::to_vec(&claims).map_err(|e| e.to_string())?;
    let payload_b64 = URL_SAFE_NO_PAD.encode(payload_json);
    let signing_input = format!("{header_b64}.{payload_b64}");

    let mut mac = HmacSha256::new_from_slice(key).map_err(|e| e.to_string())?;
    mac.update(signing_input.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    Ok(format!("{signing_input}.{sig_b64}"))
}

pub fn sign_session_jwt(
    key: &[u8],
    version: i64,
    jti: &str,
    exp: DateTime<Utc>,
) -> Result<String, String> {
    sign_user_session_jwt(key, version, jti, APEX_USERNAME, 0, "admin", 0, exp)
}

pub fn parse_session_jwt(token: &str, key: &[u8]) -> Option<SessionClaims> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    let header_bytes = URL_SAFE_NO_PAD.decode(parts[0]).ok()?;
    let header: Value = serde_json::from_slice(&header_bytes).ok()?;
    if header.get("alg").and_then(|v| v.as_str()) != Some("HS256") {
        return None;
    }

    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let sig = URL_SAFE_NO_PAD.decode(parts[2]).ok()?;
    let mut mac = HmacSha256::new_from_slice(key).ok()?;
    mac.update(signing_input.as_bytes());
    let expected = mac.finalize().into_bytes();
    if !bool::from(sig.ct_eq(&expected)) {
        return None;
    }

    let payload_bytes = URL_SAFE_NO_PAD.decode(parts[1]).ok()?;
    let claims: SessionClaims = serde_json::from_slice(&payload_bytes).ok()?;
    let now = Utc::now().timestamp();
    if claims.exp <= now {
        return None;
    }
    if !claims.iss.is_empty() && claims.iss != JWT_ISSUER {
        return None;
    }
    if !claims.aud.is_empty() && !claims.aud.iter().any(|a| a == JWT_AUDIENCE) {
        return None;
    }
    Some(claims)
}

pub struct AuthState {
    pub jwt_key: Vec<u8>,
    pub pwd_version: AtomicI64,
    pub pwd_state: AtomicI32,
    /// Monotonic epoch bumped on Global Emergency Stop to invalidate all issued
    /// session JWTs immediately in-memory even before DB lookup.
    pub token_epoch: AtomicI64,
    pub login_limiter: LoginLimiter,
}

impl AuthState {
    pub fn new(jwt_key: Vec<u8>) -> Self {
        Self {
            jwt_key,
            pwd_version: AtomicI64::new(0),
            pwd_state: AtomicI32::new(PWD_UNREAD),
            token_epoch: AtomicI64::new(0),
            login_limiter: LoginLimiter::new(),
        }
    }

    pub async fn sync_from_db(&self, db: &apex_db::DB) {
        match db.get_setting(AUTH_PWD_VERSION_KEY).await {
            Ok(Some(v)) => {
                if let Ok(parsed) = v.trim().parse::<i64>() {
                    self.pwd_version.store(parsed, Ordering::SeqCst);
                    self.pwd_state.store(PWD_READY, Ordering::SeqCst);
                } else {
                    self.pwd_state.store(PWD_UNREADABLE, Ordering::SeqCst);
                }
            }
            Ok(None) => {
                self.pwd_version.store(0, Ordering::SeqCst);
                self.pwd_state.store(PWD_READY, Ordering::SeqCst);
            }
            Err(_) => {
                self.pwd_state.store(PWD_UNREADABLE, Ordering::SeqCst);
            }
        }
        if let Ok(rec) = db.get_emergency_stop_state().await {
            self.token_epoch.store(rec.token_epoch, Ordering::SeqCst);
        }
    }

    pub async fn session_ok(&self, db: Option<&apex_db::DB>, token: &str) -> Option<SessionClaims> {
        if token.is_empty() {
            return None;
        }
        if self.pwd_state.load(Ordering::SeqCst) == PWD_UNREADABLE {
            return None;
        }
        let claims = parse_session_jwt(token, &self.jwt_key)?;
        if claims.epoch < self.token_epoch.load(Ordering::Acquire) {
            return None;
        }
        let is_break_glass = claims.sub.is_empty() || claims.sub.eq_ignore_ascii_case(APEX_USERNAME);
        if is_break_glass && claims.pwd != self.pwd_version.load(Ordering::SeqCst) {
            return None;
        }
        if claims.jti.is_empty() {
            return None;
        }
        if let Some(db) = db {
            match db.get_session(&claims.jti).await {
                Ok(Some(sess)) => {
                    if sess.revoked_at.is_some() || sess.expires_at <= Utc::now() {
                        return None;
                    }
                }
                _ => return None,
            }
        }
        Some(claims)
    }

    pub async fn issue_user_session(
        &self,
        db: &apex_db::DB,
        user: &apex_db::users::User,
        headers: &HeaderMap,
        peer: Option<SocketAddr>,
        trusted: &[IpNet],
    ) -> Result<String, ApiError> {
        if user.disabled_at.is_some() {
            return Err(ApiError::forbidden("Account is disabled"));
        }
        let _ = db.delete_expired_sessions().await;
        let jti = uuid::Uuid::new_v4().to_string();
        let exp = Utc::now() + ChronoDuration::seconds(JWT_TTL_SECS);
        let ua = session_user_agent(headers);
        let ip = client_ip(headers, peer, trusted);
        db.create_session(&jti, user.id, exp, &ua, &ip)
            .await
            .map_err(|e| match e {
                apex_db::DbError::Conflict(_) => ApiError::forbidden("Account is disabled"),
                other => ApiError::from(other),
            })?;
        let ver = self.pwd_version.load(Ordering::SeqCst);
        let epoch = self.token_epoch.load(Ordering::Acquire);
        let role = if user.role.trim().is_empty() {
            if user.is_break_glass { "admin" } else { "operator" }
        } else {
            user.role.as_str()
        };
        sign_user_session_jwt(
            &self.jwt_key,
            ver,
            &jti,
            &user.username,
            user.id,
            role,
            epoch,
            exp,
        )
        .map_err(ApiError::internal)
    }

    pub async fn issue_session(
        &self,
        db: &apex_db::DB,
        headers: &HeaderMap,
        peer: Option<SocketAddr>,
        trusted: &[IpNet],
    ) -> Result<String, ApiError> {
        let user = db
            .get_user_by_username(APEX_USERNAME)
            .await?
            .ok_or_else(|| ApiError::internal("user APEX is missing"))?;
        self.issue_user_session(db, &user, headers, peer, trusted)
            .await
    }
}

fn session_user_agent(headers: &HeaderMap) -> String {
    let raw = headers
        .get(axum::http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let truncated: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .take(USER_AGENT_MAX_BYTES)
        .collect();
    truncated
}

pub async fn auth_status(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let hash = srv
        .db()
        .get_setting(AUTH_PASS_KEY)
        .await
        .map_err(|_| ApiError::service_unavailable("Data source temporarily unavailable, please retry later"))?;
    let initialized = hash.map(|s| !s.trim().is_empty()).unwrap_or(false);
    ok_json(json!({ "initialized": initialized }))
}

#[derive(Deserialize)]
pub struct PasswordBody {
    #[serde(default)]
    pub username: String,
    pub password: String,
}

pub async fn auth_init(
    State(srv): State<Arc<Server>>,
    headers: HeaderMap,
    Json(body): Json<PasswordBody>,
) -> ApiResult<Json<Value>> {
    if let Some(reason) = validate_password(&body.password) {
        return Err(ApiError::bad_request(reason));
    }
    let hash = hash_password(&body.password);
    let (ver, inserted) = srv
        .db()
        .insert_password(AUTH_PASS_KEY, &hash, AUTH_PWD_VERSION_KEY, APEX_USERNAME)
        .await
        .map_err(|_| ApiError::service_unavailable("Data source temporarily unavailable, please retry later"))?;
    if !inserted {
        return Err(ApiError::conflict("Password already initialized"));
    }
    srv.auth.pwd_version.store(ver, Ordering::SeqCst);
    srv.auth.pwd_state.store(PWD_READY, Ordering::SeqCst);

    let token = srv
        .auth
        .issue_session(srv.db(), &headers, None, &srv.trusted_proxies)
        .await?;
    ok_json(json!({ "token": token }))
}

pub async fn auth_login(
    State(srv): State<Arc<Server>>,
    headers: HeaderMap,
    Json(body): Json<PasswordBody>,
) -> ApiResult<Json<Value>> {
    let ip = client_ip(&headers, None, &srv.trusted_proxies);
    if let Some(wait) = srv.auth.login_limiter.allow(&ip) {
        let secs = wait.as_secs().max(1);
        return Err(ApiError::too_many_requests(
            format!("Too many login attempts. Retry after {secs}s"),
            secs,
        ));
    }
    let req_user = body.username.trim();
    if !req_user.is_empty() && !req_user.eq_ignore_ascii_case(APEX_USERNAME) {
        let user = srv
            .db()
            .get_user_by_username(req_user)
            .await
            .map_err(|_| {
                ApiError::service_unavailable(
                    "Data source temporarily unavailable, please retry later",
                )
            })?
            .ok_or_else(|| ApiError::unauthorized("Invalid username or password"))?;
        if user.disabled_at.is_some() {
            return Err(ApiError::forbidden("Account is disabled"));
        }
        if user.password_hash.trim().is_empty()
            || !verify_password(&body.password, &user.password_hash)
        {
            return Err(ApiError::unauthorized("Invalid username or password"));
        }
        srv.auth.login_limiter.reset(&ip);
        let token = srv
            .auth
            .issue_user_session(srv.db(), &user, &headers, None, &srv.trusted_proxies)
            .await?;
        return ok_json(json!({
            "token": token,
            "user": {
                "id": user.id,
                "username": user.username,
                "role": user.role,
            }
        }));
    }

    let stored = srv
        .db()
        .get_setting(AUTH_PASS_KEY)
        .await
        .map_err(|_| ApiError::service_unavailable("Data source temporarily unavailable, please retry later"))?
        .unwrap_or_default();
    if stored.trim().is_empty() {
        return Err(ApiError::bad_request("Password not initialized"));
    }
    if !verify_password(&body.password, &stored) {
        return Err(ApiError::unauthorized("Invalid password"));
    }
    srv.auth.login_limiter.reset(&ip);
    let token = srv
        .auth
        .issue_session(srv.db(), &headers, None, &srv.trusted_proxies)
        .await?;
    ok_json(json!({ "token": token }))
}

#[derive(Deserialize, Debug, Default)]
pub struct ChangePasswordBody {
    #[serde(default)]
    pub current_password: String,
    #[serde(default)]
    pub old_password: String,
    pub new_password: String,
}

impl ChangePasswordBody {
    pub fn resolved_current_password(&self) -> &str {
        if !self.current_password.is_empty() {
            &self.current_password
        } else {
            &self.old_password
        }
    }
}

/// Validates the stored password state and current password for
/// `POST /api/auth/change-password`. Returns `403 Forbidden` (not `401`) on
/// mismatch so the frontend does not confuse a wrong current password with an
/// expired session.
pub fn verify_change_password_credentials(
    current_password: &str,
    stored_hash: &str,
) -> ApiResult<()> {
    if stored_hash.trim().is_empty() {
        return Err(ApiError::bad_request("Password not initialized"));
    }
    if !verify_password(current_password, stored_hash) {
        return Err(ApiError::forbidden("Current password is incorrect"));
    }
    Ok(())
}

pub async fn auth_change_password(
    State(srv): State<Arc<Server>>,
    headers: HeaderMap,
    Json(body): Json<ChangePasswordBody>,
) -> ApiResult<Json<Value>> {
    if let Some(reason) = validate_password(&body.new_password) {
        return Err(ApiError::bad_request(reason));
    }
    let stored = srv
        .db()
        .get_setting(AUTH_PASS_KEY)
        .await
        .map_err(|_| ApiError::service_unavailable("Data source temporarily unavailable, please retry later"))?
        .unwrap_or_default();
    verify_change_password_credentials(body.resolved_current_password(), &stored)?;
    let new_hash = hash_password(&body.new_password);
    let ver = srv
        .db()
        .rotate_password(AUTH_PASS_KEY, &new_hash, AUTH_PWD_VERSION_KEY, APEX_USERNAME)
        .await?;
    srv.auth.pwd_version.store(ver, Ordering::SeqCst);
    srv.auth.pwd_state.store(PWD_READY, Ordering::SeqCst);

    let token = srv
        .auth
        .issue_session(srv.db(), &headers, None, &srv.trusted_proxies)
        .await?;
    ok_json(json!({ "ok": true, "token": token }))
}

pub async fn auth_logout(
    State(srv): State<Arc<Server>>,
    headers: HeaderMap,
) -> ApiResult<StatusCode> {
    if let Some(tok) = crate::middleware::extract_token(&headers) {
        if let Some(claims) = parse_session_jwt(tok, &srv.auth.jwt_key) {
            if !claims.jti.is_empty() {
                let _ = srv.db().revoke_session(&claims.jti).await;
            }
        }
    }
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::response::IntoResponse;
    use http_body_util::BodyExt;
    use std::net::{Ipv4Addr, SocketAddrV4};

    #[test]
    fn password_validation_and_pbkdf2_roundtrip() {
        assert!(validate_password("short").is_some());
        assert!(validate_password(&"a".repeat(73)).is_some());
        assert!(validate_password("correct-horse-battery-staple").is_none());

        let hash = hash_password("correct-horse-battery-staple");
        assert!(hash.starts_with("$pbkdf2-sha256$100000$"));
        assert!(verify_password("correct-horse-battery-staple", &hash));
        assert!(!verify_password("wrong-password", &hash));
        assert!(!verify_password("anything", "not-a-valid-hash"));
    }

    #[test]
    fn change_password_body_accepts_current_old_and_dual_keys() {
        let current_only: ChangePasswordBody = serde_json::from_value(json!({
            "current_password": "correct-horse-battery-staple",
            "new_password": "new-horse-battery-staple"
        }))
        .unwrap();
        assert_eq!(
            current_only.resolved_current_password(),
            "correct-horse-battery-staple"
        );

        let old_only: ChangePasswordBody = serde_json::from_value(json!({
            "old_password": "legacy-horse-battery-staple",
            "new_password": "new-horse-battery-staple"
        }))
        .unwrap();
        assert_eq!(
            old_only.resolved_current_password(),
            "legacy-horse-battery-staple"
        );

        // Frontend sends both keys in the same payload (web/src/lib/api.ts).
        let dual: ChangePasswordBody = serde_json::from_value(json!({
            "old_password": "old-password-value",
            "current_password": "current-password-value",
            "new_password": "new-horse-battery-staple"
        }))
        .unwrap();
        assert_eq!(dual.resolved_current_password(), "current-password-value");
    }

    #[tokio::test]
    async fn change_password_wrong_current_returns_403_forbidden() {
        let stored = hash_password("correct-horse-battery-staple");
        assert!(verify_change_password_credentials("correct-horse-battery-staple", &stored).is_ok());

        let err = verify_change_password_credentials("wrong-current-password", &stored).unwrap_err();
        assert_eq!(err.status, StatusCode::FORBIDDEN);
        assert_eq!(err.message, "Current password is incorrect");

        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let parsed: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed["error"], json!("Current password is incorrect"));

        let uninit = verify_change_password_credentials("anything", "   ").unwrap_err();
        assert_eq!(uninit.status, StatusCode::BAD_REQUEST);
        assert_eq!(uninit.message, "Password not initialized");
    }

    #[test]
    fn jwt_sign_and_parse_roundtrip() {
        let key = b"0123456789abcdef0123456789abcdef";
        let exp = Utc::now() + ChronoDuration::hours(1);
        let tok = sign_session_jwt(key, 3, "sess-123", exp).expect("sign jwt");

        let claims = parse_session_jwt(&tok, key).expect("verify jwt");
        assert_eq!(claims.pwd, 3);
        assert_eq!(claims.jti, "sess-123");
        assert_eq!(claims.sub, APEX_USERNAME);
        assert_eq!(claims.iss, JWT_ISSUER);

        // Wrong key fails
        assert!(parse_session_jwt(&tok, b"wrong-key-0123456789abcdef012345").is_none());

        // Expired token fails
        let expired = sign_session_jwt(key, 3, "sess-old", Utc::now() - ChronoDuration::seconds(10))
            .expect("sign expired");
        assert!(parse_session_jwt(&expired, key).is_none());

        // Empty jti rejected
        assert!(sign_session_jwt(key, 1, "", exp).is_err());
    }

    #[test]
    fn login_limiter_blocks_after_max_attempts_and_resets() {
        let limiter = LoginLimiter::new();
        for _ in 0..LOGIN_MAX_ATTEMPTS {
            assert!(limiter.allow("10.0.0.1").is_none());
        }
        let block = limiter.allow("10.0.0.1");
        assert!(block.is_some());
        limiter.reset("10.0.0.1");
        assert!(limiter.allow("10.0.0.1").is_none());
    }

    #[test]
    fn trusted_proxy_parsing_and_client_ip() {
        let nets = parse_trusted_proxies("127.0.0.1, 10.0.0.0/8").expect("parse proxies");
        assert_eq!(nets.len(), 2);
        assert!(parse_trusted_proxies("not-an-ip").is_err());

        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", "203.0.113.5, 10.1.2.3".parse().unwrap());

        let trusted_peer = Some(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 1234)));
        assert_eq!(client_ip(&headers, trusted_peer, &nets), "203.0.113.5");

        let untrusted_peer = Some(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 9), 1234)));
        assert_eq!(client_ip(&headers, untrusted_peer, &nets), "198.51.100.9");
    }

    #[tokio::test]
    async fn token_epoch_revokes_previous_sessions_and_preserves_rbac_roles() {
        let key = b"0123456789abcdef0123456789abcdef".to_vec();
        let state = AuthState::new(key.clone());
        state.pwd_state.store(PWD_READY, Ordering::SeqCst);
        let exp = Utc::now() + ChronoDuration::hours(1);

        let tok_e0 = sign_user_session_jwt(&key, 0, "jti-auditor", "bob", 42, "auditor", 0, exp)
            .expect("sign auditor");
        let claims = state
            .session_ok(None, &tok_e0)
            .await
            .expect("valid at epoch 0");
        assert_eq!(claims.sub, "bob");
        assert_eq!(claims.uid, 42);
        assert_eq!(claims.effective_role(), crate::rbac::Role::Auditor);

        // Emergency stop bumps token_epoch -> old tokens rejected immediately.
        state.token_epoch.store(1, Ordering::SeqCst);
        assert!(state.session_ok(None, &tok_e0).await.is_none());

        // New token minted at epoch 1 is accepted.
        let tok_e1 = sign_user_session_jwt(&key, 0, "jti-new", "bob", 42, "auditor", 1, exp)
            .expect("sign epoch 1");
        assert!(state.session_ok(None, &tok_e1).await.is_some());

        // Unknown role fails closed to Viewer.
        let weird = SessionClaims {
            sub: "charlie".into(),
            role: "super_god_mode".into(),
            ..Default::default()
        };
        assert_eq!(weird.effective_role(), crate::rbac::Role::Viewer);
    }
}
