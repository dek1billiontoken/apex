use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use hmac::{Hmac, Mac};
use ipnet::IpNet;
use parking_lot::Mutex;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::Sha256;
use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicI32, AtomicI64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use tracing::{info, warn};

use crate::error::{ok_json, ApiError, ApiResult};
use crate::Server;

type HmacSha256 = Hmac<Sha256>;

pub const JWT_KEY_FILENAME: &str = "jwt.key";
pub const AUTH_PASS_KEY: &str = "auth.password_hash";
pub const AUTH_PWD_VERSION_KEY: &str = "auth.password_version";
pub const ARTEX_USERNAME: &str = "ARTEX";
pub const JWT_ISSUER: &str = "artex";
pub const JWT_AUDIENCE: &str = "artex-api";
pub const JWT_TTL_SECS: i64 = 7 * 24 * 3600;
pub const MIN_PASSWORD_RUNES: usize = 12;
pub const MAX_PASSWORD_BYTES: usize = 72;
pub const USER_AGENT_MAX_BYTES: usize = 256;

const KEY_CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

pub const PWD_UNREAD: i32 = 0;
pub const PWD_READY: i32 = 1;
pub const PWD_UNREADABLE: i32 = 2;

const LOGIN_MAX_ATTEMPTS: usize = 10;
const LOGIN_WINDOW: Duration = Duration::from_secs(60);
const LOGIN_BASE_BLOCK: Duration = Duration::from_secs(60);
const LOGIN_MAX_BLOCK: Duration = Duration::from_secs(15 * 60);
const LOGIN_SWEEP_EVERY: Duration = Duration::from_secs(60);
const LOGIN_MAX_ENTRIES: usize = 10_000;

#[derive(Debug, Clone)]
struct LoginEntry {
    attempts: usize,
    window_start: Instant,
    blocked_until: Option<Instant>,
    block: Duration,
    last_seen: Instant,
}

pub struct LoginLimiter {
    entries: Mutex<HashMap<String, LoginEntry>>,
    last_sweep: Mutex<Instant>,
}

impl Default for LoginLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl LoginLimiter {
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            last_sweep: Mutex::new(Instant::now()),
        }
    }

    pub fn allow(&self, ip: &str) -> Option<Duration> {
        let now = Instant::now();
        self.sweep(now);
        let mut guard = self.entries.lock();
        if !guard.contains_key(ip) && guard.len() >= LOGIN_MAX_ENTRIES {
            evict_oldest(&mut guard, now);
        }
        let e = guard.entry(ip.to_string()).or_insert_with(|| LoginEntry {
            attempts: 0,
            window_start: now,
            blocked_until: None,
            block: Duration::ZERO,
            last_seen: now,
        });
        e.last_seen = now;
        if let Some(until) = e.blocked_until {
            if now < until {
                e.block = (e.block * 2).min(LOGIN_MAX_BLOCK);
                e.blocked_until = Some(now + e.block);
                return Some(e.block);
            }
        }
        if now.duration_since(e.window_start) >= LOGIN_WINDOW {
            e.attempts = 0;
            e.window_start = now;
        }
        if e.attempts >= LOGIN_MAX_ATTEMPTS {
            e.block = if e.block.is_zero() {
                LOGIN_BASE_BLOCK
            } else {
                (e.block * 2).min(LOGIN_MAX_BLOCK)
            };
            e.blocked_until = Some(now + e.block);
            e.attempts = 0;
            e.window_start = now;
            return Some(e.block);
        }
        e.attempts += 1;
        None
    }

    pub fn reset(&self, ip: &str) {
        self.entries.lock().remove(ip);
    }

    fn sweep(&self, now: Instant) {
        let mut last = self.last_sweep.lock();
        if now.duration_since(*last) < LOGIN_SWEEP_EVERY {
            return;
        }
        *last = now;
        let mut guard = self.entries.lock();
        guard.retain(|_, e| now.duration_since(e.last_seen) < LOGIN_MAX_BLOCK);
    }
}

fn evict_oldest(entries: &mut HashMap<String, LoginEntry>, now: Instant) {
    let mut oldest: Option<(String, Instant)> = None;
    for (ip, e) in entries.iter() {
        if e.blocked_until.map(|u| now < u).unwrap_or(false) {
            continue;
        }
        if oldest.as_ref().map(|(_, t)| e.last_seen < *t).unwrap_or(true) {
            oldest = Some((ip.clone(), e.last_seen));
        }
    }
    if oldest.is_none() {
        for (ip, e) in entries.iter() {
            if let Some(u) = e.blocked_until {
                if oldest.as_ref().map(|(_, t)| u < *t).unwrap_or(true) {
                    oldest = Some((ip.clone(), u));
                }
            }
        }
    }
    if let Some((ip, _)) = oldest {
        entries.remove(&ip);
    }
}

pub fn parse_trusted_proxies(raw: &str) -> Result<Vec<IpNet>, String> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let f = part.trim();
        if f.is_empty() {
            continue;
        }
        if let Ok(net) = f.parse::<IpNet>() {
            out.push(net.trunc());
            continue;
        }
        if let Ok(ip) = f.parse::<IpAddr>() {
            out.push(IpNet::from(ip));
            continue;
        }
        return Err(format!("{f:?} is not a CIDR or an IP address"));
    }
    Ok(out)
}

pub fn is_trusted_ip(ip: IpAddr, trusted: &[IpNet]) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    };
    trusted.iter().any(|net| net.contains(&ip))
}

pub fn client_ip(headers: &HeaderMap, peer: Option<SocketAddr>, trusted: &[IpNet]) -> String {
    let peer_ip = match peer {
        Some(sa) => sa.ip(),
        None => return String::new(),
    };
    if !is_trusted_ip(peer_ip, trusted) {
        return peer_ip.to_string();
    }
    let mut chosen = peer_ip;
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        for raw in xff.split(',').rev() {
            let trimmed = raw.trim();
            if let Ok(hop) = trimmed.parse::<IpAddr>() {
                chosen = hop;
                if !is_trusted_ip(hop, trusted) {
                    break;
                }
            } else {
                break;
            }
        }
    }
    chosen.to_string()
}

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

#[derive(Debug, Clone, Serialize, Deserialize)]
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
}

pub fn sign_session_jwt(
    key: &[u8],
    version: i64,
    jti: &str,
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
        sub: ARTEX_USERNAME.to_string(),
        jti: jti.to_string(),
        exp: exp.timestamp(),
        iat: Utc::now().timestamp(),
    };
    let payload_json = serde_json::to_vec(&claims).map_err(|e| e.to_string())?;
    let payload_b64 = URL_SAFE_NO_PAD.encode(payload_json);
    let signing_input = format!("{header_b64}.{payload_b64}");

    let mut mac = HmacSha256::new_from_slice(key).map_err(|e| e.to_string())?;
    mac.update(signing_input.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    Ok(format!("{signing_input}.{sig_b64}"))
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
    pub login_limiter: LoginLimiter,
}

impl AuthState {
    pub fn new(jwt_key: Vec<u8>) -> Self {
        Self {
            jwt_key,
            pwd_version: AtomicI64::new(0),
            pwd_state: AtomicI32::new(PWD_UNREAD),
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
    }

    pub async fn session_ok(&self, db: Option<&apex_db::DB>, token: &str) -> Option<SessionClaims> {
        if token.is_empty() {
            return None;
        }
        if self.pwd_state.load(Ordering::SeqCst) == PWD_UNREADABLE {
            return None;
        }
        let claims = parse_session_jwt(token, &self.jwt_key)?;
        if claims.pwd != self.pwd_version.load(Ordering::SeqCst) {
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

    pub async fn issue_session(
        &self,
        db: &apex_db::DB,
        headers: &HeaderMap,
        peer: Option<SocketAddr>,
        trusted: &[IpNet],
    ) -> Result<String, ApiError> {
        let user = db
            .get_user_by_username(ARTEX_USERNAME)
            .await?
            .ok_or_else(|| ApiError::internal("user ARTEX is missing"))?;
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
        sign_session_jwt(&self.jwt_key, ver, &jti, exp).map_err(ApiError::internal)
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
        .insert_password(AUTH_PASS_KEY, &hash, AUTH_PWD_VERSION_KEY, ARTEX_USERNAME)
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

#[derive(Deserialize)]
pub struct ChangePasswordBody {
    pub current_password: String,
    pub new_password: String,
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
    if stored.trim().is_empty() {
        return Err(ApiError::bad_request("Password not initialized"));
    }
    if !verify_password(&body.current_password, &stored) {
        return Err(ApiError::unauthorized("Current password is incorrect"));
    }
    let new_hash = hash_password(&body.new_password);
    let ver = srv
        .db()
        .rotate_password(AUTH_PASS_KEY, &new_hash, AUTH_PWD_VERSION_KEY, ARTEX_USERNAME)
        .await?;
    srv.auth.pwd_version.store(ver, Ordering::SeqCst);
    srv.auth.pwd_state.store(PWD_READY, Ordering::SeqCst);

    let token = srv
        .auth
        .issue_session(srv.db(), &headers, None, &srv.trusted_proxies)
        .await?;
    ok_json(json!({ "token": token }))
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
    fn jwt_sign_and_parse_roundtrip() {
        let key = b"0123456789abcdef0123456789abcdef";
        let exp = Utc::now() + ChronoDuration::hours(1);
        let tok = sign_session_jwt(key, 3, "sess-123", exp).expect("sign jwt");

        let claims = parse_session_jwt(&tok, key).expect("verify jwt");
        assert_eq!(claims.pwd, 3);
        assert_eq!(claims.jti, "sess-123");
        assert_eq!(claims.sub, ARTEX_USERNAME);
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
}
