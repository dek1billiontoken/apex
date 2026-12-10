use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::{OnceLock, RwLock};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use rand::RngCore;
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, Row};

use crate::db::DB;
use crate::error::{DbError, Result};
use crate::proxy_pool::{
    COL_PROXY_POOL_ADDRESS, PROXY_POOL_HASH_DOMAIN, PROXY_POOL_KEY_MU, rehash_proxy_pool,
};

pub const SECRET_PREFIX: &str = "enc:v1:";
pub const SEALED_JSON_KEY: &str = "__artex_enc";
pub const SECRET_KEY_ENV: &str = "ARTEX_SECRET_KEY";
pub const SECRET_KEY_FILE: &str = "secret.key";
pub const TRAFFIC_TRACE_DOMAIN: &str = "artex-traffic-trace";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecretColumn {
    pub table: &'static str,
    pub col: &'static str,
    pub json: bool,
    pub setting: &'static str,
}

impl SecretColumn {
    pub fn aad(&self) -> String {
        if !self.setting.is_empty() {
            format!("settings.{}", self.setting)
        } else {
            format!("{}.{}", self.table, self.col)
        }
    }

    pub fn row_filter(&self) -> String {
        if !self.setting.is_empty() {
            format!(" AND key='{}'", self.setting)
        } else if *self == COL_TOOL_EXEC {
            " AND system=false".to_string()
        } else {
            String::new()
        }
    }

    pub fn id_col(&self) -> &'static str {
        if !self.setting.is_empty() || *self == COL_TOOL_EXEC {
            "key"
        } else {
            "id"
        }
    }

    pub fn value_expr(&self) -> String {
        if self.json {
            format!("{}->>'{}'", self.col, SEALED_JSON_KEY)
        } else {
            self.col.to_string()
        }
    }
}

pub const COL_LLM_KEY: SecretColumn = SecretColumn {
    table: "llm_profiles",
    col: "api_key",
    json: false,
    setting: "",
};
pub const COL_LLM_PROXY: SecretColumn = SecretColumn {
    table: "llm_profiles",
    col: "proxy",
    json: false,
    setting: "",
};
pub const COL_LLM_HEADERS: SecretColumn = SecretColumn {
    table: "llm_profiles",
    col: "custom_headers",
    json: false,
    setting: "",
};
pub const COL_MCP_ENV: SecretColumn = SecretColumn {
    table: "mcp_servers",
    col: "env",
    json: true,
    setting: "",
};
pub const COL_CRED_PASS: SecretColumn = SecretColumn {
    table: "task_credentials",
    col: "password",
    json: false,
    setting: "",
};
pub const COL_NOTIF_CONFIG: SecretColumn = SecretColumn {
    table: "notification_channels",
    col: "config",
    json: true,
    setting: "",
};
pub const COL_CHAT_BRIDGE_CONFIG: SecretColumn = SecretColumn {
    table: "chat_bridges",
    col: "config",
    json: true,
    setting: "",
};
pub const COL_TOOL_EXEC: SecretColumn = SecretColumn {
    table: "tools",
    col: "exec",
    json: true,
    setting: "",
};
pub const COL_EV_REQ_HEAD: SecretColumn = SecretColumn {
    table: "traffic_evidence_snapshots",
    col: "req_head",
    json: false,
    setting: "",
};
pub const COL_EV_RESP_HEAD: SecretColumn = SecretColumn {
    table: "traffic_evidence_snapshots",
    col: "resp_head",
    json: false,
    setting: "",
};
pub const COL_REWRITE_MATCHERS: SecretColumn = SecretColumn {
    table: "traffic_rewrite_rules",
    col: "matchers",
    json: true,
    setting: "",
};
pub const COL_REWRITE_ACTIONS: SecretColumn = SecretColumn {
    table: "traffic_rewrite_rules",
    col: "actions",
    json: true,
    setting: "",
};
pub const COL_HOOK_MATCHERS: SecretColumn = SecretColumn {
    table: "traffic_tamper_hooks",
    col: "matchers",
    json: true,
    setting: "",
};
pub const COL_HOOK_SOURCE: SecretColumn = SecretColumn {
    table: "traffic_tamper_hooks",
    col: "source",
    json: false,
    setting: "",
};
pub const COL_HOOK_VER_MATCHERS: SecretColumn = SecretColumn {
    table: "traffic_tamper_hook_versions",
    col: "matchers",
    json: true,
    setting: "",
};
pub const COL_HOOK_VER_SOURCE: SecretColumn = SecretColumn {
    table: "traffic_tamper_hook_versions",
    col: "source",
    json: false,
    setting: "",
};

pub const SECRET_SETTING_KEYS: &[&str] = &[
    "brave_search_api_key",
    "tavily_search_api_key",
    "keenable_search_api_key",
    "web_search_proxy",
    "global_proxy",
];

pub fn all_secret_columns() -> Vec<SecretColumn> {
    let mut cols = vec![
        COL_LLM_KEY,
        COL_LLM_PROXY,
        COL_LLM_HEADERS,
        COL_MCP_ENV,
        COL_CRED_PASS,
        COL_NOTIF_CONFIG,
        COL_CHAT_BRIDGE_CONFIG,
        COL_TOOL_EXEC,
        COL_EV_REQ_HEAD,
        COL_EV_RESP_HEAD,
        COL_REWRITE_MATCHERS,
        COL_REWRITE_ACTIONS,
        COL_HOOK_MATCHERS,
        COL_HOOK_SOURCE,
        COL_HOOK_VER_MATCHERS,
        COL_HOOK_VER_SOURCE,
        COL_PROXY_POOL_ADDRESS,
    ];
    for &k in SECRET_SETTING_KEYS {
        cols.push(SecretColumn {
            table: "settings",
            col: "value",
            json: false,
            setting: k,
        });
    }
    cols
}

pub fn secret_setting(key: &str) -> Option<SecretColumn> {
    if SECRET_SETTING_KEYS.contains(&key) {
        for &k in SECRET_SETTING_KEYS {
            if k == key {
                return Some(SecretColumn {
                    table: "settings",
                    col: "value",
                    json: false,
                    setting: k,
                });
            }
        }
    }
    None
}

#[derive(Clone)]
pub(crate) struct SecretBox {
    cipher: Aes256Gcm,
    pub(crate) proxy_pool_hash_key: Vec<u8>,
}

static ACTIVE_SECRET_BOX: OnceLock<RwLock<Option<SecretBox>>> = OnceLock::new();
static TRAFFIC_TRACE_KEY: OnceLock<RwLock<Option<Vec<u8>>>> = OnceLock::new();

fn box_lock() -> &'static RwLock<Option<SecretBox>> {
    ACTIVE_SECRET_BOX.get_or_init(|| RwLock::new(None))
}

fn trace_key_lock() -> &'static RwLock<Option<Vec<u8>>> {
    TRAFFIC_TRACE_KEY.get_or_init(|| RwLock::new(None))
}

pub(crate) fn get_active_secret_box() -> Option<SecretBox> {
    box_lock().read().ok().and_then(|g| g.clone())
}

pub fn traffic_trace_key() -> Option<Vec<u8>> {
    trace_key_lock().read().ok().and_then(|g| g.clone())
}

pub(crate) fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        let h = Sha256::digest(key);
        k[..32].copy_from_slice(&h);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

pub(crate) fn derive_sub_key(key: &[u8], domain: &str) -> Vec<u8> {
    hmac_sha256(key, domain.as_bytes()).to_vec()
}

impl SecretBox {
    pub(crate) fn new(key: &[u8]) -> Result<Self> {
        let cipher = Aes256Gcm::new_from_slice(key)
            .map_err(|e| DbError::InvalidArgument(format!("invalid secret key: {e}")))?;
        Ok(Self {
            cipher,
            proxy_pool_hash_key: derive_sub_key(key, PROXY_POOL_HASH_DOMAIN),
        })
    }

    pub(crate) fn encrypt(&self, aad: &str, plain: &str) -> Result<String> {
        if plain.is_empty() {
            return Ok(String::new());
        }
        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ct = self
            .cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plain.as_bytes(),
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|e| DbError::Other(format!("encrypt {aad}: {e}")))?;
        let mut combined = Vec::with_capacity(12 + ct.len());
        combined.extend_from_slice(&nonce_bytes);
        combined.extend_from_slice(&ct);
        Ok(format!("{SECRET_PREFIX}{}", B64.encode(combined)))
    }

    pub(crate) fn decrypt(&self, aad: &str, v: &str) -> Result<String> {
        let b64_part = v.strip_prefix(SECRET_PREFIX).unwrap_or(v);
        let raw = B64
            .decode(b64_part)
            .map_err(|_| DbError::Other(format!("decrypt {aad}: malformed ciphertext")))?;
        if raw.len() < 12 {
            return Err(DbError::Other(format!(
                "decrypt {aad}: malformed ciphertext"
            )));
        }
        let nonce = Nonce::from_slice(&raw[..12]);
        let plain = self
            .cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &raw[12..],
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| {
                DbError::Other(format!(
                    "decrypt {aad}: authentication failed (wrong key or altered value)"
                ))
            })?;
        String::from_utf8(plain)
            .map_err(|_| DbError::Other(format!("decrypt {aad}: invalid utf-8")))
    }

    pub(crate) fn seal(&self, c: &SecretColumn, v: &str) -> Result<String> {
        if !c.json {
            return self.encrypt(&c.aad(), v);
        }
        let parsed: Value = serde_json::from_str(v)
            .map_err(|_| DbError::InvalidArgument(format!("{}: invalid JSON", c.aad())))?;
        if let Value::Object(ref map) = parsed {
            if map.contains_key(SEALED_JSON_KEY) {
                return Err(DbError::InvalidArgument(format!(
                    "{}: key {:?} is reserved",
                    c.aad(),
                    SEALED_JSON_KEY
                )));
            }
            if map.is_empty() {
                return Ok(v.to_string());
            }
        } else if parsed.is_null() {
            return Ok(v.to_string());
        }
        let canon = serde_json::to_string(&parsed)?;
        let enc = self.encrypt(&c.aad(), &canon)?;
        let mut envelope = BTreeMap::new();
        envelope.insert(SEALED_JSON_KEY, enc);
        Ok(serde_json::to_string(&envelope)?)
    }

    pub(crate) fn open(&self, c: &SecretColumn, v: &str) -> Result<String> {
        let inner = if c.json {
            sealed_json(v).unwrap_or_default()
        } else {
            v.to_string()
        };
        self.decrypt(&c.aad(), &inner)
    }
}

pub(crate) fn is_encrypted(v: &str) -> bool {
    v.starts_with(SECRET_PREFIX)
}

pub(crate) fn sealed_json(raw: &str) -> Option<String> {
    if !raw.contains(&format!("\"{SEALED_JSON_KEY}\"")) {
        return None;
    }
    let val: Value = serde_json::from_str(raw).ok()?;
    let map = val.as_object()?;
    if map.len() != 1 {
        return None;
    }
    let s = map.get(SEALED_JSON_KEY)?.as_str()?;
    if is_encrypted(s) {
        Some(s.to_string())
    } else {
        None
    }
}

pub(crate) fn is_sealed(c: &SecretColumn, v: &str) -> bool {
    if c.json {
        sealed_json(v).is_some()
    } else {
        is_encrypted(v)
    }
}

pub fn seal_secret(c: &SecretColumn, v: &str) -> Result<String> {
    let b = get_active_secret_box()
        .ok_or_else(|| DbError::Other("secrets at rest: key not initialized".into()))?;
    b.seal(c, v)
}

pub fn open_secret(c: &SecretColumn, v: &str) -> Result<String> {
    if !is_sealed(c, v) {
        return Ok(v.to_string());
    }
    let b = get_active_secret_box()
        .ok_or_else(|| DbError::Other("secrets at rest: key not initialized".into()))?;
    b.open(c, v)
}

pub fn parse_secret_key(s: &str) -> Result<Vec<u8>> {
    let s = s.trim();
    if let Ok(k) = B64.decode(s)
        && k.len() == 32
    {
        return Ok(k);
    }
    if let Ok(k) = hex::decode(s)
        && k.len() == 32
    {
        return Ok(k);
    }
    Err(DbError::InvalidArgument(
        "must be 32 bytes, base64 or hex encoded".into(),
    ))
}

impl DB {
    pub async fn init_secrets(&self, key_dir: &Path) -> Result<()> {
        let mut conn = self.pool.acquire().await?;
        let key = load_secret_key(&mut conn, key_dir).await?;
        let box_inst = SecretBox::new(&key)?;

        for c in all_secret_columns() {
            let sql = format!(
                "SELECT {} FROM {} WHERE {} LIKE 'enc:v1:%'{} LIMIT 1",
                c.value_expr(),
                c.table,
                c.value_expr(),
                c.row_filter()
            );
            let row = sqlx::query(&sql).fetch_optional(&mut *conn).await?;
            if let Some(row) = row {
                let v: String = row.try_get(0)?;
                box_inst
                    .decrypt(&c.aad(), &v)
                    .map_err(|e| DbError::Other(format!("secret key check: {e}")))?;
            }
        }

        let _n = backfill_secrets(&mut conn, &box_inst).await?;
        *box_lock().write().unwrap() = Some(box_inst);
        *trace_key_lock().write().unwrap() = Some(derive_sub_key(&key, TRAFFIC_TRACE_DOMAIN));
        Ok(())
    }

    pub async fn rotate_secret_key(
        &self,
        old_key: &[u8],
        new_key: &[u8],
        invalidate_sessions: bool,
    ) -> Result<(usize, i64)> {
        let old_box = SecretBox::new(old_key)
            .map_err(|e| DbError::InvalidArgument(format!("old secret key: {e}")))?;
        let new_box = SecretBox::new(new_key)
            .map_err(|e| DbError::InvalidArgument(format!("new secret key: {e}")))?;

        let _guard = PROXY_POOL_KEY_MU.write().await;
        let mut tx = self.pool.begin().await?;
        sqlx::query("LOCK TABLE proxy_pool IN SHARE ROW EXCLUSIVE MODE")
            .execute(&mut *tx)
            .await
            .map_err(|e| DbError::Other(format!("lock proxy_pool: {e}")))?;

        let mut rotated = 0usize;
        for c in all_secret_columns() {
            let select_sql = format!(
                "SELECT {}::text, {}::text FROM {} WHERE {} IS NOT NULL{}",
                c.id_col(),
                c.col,
                c.table,
                c.col,
                c.row_filter()
            );
            let rows = sqlx::query(&select_sql).fetch_all(&mut *tx).await?;
            let mut updates: Vec<(String, String, String)> = Vec::new();
            for row in rows {
                let id: String = row.try_get(0)?;
                let raw: String = row.try_get(1)?;
                let plain = if is_sealed(&c, &raw) {
                    old_box.open(&c, &raw).map_err(|e| {
                        DbError::Other(format!("decrypt {} id={} with old key: {e}", c.aad(), id))
                    })?
                } else {
                    raw.clone()
                };
                let resealed = new_box.seal(&c, &plain).map_err(|e| {
                    DbError::Other(format!(
                        "re-encrypt {} id={} with new key: {e}",
                        c.aad(),
                        id
                    ))
                })?;
                if is_sealed(&c, &resealed) {
                    updates.push((id, raw, resealed));
                }
            }

            let cast = if c.json { "::jsonb" } else { "" };
            for (id, old_raw, new_val) in updates {
                let update_sql = format!(
                    "UPDATE {} SET {}=$1{} WHERE {}::text=$2 AND {}::text=$3",
                    c.table,
                    c.col,
                    cast,
                    c.id_col(),
                    c.col
                );
                let res = sqlx::query(&update_sql)
                    .bind(&new_val)
                    .bind(&id)
                    .bind(&old_raw)
                    .execute(&mut *tx)
                    .await?;
                if res.rows_affected() > 0 {
                    rotated += 1;
                }
            }
        }

        rehash_proxy_pool(&mut tx, &new_box).await?;

        let mut new_pwd_version = 0i64;
        if invalidate_sessions {
            let raw_ver: Option<String> =
                sqlx::query_scalar("SELECT value FROM settings WHERE key='auth.password_version'")
                    .fetch_optional(&mut *tx)
                    .await?;
            let cur: i64 = raw_ver
                .as_deref()
                .map(str::trim)
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            new_pwd_version = cur + 1;
            sqlx::query(
                "INSERT INTO settings(key, value) VALUES ('auth.password_version', $1)
                 ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value",
            )
            .bind(new_pwd_version.to_string())
            .execute(&mut *tx)
            .await?;
            sqlx::query("UPDATE user_sessions SET revoked_at=now() WHERE revoked_at IS NULL")
                .execute(&mut *tx)
                .await?;
        }

        tx.commit().await?;
        *box_lock().write().unwrap() = Some(new_box);
        *trace_key_lock().write().unwrap() = Some(derive_sub_key(new_key, TRAFFIC_TRACE_DOMAIN));
        Ok((rotated, new_pwd_version))
    }
}

async fn load_secret_key(conn: &mut PgConnection, key_dir: &Path) -> Result<Vec<u8>> {
    if let Ok(v) = std::env::var(SECRET_KEY_ENV) {
        let v = v.trim();
        if !v.is_empty() {
            return parse_secret_key(v)
                .map_err(|e| DbError::InvalidArgument(format!("{SECRET_KEY_ENV} {e}")));
        }
    }
    let path = key_dir.join(SECRET_KEY_FILE);
    match std::fs::read_to_string(&path) {
        Ok(data) => {
            return parse_secret_key(&data).map_err(|e| {
                DbError::InvalidArgument(format!("secret key {}: {e}", path.display()))
            });
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(DbError::Io(e)),
    }

    let parts: Vec<String> = all_secret_columns()
        .into_iter()
        .map(|c| {
            format!(
                "(SELECT count(*) FROM {} WHERE {} LIKE 'enc:v1:%'{})",
                c.table,
                c.value_expr(),
                c.row_filter()
            )
        })
        .collect();
    let count_sql = format!("SELECT ({})::bigint", parts.join("+"));
    let n: i64 = sqlx::query_scalar(&count_sql).fetch_one(&mut *conn).await?;
    if n > 0 {
        return Err(DbError::Other(format!(
            "the database holds {n} encrypted secret(s) but no key is available: set {SECRET_KEY_ENV} or restore {} (refusing to generate a new key over encrypted data)",
            path.display()
        )));
    }

    let mut key = vec![0u8; 32];
    rand::thread_rng().fill_bytes(&mut key);
    std::fs::create_dir_all(key_dir)?;
    std::fs::set_permissions(key_dir, std::fs::Permissions::from_mode(0o700))?;
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    let encoded = format!("{}\n", B64.encode(&key));
    if let Err(e) = f.write_all(encoded.as_bytes()) {
        drop(f);
        let _ = std::fs::remove_file(&path);
        return Err(DbError::Io(e));
    }
    Ok(key)
}

async fn backfill_secrets(conn: &mut PgConnection, box_inst: &SecretBox) -> Result<usize> {
    let mut total = 0usize;
    for c in all_secret_columns() {
        let select_sql = format!(
            "SELECT {}::text, {}::text FROM {} WHERE {} IS NOT NULL{}",
            c.id_col(),
            c.col,
            c.table,
            c.col,
            c.row_filter()
        );
        let rows = sqlx::query(&select_sql).fetch_all(&mut *conn).await?;
        let mut todo = Vec::new();
        for row in rows {
            let id: String = row.try_get(0)?;
            let old: String = row.try_get(1)?;
            if is_sealed(&c, &old) {
                continue;
            }
            let nv = box_inst.seal(&c, &old)?;
            if is_sealed(&c, &nv) {
                todo.push((id, old, nv));
            }
        }
        let cast = if c.json { "::jsonb" } else { "" };
        for (id, old, nv) in todo {
            let update_sql = format!(
                "UPDATE {} SET {}=$1{} WHERE {}::text=$2 AND {}::text=$3",
                c.table,
                c.col,
                cast,
                c.id_col(),
                c.col
            );
            let res = sqlx::query(&update_sql)
                .bind(&nv)
                .bind(&id)
                .bind(&old)
                .execute(&mut *conn)
                .await?;
            if res.rows_affected() > 0 {
                total += 1;
            }
        }
    }
    Ok(total)
}
