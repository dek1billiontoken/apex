use std::net::IpAddr;
use std::sync::LazyLock;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Row, Transaction};
use tokio::sync::RwLock;
use url::Url;

use crate::db::DB;
use crate::error::{DbError, Result};
use crate::secrets::{
    SecretBox, SecretColumn, get_active_secret_box, hmac_sha256, is_sealed, open_secret,
};
use crate::settings::seal_setting;

pub const MAX_PROXY_POOL_ENTRIES: i64 = 100;
pub const MAX_PROXY_POOL_LABEL_RUNES: usize = 100;
pub const GLOBAL_PROXY_SETTING: &str = "global_proxy";
pub const PROXY_POOL_HASH_DOMAIN: &str = "apex-proxy-pool-address";

pub const COL_PROXY_POOL_ADDRESS: SecretColumn = SecretColumn {
    table: "proxy_pool",
    col: "address",
    json: false,
    setting: "",
};

pub static PROXY_POOL_KEY_MU: LazyLock<RwLock<()>> = LazyLock::new(|| RwLock::new(()));

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyPoolEntry {
    pub id: i64,
    pub label: String,
    pub address: String,
    pub enabled: bool,
    pub active: bool,
    pub egress_ip: Option<String>,
    pub last_check_at: Option<DateTime<Utc>>,
    pub last_check_ok: Option<bool>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default)]
pub struct ProxyPoolEdit {
    pub label: Option<String>,
    pub address: Option<String>,
    pub enabled: Option<bool>,
}

const PROXY_POOL_COLS: &str = "id, label, address, enabled, active, egress_ip, last_check_at, last_check_ok, created_at, updated_at";

fn scan_proxy_pool_entry(row: &sqlx::postgres::PgRow) -> Result<ProxyPoolEntry> {
    let raw_addr: String = row.try_get(2)?;
    let address = open_secret(&COL_PROXY_POOL_ADDRESS, &raw_addr)?;
    Ok(ProxyPoolEntry {
        id: row.try_get(0)?,
        label: row.try_get(1)?,
        address,
        enabled: row.try_get(3)?,
        active: row.try_get(4)?,
        egress_ip: row.try_get(5)?,
        last_check_at: row.try_get(6)?,
        last_check_ok: row.try_get(7)?,
        created_at: row.try_get(8)?,
        updated_at: row.try_get(9)?,
    })
}

fn default_port_for_scheme(scheme: &str) -> Option<u16> {
    match scheme {
        "http" => Some(80),
        "https" => Some(443),
        "socks5" => Some(1080),
        _ => None,
    }
}

pub fn normalize_proxy_address(raw: &str) -> Result<String> {
    let raw = raw.trim();
    let u = Url::parse(raw)
        .map_err(|_| DbError::InvalidArgument("invalid proxy pool entry: the address does not parse as a URL".into()))?;
    let scheme = u.scheme().to_ascii_lowercase();
    let def_port = default_port_for_scheme(&scheme)
        .ok_or_else(|| DbError::InvalidArgument("invalid proxy pool entry: use an http://, https:// or socks5:// address".into()))?;
    if u.cannot_be_a_base()
        || (!u.path().is_empty() && u.path() != "/")
        || u.query().is_some()
        || u.fragment().is_some()
    {
        return Err(DbError::InvalidArgument(
            "invalid proxy pool entry: a proxy address has no path, query or fragment".into(),
        ));
    }
    let host = u
        .host_str()
        .map(|h| h.trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .ok_or_else(|| DbError::InvalidArgument("invalid proxy pool entry: the address has no host".into()))?;

    let port = match u.port() {
        Some(p) => p,
        None => {
            if raw.contains(":@") {
                // ignore
            }
            def_port
        }
    };
    if port == 0 {
        return Err(DbError::InvalidArgument(
            "invalid proxy pool entry: the port must be between 1 and 65535".into(),
        ));
    }

    let user_part = if !u.username().is_empty() || u.password().is_some() {
        match u.password() {
            Some(p) => format!("{}:{}@", u.username(), p),
            None => format!("{}@", u.username()),
        }
    } else {
        String::new()
    };

    let host_port = if host.parse::<IpAddr>().is_ok() && host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };

    Ok(format!("{scheme}://{user_part}{host_port}"))
}

fn normalize_proxy_pool_label(label: &str) -> Result<String> {
    let label = label.trim();
    if label.is_empty() {
        return Err(DbError::InvalidArgument(
            "invalid proxy pool entry: a label is required".into(),
        ));
    }
    if label.chars().count() > MAX_PROXY_POOL_LABEL_RUNES {
        return Err(DbError::InvalidArgument(format!(
            "invalid proxy pool entry: the label exceeds {MAX_PROXY_POOL_LABEL_RUNES} characters"
        )));
    }
    Ok(label.to_string())
}

pub(crate) fn proxy_address_hash(box_inst: &SecretBox, normalized: &str) -> String {
    hex::encode(hmac_sha256(&box_inst.proxy_pool_hash_key, normalized.as_bytes()))
}

pub(crate) async fn rehash_proxy_pool(
    tx: &mut Transaction<'_, Postgres>,
    box_inst: &SecretBox,
) -> Result<()> {
    let rows = sqlx::query("SELECT id, address FROM proxy_pool")
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| DbError::Other(format!("rehash proxy_pool: {e}")))?;

    let mut todo = Vec::with_capacity(rows.len());
    for row in rows {
        let id: i64 = row.try_get(0)?;
        let mut addr: String = row.try_get(1)?;
        if is_sealed(&COL_PROXY_POOL_ADDRESS, &addr) {
            addr = box_inst.open(&COL_PROXY_POOL_ADDRESS, &addr)?;
        }
        todo.push((id, proxy_address_hash(box_inst, &addr)));
    }

    sqlx::query("UPDATE proxy_pool SET address_hash='rehash:'||id")
        .execute(&mut **tx)
        .await
        .map_err(|e| DbError::Other(format!("rehash proxy_pool: {e}")))?;

    for (id, hash) in todo {
        sqlx::query("UPDATE proxy_pool SET address_hash=$2 WHERE id=$1")
            .bind(id)
            .bind(&hash)
            .execute(&mut **tx)
            .await
            .map_err(|e| DbError::Other(format!("rehash proxy_pool id={id}: {e}")))?;
    }
    Ok(())
}

fn seal_proxy_address(normalized: &str) -> Result<(String, String)> {
    let b = get_active_secret_box()
        .ok_or_else(|| DbError::Other("secrets at rest: key not initialized".into()))?;
    let sealed = b.seal(&COL_PROXY_POOL_ADDRESS, normalized)?;
    let hash = proxy_address_hash(&b, normalized);
    Ok((sealed, hash))
}

async fn write_global_proxy(tx: &mut Transaction<'_, Postgres>, value: &str) -> Result<()> {
    let sealed = seal_setting(GLOBAL_PROXY_SETTING, value)?;
    sqlx::query(
        "INSERT INTO settings(key, value) VALUES ($1, $2)
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()",
    )
    .bind(GLOBAL_PROXY_SETTING)
    .bind(&sealed)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

fn map_proxy_pool_err(e: sqlx::Error) -> DbError {
    if let Some(db_err) = e.as_database_error() {
        let code = db_err.code().unwrap_or_default();
        let constraint = db_err.constraint().unwrap_or_default();
        if code == "23505" && constraint == "proxy_pool_address_hash_key" {
            return DbError::Conflict("a proxy pool entry with this address already exists".into());
        }
        if code == "23514" && constraint == "proxy_pool_active_enabled" {
            return DbError::Conflict(
                "the active proxy pool entry cannot be disabled or deleted".into(),
            );
        }
    }
    DbError::Sqlx(e)
}

impl DB {
    pub async fn list_proxy_pool(&self) -> Result<Vec<ProxyPoolEntry>> {
        let sql = format!("SELECT {PROXY_POOL_COLS} FROM proxy_pool ORDER BY id");
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql.as_str())).fetch_all(&self.pool).await?;
        rows.iter().map(scan_proxy_pool_entry).collect()
    }

    pub async fn create_proxy_pool_entry(
        &self,
        label: &str,
        address: &str,
        enabled: bool,
    ) -> Result<ProxyPoolEntry> {
        let label = normalize_proxy_pool_label(label)?;
        let normalized = normalize_proxy_address(address)?;
        let _guard = PROXY_POOL_KEY_MU.read().await;
        let mut tx = self.pool.begin().await?;
        sqlx::query("LOCK TABLE proxy_pool IN SHARE ROW EXCLUSIVE MODE")
            .execute(&mut *tx)
            .await?;

        let (sealed, hash) = seal_proxy_address(&normalized)?;
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM proxy_pool")
            .fetch_one(&mut *tx)
            .await?;
        if n >= MAX_PROXY_POOL_ENTRIES {
            return Err(DbError::Conflict(format!(
                "the limit of {MAX_PROXY_POOL_ENTRIES} proxy pool entries is reached"
            )));
        }
        let sql = format!(
            "INSERT INTO proxy_pool(label, address, address_hash, enabled)
             VALUES ($1, $2, $3, $4)
             RETURNING {PROXY_POOL_COLS}"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(&label)
            .bind(&sealed)
            .bind(&hash)
            .bind(enabled)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_proxy_pool_err)?;
        let out = scan_proxy_pool_entry(&row)?;
        tx.commit().await.map_err(map_proxy_pool_err)?;
        Ok(out)
    }

    pub async fn update_proxy_pool_entry(
        &self,
        id: i64,
        edit: ProxyPoolEdit,
    ) -> Result<ProxyPoolEntry> {
        let label = match edit.label {
            Some(ref l) => Some(normalize_proxy_pool_label(l)?),
            None => None,
        };
        let normalized = match edit.address {
            Some(ref a) => Some(normalize_proxy_address(a)?),
            None => None,
        };
        let _guard = PROXY_POOL_KEY_MU.read().await;
        let mut tx = self.pool.begin().await?;
        sqlx::query("LOCK TABLE proxy_pool IN SHARE ROW EXCLUSIVE MODE")
            .execute(&mut *tx)
            .await?;

        let sel = format!("SELECT {PROXY_POOL_COLS} FROM proxy_pool WHERE id=$1");
        let row = sqlx::query(sqlx::AssertSqlSafe(sel.as_str())).bind(id).fetch_one(&mut *tx).await?;
        let stored = scan_proxy_pool_entry(&row)?;
        if stored.active && edit.enabled == Some(false) {
            return Err(DbError::Conflict(
                "the active proxy pool entry cannot be disabled or deleted".into(),
            ));
        }

        let moved = normalized
            .as_deref()
            .is_some_and(|n| n != stored.address);
        let (sealed, hash) = if let Some(ref n) = normalized.as_ref().filter(|_| moved) {
            let (s, h) = seal_proxy_address(n)?;
            (Some(s), Some(h))
        } else {
            (None, None)
        };

        let upd = format!(
            "UPDATE proxy_pool
                SET label=COALESCE($2, label), address=COALESCE($3, address),
                    address_hash=COALESCE($4, address_hash), enabled=COALESCE($5, enabled),
                    egress_ip=CASE WHEN $6 THEN NULL ELSE egress_ip END,
                    last_check_at=CASE WHEN $6 THEN NULL ELSE last_check_at END,
                    last_check_ok=CASE WHEN $6 THEN NULL ELSE last_check_ok END
              WHERE id=$1
             RETURNING {PROXY_POOL_COLS}"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(upd.as_str()))
            .bind(id)
            .bind(label)
            .bind(sealed)
            .bind(hash)
            .bind(edit.enabled)
            .bind(moved)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_proxy_pool_err)?;
        let out = scan_proxy_pool_entry(&row)?;
        if moved && stored.active && let Some(ref n) = normalized {
            write_global_proxy(&mut tx, n).await?;
        }
        tx.commit().await.map_err(map_proxy_pool_err)?;
        Ok(out)
    }

    pub async fn delete_proxy_pool_entry(&self, id: i64) -> Result<()> {
        let _guard = PROXY_POOL_KEY_MU.read().await;
        let mut tx = self.pool.begin().await?;
        sqlx::query("LOCK TABLE proxy_pool IN SHARE ROW EXCLUSIVE MODE")
            .execute(&mut *tx)
            .await?;
        let active: bool = sqlx::query_scalar("SELECT active FROM proxy_pool WHERE id=$1")
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
        if active {
            return Err(DbError::Conflict(
                "the active proxy pool entry cannot be disabled or deleted".into(),
            ));
        }
        let res = sqlx::query("DELETE FROM proxy_pool WHERE id=$1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound(format!("proxy_pool {id}")));
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn activate_proxy_pool_entry<F>(
        &self,
        id: i64,
        check: F,
    ) -> Result<ProxyPoolEntry>
    where
        F: FnOnce(&str) -> Result<()>,
    {
        let _guard = PROXY_POOL_KEY_MU.read().await;
        let mut tx = self.pool.begin().await?;
        sqlx::query("LOCK TABLE proxy_pool IN SHARE ROW EXCLUSIVE MODE")
            .execute(&mut *tx)
            .await?;

        let sel = format!("SELECT {PROXY_POOL_COLS} FROM proxy_pool WHERE id=$1");
        let row = sqlx::query(sqlx::AssertSqlSafe(sel.as_str())).bind(id).fetch_one(&mut *tx).await?;
        let e = scan_proxy_pool_entry(&row)?;
        if !e.enabled {
            return Err(DbError::Conflict(
                "a disabled proxy pool entry cannot be activated".into(),
            ));
        }
        check(&e.address)?;
        sqlx::query("UPDATE proxy_pool SET active=false WHERE active AND id<>$1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        let upd = format!(
            "UPDATE proxy_pool SET active=true WHERE id=$1 RETURNING {PROXY_POOL_COLS}"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(upd.as_str())).bind(id).fetch_one(&mut *tx).await?;
        let out = scan_proxy_pool_entry(&row)?;
        write_global_proxy(&mut tx, &out.address).await?;
        tx.commit().await?;
        Ok(out)
    }

    pub async fn set_manual_global_proxy(&self, value: &str) -> Result<()> {
        let _guard = PROXY_POOL_KEY_MU.read().await;
        let mut tx = self.pool.begin().await?;
        sqlx::query("LOCK TABLE proxy_pool IN SHARE ROW EXCLUSIVE MODE")
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE proxy_pool SET active=false WHERE active")
            .execute(&mut *tx)
            .await?;
        write_global_proxy(&mut tx, value).await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn active_proxy_pool_entry(&self) -> Result<Option<ProxyPoolEntry>> {
        let sql = format!("SELECT {PROXY_POOL_COLS} FROM proxy_pool WHERE active");
        let row = sqlx::query(sqlx::AssertSqlSafe(sql.as_str())).fetch_optional(&self.pool).await?;
        row.as_ref().map(scan_proxy_pool_entry).transpose()
    }

    pub async fn active_proxy_pool_entry_label(&self) -> Result<Option<(i64, String)>> {
        let row = sqlx::query("SELECT id, label FROM proxy_pool WHERE active")
            .fetch_optional(&self.pool)
            .await?;
        Ok(match row {
            Some(r) => Some((r.try_get(0)?, r.try_get(1)?)),
            None => None,
        })
    }

    pub async fn get_proxy_pool_entry(&self, id: i64) -> Result<ProxyPoolEntry> {
        let _guard = PROXY_POOL_KEY_MU.read().await;
        let sql = format!("SELECT {PROXY_POOL_COLS} FROM proxy_pool WHERE id=$1");
        let row = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(id)
            .fetch_one(&self.pool)
            .await
            .map_err(map_proxy_pool_err)?;
        scan_proxy_pool_entry(&row)
    }

    pub async fn record_proxy_pool_check(
        &self,
        id: i64,
        ok: bool,
        egress_ip: Option<&str>,
    ) -> Result<ProxyPoolEntry> {
        let _guard = PROXY_POOL_KEY_MU.read().await;
        let sql = format!(
            "UPDATE proxy_pool
                SET last_check_at=NOW(),
                    last_check_ok=$2,
                    egress_ip=COALESCE($3, egress_ip)
              WHERE id=$1
             RETURNING {PROXY_POOL_COLS}"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(id)
            .bind(ok)
            .bind(egress_ip)
            .fetch_one(&self.pool)
            .await
            .map_err(map_proxy_pool_err)?;
        scan_proxy_pool_entry(&row)
    }
}
