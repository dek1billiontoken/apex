use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, Row};

use crate::db::DB;
use crate::error::{DbError, Result};
use crate::secrets::{
    COL_HOOK_MATCHERS, COL_HOOK_SOURCE, COL_HOOK_VER_MATCHERS, COL_HOOK_VER_SOURCE, open_secret,
    seal_secret,
};

pub const MAX_TRAFFIC_TAMPER_HOOKS: i64 = 50;
pub const MAX_ENABLED_TRAFFIC_TAMPER_HOOKS: i64 = 20;
pub const MAX_TAMPER_HOOK_VERSIONS: i64 = 20;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TrafficTamperHook {
    pub id: i64,
    pub name: String,
    pub enabled: bool,
    pub phase: String,
    pub priority: i32,
    pub matchers: Value,
    pub source: String,
    pub source_sha256: String,
    pub version: i32,
    pub note: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TrafficTamperHookVersion {
    pub id: i64,
    pub hook_id: i64,
    pub version: i32,
    pub name: String,
    pub phase: String,
    pub priority: i32,
    pub matchers: Value,
    pub source: String,
    pub source_sha256: String,
    pub note: String,
    pub created_at: DateTime<Utc>,
}

const TAMPER_HOOK_COLS: &str = "id, name, enabled, phase, priority, matchers::text, source, source_sha256, version, note, created_at, updated_at";
const TAMPER_HOOK_VER_COLS: &str = "id, hook_id, version, name, phase, priority, matchers::text, source, source_sha256, note, created_at";

pub fn hook_source_sha256(src: &str) -> String {
    hex::encode(Sha256::digest(src.as_bytes()))
}

fn normalize_matchers_json(raw: &Value) -> String {
    if raw.is_null() {
        "{}".to_string()
    } else {
        serde_json::to_string(raw).unwrap_or_else(|_| "{}".to_string())
    }
}

fn scan_tamper_hook(r: &sqlx::postgres::PgRow) -> Result<TrafficTamperHook> {
    let m_raw: String = r.try_get(5)?;
    let s_raw: String = r.try_get(6)?;
    let m_open = open_secret(&COL_HOOK_MATCHERS, &m_raw)?;
    let s_open = open_secret(&COL_HOOK_SOURCE, &s_raw)?;
    let matchers: Value = serde_json::from_str(&m_open).unwrap_or(Value::Null);
    Ok(TrafficTamperHook {
        id: r.try_get(0)?,
        name: r.try_get(1)?,
        enabled: r.try_get(2)?,
        phase: r.try_get(3)?,
        priority: r.try_get(4)?,
        matchers,
        source: s_open,
        source_sha256: r.try_get(7)?,
        version: r.try_get(8)?,
        note: r.try_get(9)?,
        created_at: r.try_get(10)?,
        updated_at: r.try_get(11)?,
    })
}

fn scan_tamper_hook_version(r: &sqlx::postgres::PgRow) -> Result<TrafficTamperHookVersion> {
    let m_raw: String = r.try_get(6)?;
    let s_raw: String = r.try_get(7)?;
    let m_open = open_secret(&COL_HOOK_VER_MATCHERS, &m_raw)?;
    let s_open = open_secret(&COL_HOOK_VER_SOURCE, &s_raw)?;
    let matchers: Value = serde_json::from_str(&m_open).unwrap_or(Value::Null);
    Ok(TrafficTamperHookVersion {
        id: r.try_get(0)?,
        hook_id: r.try_get(1)?,
        version: r.try_get(2)?,
        name: r.try_get(3)?,
        phase: r.try_get(4)?,
        priority: r.try_get(5)?,
        matchers,
        source: s_open,
        source_sha256: r.try_get(8)?,
        note: r.try_get(9)?,
        created_at: r.try_get(10)?,
    })
}

fn seal_tamper_hook(h: &TrafficTamperHook) -> Result<(String, String)> {
    let matchers = seal_secret(&COL_HOOK_MATCHERS, &normalize_matchers_json(&h.matchers))?;
    let source = seal_secret(&COL_HOOK_SOURCE, &h.source)?;
    Ok((matchers, source))
}

fn seal_tamper_hook_version(h: &TrafficTamperHook) -> Result<(String, String)> {
    let matchers = seal_secret(&COL_HOOK_VER_MATCHERS, &normalize_matchers_json(&h.matchers))?;
    let source = seal_secret(&COL_HOOK_VER_SOURCE, &h.source)?;
    Ok((matchers, source))
}

async fn tamper_hook_enabled_room(conn: &mut PgConnection, id: i64) -> Result<()> {
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM traffic_tamper_hooks WHERE enabled AND id<>$1",
    )
    .bind(id)
    .fetch_one(&mut *conn)
    .await?;
    if n >= MAX_ENABLED_TRAFFIC_TAMPER_HOOKS {
        return Err(DbError::Conflict(
            "the limit of 20 enabled tampering hooks is reached".to_string(),
        ));
    }
    Ok(())
}

async fn record_tamper_hook_version_tx(
    conn: &mut PgConnection,
    h: &TrafficTamperHook,
) -> Result<()> {
    let (matchers, source) = seal_tamper_hook_version(h)?;
    sqlx::query(
        "INSERT INTO traffic_tamper_hook_versions(hook_id, version, name, phase, priority, matchers, source, source_sha256, note)
         VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8, $9)",
    )
    .bind(h.id)
    .bind(h.version)
    .bind(&h.name)
    .bind(&h.phase)
    .bind(h.priority)
    .bind(&matchers)
    .bind(&source)
    .bind(&h.source_sha256)
    .bind(&h.note)
    .execute(&mut *conn)
    .await?;

    sqlx::query(
        "DELETE FROM traffic_tamper_hook_versions
         WHERE hook_id=$1 AND id NOT IN (
           SELECT id FROM traffic_tamper_hook_versions WHERE hook_id=$1 ORDER BY version DESC LIMIT $2
         )",
    )
    .bind(h.id)
    .bind(MAX_TAMPER_HOOK_VERSIONS)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

impl DB {
    pub async fn list_traffic_tamper_hooks(&self) -> Result<Vec<TrafficTamperHook>> {
        let sql = format!(
            "SELECT {TAMPER_HOOK_COLS} FROM traffic_tamper_hooks ORDER BY priority, id"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql.as_str())).fetch_all(&self.pool).await?;
        rows.iter().map(scan_tamper_hook).collect()
    }

    pub async fn get_traffic_tamper_hook(&self, id: i64) -> Result<TrafficTamperHook> {
        let sql = format!("SELECT {TAMPER_HOOK_COLS} FROM traffic_tamper_hooks WHERE id=$1");
        let row = sqlx::query(sqlx::AssertSqlSafe(sql.as_str())).bind(id).fetch_one(&self.pool).await?;
        scan_tamper_hook(&row)
    }

    pub async fn create_traffic_tamper_hook(
        &self,
        mut h: TrafficTamperHook,
    ) -> Result<TrafficTamperHook> {
        h.enabled = false;
        h.version = 1;
        h.source_sha256 = hook_source_sha256(&h.source);
        let (matchers, source) = seal_tamper_hook(&h)?;

        let mut tx = self.pool.begin().await?;
        sqlx::query("LOCK TABLE traffic_tamper_hooks IN SHARE ROW EXCLUSIVE MODE")
            .execute(&mut *tx)
            .await?;

        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM traffic_tamper_hooks")
            .fetch_one(&mut *tx)
            .await?;
        if n >= MAX_TRAFFIC_TAMPER_HOOKS {
            return Err(DbError::Conflict(
                "the limit of 50 tampering hooks is reached".to_string(),
            ));
        }

        let sql = format!(
            "INSERT INTO traffic_tamper_hooks(name, enabled, phase, priority, matchers, source, source_sha256, version, note)
             VALUES ($1, false, $2, $3, $4::jsonb, $5, $6, 1, $7)
             RETURNING {TAMPER_HOOK_COLS}"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(&h.name)
            .bind(&h.phase)
            .bind(h.priority)
            .bind(&matchers)
            .bind(&source)
            .bind(&h.source_sha256)
            .bind(&h.note)
            .fetch_one(&mut *tx)
            .await?;
        let out = scan_tamper_hook(&row)?;
        record_tamper_hook_version_tx(&mut tx, &out).await?;
        tx.commit().await?;
        Ok(out)
    }

    pub async fn update_traffic_tamper_hook<F>(
        &self,
        id: i64,
        edit: F,
    ) -> Result<TrafficTamperHook>
    where
        F: FnOnce(TrafficTamperHook) -> Result<TrafficTamperHook>,
    {
        let mut tx = self.pool.begin().await?;
        sqlx::query("LOCK TABLE traffic_tamper_hooks IN SHARE ROW EXCLUSIVE MODE")
            .execute(&mut *tx)
            .await?;

        let get_sql = format!("SELECT {TAMPER_HOOK_COLS} FROM traffic_tamper_hooks WHERE id=$1");
        let row = sqlx::query(sqlx::AssertSqlSafe(get_sql.as_str())).bind(id).fetch_one(&mut *tx).await?;
        let stored = scan_tamper_hook(&row)?;
        let stored_enabled = stored.enabled;
        let stored_version = stored.version;
        let mut next = edit(stored)?;

        if next.enabled && !stored_enabled {
            tamper_hook_enabled_room(&mut tx, id).await?;
        }
        next.version = stored_version + 1;
        next.source_sha256 = hook_source_sha256(&next.source);
        let (matchers, source) = seal_tamper_hook(&next)?;

        let upd_sql = format!(
            "UPDATE traffic_tamper_hooks
             SET name=$2, enabled=$3, phase=$4, priority=$5, matchers=$6::jsonb, source=$7, source_sha256=$8, version=$9, note=$10
             WHERE id=$1
             RETURNING {TAMPER_HOOK_COLS}"
        );
        let upd_row = sqlx::query(sqlx::AssertSqlSafe(upd_sql.as_str()))
            .bind(id)
            .bind(&next.name)
            .bind(next.enabled)
            .bind(&next.phase)
            .bind(next.priority)
            .bind(&matchers)
            .bind(&source)
            .bind(&next.source_sha256)
            .bind(next.version)
            .bind(&next.note)
            .fetch_one(&mut *tx)
            .await?;
        let out = scan_tamper_hook(&upd_row)?;
        record_tamper_hook_version_tx(&mut tx, &out).await?;
        tx.commit().await?;
        Ok(out)
    }

    pub async fn toggle_traffic_tamper_hook(&self, id: i64, enabled: bool) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("LOCK TABLE traffic_tamper_hooks IN SHARE ROW EXCLUSIVE MODE")
            .execute(&mut *tx)
            .await?;
        if enabled {
            tamper_hook_enabled_room(&mut tx, id).await?;
        }
        let res = sqlx::query("UPDATE traffic_tamper_hooks SET enabled=$2 WHERE id=$1")
            .bind(id)
            .bind(enabled)
            .execute(&mut *tx)
            .await?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound("tamper hook not found".to_string()));
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn delete_traffic_tamper_hook(&self, id: i64) -> Result<()> {
        let res = sqlx::query("DELETE FROM traffic_tamper_hooks WHERE id=$1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound("tamper hook not found".to_string()));
        }
        Ok(())
    }

    pub async fn list_traffic_tamper_hook_versions(
        &self,
        hook_id: i64,
    ) -> Result<Vec<TrafficTamperHookVersion>> {
        let sql = format!(
            "SELECT {TAMPER_HOOK_VER_COLS} FROM traffic_tamper_hook_versions WHERE hook_id=$1 ORDER BY version DESC"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(hook_id)
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(scan_tamper_hook_version).collect()
    }

    pub async fn rollback_traffic_tamper_hook(
        &self,
        hook_id: i64,
        target_version: i32,
    ) -> Result<TrafficTamperHook> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("LOCK TABLE traffic_tamper_hooks IN SHARE ROW EXCLUSIVE MODE")
            .execute(&mut *tx)
            .await?;

        let get_sql = format!("SELECT {TAMPER_HOOK_COLS} FROM traffic_tamper_hooks WHERE id=$1");
        let stored = scan_tamper_hook(&sqlx::query(sqlx::AssertSqlSafe(get_sql.as_str())).bind(hook_id).fetch_one(&mut *tx).await?)?;

        let ver_sql = format!(
            "SELECT {TAMPER_HOOK_VER_COLS} FROM traffic_tamper_hook_versions WHERE hook_id=$1 AND version=$2"
        );
        let rev = scan_tamper_hook_version(
            &sqlx::query(sqlx::AssertSqlSafe(ver_sql.as_str()))
                .bind(hook_id)
                .bind(target_version)
                .fetch_one(&mut *tx)
                .await?,
        )?;

        let next = TrafficTamperHook {
            id: hook_id,
            name: rev.name,
            enabled: stored.enabled,
            phase: rev.phase,
            priority: rev.priority,
            matchers: rev.matchers,
            source_sha256: hook_source_sha256(&rev.source),
            source: rev.source,
            version: stored.version + 1,
            note: rev.note,
            created_at: stored.created_at,
            updated_at: stored.updated_at,
        };
        let (matchers, source) = seal_tamper_hook(&next)?;

        let upd_sql = format!(
            "UPDATE traffic_tamper_hooks
             SET name=$2, phase=$3, priority=$4, matchers=$5::jsonb, source=$6, source_sha256=$7, version=$8, note=$9
             WHERE id=$1
             RETURNING {TAMPER_HOOK_COLS}"
        );
        let upd_row = sqlx::query(sqlx::AssertSqlSafe(upd_sql.as_str()))
            .bind(hook_id)
            .bind(&next.name)
            .bind(&next.phase)
            .bind(next.priority)
            .bind(&matchers)
            .bind(&source)
            .bind(&next.source_sha256)
            .bind(next.version)
            .bind(&next.note)
            .fetch_one(&mut *tx)
            .await?;
        let out = scan_tamper_hook(&upd_row)?;
        record_tamper_hook_version_tx(&mut tx, &out).await?;
        tx.commit().await?;
        Ok(out)
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hook_helpers() {
        assert_eq!(
            hook_source_sha256("return req;"),
            hook_source_sha256("return req;")
        );
        assert_ne!(
            hook_source_sha256("return req;"),
            hook_source_sha256("return resp;")
        );
        assert_eq!(normalize_matchers_json(&Value::Null), "{}");
        assert_eq!(
            normalize_matchers_json(&serde_json::json!({"host": "example.com"})),
            r#"{"host":"example.com"}"#
        );
    }
}
