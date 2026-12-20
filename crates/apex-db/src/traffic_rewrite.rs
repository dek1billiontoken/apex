use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{PgConnection, Row};

use crate::db::DB;
use crate::error::{DbError, Result};
use crate::secrets::{COL_REWRITE_ACTIONS, COL_REWRITE_MATCHERS, open_secret, seal_secret};

pub const MAX_TRAFFIC_REWRITE_RULES: i64 = 100;
pub const MAX_ENABLED_TRAFFIC_REWRITE_RULES: i64 = 50;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TrafficRewriteRule {
    pub id: i64,
    pub name: String,
    pub enabled: bool,
    pub phase: String,
    pub priority: i32,
    pub matchers: Value,
    pub actions: Value,
    pub note: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

const TRAFFIC_REWRITE_RULE_COLS: &str = "id, name, enabled, phase, priority, matchers::text, actions::text, note, created_at, updated_at";

fn scan_traffic_rewrite_rule(r: &sqlx::postgres::PgRow) -> Result<TrafficRewriteRule> {
    let matchers_raw: String = r.try_get(5)?;
    let actions_raw: String = r.try_get(6)?;
    let matchers_open = open_secret(&COL_REWRITE_MATCHERS, &matchers_raw)?;
    let actions_open = open_secret(&COL_REWRITE_ACTIONS, &actions_raw)?;
    let matchers: Value = serde_json::from_str(&matchers_open).unwrap_or(Value::Null);
    let actions: Value = serde_json::from_str(&actions_open).unwrap_or(Value::Null);
    Ok(TrafficRewriteRule {
        id: r.try_get(0)?,
        name: r.try_get(1)?,
        enabled: r.try_get(2)?,
        phase: r.try_get(3)?,
        priority: r.try_get(4)?,
        matchers,
        actions,
        note: r.try_get(7)?,
        created_at: r.try_get(8)?,
        updated_at: r.try_get(9)?,
    })
}

fn seal_traffic_rewrite_rule(r: &TrafficRewriteRule) -> Result<(String, String)> {
    let m_str = serde_json::to_string(&r.matchers)?;
    let a_str = serde_json::to_string(&r.actions)?;
    let matchers = seal_secret(&COL_REWRITE_MATCHERS, &m_str)?;
    let actions = seal_secret(&COL_REWRITE_ACTIONS, &a_str)?;
    Ok((matchers, actions))
}

async fn traffic_rewrite_enabled_room(conn: &mut PgConnection, id: i64) -> Result<()> {
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM traffic_rewrite_rules WHERE enabled AND id<>$1",
    )
    .bind(id)
    .fetch_one(&mut *conn)
    .await?;
    if n >= MAX_ENABLED_TRAFFIC_REWRITE_RULES {
        return Err(DbError::Conflict(
            "the limit of 50 enabled rewrite rules is reached".to_string(),
        ));
    }
    Ok(())
}

impl DB {
    pub async fn list_traffic_rewrite_rules(&self) -> Result<Vec<TrafficRewriteRule>> {
        let sql = format!(
            "SELECT {TRAFFIC_REWRITE_RULE_COLS} FROM traffic_rewrite_rules ORDER BY priority, id"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql.as_str())).fetch_all(&self.pool).await?;
        rows.iter().map(scan_traffic_rewrite_rule).collect()
    }

    pub async fn get_traffic_rewrite_rule(&self, id: i64) -> Result<TrafficRewriteRule> {
        let sql = format!(
            "SELECT {TRAFFIC_REWRITE_RULE_COLS} FROM traffic_rewrite_rules WHERE id=$1"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(sql.as_str())).bind(id).fetch_one(&self.pool).await?;
        scan_traffic_rewrite_rule(&row)
    }

    pub async fn create_traffic_rewrite_rule(
        &self,
        r: TrafficRewriteRule,
    ) -> Result<TrafficRewriteRule> {
        let (matchers, actions) = seal_traffic_rewrite_rule(&r)?;
        let mut tx = self.pool.begin().await?;
        sqlx::query("LOCK TABLE traffic_rewrite_rules IN SHARE ROW EXCLUSIVE MODE")
            .execute(&mut *tx)
            .await?;

        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM traffic_rewrite_rules")
            .fetch_one(&mut *tx)
            .await?;
        if n >= MAX_TRAFFIC_REWRITE_RULES {
            return Err(DbError::Conflict(
                "the limit of 100 rewrite rules is reached".to_string(),
            ));
        }
        if r.enabled {
            traffic_rewrite_enabled_room(&mut tx, 0).await?;
        }
        let sql = format!(
            "INSERT INTO traffic_rewrite_rules(name, enabled, phase, priority, matchers, actions, note)
             VALUES ($1, $2, $3, $4, $5::jsonb, $6::jsonb, $7)
             RETURNING {TRAFFIC_REWRITE_RULE_COLS}"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(&r.name)
            .bind(r.enabled)
            .bind(&r.phase)
            .bind(r.priority)
            .bind(&matchers)
            .bind(&actions)
            .bind(&r.note)
            .fetch_one(&mut *tx)
            .await?;
        let out = scan_traffic_rewrite_rule(&row)?;
        tx.commit().await?;
        Ok(out)
    }

    pub async fn update_traffic_rewrite_rule<F>(
        &self,
        id: i64,
        edit: F,
    ) -> Result<TrafficRewriteRule>
    where
        F: FnOnce(TrafficRewriteRule) -> Result<TrafficRewriteRule>,
    {
        let mut tx = self.pool.begin().await?;
        sqlx::query("LOCK TABLE traffic_rewrite_rules IN SHARE ROW EXCLUSIVE MODE")
            .execute(&mut *tx)
            .await?;

        let get_sql = format!(
            "SELECT {TRAFFIC_REWRITE_RULE_COLS} FROM traffic_rewrite_rules WHERE id=$1"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(get_sql.as_str())).bind(id).fetch_one(&mut *tx).await?;
        let stored = scan_traffic_rewrite_rule(&row)?;
        let stored_enabled = stored.enabled;
        let next = edit(stored)?;

        if next.enabled && !stored_enabled {
            traffic_rewrite_enabled_room(&mut tx, id).await?;
        }
        let (matchers, actions) = seal_traffic_rewrite_rule(&next)?;
        let upd_sql = format!(
            "UPDATE traffic_rewrite_rules
             SET name=$2, enabled=$3, phase=$4, priority=$5, matchers=$6::jsonb, actions=$7::jsonb, note=$8
             WHERE id=$1
             RETURNING {TRAFFIC_REWRITE_RULE_COLS}"
        );
        let upd_row = sqlx::query(sqlx::AssertSqlSafe(upd_sql.as_str()))
            .bind(id)
            .bind(&next.name)
            .bind(next.enabled)
            .bind(&next.phase)
            .bind(next.priority)
            .bind(&matchers)
            .bind(&actions)
            .bind(&next.note)
            .fetch_one(&mut *tx)
            .await?;
        let out = scan_traffic_rewrite_rule(&upd_row)?;
        tx.commit().await?;
        Ok(out)
    }

    pub async fn toggle_traffic_rewrite_rule(&self, id: i64, enabled: bool) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("LOCK TABLE traffic_rewrite_rules IN SHARE ROW EXCLUSIVE MODE")
            .execute(&mut *tx)
            .await?;
        if enabled {
            traffic_rewrite_enabled_room(&mut tx, id).await?;
        }
        let res = sqlx::query("UPDATE traffic_rewrite_rules SET enabled=$2 WHERE id=$1")
            .bind(id)
            .bind(enabled)
            .execute(&mut *tx)
            .await?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound("rewrite rule not found".to_string()));
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn delete_traffic_rewrite_rule(&self, id: i64) -> Result<()> {
        let res = sqlx::query("DELETE FROM traffic_rewrite_rules WHERE id=$1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound("rewrite rule not found".to_string()));
        }
        Ok(())
    }
}
