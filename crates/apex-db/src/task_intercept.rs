use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Row, Transaction};

use crate::asset_intercept::AssetInterceptRule;
use crate::assets::AssetStore;
use crate::error::Result;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TaskInterceptRuleInput {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub pattern: String,
    #[serde(default)]
    pub note: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
}

const TASK_INTERCEPT_RULE_COLS: &str =
    "id, enabled, action, kind, pattern, note, expires_at, created_at, updated_at";

fn scan_task_intercept_rule(row: &sqlx::postgres::PgRow) -> Result<AssetInterceptRule> {
    Ok(AssetInterceptRule {
        id: row.try_get("id")?,
        enabled: row.try_get("enabled")?,
        kind: row.try_get("kind")?,
        pattern: row.try_get("pattern")?,
        note: row.try_get("note")?,
        builtin: false,
        action: row.try_get("action")?,
        expires_at: row.try_get("expires_at")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}

pub fn normalize_rule_action(action: &str) -> &'static str {
    if action == "allow" {
        "allow"
    } else {
        "block"
    }
}

impl<'a> AssetStore<'a> {
    pub async fn list_task_intercept_rules(&self, task_id: i64) -> Result<Vec<AssetInterceptRule>> {
        if task_id <= 0 {
            return Ok(Vec::new());
        }
        let q = format!(
            "SELECT {TASK_INTERCEPT_RULE_COLS} FROM task_intercept_rules WHERE task_id=$1 ORDER BY action, id"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(q.as_str())).bind(task_id).fetch_all(&self.db.pool).await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            out.push(scan_task_intercept_rule(row)?);
        }
        Ok(out)
    }

    pub async fn task_intercept_rules_split(
        &self,
        task_id: i64,
    ) -> Result<(Vec<AssetInterceptRule>, Vec<AssetInterceptRule>)> {
        let rules = self.list_task_intercept_rules(task_id).await?;
        let mut block = Vec::new();
        let mut allow = Vec::new();
        for r in rules {
            if r.action == "allow" {
                allow.push(r);
            } else {
                block.push(r);
            }
        }
        Ok((block, allow))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_task_intercept_rule_with_expiry(
        &self,
        task_id: i64,
        action: &str,
        kind: &str,
        pattern: &str,
        note: &str,
        enabled: bool,
        expires_at: Option<DateTime<Utc>>,
    ) -> Result<AssetInterceptRule> {
        let q = format!(
            "INSERT INTO task_intercept_rules(task_id, enabled, action, kind, pattern, note, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7)
             RETURNING {TASK_INTERCEPT_RULE_COLS}"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(q.as_str()))
            .bind(task_id)
            .bind(enabled)
            .bind(normalize_rule_action(action))
            .bind(kind)
            .bind(pattern)
            .bind(note)
            .bind(expires_at)
            .fetch_one(&self.db.pool)
            .await?;
        scan_task_intercept_rule(&row)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_task_intercept_rule_with_expiry(
        &self,
        task_id: i64,
        id: i64,
        action: &str,
        kind: &str,
        pattern: &str,
        note: &str,
        enabled: bool,
        expires_at: Option<DateTime<Utc>>,
    ) -> Result<AssetInterceptRule> {
        let q = format!(
            "UPDATE task_intercept_rules
                SET enabled=$3, action=$4, kind=$5, pattern=$6, note=$7, expires_at=$8
              WHERE task_id=$1 AND id=$2
              RETURNING {TASK_INTERCEPT_RULE_COLS}"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(q.as_str()))
            .bind(task_id)
            .bind(id)
            .bind(enabled)
            .bind(normalize_rule_action(action))
            .bind(kind)
            .bind(pattern)
            .bind(note)
            .bind(expires_at)
            .fetch_one(&self.db.pool)
            .await?;
        scan_task_intercept_rule(&row)
    }

    pub async fn create_task_intercept_rule(
        &self,
        task_id: i64,
        action: &str,
        kind: &str,
        pattern: &str,
        note: &str,
        enabled: bool,
    ) -> Result<AssetInterceptRule> {
        let q = format!(
            "INSERT INTO task_intercept_rules(task_id, enabled, action, kind, pattern, note)
             VALUES ($1,$2,$3,$4,$5,$6)
             RETURNING {TASK_INTERCEPT_RULE_COLS}"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(q.as_str()))
            .bind(task_id)
            .bind(enabled)
            .bind(normalize_rule_action(action))
            .bind(kind)
            .bind(pattern)
            .bind(note)
            .fetch_one(&self.db.pool)
            .await?;
        scan_task_intercept_rule(&row)
    }

    pub async fn update_task_intercept_rule(
        &self,
        task_id: i64,
        rule_id: i64,
        action: &str,
        kind: &str,
        pattern: &str,
        note: &str,
        enabled: bool,
    ) -> Result<AssetInterceptRule> {
        let q = format!(
            "UPDATE task_intercept_rules
                SET enabled=$3, action=$4, kind=$5, pattern=$6, note=$7
              WHERE id=$1 AND task_id=$2
              RETURNING {TASK_INTERCEPT_RULE_COLS}"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(q.as_str()))
            .bind(rule_id)
            .bind(task_id)
            .bind(enabled)
            .bind(normalize_rule_action(action))
            .bind(kind)
            .bind(pattern)
            .bind(note)
            .fetch_one(&self.db.pool)
            .await?;
        scan_task_intercept_rule(&row)
    }

    pub async fn delete_task_intercept_rule(&self, task_id: i64, rule_id: i64) -> Result<bool> {
        let res = sqlx::query("DELETE FROM task_intercept_rules WHERE id=$1 AND task_id=$2")
            .bind(rule_id)
            .bind(task_id)
            .execute(&self.db.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn toggle_task_intercept_rule(
        &self,
        task_id: i64,
        rule_id: i64,
        enabled: bool,
    ) -> Result<()> {
        sqlx::query("UPDATE task_intercept_rules SET enabled=$3 WHERE id=$1 AND task_id=$2")
            .bind(rule_id)
            .bind(task_id)
            .bind(enabled)
            .execute(&self.db.pool)
            .await?;
        Ok(())
    }
}

pub(crate) async fn insert_task_intercept_rules(
    tx: &mut Transaction<'_, Postgres>,
    task_id: i64,
    rules: &[TaskInterceptRuleInput],
) -> Result<()> {
    for r in rules {
        sqlx::query(
            "INSERT INTO task_intercept_rules(task_id, enabled, action, kind, pattern, note)
             VALUES ($1,$2,$3,$4,$5,$6)",
        )
        .bind(task_id)
        .bind(r.enabled)
        .bind(normalize_rule_action(&r.action))
        .bind(&r.kind)
        .bind(&r.pattern)
        .bind(&r.note)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}
