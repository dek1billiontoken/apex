use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::db::DB;
use crate::error::Result;

/// AssetInterceptRule is one row of asset_intercept_rules — a global asset
/// blocklist entry. Unlike intercept_rules (which matches tool name / input),
/// these match the *target asset*: an exact/fuzzy domain·ip·url, or a CIDR range.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AssetInterceptRule {
    pub id: i64,
    pub enabled: bool,
    /// exact_domain|exact_ip|exact_url|domain_suffix|fuzzy_domain|fuzzy_ip|fuzzy_url|cidr
    pub kind: String,
    pub pattern: String,
    pub note: String,
    pub builtin: bool,
    /// Action is only used by task-level rules: 'block'=intercept, 'allow'=allow (whitelist).
    /// Global rules (asset_intercept_rules) do not have this column; it is always empty and treated as intercept.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

pub const ASSET_INTERCEPT_RULE_COLS: &str =
    "id, enabled, kind, pattern, note, builtin, created_at, updated_at";

pub(crate) fn scan_asset_intercept_rule(row: &sqlx::postgres::PgRow) -> Result<AssetInterceptRule> {
    Ok(AssetInterceptRule {
        id: row.try_get("id")?,
        enabled: row.try_get("enabled")?,
        kind: row.try_get("kind")?,
        pattern: row.try_get("pattern")?,
        note: row.try_get("note")?,
        builtin: row.try_get("builtin")?,
        action: String::new(),
        expires_at: None,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}

impl DB {
    /// ListAssetInterceptRules returns all rules, built-ins first then newest first.
    pub async fn list_asset_intercept_rules(&self) -> Result<Vec<AssetInterceptRule>> {
        let q = format!(
            "SELECT {ASSET_INTERCEPT_RULE_COLS} FROM asset_intercept_rules ORDER BY builtin DESC, id DESC"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(q.as_str())).fetch_all(&self.pool).await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            out.push(scan_asset_intercept_rule(row)?);
        }
        Ok(out)
    }

    /// CreateAssetInterceptRule inserts a new user rule (builtin is always false here).
    pub async fn create_asset_intercept_rule(
        &self,
        kind: &str,
        pattern: &str,
        note: &str,
        enabled: bool,
    ) -> Result<AssetInterceptRule> {
        let q = format!(
            "INSERT INTO asset_intercept_rules(enabled, kind, pattern, note, builtin)
             VALUES ($1, $2, $3, $4, false)
             RETURNING {ASSET_INTERCEPT_RULE_COLS}"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(q.as_str()))
            .bind(enabled)
            .bind(kind)
            .bind(pattern)
            .bind(note)
            .fetch_one(&self.pool)
            .await?;
        scan_asset_intercept_rule(&row)
    }

    /// UpdateAssetInterceptRule replaces the editable fields of an existing rule.
    pub async fn update_asset_intercept_rule(
        &self,
        id: i64,
        kind: &str,
        pattern: &str,
        note: &str,
        enabled: bool,
    ) -> Result<AssetInterceptRule> {
        let q = format!(
            "UPDATE asset_intercept_rules
                SET enabled=$2, kind=$3, pattern=$4, note=$5
              WHERE id=$1
              RETURNING {ASSET_INTERCEPT_RULE_COLS}"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(q.as_str()))
            .bind(id)
            .bind(enabled)
            .bind(kind)
            .bind(pattern)
            .bind(note)
            .fetch_one(&self.pool)
            .await?;
        scan_asset_intercept_rule(&row)
    }

    /// DeleteAssetInterceptRule removes a rule (built-in rules are deletable too).
    pub async fn delete_asset_intercept_rule(&self, id: i64) -> Result<()> {
        sqlx::query("DELETE FROM asset_intercept_rules WHERE id=$1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// ToggleAssetInterceptRule flips the enabled state of a rule.
    pub async fn toggle_asset_intercept_rule(&self, id: i64, enabled: bool) -> Result<()> {
        sqlx::query("UPDATE asset_intercept_rules SET enabled=$2 WHERE id=$1")
            .bind(id)
            .bind(enabled)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}
