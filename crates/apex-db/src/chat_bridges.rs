use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::Row;
use sqlx::postgres::PgRow;

use crate::db::DB;
use crate::error::{DbError, Result};
use crate::secrets::{COL_CHAT_BRIDGE_CONFIG, open_secret, seal_secret};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ChatBridge {
    pub id: i64,
    pub kind: String,
    pub enabled: bool,
    pub config: Value,
    pub allowed_chats: Vec<String>,
    pub allowed_users: Vec<String>,
    pub share_text: bool,
    pub poll_offset: i64,
    pub config_version: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

const CHAT_BRIDGE_COLS: &str = "id, kind, enabled, config::text, allowed_chats, allowed_users, share_text, poll_offset, config_version, created_at, updated_at";

fn scan_chat_bridge(row: &PgRow) -> Result<ChatBridge> {
    let cfg_raw: String = row.try_get(3)?;
    let plain = open_secret(&COL_CHAT_BRIDGE_CONFIG, &cfg_raw)?;
    let config: Value = serde_json::from_str(&plain)?;
    let allowed_chats_val: Value = row.try_get(4)?;
    let allowed_users_val: Value = row.try_get(5)?;
    let allowed_chats: Vec<String> = serde_json::from_value(allowed_chats_val).unwrap_or_default();
    let allowed_users: Vec<String> = serde_json::from_value(allowed_users_val).unwrap_or_default();

    Ok(ChatBridge {
        id: row.try_get(0)?,
        kind: row.try_get(1)?,
        enabled: row.try_get(2)?,
        config,
        allowed_chats,
        allowed_users,
        share_text: row.try_get(6)?,
        poll_offset: row.try_get(7)?,
        config_version: row.try_get(8)?,
        created_at: row.try_get(9)?,
        updated_at: row.try_get(10)?,
    })
}

impl DB {
    pub async fn chat_bridge_by_kind(&self, kind: &str) -> Result<ChatBridge> {
        let sql = format!("SELECT {CHAT_BRIDGE_COLS} FROM chat_bridges WHERE kind=$1");
        let row = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(kind)
            .fetch_optional(&self.pool)
            .await?;
        let Some(row) = row else {
            return Err(DbError::NotFound("chat bridge not configured".to_string()));
        };
        scan_chat_bridge(&row)
    }

    pub async fn save_chat_bridge(
        &self,
        b: &ChatBridge,
        reset_offset: bool,
    ) -> Result<ChatBridge> {
        let cfg_json = if b.config.is_null() {
            "{}".to_string()
        } else {
            serde_json::to_string(&b.config)?
        };
        let sealed = seal_secret(&COL_CHAT_BRIDGE_CONFIG, &cfg_json)?;
        let allowed = serde_json::to_string(&b.allowed_chats)?;
        let users = serde_json::to_string(&b.allowed_users)?;
        let sql = format!(
            "INSERT INTO chat_bridges(kind, enabled, config, allowed_chats, allowed_users, share_text)
             VALUES($1, $2, $3::jsonb, $4::jsonb, $6::jsonb, $7)
             ON CONFLICT (kind) DO UPDATE SET
                 enabled=EXCLUDED.enabled, config=EXCLUDED.config, allowed_chats=EXCLUDED.allowed_chats,
                 allowed_users=EXCLUDED.allowed_users, share_text=EXCLUDED.share_text,
                 poll_offset=CASE WHEN $5 THEN 0 ELSE chat_bridges.poll_offset END,
                 config_version=chat_bridges.config_version+1, updated_at=NOW()
             RETURNING {CHAT_BRIDGE_COLS}"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(&b.kind)
            .bind(b.enabled)
            .bind(&sealed)
            .bind(&allowed)
            .bind(reset_offset)
            .bind(&users)
            .bind(b.share_text)
            .fetch_one(&self.pool)
            .await?;
        scan_chat_bridge(&row)
    }

    pub async fn set_chat_bridge_offset(
        &self,
        kind: &str,
        version: i64,
        offset: i64,
    ) -> Result<bool> {
        let res = sqlx::query(
            "UPDATE chat_bridges SET poll_offset=$3
             WHERE kind=$1 AND config_version=$2 AND poll_offset < $3",
        )
        .bind(kind)
        .bind(version)
        .bind(offset)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn chat_bridge_task(&self, kind: &str, chat_id: &str) -> Result<String> {
        let id: Option<i64> = sqlx::query_scalar(
            "SELECT task_id FROM chat_bridge_chats WHERE kind=$1 AND chat_id=$2",
        )
        .bind(kind)
        .bind(chat_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(id.map(|v| v.to_string()).unwrap_or_default())
    }

    pub async fn set_chat_bridge_task(
        &self,
        kind: &str,
        chat_id: &str,
        chat_type: &str,
        task_id: i64,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO chat_bridge_chats(kind, chat_id, task_id, chat_type) VALUES($1, $2, $3, $4)
             ON CONFLICT (kind, chat_id) DO UPDATE SET task_id=EXCLUDED.task_id, chat_type=EXCLUDED.chat_type, updated_at=NOW()",
        )
        .bind(kind)
        .bind(chat_id)
        .bind(task_id)
        .bind(chat_type)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}
