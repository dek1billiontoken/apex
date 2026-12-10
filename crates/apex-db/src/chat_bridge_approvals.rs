use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::Row;

use crate::db::DB;
use crate::error::Result;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ChatBridgePush {
    pub chat_id: String,
    pub chat_type: String,
    pub pending_id: i64,
    pub task_id: String,
    pub agent_name: String,
    pub tool_name: String,
    pub tool_input: Value,
    pub reason: String,
    pub decision_source: String,
    pub target_key: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ChatBridgeApproval {
    pub id: i64,
    pub kind: String,
    pub chat_id: String,
    pub pending_id: i64,
    pub message_id: String,
    pub message_text: String,
    pub expires_at: DateTime<Utc>,
    pub pending_status: String,
    pub decided_by: String,
}

impl DB {
    pub async fn chat_bridge_approvals_to_push(
        &self,
        kind: &str,
        allowed_chats: &[String],
        groups: bool,
        limit: i64,
    ) -> Result<Vec<ChatBridgePush>> {
        if allowed_chats.is_empty() {
            return Ok(Vec::new());
        }
        let chats = serde_json::to_string(allowed_chats)?;
        let rows = sqlx::query(
            "SELECT c.chat_id, c.chat_type, p.id, p.task_id, p.agent_name, p.tool_name, p.tool_input, p.reason,
                    COALESCE(p.decision_source,''), COALESCE(p.target_key,''), p.created_at
             FROM intercept_pending p
             JOIN chat_bridge_chats c ON c.kind=$1 AND p.task_id = c.task_id::text
             WHERE p.status='pending'
               AND c.chat_id IN (SELECT jsonb_array_elements_text($3::jsonb))
               AND (c.chat_type='private' OR $4)
               AND NOT EXISTS (SELECT 1 FROM chat_bridge_approvals a WHERE a.kind=c.kind AND a.chat_id=c.chat_id AND a.pending_id=p.id)
             ORDER BY p.id, c.chat_id
             LIMIT $2",
        )
        .bind(kind)
        .bind(limit)
        .bind(&chats)
        .bind(groups)
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(ChatBridgePush {
                chat_id: r.try_get(0)?,
                chat_type: r.try_get(1)?,
                pending_id: r.try_get(2)?,
                task_id: r.try_get(3)?,
                agent_name: r.try_get(4)?,
                tool_name: r.try_get(5)?,
                tool_input: r.try_get(6)?,
                reason: r.try_get(7)?,
                decision_source: r.try_get(8)?,
                target_key: r.try_get(9)?,
                created_at: r.try_get(10)?,
            });
        }
        Ok(out)
    }

    pub async fn create_chat_bridge_approval(
        &self,
        kind: &str,
        chat_id: &str,
        pending_id: i64,
        nonce_hash: &str,
        text: &str,
        expires: DateTime<Utc>,
    ) -> Result<(i64, bool)> {
        let id: Option<i64> = sqlx::query_scalar(
            "INSERT INTO chat_bridge_approvals(kind, chat_id, pending_id, nonce_hash, message_text, expires_at)
             VALUES($1, $2, $3, $4, $5, $6)
             ON CONFLICT (kind, chat_id, pending_id) DO NOTHING
             RETURNING id",
        )
        .bind(kind)
        .bind(chat_id)
        .bind(pending_id)
        .bind(nonce_hash)
        .bind(text)
        .bind(expires)
        .fetch_optional(&self.pool)
        .await?;
        match id {
            Some(v) => Ok((v, true)),
            None => Ok((0, false)),
        }
    }

    pub async fn set_chat_bridge_approval_message(&self, id: i64, message_id: &str) -> Result<()> {
        sqlx::query("UPDATE chat_bridge_approvals SET message_id=$2 WHERE id=$1")
            .bind(id)
            .bind(message_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn use_chat_bridge_approval(
        &self,
        kind: &str,
        chat_id: &str,
        message_id: &str,
        nonce_hash: &str,
        by: &str,
        config_version: i64,
    ) -> Result<Option<ChatBridgeApproval>> {
        let row = sqlx::query(
            "UPDATE chat_bridge_approvals a SET closed_at=NOW(), closed_by=$5
             FROM chat_bridges b
             WHERE a.kind=$1 AND b.kind=a.kind AND b.config_version=$6 AND b.enabled
               AND a.chat_id=$2 AND a.message_id=$3 AND a.message_id<>'' AND a.nonce_hash=$4
               AND a.closed_at IS NULL AND a.expires_at > NOW()
             RETURNING a.id, a.kind, a.chat_id, a.pending_id, a.message_id, a.message_text, a.expires_at",
        )
        .bind(kind)
        .bind(chat_id)
        .bind(message_id)
        .bind(nonce_hash)
        .bind(by)
        .bind(config_version)
        .fetch_optional(&self.pool)
        .await?;

        let Some(r) = row else {
            return Ok(None);
        };
        Ok(Some(ChatBridgeApproval {
            id: r.try_get(0)?,
            kind: r.try_get(1)?,
            chat_id: r.try_get(2)?,
            pending_id: r.try_get(3)?,
            message_id: r.try_get(4)?,
            message_text: r.try_get(5)?,
            expires_at: r.try_get(6)?,
            ..Default::default()
        }))
    }

    pub async fn chat_bridge_approvals_to_close(
        &self,
        kind: &str,
        limit: i64,
    ) -> Result<Vec<ChatBridgeApproval>> {
        let rows = sqlx::query(
            "SELECT a.id, a.kind, a.chat_id, a.pending_id, a.message_id, a.message_text, a.expires_at, p.status, COALESCE(p.decided_by,'')
             FROM chat_bridge_approvals a
             JOIN intercept_pending p ON p.id = a.pending_id
             WHERE a.kind=$1 AND a.closed_at IS NULL
               AND (p.status <> 'pending' OR a.expires_at <= NOW()
                    OR (a.message_id='' AND a.created_at < NOW() - INTERVAL '2 minutes'))
             ORDER BY a.id
             LIMIT $2",
        )
        .bind(kind)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(ChatBridgeApproval {
                id: r.try_get(0)?,
                kind: r.try_get(1)?,
                chat_id: r.try_get(2)?,
                pending_id: r.try_get(3)?,
                message_id: r.try_get(4)?,
                message_text: r.try_get(5)?,
                expires_at: r.try_get(6)?,
                pending_status: r.try_get(7)?,
                decided_by: r.try_get(8)?,
            });
        }
        Ok(out)
    }

    pub async fn close_chat_bridge_approval(&self, id: i64, by: &str) -> Result<bool> {
        let res = sqlx::query(
            "UPDATE chat_bridge_approvals SET closed_at=NOW(), closed_by=$2 WHERE id=$1 AND closed_at IS NULL",
        )
        .bind(id)
        .bind(by)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }
}
