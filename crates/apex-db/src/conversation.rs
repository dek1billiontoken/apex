use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use sqlx::postgres::PgRow;

use crate::config::lock_llm_profile_for_reference;
use crate::db::{DB, utf8_clean};
use crate::error::Result;
use crate::exploration::Activity;
use crate::target_pins::revoke_conversation_pins_tx;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ConvTokenSummary {
    pub llm_profile_id: Option<i64>,
    pub created_at: String,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cache_read_tokens: i64,
    pub cache_write_tokens: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Conversation {
    pub id: i64,
    pub agent_key: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub llm_profile_id: Option<i64>,
    pub pinned: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub target_gate: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ConversationPatch {
    pub title: Option<String>,
    pub pinned: Option<bool>,
    pub target_gate: Option<bool>,
}

pub const CONV_COLS: &str =
    "id, agent_key, title, llm_profile_id, pinned_at, created_at, updated_at, target_gate";

pub fn scan_conv(row: &PgRow) -> Result<Conversation> {
    let pinned_at: Option<DateTime<Utc>> = row.try_get(4)?;
    Ok(Conversation {
        id: row.try_get(0)?,
        agent_key: row.try_get(1)?,
        title: row.try_get(2)?,
        llm_profile_id: row.try_get(3)?,
        pinned: pinned_at.is_some(),
        pinned_at,
        created_at: row.try_get(5)?,
        updated_at: row.try_get(6)?,
        target_gate: row.try_get(7)?,
    })
}

impl DB {
    pub async fn conversation_token_summaries(&self) -> Result<Vec<ConvTokenSummary>> {
        let rows = sqlx::query(
            "SELECT c.llm_profile_id, c.created_at::text,
                    COALESCE(sum(ca.input_tokens),0)::bigint,
                    COALESCE(sum(ca.output_tokens),0)::bigint,
                    COALESCE(sum(ca.cache_read_tokens),0)::bigint,
                    COALESCE(sum(ca.cache_write_tokens),0)::bigint
             FROM conversations c
             LEFT JOIN conversation_activities ca ON ca.conversation_id = c.id AND ca.kind = 'result'
             GROUP BY c.id",
        )
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(ConvTokenSummary {
                llm_profile_id: r.try_get(0)?,
                created_at: r.try_get(1)?,
                input_tokens: r.try_get(2)?,
                output_tokens: r.try_get(3)?,
                cache_read_tokens: r.try_get(4)?,
                cache_write_tokens: r.try_get(5)?,
            });
        }
        Ok(out)
    }

    pub async fn create_conversation(
        &self,
        agent_key: &str,
        title: &str,
        llm_profile_id: Option<i64>,
    ) -> Result<Conversation> {
        self.create_conversation_gated(agent_key, title, llm_profile_id, false)
            .await
    }

    pub async fn create_conversation_gated(
        &self,
        agent_key: &str,
        title: &str,
        llm_profile_id: Option<i64>,
        target_gate: bool,
    ) -> Result<Conversation> {
        let mut tx = self.pool.begin().await?;
        let insert_sql = format!(
            "INSERT INTO conversations(agent_key, title, llm_profile_id, target_gate)
             VALUES ($1, $2, NULL, $3) RETURNING {CONV_COLS}"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(insert_sql.as_str()))
            .bind(agent_key)
            .bind(title)
            .bind(target_gate)
            .fetch_one(&mut *tx)
            .await?;
        let mut conv = scan_conv(&row)?;

        lock_llm_profile_for_reference(&mut tx, llm_profile_id).await?;
        if let Some(pid) = llm_profile_id {
            let upd_sql = format!(
                "UPDATE conversations SET llm_profile_id=$2 WHERE id=$1 RETURNING {CONV_COLS}"
            );
            let row = sqlx::query(sqlx::AssertSqlSafe(upd_sql.as_str()))
                .bind(conv.id)
                .bind(pid)
                .fetch_one(&mut *tx)
                .await?;
            conv = scan_conv(&row)?;
        }
        tx.commit().await?;
        Ok(conv)
    }

    pub async fn update_conversation_profile(
        &self,
        id: i64,
        llm_profile_id: Option<i64>,
    ) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        let exists: Option<i64> =
            sqlx::query_scalar("SELECT id FROM conversations WHERE id=$1 FOR UPDATE")
                .bind(id)
                .fetch_optional(&mut *tx)
                .await?;
        if exists.is_none() {
            tx.commit().await?;
            return Ok(());
        }
        lock_llm_profile_for_reference(&mut tx, llm_profile_id).await?;
        sqlx::query("UPDATE conversations SET llm_profile_id=$2 WHERE id=$1")
            .bind(id)
            .bind(llm_profile_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn list_conversations(&self) -> Result<Vec<Conversation>> {
        let sql = format!(
            "SELECT {CONV_COLS} FROM conversations
             ORDER BY (pinned_at IS NOT NULL) DESC, pinned_at DESC NULLS LAST, updated_at DESC, id DESC"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql.as_str())).fetch_all(&self.pool).await?;
        rows.iter().map(scan_conv).collect()
    }

    pub async fn get_conversation(&self, id: i64) -> Result<Option<Conversation>> {
        let sql = format!("SELECT {CONV_COLS} FROM conversations WHERE id=$1");
        let row = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(scan_conv).transpose()
    }

    pub async fn update_conversation(
        &self,
        id: i64,
        patch: &ConversationPatch,
    ) -> Result<Option<Conversation>> {
        let sql = format!(
            "UPDATE conversations SET
                title = CASE WHEN $2::boolean THEN $3 ELSE title END,
                pinned_at = CASE
                    WHEN $4::boolean IS NULL THEN pinned_at
                    WHEN $4::boolean THEN COALESCE(pinned_at, now())
                    ELSE NULL
                END,
                target_gate = CASE WHEN $5::boolean THEN $6 ELSE target_gate END
             WHERE id=$1
             RETURNING {CONV_COLS}"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(id)
            .bind(patch.title.is_some())
            .bind(patch.title.as_deref().unwrap_or(""))
            .bind(patch.pinned)
            .bind(patch.target_gate.is_some())
            .bind(patch.target_gate.unwrap_or(false))
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(scan_conv).transpose()
    }

    pub async fn rename_conversation(&self, id: i64, title: &str) -> Result<()> {
        let patch = ConversationPatch {
            title: Some(title.to_string()),
            ..Default::default()
        };
        let _ = self.update_conversation(id, &patch).await?;
        Ok(())
    }

    pub async fn touch_conversation(&self, id: i64) -> Result<()> {
        sqlx::query("UPDATE conversations SET updated_at=now() WHERE id=$1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn delete_conversation(&self, id: i64) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        revoke_conversation_pins_tx(&mut tx, &[id]).await?;
        sqlx::query("DELETE FROM conversations WHERE id=$1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn delete_conversations(&self, ids: &[i64]) -> Result<Vec<i64>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut tx = self.pool.begin().await?;
        let deleted: Vec<i64> = sqlx::query_scalar(
            "DELETE FROM conversations WHERE id=ANY($1::bigint[]) RETURNING id",
        )
        .bind(ids)
        .fetch_all(&mut *tx)
        .await?;
        revoke_conversation_pins_tx(&mut tx, &deleted).await?;
        tx.commit().await?;
        Ok(deleted)
    }

    pub async fn append_conv_activity(&self, conv_id: i64, a: &Activity) -> Result<i64> {
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO conversation_activities(conversation_id, worker, kind, tool, tool_use_id, is_error, summary, detail, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens)
             VALUES ($1,NULLIF($2,''),NULLIF($3,''),NULLIF($4,''),NULLIF($5,''),$6,NULLIF($7,''),NULLIF($8,''),$9,$10,$11,$12)
             RETURNING id",
        )
        .bind(conv_id)
        .bind(utf8_clean(&a.worker))
        .bind(utf8_clean(&a.kind))
        .bind(utf8_clean(&a.tool))
        .bind(utf8_clean(&a.tool_use_id))
        .bind(a.is_error)
        .bind(utf8_clean(&a.summary))
        .bind(utf8_clean(&a.detail))
        .bind(a.input_tokens)
        .bind(a.output_tokens)
        .bind(a.cache_read_tokens)
        .bind(a.cache_write_tokens)
        .fetch_one(&self.pool)
        .await?;
        Ok(id)
    }

    pub async fn conv_activity_list(
        &self,
        conv_id: i64,
        since_id: i64,
        mut limit: i64,
    ) -> Result<(Vec<Activity>, i64)> {
        if limit <= 0 {
            limit = 500;
        }
        let rows = sqlx::query(
            "SELECT id, COALESCE(worker,''), COALESCE(kind,''), COALESCE(tool,''), COALESCE(tool_use_id,''),
                    is_error, COALESCE(summary,''), created_at, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens
             FROM conversation_activities
             WHERE conversation_id=$1 AND id>$2
             ORDER BY id LIMIT $3",
        )
        .bind(conv_id)
        .bind(since_id)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        let mut cursor = since_id;
        for r in rows {
            let a = scan_conv_activity_row(&r)?;
            if a.id > cursor {
                cursor = a.id;
            }
            out.push(a);
        }
        Ok((out, cursor))
    }

    pub async fn conv_activity_page(
        &self,
        conv_id: i64,
        before: i64,
        mut limit: i64,
    ) -> Result<(Vec<Activity>, bool)> {
        if limit <= 0 {
            limit = 200;
        }
        let rows = sqlx::query(
            "SELECT id, COALESCE(worker,''), COALESCE(kind,''), COALESCE(tool,''), COALESCE(tool_use_id,''),
                    is_error, COALESCE(summary,''), created_at, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens
             FROM conversation_activities
             WHERE conversation_id=$1 AND ($2 <= 0 OR id < $2)
             ORDER BY id DESC LIMIT $3",
        )
        .bind(conv_id)
        .bind(before)
        .bind(limit + 1)
        .fetch_all(&self.pool)
        .await?;

        let has_more = rows.len() as i64 > limit;
        let take = if has_more { limit as usize } else { rows.len() };
        let mut out = Vec::with_capacity(take);
        for r in rows[..take].iter().rev() {
            out.push(scan_conv_activity_row(r)?);
        }
        Ok((out, has_more))
    }

    pub async fn conv_activity_detail(&self, conv_id: i64, id: i64) -> Result<String> {
        let s: Option<Option<String>> = sqlx::query_scalar(
            "SELECT detail FROM conversation_activities WHERE id=$1 AND conversation_id=$2",
        )
        .bind(id)
        .bind(conv_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(s.flatten().unwrap_or_default())
    }
}

fn scan_conv_activity_row(r: &PgRow) -> Result<Activity> {
    Ok(Activity {
        id: r.try_get(0)?,
        worker: r.try_get(1)?,
        kind: r.try_get(2)?,
        tool: r.try_get(3)?,
        tool_use_id: r.try_get(4)?,
        is_error: r.try_get(5)?,
        summary: r.try_get(6)?,
        created_at: r.try_get(7)?,
        input_tokens: r.try_get(8)?,
        output_tokens: r.try_get(9)?,
        cache_read_tokens: r.try_get(10)?,
        cache_write_tokens: r.try_get(11)?,
        ..Default::default()
    })
}
