use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::Row;

use crate::conversation::{CONV_COLS, Conversation, scan_conv};
use crate::db::DB;
use crate::error::{DbError, Result};
use crate::findings::FINDING_FIXED;
use crate::lessons::sync_lessons_for_finding_tx;
use crate::notification::set_finding_status_tx;

pub const FINDING_RETEST_AGENT_KEY: &str = "retester";
const RETEST_NOTE_SUMMARY_RUNES: usize = 200;

pub fn truncate_runes(s: &str, max_runes: usize) -> String {
    let trimmed = s.trim();
    if trimmed.chars().count() <= max_runes {
        return trimmed.to_string();
    }
    let prefix: String = trimmed.chars().take(max_runes).collect();
    format!("{prefix}…")
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FindingRetest {
    pub id: i64,
    pub finding_id: i64,
    pub conversation_id: Option<i64>,
    pub status: String,
    pub verdict: String,
    pub notes: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<Value>,
    pub summary: String,
    pub evidence: String,
    pub error: String,
    pub created_at: DateTime<Utc>,
    pub started_at: Option<DateTime<Utc>>,
    pub finished_at: Option<DateTime<Utc>>,
}

const RETEST_COLS: &str = "id, finding_id, conversation_id, status, verdict, notes, summary, evidence, error, created_at, started_at, finished_at";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ActiveFindingRetest {
    pub id: i64,
    pub finding_id: i64,
    pub conversation_id: i64,
    pub status: String,
}

fn scan_retest(r: &sqlx::postgres::PgRow) -> Result<FindingRetest> {
    Ok(FindingRetest {
        id: r.try_get(0)?,
        finding_id: r.try_get(1)?,
        conversation_id: r.try_get(2)?,
        status: r.try_get(3)?,
        verdict: r.try_get(4)?,
        notes: r.try_get(5)?,
        snapshot: None,
        summary: r.try_get(6)?,
        evidence: r.try_get(7)?,
        error: r.try_get(8)?,
        created_at: r.try_get(9)?,
        started_at: r.try_get(10)?,
        finished_at: r.try_get(11)?,
    })
}

impl FindingRetest {
    pub fn initial_message(&self) -> String {
        let mut msg = format!(
            "Please retest vulnerability #{}. First call get_finding_retest_context to read the original evidence and constraints associated with this conversation, then perform targeted verification, and finally call record_finding_retest_result to save the conclusion.",
            self.finding_id
        );
        if !self.notes.is_empty() {
            msg.push_str("\n\nAdditional notes for this retest:\n");
            msg.push_str(&self.notes);
        }
        msg
    }
}

impl DB {
    pub async fn list_active_finding_retests(&self) -> Result<Vec<ActiveFindingRetest>> {
        let rows = sqlx::query(
            "SELECT id, finding_id, conversation_id, status FROM finding_retests
             WHERE status IN ('pending','running') AND conversation_id IS NOT NULL ORDER BY id",
        )
        .fetch_all(&self.pool)
        .await?;

        let mut items = Vec::with_capacity(rows.len());
        for r in rows {
            items.push(ActiveFindingRetest {
                id: r.try_get(0)?,
                finding_id: r.try_get(1)?,
                conversation_id: r.try_get(2)?,
                status: r.try_get(3)?,
            });
        }
        Ok(items)
    }

    pub async fn create_finding_retest(
        &self,
        finding_id: i64,
        notes: &str,
    ) -> Result<(FindingRetest, Option<Conversation>, bool)> {
        let mut tx = self.pool.begin().await?;
        let row = sqlx::query(
            "SELECT COALESCE(NULLIF(f.name,''), NULLIF(f.vulnclass,''), 'Uncategorized'),
             jsonb_build_object('finding', to_jsonb(f),
              'assets', COALESCE((SELECT jsonb_agg(to_jsonb(a)) FROM assets a WHERE f.asset_ids @> to_jsonb(ARRAY[a.id])), '[]'::jsonb),
              'constraints', COALESCE((SELECT jsonb_agg(to_jsonb(c)) FROM task_constraints c JOIN tasks t ON t.exploration_id=c.exploration_id WHERE t.id=f.task_id), '[]'::jsonb))
             FROM findings f WHERE f.id=$1 FOR UPDATE OF f",
        )
        .bind(finding_id)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(row) = row else {
            return Err(DbError::FindingNotFound);
        };
        let mut title: String = row.try_get(0)?;
        let snapshot: Value = row.try_get(1)?;

        let existing_sql = format!(
            "SELECT {RETEST_COLS} FROM finding_retests WHERE finding_id=$1 AND status IN ('pending','running')"
        );
        if let Some(existing) = sqlx::query(sqlx::AssertSqlSafe(existing_sql.as_str()))
            .bind(finding_id)
            .fetch_optional(&mut *tx)
            .await?
        {
            return Ok((scan_retest(&existing)?, None, false));
        }

        if title.chars().count() > 100 {
            title = title.chars().take(100).collect();
        }

        let conv_sql = format!(
            "INSERT INTO conversations(agent_key,title,target_gate) VALUES ($1,$2,
             COALESCE((SELECT t.target_gate FROM findings f JOIN tasks t ON t.id=f.task_id WHERE f.id=$3), false)) RETURNING {CONV_COLS}"
        );
        let conv_row = sqlx::query(sqlx::AssertSqlSafe(conv_sql.as_str()))
            .bind(FINDING_RETEST_AGENT_KEY)
            .bind(format!("Retest #{finding_id} · {title}"))
            .bind(finding_id)
            .fetch_one(&mut *tx)
            .await?;
        let conv = scan_conv(&conv_row)?;

        let retest_sql = format!(
            "INSERT INTO finding_retests(finding_id,conversation_id,notes,snapshot) VALUES ($1,$2,$3,$4) RETURNING {RETEST_COLS}"
        );
        let retest_row = sqlx::query(sqlx::AssertSqlSafe(retest_sql.as_str()))
            .bind(finding_id)
            .bind(conv.id)
            .bind(notes.trim())
            .bind(&snapshot)
            .fetch_one(&mut *tx)
            .await?;
        let retest = scan_retest(&retest_row)?;

        let msg = retest.initial_message();
        sqlx::query(
            "INSERT INTO conversation_activities(conversation_id,worker,kind,summary,detail) VALUES ($1,$2,'user',$3,$4)",
        )
        .bind(conv.id)
        .bind(FINDING_RETEST_AGENT_KEY)
        .bind(format!("Please retest vulnerability #{finding_id}"))
        .bind(&msg)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok((retest, Some(conv), true))
    }

    pub async fn list_finding_retests(&self, finding_id: i64) -> Result<Vec<FindingRetest>> {
        let sql = format!(
            "SELECT {RETEST_COLS} FROM finding_retests WHERE finding_id=$1 ORDER BY id DESC"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(finding_id)
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(scan_retest).collect()
    }

    pub async fn finding_retest_for_conversation(
        &self,
        conversation_id: i64,
    ) -> Result<Option<FindingRetest>> {
        let sql = format!("SELECT {RETEST_COLS} FROM finding_retests WHERE conversation_id=$1");
        let Some(row) = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(conversation_id)
            .fetch_optional(&self.pool)
            .await?
        else {
            return Ok(None);
        };
        let mut retest = scan_retest(&row)?;
        let snapshot: Option<Value> =
            sqlx::query_scalar("SELECT snapshot FROM finding_retests WHERE id=$1")
                .bind(retest.id)
                .fetch_optional(&self.pool)
                .await?;
        retest.snapshot = snapshot;
        Ok(Some(retest))
    }

    pub async fn fail_pending_retest_for_conversation(
        &self,
        conversation_id: i64,
        reason: &str,
    ) -> Result<()> {
        sqlx::query(
            "UPDATE finding_retests SET status='failed', error=$2, finished_at=now()
             WHERE conversation_id=$1 AND status IN ('pending','running')",
        )
        .bind(conversation_id)
        .bind(reason)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn start_finding_retest(&self, id: i64) -> Result<bool> {
        let res = sqlx::query(
            "UPDATE finding_retests SET status='running', started_at=now() WHERE id=$1 AND status='pending'",
        )
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() == 1)
    }

    pub async fn record_finding_retest_result(
        &self,
        conversation_id: i64,
        verdict: &str,
        summary: &str,
        evidence: &str,
    ) -> Result<()> {
        if !matches!(verdict, "reproduced" | "fixed" | "inconclusive") {
            return Err(DbError::InvalidArgument(
                "verdict must be reproduced / fixed / inconclusive".to_string(),
            ));
        }
        let summary = summary.trim();
        let evidence = evidence.trim();
        if summary.is_empty() || evidence.is_empty() {
            return Err(DbError::InvalidArgument(
                "summary and evidence must not be empty; when the result cannot be confirmed, describe the actual checks and the blocking reason".to_string(),
            ));
        }
        if summary.len() > 16_000 || evidence.len() > 128_000 {
            return Err(DbError::InvalidArgument(
                "retest conclusion is too long (summary <= 16KB, evidence <= 128KB)".to_string(),
            ));
        }
        let res = sqlx::query(
            "UPDATE finding_retests SET verdict=$2,summary=$3,evidence=$4
             WHERE conversation_id=$1 AND status='running' AND (verdict='' OR (verdict=$2 AND summary=$3 AND evidence=$4))",
        )
        .bind(conversation_id)
        .bind(verdict)
        .bind(summary)
        .bind(evidence)
        .execute(&self.pool)
        .await?;
        if res.rows_affected() == 0 {
            return Err(DbError::RetestNotRunning);
        }
        Ok(())
    }

    pub async fn finish_finding_retest(&self, id: i64, status: &str, reason: &str) -> Result<()> {
        if !matches!(status, "completed" | "failed" | "stopped") {
            return Err(DbError::InvalidArgument(
                "invalid terminal retest status".to_string(),
            ));
        }
        let mut tx = self.pool.begin().await?;
        let finding_id: Option<i64> = sqlx::query_scalar(
            "SELECT f.id FROM findings f WHERE f.id=(SELECT finding_id FROM finding_retests WHERE id=$1) FOR UPDATE OF f",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(finding_id) = finding_id else {
            return Ok(());
        };

        let row = sqlx::query(
            "UPDATE finding_retests SET
             status=CASE WHEN $2='completed' AND verdict='' THEN 'failed' ELSE $2 END,
             error=CASE WHEN $2='completed' AND verdict='' THEN 'Agent did not save the retest conclusion; please review the conversation and retest again' ELSE $3 END,
             finished_at=now() WHERE id=$1 AND status IN ('pending','running') RETURNING status,verdict,summary",
        )
        .bind(id)
        .bind(status)
        .bind(reason)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(row) = row else {
            return Ok(());
        };
        let final_status: String = row.try_get(0)?;
        let verdict: String = row.try_get(1)?;
        let summary: String = row.try_get(2)?;

        if final_status == "completed" && matches!(verdict.as_str(), "reproduced" | "fixed") {
            let note = format!(
                "retest #{id}: {verdict} — {}",
                truncate_runes(&summary, RETEST_NOTE_SUMMARY_RUNES)
            );
            sqlx::query(
                "UPDATE findings SET verification_status='verified', verification_note=$2
                 WHERE id=$1 AND verification_status IN ('unverified','not_assessed','blocked')",
            )
            .bind(finding_id)
            .bind(&note)
            .execute(&mut *tx)
            .await?;
        }
        if final_status == "completed" && verdict == "fixed" {
            let _ = set_finding_status_tx(&mut tx, finding_id, FINDING_FIXED).await?;
        }
        if final_status == "completed" {
            sync_lessons_for_finding_tx(&mut tx, finding_id).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn recover_finding_retests(&self) -> Result<()> {
        sqlx::query(
            "UPDATE finding_retests SET status='stopped', error='Server restarted; the retest was interrupted, please start it again', finished_at=now() WHERE status IN ('pending','running')",
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}
