use serde_json::Value;
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row};

use crate::db::{DB, jsonb_clean};
use crate::error::{DbError, Result};
use crate::sidequestion_types::{ContextInfo, Exchange, Memory, Model, Parent, Snapshot};

const SIDE_COLS: &str = "id,ordinal,session_key,generation,client_id,question,answer,status,error,model,snapshot_at,created_at,sequence,usage,context_info";

fn nullable_side_id(id: i64) -> Option<i64> {
    if id == 0 { None } else { Some(id) }
}

async fn lock_side_parent(tx: &mut PgConnection, p: &Parent) -> Result<()> {
    let found: Option<i64> = if p.conversation_id > 0 {
        sqlx::query_scalar("SELECT id FROM conversations WHERE id=$1 FOR SHARE")
            .bind(p.conversation_id)
            .fetch_optional(&mut *tx)
            .await?
    } else {
        let tid: Option<i64> = sqlx::query_scalar(
            "SELECT id FROM tasks WHERE id=$1 AND exploration_id=$2 AND deleted_at IS NULL AND archived_at IS NULL FOR SHARE",
        )
        .bind(p.task_id)
        .bind(p.exploration_id)
        .fetch_optional(&mut *tx)
        .await?;
        if tid.is_some() && p.intent_id > 0 {
            sqlx::query_scalar(
                "SELECT id FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='intent' AND state<>'stopped' FOR SHARE",
            )
            .bind(p.intent_id)
            .bind(p.exploration_id)
            .fetch_optional(&mut *tx)
            .await?
        } else {
            tid
        }
    };

    if found.is_none() {
        return Err(DbError::NotFound(
            "the side question's parent session has been deleted or archived".to_string(),
        ));
    }
    Ok(())
}

fn scan_side(row: &PgRow) -> Result<Exchange> {
    let model_val: Value = row.try_get(9)?;
    let usage_val: Value = row.try_get(13)?;
    let info_val: Value = row.try_get(14)?;
    let model: Model = serde_json::from_value(model_val)?;
    let context: ContextInfo = serde_json::from_value(info_val)?;

    Ok(Exchange {
        id: row.try_get(0)?,
        ordinal: row.try_get(1)?,
        session_key: row.try_get(2)?,
        generation: row.try_get(3)?,
        client_request_id: row.try_get(4)?,
        question: row.try_get(5)?,
        answer: row.try_get(6)?,
        status: row.try_get(7)?,
        error: row.try_get(8)?,
        model,
        snapshot_at: row.try_get(10)?,
        created_at: row.try_get(11)?,
        sequence: row.try_get(12)?,
        usage: usage_val,
        context,
    })
}

impl DB {
    pub async fn save_side_snapshot(&self, s: &Snapshot) -> Result<()> {
        let bytes = serde_json::to_vec(s)?;
        let cleaned = String::from_utf8_lossy(&jsonb_clean(&bytes)).to_string();
        let cleaned_val: Value = serde_json::from_str(&cleaned)?;

        let mut tx = self.pool.begin().await?;
        lock_side_parent(&mut tx, &s.parent).await?;
        sqlx::query(
            "INSERT INTO side_question_sessions(session_key,conversation_id,task_id,exploration_id,intent_id,run_id,version,snapshot)
             VALUES($1,$2,$3,$4,$5,$6,$7,$8)
             ON CONFLICT(session_key) DO UPDATE SET run_id=EXCLUDED.run_id,version=EXCLUDED.version,snapshot=EXCLUDED.snapshot
             WHERE (side_question_sessions.run_id,side_question_sessions.version)<(EXCLUDED.run_id,EXCLUDED.version)",
        )
        .bind(s.parent.key())
        .bind(nullable_side_id(s.parent.conversation_id))
        .bind(nullable_side_id(s.parent.task_id))
        .bind(nullable_side_id(s.parent.exploration_id))
        .bind(nullable_side_id(s.parent.intent_id))
        .bind(s.run_id)
        .bind(s.version)
        .bind(cleaned_val)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn side_snapshot(&self, key: &str) -> Result<Option<Snapshot>> {
        let val: Option<Value> =
            sqlx::query_scalar("SELECT snapshot FROM side_question_sessions WHERE session_key=$1")
                .bind(key)
                .fetch_optional(&self.pool)
                .await?;
        val.map(serde_json::from_value).transpose().map_err(Into::into)
    }

    pub async fn existing_side_request(
        &self,
        key: &str,
        client: &str,
    ) -> Result<Option<Exchange>> {
        let sql = format!(
            "SELECT {SIDE_COLS} FROM side_question_requests
             WHERE session_key=$1 AND client_id=$2
               AND generation=(SELECT generation FROM side_question_sessions WHERE session_key=$1)"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(key)
            .bind(client)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(scan_side).transpose()
    }

    pub async fn side_request(&self, id: &str) -> Result<Option<Exchange>> {
        let sql = format!("SELECT {SIDE_COLS} FROM side_question_requests WHERE id=$1");
        let row = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(scan_side).transpose()
    }

    pub async fn current_side_request(&self, key: &str) -> Result<Option<Exchange>> {
        let sql = format!(
            "SELECT {SIDE_COLS} FROM side_question_requests WHERE session_key=$1 AND status='running'"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(key)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(scan_side).transpose()
    }

    pub async fn side_history(
        &self,
        key: &str,
        before: i64,
        limit: i64,
    ) -> Result<Vec<Exchange>> {
        let sql = format!(
            "SELECT {SIDE_COLS} FROM side_question_requests
             WHERE session_key=$1 AND ($2::bigint=0 OR ordinal<$2)
             ORDER BY ordinal DESC LIMIT $3"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(key)
            .bind(before)
            .bind(limit)
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(scan_side).collect()
    }

    pub async fn side_replay(&self, key: &str) -> Result<Vec<Exchange>> {
        let sql = format!(
            "SELECT {SIDE_COLS} FROM side_question_requests
             WHERE session_key=$1 AND status='completed'
             ORDER BY ordinal DESC LIMIT 20"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql.as_str())).bind(key).fetch_all(&self.pool).await?;
        let mut out: Vec<Exchange> = rows.iter().map(scan_side).collect::<Result<Vec<_>>>()?;
        out.reverse();
        Ok(out)
    }

    pub async fn start_side_request(
        &self,
        s: &Snapshot,
        client_id: &str,
        question: &str,
    ) -> Result<(Exchange, bool)> {
        let mut tx = self.pool.begin().await?;
        lock_side_parent(&mut tx, &s.parent).await?;
        let key = s.parent.key();
        let generation: i64 = sqlx::query_scalar(
            "SELECT generation FROM side_question_sessions WHERE session_key=$1 FOR UPDATE",
        )
        .bind(&key)
        .fetch_one(&mut *tx)
        .await?;

        let existing_sql = format!(
            "SELECT {SIDE_COLS} FROM side_question_requests
             WHERE session_key=$1 AND generation=$2 AND client_id=$3"
        );
        if let Some(row) = sqlx::query(sqlx::AssertSqlSafe(existing_sql.as_str()))
            .bind(&key)
            .bind(generation)
            .bind(client_id)
            .fetch_optional(&mut *tx)
            .await?
        {
            let e = scan_side(&row)?;
            if e.question != question {
                return Err(DbError::InvalidArgument(
                    "the same request ID cannot be used for different questions".to_string(),
                ));
            }
            tx.commit().await?;
            return Ok((e, false));
        }

        let busy: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM side_question_requests WHERE session_key=$1 AND status='running')",
        )
        .bind(&key)
        .fetch_one(&mut *tx)
        .await?;
        if busy {
            return Err(DbError::Conflict(
                "the current session already has a side question being answered".to_string(),
            ));
        }

        let model_val = serde_json::to_value(&s.model)?;
        let insert_sql = format!(
            "INSERT INTO side_question_requests(id,session_key,generation,client_id,question,status,model,snapshot_at)
             VALUES($1,$2,$3,$4,$5,'running',$6,$7)
             RETURNING {SIDE_COLS}"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(insert_sql.as_str()))
            .bind(uuid::Uuid::new_v4().to_string())
            .bind(&key)
            .bind(generation)
            .bind(client_id)
            .bind(question)
            .bind(model_val)
            .bind(s.captured_at)
            .fetch_one(&mut *tx)
            .await?;
        let e = scan_side(&row)?;
        tx.commit().await?;
        Ok((e, true))
    }

    pub async fn update_side_request(&self, e: &Exchange) -> Result<bool> {
        let info_val = serde_json::to_value(&e.context)?;
        let res = sqlx::query(
            "UPDATE side_question_requests r
             SET answer=$2,status=$3,error=$4,sequence=$5,usage=$6,context_info=$7
             WHERE r.id=$1 AND r.status='running' AND r.sequence<$5
               AND EXISTS(SELECT 1 FROM side_question_sessions s WHERE s.session_key=r.session_key AND s.generation=r.generation)",
        )
        .bind(&e.id)
        .bind(&e.answer)
        .bind(&e.status)
        .bind(&e.error)
        .bind(e.sequence)
        .bind(&e.usage)
        .bind(info_val)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() == 1)
    }

    pub async fn clear_side_history(&self, key: &str) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "UPDATE side_question_sessions SET generation=generation+1,memory='{}' WHERE session_key=$1",
        )
        .bind(key)
        .execute(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM side_question_requests WHERE session_key=$1")
            .bind(key)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn side_memory(&self, e: &Exchange) -> Result<Memory> {
        let raw: Value = sqlx::query_scalar(
            "SELECT s.memory FROM side_question_sessions s
             JOIN side_question_requests r ON r.session_key=s.session_key
             WHERE r.id=$1 AND r.generation=s.generation AND s.generation=$2 AND r.status='running'",
        )
        .bind(&e.id)
        .bind(e.generation)
        .fetch_one(&self.pool)
        .await?;
        Ok(serde_json::from_value(raw)?)
    }

    pub async fn side_replay_page(&self, e: &Exchange, after: i64) -> Result<Vec<Exchange>> {
        let sql = format!(
            "SELECT {SIDE_COLS} FROM side_question_requests
             WHERE session_key=$1 AND generation=$2
               AND status='completed' AND ordinal>$3 AND ordinal<$4
             ORDER BY ordinal LIMIT 20"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(&e.session_key)
            .bind(e.generation)
            .bind(after)
            .bind(e.ordinal)
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(scan_side).collect()
    }

    pub async fn save_side_memory(&self, e: &Exchange, memory: &Memory) -> Result<()> {
        let raw = serde_json::to_value(memory)?;
        let res = sqlx::query(
            "UPDATE side_question_sessions s SET memory=$3
             WHERE s.session_key=$1 AND s.generation=$2
               AND EXISTS(SELECT 1 FROM side_question_requests r
                          WHERE r.id=$4 AND r.session_key=s.session_key AND r.generation=s.generation AND r.status='running')",
        )
        .bind(&e.session_key)
        .bind(e.generation)
        .bind(raw)
        .bind(&e.id)
        .execute(&self.pool)
        .await?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound(
                "the side question's parent session has been deleted or archived".to_string(),
            ));
        }
        Ok(())
    }

    pub async fn interrupt_side_requests(&self) -> Result<()> {
        sqlx::query(
            "UPDATE side_question_requests
             SET status='interrupted',error='service restarted; the answer was interrupted',sequence=sequence+1
             WHERE status='running'",
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}
