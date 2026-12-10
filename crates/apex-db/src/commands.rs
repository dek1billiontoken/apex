use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::db::DB;
use crate::error::Result;
use crate::migrate::LLM_RECORDS_MIGRATION;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandRecord {
    pub id: i64,
    pub exploration_id: i64,
    pub worker: String,
    pub tool: String,
    pub command: String,
    pub output: String,
    pub is_error: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolStat {
    pub tool: String,
    pub total: i64,
    pub errors: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LLMRecord {
    pub id: i64,
    pub ts: DateTime<Utc>,
    pub model: String,
    pub profile_name: String,
    pub session_id: String,
    pub task_id: String,
    pub worker: String,
    pub latency_ms: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cache_read: i64,
    pub cache_write: i64,
    pub status: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub request_body: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub response_body: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub raw_request: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub raw_response: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelTokenStat {
    pub model: String,
    pub calls: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cache_read_tokens: i64,
    pub cache_write_tokens: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LLMTask {
    pub task_id: String,
    pub count: i64,
}

fn null_if_empty(s: &str) -> Option<&str> {
    if s.is_empty() { None } else { Some(s) }
}

impl DB {
    pub async fn tool_stats(&self, exp_id: Option<i64>, q: &str) -> Result<Vec<ToolStat>> {
        let q_like = if q.is_empty() {
            None
        } else {
            Some(format!("%{q}%"))
        };
        let rows = sqlx::query(
            "SELECT COALESCE(NULLIF(u.tool,''),'-') AS tool, COUNT(*)::bigint AS total,
                    COUNT(*) FILTER (WHERE COALESCE(r.is_error,false))::bigint AS errors
             FROM activity u
             LEFT JOIN activity r ON r.tool_use_id = u.tool_use_id AND r.kind = 'tool_result'
             WHERE u.kind = 'tool_use'
               AND ($1::bigint IS NULL OR u.exploration_id = $1)
               AND ($2::text IS NULL OR u.tool ILIKE $2 OR u.detail ILIKE $2)
             GROUP BY 1
             ORDER BY total DESC, tool ASC",
        )
        .bind(exp_id)
        .bind(&q_like)
        .fetch_all(&self.pool)
        .await?;

        rows.into_iter()
            .map(|r| {
                Ok(ToolStat {
                    tool: r.try_get(0)?,
                    total: r.try_get(1)?,
                    errors: r.try_get(2)?,
                })
            })
            .collect()
    }

    pub async fn list_commands(
        &self,
        exp_id: Option<i64>,
        q: &str,
        page: i64,
        size: i64,
    ) -> Result<(Vec<CommandRecord>, i64)> {
        let size = if size <= 0 { 50 } else { size };
        let page = if page < 0 { 0 } else { page };
        let offset = page * size;
        let q_like = if q.is_empty() {
            None
        } else {
            Some(format!("%{q}%"))
        };

        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)::bigint FROM activity u
             WHERE u.kind = 'tool_use'
               AND ($1::bigint IS NULL OR u.exploration_id = $1)
               AND ($2::text IS NULL OR u.tool ILIKE $2 OR u.detail ILIKE $2)",
        )
        .bind(exp_id)
        .bind(&q_like)
        .fetch_one(&self.pool)
        .await?;

        let rows = sqlx::query(
            "SELECT u.id, u.exploration_id, COALESCE(u.worker,''), COALESCE(u.tool,''),
                    COALESCE(u.detail,''), COALESCE(r.detail,''), COALESCE(r.is_error, false),
                    u.created_at
             FROM activity u
             LEFT JOIN activity r ON r.tool_use_id = u.tool_use_id AND r.kind = 'tool_result'
             WHERE u.kind = 'tool_use'
               AND ($1::bigint IS NULL OR u.exploration_id = $1)
               AND ($2::text IS NULL OR u.tool ILIKE $2 OR u.detail ILIKE $2)
             ORDER BY u.id DESC
             LIMIT $3 OFFSET $4",
        )
        .bind(exp_id)
        .bind(&q_like)
        .bind(size)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(CommandRecord {
                id: r.try_get(0)?,
                exploration_id: r.try_get(1)?,
                worker: r.try_get(2)?,
                tool: r.try_get(3)?,
                command: r.try_get(4)?,
                output: r.try_get(5)?,
                is_error: r.try_get(6)?,
                created_at: r.try_get(7)?,
            });
        }
        Ok((out, total))
    }

    pub async fn ensure_llm_records_table(&self) -> Result<()> {
        self.exec_embedded_migration(LLM_RECORDS_MIGRATION).await
    }

    pub async fn insert_llm_record(&self, r: &LLMRecord) -> Result<()> {
        sqlx::query(
            "INSERT INTO llm_records(model, profile_name, session_id, task_id, worker, latency_ms, input_tokens, output_tokens, cache_read, cache_write, status, error, request_body, response_body, raw_request, raw_response)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)",
        )
        .bind(&r.model)
        .bind(null_if_empty(&r.profile_name))
        .bind(&r.session_id)
        .bind(null_if_empty(&r.task_id))
        .bind(null_if_empty(&r.worker))
        .bind(r.latency_ms)
        .bind(r.input_tokens)
        .bind(r.output_tokens)
        .bind(r.cache_read)
        .bind(r.cache_write)
        .bind(&r.status)
        .bind(null_if_empty(&r.error))
        .bind(null_if_empty(&r.request_body))
        .bind(null_if_empty(&r.response_body))
        .bind(null_if_empty(&r.raw_request))
        .bind(null_if_empty(&r.raw_response))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn list_llm_records(
        &self,
        model: &str,
        session: &str,
        task: &str,
        page: i64,
        size: i64,
    ) -> Result<(Vec<LLMRecord>, i64)> {
        let size = if size <= 0 { 50 } else { size };
        let page = if page < 0 { 0 } else { page };
        let offset = page * size;
        let model_opt = null_if_empty(model);
        let session_like = if session.is_empty() {
            None
        } else {
            Some(format!("%{session}%"))
        };
        let task_opt = null_if_empty(task);

        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)::bigint FROM llm_records
             WHERE ($1::text IS NULL OR model = $1)
               AND ($2::text IS NULL OR session_id ILIKE $2)
               AND ($3::text IS NULL OR COALESCE(task_id,'') = $3)",
        )
        .bind(model_opt)
        .bind(&session_like)
        .bind(task_opt)
        .fetch_one(&self.pool)
        .await?;

        let rows = sqlx::query(
            "SELECT id, ts, COALESCE(model,''), COALESCE(profile_name,''), COALESCE(session_id,''),
                    COALESCE(task_id,''), COALESCE(worker,''), COALESCE(latency_ms,0)::bigint,
                    COALESCE(input_tokens,0)::bigint, COALESCE(output_tokens,0)::bigint,
                    COALESCE(cache_read,0)::bigint, COALESCE(cache_write,0)::bigint,
                    COALESCE(status,''), COALESCE(error,'')
             FROM llm_records
             WHERE ($1::text IS NULL OR model = $1)
               AND ($2::text IS NULL OR session_id ILIKE $2)
               AND ($3::text IS NULL OR COALESCE(task_id,'') = $3)
             ORDER BY id DESC LIMIT $4 OFFSET $5",
        )
        .bind(model_opt)
        .bind(&session_like)
        .bind(task_opt)
        .bind(size)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(LLMRecord {
                id: r.try_get(0)?,
                ts: r.try_get(1)?,
                model: r.try_get(2)?,
                profile_name: r.try_get(3)?,
                session_id: r.try_get(4)?,
                task_id: r.try_get(5)?,
                worker: r.try_get(6)?,
                latency_ms: r.try_get(7)?,
                input_tokens: r.try_get(8)?,
                output_tokens: r.try_get(9)?,
                cache_read: r.try_get(10)?,
                cache_write: r.try_get(11)?,
                status: r.try_get(12)?,
                error: r.try_get(13)?,
                ..Default::default()
            });
        }
        Ok((out, total))
    }

    pub async fn llm_tasks(&self) -> Result<Vec<LLMTask>> {
        let rows = sqlx::query(
            "SELECT task_id, COUNT(*)::bigint AS n FROM llm_records
             WHERE COALESCE(task_id,'') <> '' GROUP BY task_id ORDER BY MAX(id) DESC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|r| {
                Ok(LLMTask {
                    task_id: r.try_get(0)?,
                    count: r.try_get(1)?,
                })
            })
            .collect()
    }

    pub async fn delete_llm_records(&self, task: &str) -> Result<u64> {
        let res = sqlx::query("DELETE FROM llm_records WHERE COALESCE(task_id,'') = $1")
            .bind(task)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected())
    }

    pub async fn get_llm_record(&self, id: i64) -> Result<LLMRecord> {
        let r = sqlx::query(
            "SELECT id, ts, COALESCE(model,''), COALESCE(profile_name,''), COALESCE(session_id,''),
                    COALESCE(task_id,''), COALESCE(worker,''), COALESCE(latency_ms,0)::bigint,
                    COALESCE(input_tokens,0)::bigint, COALESCE(output_tokens,0)::bigint,
                    COALESCE(cache_read,0)::bigint, COALESCE(cache_write,0)::bigint,
                    COALESCE(status,''), COALESCE(error,''),
                    COALESCE(request_body,''), COALESCE(response_body,''),
                    COALESCE(raw_request,''), COALESCE(raw_response,'')
             FROM llm_records WHERE id=$1",
        )
        .bind(id)
        .fetch_one(&self.pool)
        .await?;

        Ok(LLMRecord {
            id: r.try_get(0)?,
            ts: r.try_get(1)?,
            model: r.try_get(2)?,
            profile_name: r.try_get(3)?,
            session_id: r.try_get(4)?,
            task_id: r.try_get(5)?,
            worker: r.try_get(6)?,
            latency_ms: r.try_get(7)?,
            input_tokens: r.try_get(8)?,
            output_tokens: r.try_get(9)?,
            cache_read: r.try_get(10)?,
            cache_write: r.try_get(11)?,
            status: r.try_get(12)?,
            error: r.try_get(13)?,
            request_body: r.try_get(14)?,
            response_body: r.try_get(15)?,
            raw_request: r.try_get(16)?,
            raw_response: r.try_get(17)?,
        })
    }
}
