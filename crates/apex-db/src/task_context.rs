use std::collections::HashMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Row};

use crate::db::DB;
use crate::error::{DbError, Result};
use crate::tasks::{Task, insert_task_llm_profiles};

pub const INTENT_BLOCKED_LLM_QUOTA: &str = "llm_quota_exhausted";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TaskLLMProfile {
    pub profile_id: i64,
    pub position: i32,
    pub status: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_error: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exhausted_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TaskSource {
    pub task_id: i64,
    pub exploration_id: i64,
    pub description: String,
    pub goal: String,
    pub status: String,
}

#[derive(Debug, Clone, Default)]
pub struct TaskLLMTransition {
    pub previous_profile_id: i64,
    pub next_profile_id: Option<i64>,
    pub chain_exhausted: bool,
    pub advanced: bool,
    pub stale: bool,
}

#[derive(Default)]
struct TaskBatchContext {
    legacy_profile_id: Option<i64>,
    active_profile_id: Option<i64>,
    revision: i64,
    chain: Vec<TaskLLMProfile>,
    source_ids: Vec<i64>,
    company_ids: Vec<i64>,
}

fn apply_task_llm_context(
    t: &mut Task,
    legacy_profile_id: Option<i64>,
    active_profile_id: Option<i64>,
    revision: i64,
    chain: &[TaskLLMProfile],
) {
    t.llm_profile_id = legacy_profile_id;
    t.active_llm_profile_id = active_profile_id;
    t.llm_chain_revision = revision;
    t.llm_profile_ids = Vec::with_capacity(chain.len());
    t.ready_llm_profile_ids.clear();
    t.llm_failover_state = "default".to_string();
    t.llm_failover_reason.clear();

    let mut latest: Option<&TaskLLMProfile> = None;
    let mut active_ready = false;
    for entry in chain {
        if entry.status == "ready" {
            t.ready_llm_profile_ids.push(entry.profile_id);
        }
        t.llm_profile_ids.push(entry.profile_id);
        if t.active_llm_profile_id == Some(entry.profile_id) && entry.status == "ready" {
            active_ready = true;
        }
        if let Some(ex) = entry.exhausted_at {
            let is_newer = match latest {
                None => true,
                Some(prev) => prev.exhausted_at.is_none_or(|p| ex > p),
            };
            if is_newer {
                latest = Some(entry);
            }
        }
    }
    if !chain.is_empty() {
        t.llm_failover_state = if active_ready {
            "ready".to_string()
        } else {
            "chain_exhausted".to_string()
        };
    }
    if let Some(l) = latest {
        t.llm_failover_reason = l.last_error.clone();
    }
}

pub fn truncate_utf8(value: &str, max_bytes: usize) -> String {
    if max_bytes == 0 {
        return String::new();
    }
    if value.len() <= max_bytes {
        return value.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_string()
}

impl DB {
    pub(crate) async fn hydrate_task_context(&self, t: &mut Task) -> Result<()> {
        let (legacy_profile_id, active_profile_id, revision, chain) =
            self.task_llm_context(t.id).await?;
        t.source_task_ids = self.task_source_ids(t.id).await?;
        t.company_ids = self.task_company_ids(t.id).await?;
        apply_task_llm_context(t, legacy_profile_id, active_profile_id, revision, &chain);
        Ok(())
    }

    pub(crate) async fn hydrate_tasks_context(&self, tasks: &mut [Task]) -> Result<()> {
        if tasks.is_empty() {
            return Ok(());
        }
        let ids: Vec<i64> = tasks.iter().map(|t| t.id).collect();
        let mut contexts: HashMap<i64, TaskBatchContext> = HashMap::with_capacity(ids.len());
        for &id in &ids {
            contexts.insert(id, TaskBatchContext::default());
        }

        let rows = sqlx::query(
            "SELECT t.id, t.llm_profile_id, t.active_llm_profile_id, t.llm_chain_revision,
       p.profile_id, p.position, p.status, COALESCE(p.last_error,''), p.exhausted_at
FROM tasks t
LEFT JOIN task_llm_profiles p ON p.task_id=t.id
WHERE t.id=ANY($1::bigint[])
ORDER BY t.id, p.position NULLS LAST",
        )
        .bind(&ids)
        .fetch_all(&self.pool)
        .await?;

        for r in rows {
            let task_id: i64 = r.try_get(0)?;
            let legacy: Option<i64> = r.try_get(1)?;
            let active: Option<i64> = r.try_get(2)?;
            let revision: i64 = r.try_get(3)?;
            let profile_id: Option<i64> = r.try_get(4)?;
            let position: Option<i32> = r.try_get(5)?;
            let status: Option<String> = r.try_get(6)?;
            let last_error: Option<String> = r.try_get(7)?;
            let exhausted_at: Option<DateTime<Utc>> = r.try_get(8)?;

            if let Some(ctx) = contexts.get_mut(&task_id) {
                ctx.revision = revision;
                ctx.legacy_profile_id = legacy;
                ctx.active_profile_id = active;
                if let Some(pid) = profile_id {
                    ctx.chain.push(TaskLLMProfile {
                        profile_id: pid,
                        position: position.unwrap_or(0),
                        status: status.unwrap_or_default(),
                        last_error: last_error.unwrap_or_default(),
                        exhausted_at,
                    });
                }
            }
        }

        let rel_rows = sqlx::query(
            "SELECT task_id, source_task_id
FROM task_relations
WHERE task_id=ANY($1::bigint[])
ORDER BY task_id, created_at, source_task_id",
        )
        .bind(&ids)
        .fetch_all(&self.pool)
        .await?;
        for r in rel_rows {
            let task_id: i64 = r.try_get(0)?;
            let source_id: i64 = r.try_get(1)?;
            if let Some(ctx) = contexts.get_mut(&task_id) {
                ctx.source_ids.push(source_id);
            }
        }

        let comp_rows = sqlx::query(
            "SELECT task_id, company_id
FROM task_scope
WHERE task_id=ANY($1::bigint[]) AND kind='company' AND company_id IS NOT NULL
ORDER BY task_id, id",
        )
        .bind(&ids)
        .fetch_all(&self.pool)
        .await?;
        for r in comp_rows {
            let task_id: i64 = r.try_get(0)?;
            let company_id: i64 = r.try_get(1)?;
            if let Some(ctx) = contexts.get_mut(&task_id) {
                ctx.company_ids.push(company_id);
            }
        }

        for task in tasks.iter_mut() {
            if let Some(ctx) = contexts.remove(&task.id) {
                task.source_task_ids = ctx.source_ids;
                task.company_ids = ctx.company_ids;
                apply_task_llm_context(
                    task,
                    ctx.legacy_profile_id,
                    ctx.active_profile_id,
                    ctx.revision,
                    &ctx.chain,
                );
            }
        }
        Ok(())
    }

    async fn task_llm_context(
        &self,
        task_id: i64,
    ) -> Result<(Option<i64>, Option<i64>, i64, Vec<TaskLLMProfile>)> {
        let rows = sqlx::query(
            "SELECT t.llm_profile_id, t.active_llm_profile_id, t.llm_chain_revision,
       p.profile_id, p.position, p.status, COALESCE(p.last_error,''), p.exhausted_at
FROM tasks t
LEFT JOIN task_llm_profiles p ON p.task_id=t.id
WHERE t.id=$1
ORDER BY p.position NULLS LAST",
        )
        .bind(task_id)
        .fetch_all(&self.pool)
        .await?;

        if rows.is_empty() {
            return Err(DbError::Sqlx(sqlx::Error::RowNotFound));
        }

        let mut legacy_profile_id = None;
        let mut active_profile_id = None;
        let mut revision = 0i64;
        let mut chain = Vec::new();
        for (i, r) in rows.iter().enumerate() {
            if i == 0 {
                legacy_profile_id = r.try_get(0)?;
                active_profile_id = r.try_get(1)?;
                revision = r.try_get(2)?;
            }
            let profile_id: Option<i64> = r.try_get(3)?;
            if let Some(pid) = profile_id {
                let position: Option<i32> = r.try_get(4)?;
                let status: Option<String> = r.try_get(5)?;
                let last_error: Option<String> = r.try_get(6)?;
                let exhausted_at: Option<DateTime<Utc>> = r.try_get(7)?;
                chain.push(TaskLLMProfile {
                    profile_id: pid,
                    position: position.unwrap_or(0),
                    status: status.unwrap_or_default(),
                    last_error: last_error.unwrap_or_default(),
                    exhausted_at,
                });
            }
        }
        Ok((legacy_profile_id, active_profile_id, revision, chain))
    }

    pub async fn task_source_ids(&self, task_id: i64) -> Result<Vec<i64>> {
        let out: Vec<i64> = sqlx::query_scalar(
            "SELECT source_task_id FROM task_relations WHERE task_id=$1 ORDER BY created_at, source_task_id",
        )
        .bind(task_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(out)
    }

    pub async fn task_company_ids(&self, task_id: i64) -> Result<Vec<i64>> {
        let out: Vec<i64> = sqlx::query_scalar(
            "SELECT company_id FROM task_scope
WHERE task_id=$1 AND kind='company' AND company_id IS NOT NULL AND approved_by_operator=true
ORDER BY id",
        )
        .bind(task_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(out)
    }

    pub async fn task_sources(&self, task_id: i64) -> Result<Vec<TaskSource>> {
        let rows = sqlx::query(
            "SELECT t.id, t.exploration_id, t.description, t.goal, t.status
FROM task_relations r
JOIN tasks t ON t.id=r.source_task_id AND t.deleted_at IS NULL
WHERE r.task_id=$1
ORDER BY r.created_at, r.source_task_id",
        )
        .bind(task_id)
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(TaskSource {
                task_id: r.try_get(0)?,
                exploration_id: r.try_get(1)?,
                description: r.try_get(2)?,
                goal: r.try_get(3)?,
                status: r.try_get(4)?,
            });
        }
        Ok(out)
    }

    pub async fn task_llm_profiles(&self, task_id: i64) -> Result<Vec<TaskLLMProfile>> {
        let rows = sqlx::query(
            "SELECT profile_id, position, status, COALESCE(last_error,''), exhausted_at
FROM task_llm_profiles WHERE task_id=$1 ORDER BY position",
        )
        .bind(task_id)
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(TaskLLMProfile {
                profile_id: r.try_get(0)?,
                position: r.try_get(1)?,
                status: r.try_get(2)?,
                last_error: r.try_get(3)?,
                exhausted_at: r.try_get(4)?,
            });
        }
        Ok(out)
    }

    pub async fn replace_task_llm_profiles(
        &self,
        task_id: i64,
        profile_ids: &[i64],
        mut active_profile_id: i64,
        rotate: Option<bool>,
    ) -> Result<()> {
        let mut tx: sqlx::Transaction<'_, Postgres> = self.pool.begin().await?;
        let locked_id: Option<i64> = sqlx::query_scalar(
            "SELECT id FROM tasks WHERE id=$1 AND deleted_at IS NULL FOR UPDATE",
        )
        .bind(task_id)
        .fetch_optional(&mut *tx)
        .await?;
        if locked_id.is_none() {
            return Err(DbError::NotFound(format!("task {task_id} not found")));
        }

        sqlx::query("DELETE FROM task_llm_profiles WHERE task_id=$1")
            .bind(task_id)
            .execute(&mut *tx)
            .await?;
        insert_task_llm_profiles(&mut tx, task_id, profile_ids).await?;

        if profile_ids.is_empty() {
            active_profile_id = 0;
        } else if active_profile_id == 0 {
            active_profile_id = profile_ids[0];
        }
        if active_profile_id > 0 && !profile_ids.contains(&active_profile_id) {
            return Err(DbError::InvalidArgument(format!(
                "active LLM profile {active_profile_id} is not in the task chain"
            )));
        }

        let active = if active_profile_id > 0 {
            Some(active_profile_id)
        } else {
            None
        };
        sqlx::query(
            "UPDATE tasks
SET active_llm_profile_id=$2, llm_profile_id=$2, llm_chain_revision=llm_chain_revision+1,
llm_rotate=COALESCE($3::boolean,llm_rotate)
WHERE id=$1",
        )
        .bind(task_id)
        .bind(active)
        .bind(rotate)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn mark_task_llm_profile_quota_exhausted(
        &self,
        task_id: i64,
        profile_id: i64,
        reason: &str,
    ) -> Result<TaskLLMTransition> {
        self.mark_task_llm_profile_quota_exhausted_internal(task_id, profile_id, 0, false, reason)
            .await
    }

    pub async fn mark_task_llm_profile_quota_exhausted_at_revision(
        &self,
        task_id: i64,
        profile_id: i64,
        revision: i64,
        reason: &str,
    ) -> Result<TaskLLMTransition> {
        self.mark_task_llm_profile_quota_exhausted_internal(
            task_id,
            profile_id,
            revision,
            true,
            reason,
        )
        .await
    }

    async fn mark_task_llm_profile_quota_exhausted_internal(
        &self,
        task_id: i64,
        profile_id: i64,
        revision: i64,
        check_revision: bool,
        reason: &str,
    ) -> Result<TaskLLMTransition> {
        let mut out = TaskLLMTransition {
            previous_profile_id: profile_id,
            ..Default::default()
        };
        let mut tx: sqlx::Transaction<'_, Postgres> = self.pool.begin().await?;
        let row = sqlx::query(
            "SELECT active_llm_profile_id, llm_chain_revision, llm_rotate FROM tasks WHERE id=$1 FOR UPDATE",
        )
        .bind(task_id)
        .fetch_one(&mut *tx)
        .await?;
        let active: Option<i64> = row.try_get(0)?;
        let current_revision: i64 = row.try_get(1)?;
        let rotate: bool = row.try_get(2)?;

        if check_revision && revision != current_revision {
            out.stale = true;
            tx.commit().await?;
            return Ok(out);
        }

        let entry_row = sqlx::query(
            "SELECT position, status FROM task_llm_profiles WHERE task_id=$1 AND profile_id=$2",
        )
        .bind(task_id)
        .bind(profile_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(entry_row) = entry_row else {
            tx.commit().await?;
            return Ok(out);
        };
        let position: i32 = entry_row.try_get(0)?;
        let entry_status: String = entry_row.try_get(1)?;

        let Some(active_id) = active else {
            out.chain_exhausted = true;
            tx.commit().await?;
            return Ok(out);
        };

        let reason = truncate_utf8(reason.trim(), 1000);
        if entry_status != "quota_exhausted" {
            sqlx::query(
                "UPDATE task_llm_profiles
SET status='quota_exhausted', last_error=$3, exhausted_at=now()
WHERE task_id=$1 AND profile_id=$2",
            )
            .bind(task_id)
            .bind(profile_id)
            .bind(&reason)
            .execute(&mut *tx)
            .await?;
        }
        if active_id != profile_id {
            out.next_profile_id = Some(active_id);
            tx.commit().await?;
            return Ok(out);
        }

        let next: Option<i64> = sqlx::query_scalar(
            "SELECT profile_id FROM task_llm_profiles
WHERE task_id=$1 AND ($3 OR position>$2) AND status='ready'
ORDER BY position LIMIT 1",
        )
        .bind(task_id)
        .bind(position)
        .bind(rotate)
        .fetch_optional(&mut *tx)
        .await?;

        match next {
            Some(next_id) => {
                out.advanced = true;
                out.next_profile_id = Some(next_id);
                sqlx::query(
                    "UPDATE tasks
SET active_llm_profile_id=$2, llm_profile_id=$2, llm_chain_revision=llm_chain_revision+1
WHERE id=$1",
                )
                .bind(task_id)
                .bind(next_id)
                .execute(&mut *tx)
                .await?;
            }
            None => {
                out.advanced = true;
                out.chain_exhausted = true;
                sqlx::query(
                    "UPDATE tasks
SET active_llm_profile_id=NULL, llm_profile_id=NULL, llm_chain_revision=llm_chain_revision+1
WHERE id=$1",
                )
                .bind(task_id)
                .execute(&mut *tx)
                .await?;
            }
        }
        tx.commit().await?;
        Ok(out)
    }
}
