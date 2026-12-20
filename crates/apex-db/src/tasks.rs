use std::collections::HashSet;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, Postgres, Row};

use crate::assets::{hosts_for_task_deletion, lock_company_scope_mutation_tx};
use crate::db::DB;
use crate::error::{DbError, Result};
use crate::target_pins::{revoke_task_pins_tx, settle_task_target_requests_tx};
use crate::task_intercept::{TaskInterceptRuleInput, insert_task_intercept_rules};
use crate::task_scope_egress::snapshot_company_egress;

pub const MIN_PLAN_HEARTBEAT_SECONDS: i32 = 600;
pub const MAX_TASK_SOURCE_COUNT: usize = 8;
pub const MAX_TASK_COMPANY_COUNT: usize = 32;
pub const TASK_COMPANY_ASSET_SOURCE: &str = "company";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Task {
    pub id: i64,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category_id: Option<i64>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub category_name: String,
    pub pinned: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_at: Option<DateTime<Utc>>,
    pub description: String,
    pub goal: String,
    pub exploration_id: i64,
    pub status: String,
    pub paused: bool,
    pub queued: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queued_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub queue_mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub llm_profile_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub llm_profile_ids: Vec<i64>,
    #[serde(skip)]
    pub ready_llm_profile_ids: Vec<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_llm_profile_id: Option<i64>,
    #[serde(skip)]
    pub llm_chain_revision: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub llm_failover_state: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub llm_failover_reason: String,
    pub llm_rotate: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_task_ids: Vec<i64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub company_ids: Vec<i64>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub parent_ref: String,
    pub created_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<DateTime<Utc>>,
    pub timeout_seconds: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_run_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline_at: Option<DateTime<Utc>>,
    pub plan_heartbeat_seconds: i32,
    pub plan_quiet_mode: bool,
    pub target_gate: bool,
    pub coverage_enabled: bool,
    pub turbo: bool,
}

#[derive(Debug, Clone, Default)]
pub struct TaskDeleteResult {
    pub assets_deleted: i64,
    pub assets_detached: i64,
    pub findings_deleted: i64,
    pub llm_records_deleted: i64,
}

#[derive(Debug, Clone, Default)]
pub struct TaskDeletePreparation {
    pub exploration_id: i64,
    pub traffic_hosts: Vec<String>,
}

pub fn is_terminal(status: &str) -> bool {
    matches!(status, "done" | "failed" | "timeout")
}

pub fn normalize_task_company_ids(ids: &[i64]) -> Result<Vec<i64>> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let cap = ids.len().min(MAX_TASK_COMPANY_COUNT);
    let mut seen = HashSet::with_capacity(cap);
    let mut normalized = Vec::with_capacity(cap);
    for &id in ids {
        if id <= 0 {
            return Err(DbError::InvalidArgument(
                "invalid task company ids: company id must be positive".to_string(),
            ));
        }
        if !seen.insert(id) {
            continue;
        }
        normalized.push(id);
        if normalized.len() > MAX_TASK_COMPANY_COUNT {
            return Err(DbError::InvalidArgument(format!(
                "invalid task company ids: got more than {} unique companies",
                MAX_TASK_COMPANY_COUNT
            )));
        }
    }
    Ok(normalized)
}

pub fn normalize_heartbeat(sec: i32) -> i32 {
    if sec < MIN_PLAN_HEARTBEAT_SECONDS {
        MIN_PLAN_HEARTBEAT_SECONDS
    } else {
        sec
    }
}

#[derive(Debug, Clone, Default)]
pub struct TaskCreateOptions {
    pub name: String,
    pub category_id: Option<i64>,
    pub source_task_ids: Vec<i64>,
    pub company_ids: Vec<i64>,
    pub llm_profile_ids: Vec<i64>,
    pub timeout_seconds: i32,
    pub plan_heartbeat_seconds: i32,
    pub plan_quiet_mode: Option<bool>,
    pub coverage_enabled: Option<bool>,
    pub intercept_rules: Vec<TaskInterceptRuleInput>,
    pub llm_rotate: Option<bool>,
    pub target_gate: Option<bool>,
    pub turbo: Option<bool>,
    pub company_scope_by_agent: bool,
    pub company_scope_caller_id: i64,
}

#[derive(Debug, Clone, Default)]
pub struct TaskPatch {
    pub name: Option<String>,
    pub pinned: Option<bool>,
    pub plan_quiet_mode: Option<bool>,
    pub target_gate: Option<bool>,
    pub turbo: Option<bool>,
    pub changed_by: String,
    pub client_ip: String,
}

pub(crate) const TASK_COLS: &str = "id, COALESCE(name,''), category_id,
COALESCE((SELECT category.name FROM task_categories category WHERE category.id=tasks.category_id),''),
description, goal, exploration_id, status, paused, queued, queued_at, COALESCE(queue_mode,''), llm_profile_id, active_llm_profile_id, COALESCE(parent_ref,''), pinned_at, created_at, completed_at, COALESCE(timeout_seconds,0), COALESCE(plan_heartbeat_seconds,300), COALESCE(plan_quiet_mode,true), COALESCE(coverage_enabled,true), COALESCE(llm_rotate,false), first_run_at, deadline_at, target_gate, COALESCE(turbo,false)";

pub(crate) fn scan_task(row: &sqlx::postgres::PgRow) -> Result<Task> {
    let pinned_at: Option<DateTime<Utc>> = row.try_get(15)?;
    Ok(Task {
        id: row.try_get(0)?,
        name: row.try_get(1)?,
        category_id: row.try_get(2)?,
        category_name: row.try_get(3)?,
        description: row.try_get(4)?,
        goal: row.try_get(5)?,
        exploration_id: row.try_get(6)?,
        status: row.try_get(7)?,
        paused: row.try_get(8)?,
        queued: row.try_get(9)?,
        queued_at: row.try_get(10)?,
        queue_mode: row.try_get(11)?,
        llm_profile_id: row.try_get(12)?,
        active_llm_profile_id: row.try_get(13)?,
        parent_ref: row.try_get(14)?,
        pinned: pinned_at.is_some(),
        pinned_at,
        created_at: row.try_get(16)?,
        completed_at: row.try_get(17)?,
        timeout_seconds: row.try_get(18)?,
        plan_heartbeat_seconds: row.try_get(19)?,
        plan_quiet_mode: row.try_get(20)?,
        coverage_enabled: row.try_get(21)?,
        llm_rotate: row.try_get(22)?,
        first_run_at: row.try_get(23)?,
        deadline_at: row.try_get(24)?,
        target_gate: row.try_get(25)?,
        turbo: row.try_get(26)?,
        ..Default::default()
    })
}

pub(crate) async fn insert_task_llm_profiles(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    task_id: i64,
    profile_ids: &[i64],
) -> Result<()> {
    let mut seen = HashSet::new();
    for (position, &profile_id) in profile_ids.iter().enumerate() {
        if profile_id <= 0 || !seen.insert(profile_id) {
            return Err(DbError::InvalidArgument(format!(
                "invalid or duplicate LLM profile id {profile_id}"
            )));
        }
        sqlx::query(
            "INSERT INTO task_llm_profiles(task_id, profile_id, position) VALUES ($1,$2,$3)",
        )
        .bind(task_id)
        .bind(profile_id)
        .bind(position as i32)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

async fn insert_task_relations(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    task_id: i64,
    source_ids: &[i64],
) -> Result<()> {
    let mut seen = HashSet::new();
    for &source_id in source_ids {
        if source_id <= 0 || source_id == task_id || !seen.insert(source_id) {
            return Err(DbError::InvalidArgument(format!(
                "invalid or duplicate source task id {source_id}"
            )));
        }
        let res = sqlx::query(
            "INSERT INTO task_relations(task_id, source_task_id)
SELECT $1, id FROM tasks WHERE id=$2 AND deleted_at IS NULL",
        )
        .bind(task_id)
        .bind(source_id)
        .execute(&mut **tx)
        .await?;
        if res.rows_affected() != 1 {
            return Err(DbError::NotFound(format!(
                "source task {source_id} not found"
            )));
        }
    }
    Ok(())
}

async fn companies_inheritable_by_caller_tx(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    company_ids: &[i64],
    caller_task_id: i64,
) -> Result<Vec<i64>> {
    if company_ids.is_empty() || caller_task_id <= 0 {
        return Ok(Vec::new());
    }
    let out: Vec<i64> = sqlx::query_scalar(
        "SELECT ids.id
FROM unnest($1::bigint[]) AS ids(id)
WHERE EXISTS (SELECT 1 FROM company_scope cs WHERE cs.company_id = ids.id)
  AND NOT EXISTS (SELECT 1 FROM company_scope cs
                  WHERE cs.company_id = ids.id
                    AND cs.approved_by_operator IS DISTINCT FROM TRUE)
  AND EXISTS (SELECT 1 FROM task_scope ts
              WHERE ts.task_id = $2
                AND ts.kind = 'company'
                AND ts.company_id = ids.id
                AND ts.approved_by_operator IS TRUE)
ORDER BY ids.id",
    )
    .bind(company_ids)
    .bind(caller_task_id)
    .fetch_all(&mut **tx)
    .await?;
    Ok(out)
}

async fn insert_task_companies(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    task_id: i64,
    company_ids: &[i64],
    approved_by_operator: bool,
    caller_task_id: i64,
) -> Result<()> {
    if company_ids.is_empty() {
        return Ok(());
    }
    lock_company_scope_mutation_tx(tx).await?;
    let src = if approved_by_operator {
        "manual"
    } else {
        "agent"
    };
    let inherited = if !approved_by_operator {
        companies_inheritable_by_caller_tx(tx, company_ids, caller_task_id).await?
    } else {
        Vec::new()
    };
    let grant_ids: Vec<i64> = if approved_by_operator {
        company_ids.to_vec()
    } else {
        inherited
    };

    let inserted: i64 = sqlx::query_scalar(
        "WITH requested(company_id, position) AS (
    SELECT company_id, position
    FROM unnest($2::bigint[]) WITH ORDINALITY AS requested(company_id, position)
), inserted AS (
    INSERT INTO task_scope(task_id, kind, company_id, source, reason, approved_by_operator)
    SELECT $1, 'company', companies.id, $3, 'associated with company at task creation',
           $4::boolean OR requested.company_id = ANY($5::bigint[])
    FROM requested
    JOIN companies ON companies.id=requested.company_id
    ORDER BY requested.position
    RETURNING company_id
)
SELECT count(*) FROM inserted",
    )
    .bind(task_id)
    .bind(company_ids)
    .bind(src)
    .bind(approved_by_operator)
    .bind(&grant_ids)
    .fetch_one(&mut **tx)
    .await?;

    if inserted as usize != company_ids.len() {
        return Err(DbError::NotFound(
            "task company not found: one or more companies do not exist".to_string(),
        ));
    }

    sqlx::query(
        "UPDATE assets
SET task_ids=CASE
    WHEN $1=ANY(task_ids) THEN task_ids
    ELSE array_append(task_ids, $1)
END
WHERE company_id=ANY($2::bigint[])",
    )
    .bind(task_id)
    .bind(company_ids)
    .execute(&mut **tx)
    .await?;

    sqlx::query(
        "INSERT INTO task_asset_links(task_id, asset_id, source, source_summary)
SELECT $1, asset.id, $3, 'associated with company at task creation: ' || company.name
FROM assets asset
JOIN companies company ON company.id=asset.company_id
WHERE asset.company_id=ANY($2::bigint[])
  AND $1=ANY(asset.task_ids)
ON CONFLICT (task_id, asset_id) DO UPDATE
SET source=EXCLUDED.source,
    source_summary=EXCLUDED.source_summary,
    source_node_id=NULL",
    )
    .bind(task_id)
    .bind(company_ids)
    .bind(TASK_COMPANY_ASSET_SOURCE)
    .execute(&mut **tx)
    .await?;

    if !grant_ids.is_empty() {
        snapshot_company_egress(&mut **tx, task_id, &grant_ids).await?;
    }
    Ok(())
}

async fn update_task_exec(
    exec: &mut PgConnection,
    id: i64,
    patch: &TaskPatch,
) -> Result<Option<Task>> {
    let q = format!(
        "UPDATE tasks SET
	name = CASE WHEN $2::boolean THEN $3 ELSE name END,
	pinned_at = CASE
		WHEN $4::boolean IS NULL THEN pinned_at
		WHEN $4::boolean THEN COALESCE(pinned_at, now())
		ELSE NULL
	END,
	plan_quiet_mode = CASE WHEN $5::boolean THEN $6 ELSE plan_quiet_mode END,
	target_gate = CASE WHEN $7::boolean THEN $8 ELSE target_gate END,
	target_gate_opt_out = CASE WHEN $7::boolean THEN (NOT $8) ELSE target_gate_opt_out END,
	turbo = CASE WHEN $9::boolean THEN $10 ELSE turbo END
WHERE id=$1 AND deleted_at IS NULL
RETURNING {}",
        TASK_COLS
    );
    let row = sqlx::query(sqlx::AssertSqlSafe(q.as_str()))
        .bind(id)
        .bind(patch.name.is_some())
        .bind(&patch.name)
        .bind(patch.pinned)
        .bind(patch.plan_quiet_mode.is_some())
        .bind(patch.plan_quiet_mode)
        .bind(patch.target_gate.is_some())
        .bind(patch.target_gate)
        .bind(patch.turbo.is_some())
        .bind(patch.turbo)
        .fetch_optional(exec)
        .await?;
    row.as_ref().map(scan_task).transpose()
}

impl DB {
    pub async fn create_task(
        &self,
        description: &str,
        goal: &str,
        llm_profile_id: Option<i64>,
        timeout_seconds: i32,
        plan_heartbeat_seconds: i32,
    ) -> Result<Task> {
        let ids = llm_profile_id.map(|id| vec![id]).unwrap_or_default();
        self.create_task_with_options(
            description,
            goal,
            TaskCreateOptions {
                llm_profile_ids: ids,
                timeout_seconds,
                plan_heartbeat_seconds,
                ..Default::default()
            },
        )
        .await
    }

    pub async fn create_task_with_options(
        &self,
        description: &str,
        goal: &str,
        mut opts: TaskCreateOptions,
    ) -> Result<Task> {
        if opts.source_task_ids.len() > MAX_TASK_SOURCE_COUNT {
            return Err(DbError::InvalidArgument(format!(
                "too many source tasks: got {}, maximum is {}",
                opts.source_task_ids.len(),
                MAX_TASK_SOURCE_COUNT
            )));
        }
        opts.company_ids = normalize_task_company_ids(&opts.company_ids)?;

        let mut tx: sqlx::Transaction<'_, Postgres> = self.pool.begin().await?;
        let exp_id: i64 = sqlx::query_scalar(
            "INSERT INTO explorations(description, goal) VALUES ($1,$2) RETURNING id",
        )
        .bind(description)
        .bind(goal)
        .fetch_one(&mut *tx)
        .await?;

        let origin_payload = serde_json::json!({
            "summary": format!("Task origin: {description}; Goal: {goal}"),
            "description": description,
            "goal": goal,
        });
        sqlx::query(
            "INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
VALUES ($1, 'fact', $2, 0, 'origin', 'system')",
        )
        .bind(exp_id)
        .bind(origin_payload)
        .execute(&mut *tx)
        .await?;

        if opts.timeout_seconds < 0 {
            opts.timeout_seconds = 0;
        }
        opts.plan_heartbeat_seconds = normalize_heartbeat(opts.plan_heartbeat_seconds);
        let coverage_enabled = opts.coverage_enabled.unwrap_or(true);
        let mut category_name = String::new();
        if let Some(cat_id) = opts.category_id {
            if cat_id <= 0 {
                return Err(DbError::TaskCategoryInvalid(
                    "category id must be positive".to_string(),
                ));
            }
            let row: Option<String> =
                sqlx::query_scalar("SELECT name FROM task_categories WHERE id=$1")
                    .bind(cat_id)
                    .fetch_optional(&mut *tx)
                    .await?;
            match row {
                Some(n) => category_name = n,
                None => return Err(DbError::TaskCategoryNotFound),
            }
        }
        let active = opts.llm_profile_ids.first().copied();
        let quiet_mode = opts.plan_quiet_mode.unwrap_or(true);
        let rotate = opts.llm_rotate.unwrap_or(false);
        let has_scope = !opts.company_ids.is_empty() || !opts.intercept_rules.is_empty();
        let (target_gate, target_gate_opt_out) = match opts.target_gate {
            Some(tg) => (tg, !tg),
            None => (has_scope, false),
        };
        let turbo = opts.turbo.unwrap_or(false);

        let row = sqlx::query(
            "INSERT INTO tasks(name, category_id, description, goal, exploration_id, llm_profile_id, active_llm_profile_id, timeout_seconds, plan_heartbeat_seconds, plan_quiet_mode, coverage_enabled, llm_rotate, target_gate, target_gate_opt_out, turbo)
VALUES ($1,$2,$3,$4,$5,$6,$6,$7,$8,$9,$10,$11,$12,$13,$14)
RETURNING id, status, paused, created_at",
        )
        .bind(&opts.name)
        .bind(opts.category_id)
        .bind(description)
        .bind(goal)
        .bind(exp_id)
        .bind(active)
        .bind(opts.timeout_seconds)
        .bind(opts.plan_heartbeat_seconds)
        .bind(quiet_mode)
        .bind(coverage_enabled)
        .bind(rotate)
        .bind(target_gate)
        .bind(target_gate_opt_out)
        .bind(turbo)
        .fetch_one(&mut *tx)
        .await?;

        let t = Task {
            id: row.try_get(0)?,
            status: row.try_get(1)?,
            paused: row.try_get(2)?,
            created_at: row.try_get(3)?,
            name: opts.name,
            category_id: opts.category_id,
            category_name,
            description: description.to_string(),
            goal: goal.to_string(),
            exploration_id: exp_id,
            llm_profile_id: active,
            active_llm_profile_id: active,
            llm_profile_ids: opts.llm_profile_ids.clone(),
            source_task_ids: opts.source_task_ids.clone(),
            company_ids: opts.company_ids.clone(),
            timeout_seconds: opts.timeout_seconds,
            plan_heartbeat_seconds: opts.plan_heartbeat_seconds,
            plan_quiet_mode: quiet_mode,
            coverage_enabled,
            llm_rotate: rotate,
            target_gate,
            turbo,
            llm_failover_state: if opts.llm_profile_ids.is_empty() {
                "default".to_string()
            } else {
                "ready".to_string()
            },
            ..Default::default()
        };

        insert_task_relations(&mut tx, t.id, &opts.source_task_ids).await?;
        insert_task_companies(
            &mut tx,
            t.id,
            &opts.company_ids,
            !opts.company_scope_by_agent,
            opts.company_scope_caller_id,
        )
        .await?;
        insert_task_llm_profiles(&mut tx, t.id, &opts.llm_profile_ids).await?;
        insert_task_intercept_rules(&mut tx, t.id, &opts.intercept_rules).await?;
        tx.commit().await?;
        Ok(t)
    }

    pub async fn set_parent_ref(&self, id: i64, parent_ref: &str) -> Result<()> {
        sqlx::query("UPDATE tasks SET parent_ref=NULLIF($2,'') WHERE id=$1")
            .bind(id)
            .bind(parent_ref)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn list_tasks(&self) -> Result<Vec<Task>> {
        let q = format!(
            "SELECT {} FROM tasks WHERE deleted_at IS NULL
ORDER BY (pinned_at IS NOT NULL) DESC, pinned_at DESC NULLS LAST, id DESC",
            TASK_COLS
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(q.as_str())).fetch_all(&self.pool).await?;
        let mut out: Vec<Task> = rows.iter().map(scan_task).collect::<Result<_>>()?;
        self.hydrate_tasks_context(&mut out).await?;
        Ok(out)
    }

    pub async fn update_task(&self, id: i64, patch: TaskPatch) -> Result<Option<Task>> {
        if patch.target_gate.is_none() {
            let mut conn = self.pool.acquire().await?;
            return update_task_exec(&mut conn, id, &patch).await;
        }
        let mut tx: sqlx::Transaction<'_, Postgres> = self.pool.begin().await?;
        let before: Option<bool> = sqlx::query_scalar(
            "SELECT target_gate FROM tasks WHERE id=$1 AND deleted_at IS NULL FOR UPDATE",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(before) = before else {
            return Ok(None);
        };
        let Some(task) = update_task_exec(&mut tx, id, &patch).await? else {
            return Ok(None);
        };
        if before != task.target_gate {
            let metadata = serde_json::json!({
                "task_id": id,
                "changed_by": patch.changed_by,
                "client_ip": patch.client_ip,
                "before": before,
                "after": task.target_gate,
            });
            let summary = format!(
                "Target gate changed from {} to {}",
                before, task.target_gate
            );
            sqlx::query(
                "INSERT INTO activity(exploration_id, worker, kind, summary, metadata)
VALUES ($1, 'system', 'target_gate_changed', $2, $3)",
            )
            .bind(task.exploration_id)
            .bind(&summary)
            .bind(metadata)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(Some(task))
    }

    pub async fn get_task(&self, id: i64) -> Result<Option<Task>> {
        let q = format!(
            "SELECT {} FROM tasks WHERE id=$1 AND deleted_at IS NULL",
            TASK_COLS
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(q.as_str())).bind(id).fetch_optional(&self.pool).await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let mut t = scan_task(&row)?;
        self.hydrate_task_context(&mut t).await?;
        Ok(Some(t))
    }

    pub async fn is_task_turbo(&self, id: i64) -> bool {
        if id <= 0 {
            return false;
        }
        sqlx::query_scalar::<_, bool>(
            "SELECT COALESCE(turbo, false) FROM tasks WHERE id=$1 AND deleted_at IS NULL",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .ok()
        .flatten()
        .unwrap_or(false)
    }

    pub async fn set_paused(&self, id: i64, paused: bool) -> Result<()> {
        sqlx::query("UPDATE tasks SET paused=$1 WHERE id=$2")
            .bind(paused)
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn enqueue(&self, id: i64, mode: &str) -> Result<()> {
        if mode != "bootstrap" && mode != "resume" {
            return Err(DbError::InvalidArgument(format!(
                "invalid queue mode {:?}",
                mode
            )));
        }
        sqlx::query(
            "UPDATE tasks
SET queued=true,
    queued_at=CASE WHEN queued THEN COALESCE(queued_at, now()) ELSE now() END,
    queue_mode=CASE
        WHEN queue_mode='bootstrap' OR $2='bootstrap' THEN 'bootstrap'
        ELSE 'resume'
    END
WHERE id=$1",
        )
        .bind(id)
        .bind(mode)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn dequeue(&self, id: i64, clear_mode: bool) -> Result<()> {
        sqlx::query(
            "UPDATE tasks
SET queued=false,
    queued_at=NULL,
    queue_mode=CASE WHEN $2 THEN '' ELSE queue_mode END
WHERE id=$1",
        )
        .bind(id)
        .bind(clear_mode)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn set_queued(&self, id: i64, queued: bool) -> Result<()> {
        if queued {
            self.enqueue(id, "bootstrap").await
        } else {
            self.dequeue(id, true).await
        }
    }

    pub async fn set_status(&self, id: i64, status: &str) -> Result<()> {
        sqlx::query(
            "UPDATE tasks
   SET status = $1,
       completed_at = CASE WHEN $1 IN ('done','failed','timeout') THEN COALESCE(completed_at, now()) ELSE NULL END,
       end_reason = CASE WHEN $1 IN ('done','failed','timeout') THEN end_reason ELSE '' END
 WHERE id = $2",
        )
        .bind(status)
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn set_terminal_status_guarded(
        &self,
        id: i64,
        status: &str,
        end_reason: &str,
    ) -> Result<bool> {
        let res = sqlx::query(
            "UPDATE tasks
   SET status = $1,
       completed_at = COALESCE(completed_at, now()),
       end_reason = $3
 WHERE id = $2 AND status NOT IN ('done','failed','timeout')",
        )
        .bind(status)
        .bind(id)
        .bind(end_reason)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn clear_run_end_reason(&self, id: i64) -> Result<()> {
        sqlx::query(
            "UPDATE tasks SET end_reason='' WHERE id=$1 AND end_reason<>'' AND status NOT IN ('done','failed','timeout')",
        )
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn stamp_first_run(
        &self,
        id: i64,
        timeout_seconds: i32,
    ) -> Result<Option<DateTime<Utc>>> {
        let deadline: Option<DateTime<Utc>> = sqlx::query_scalar(
            "UPDATE tasks
   SET first_run_at = COALESCE(first_run_at, now()),
       deadline_at  = CASE
           WHEN first_run_at IS NOT NULL THEN deadline_at
           WHEN $2 > 0 THEN now() + make_interval(secs => $2)
           ELSE NULL END
 WHERE id = $1
 RETURNING deadline_at",
        )
        .bind(id)
        .bind(timeout_seconds)
        .fetch_one(&self.pool)
        .await?;
        Ok(deadline)
    }

    /// Deletes a task without the optional cascades (assets, findings, LLM
    /// records); the returned counts are the cascade's own, all zero here.
    pub async fn delete_task(&self, id: i64) -> Result<TaskDeleteResult> {
        self.delete_task_cascade(id, false, false, false).await
    }

    pub async fn delete_task_cascade(
        &self,
        id: i64,
        delete_assets: bool,
        delete_findings: bool,
        delete_llm_records: bool,
    ) -> Result<TaskDeleteResult> {
        self.delete_task_cascade_prepared(
            id,
            delete_assets,
            delete_findings,
            delete_llm_records,
            None::<fn(TaskDeletePreparation) -> Result<()>>,
        )
        .await
    }

    pub async fn delete_task_cascade_prepared<F>(
        &self,
        id: i64,
        delete_assets: bool,
        delete_findings: bool,
        delete_llm_records: bool,
        prepare: Option<F>,
    ) -> Result<TaskDeleteResult>
    where
        F: FnOnce(TaskDeletePreparation) -> Result<()>,
    {
        let mut result = TaskDeleteResult::default();
        let mut tx: sqlx::Transaction<'_, Postgres> = self.pool.begin().await?;
        let exp_id: Option<i64> =
            sqlx::query_scalar("SELECT exploration_id FROM tasks WHERE id=$1 FOR UPDATE")
                .bind(id)
                .fetch_optional(&mut *tx)
                .await?;
        let Some(exp_id) = exp_id else {
            return Ok(result);
        };

        if delete_assets || prepare.is_some() {
            sqlx::query("LOCK TABLE assets, exploration_anchors IN SHARE ROW EXCLUSIVE MODE")
                .execute(&mut *tx)
                .await?;
        }
        if let Some(prep_fn) = prepare {
            let hosts = hosts_for_task_deletion(&mut *tx, id, exp_id).await?;
            prep_fn(TaskDeletePreparation {
                exploration_id: exp_id,
                traffic_hosts: hosts,
            })?;
        }

        if delete_assets {
            let res = sqlx::query(
                "WITH candidate_assets AS (
  SELECT id FROM assets WHERE $1 = ANY(task_ids)
  UNION
  SELECT ea.asset_id
  FROM exploration_anchors ea
  JOIN exploration_nodes n ON n.id=ea.node_id
  WHERE n.exploration_id=$2
),
deletable AS (
  SELECT a.id
  FROM assets a
  JOIN candidate_assets c ON c.id=a.id
  WHERE NOT EXISTS (
    SELECT 1 FROM tasks t
    WHERE t.id<>$1 AND t.deleted_at IS NULL AND t.id=ANY(a.task_ids)
  ) AND NOT EXISTS (
    SELECT 1
    FROM exploration_anchors ea
    JOIN exploration_nodes n ON n.id=ea.node_id
    JOIN tasks t ON t.exploration_id=n.exploration_id
    WHERE ea.asset_id=a.id AND t.id<>$1 AND t.deleted_at IS NULL
  )
)
DELETE FROM assets a USING deletable d WHERE a.id=d.id",
            )
            .bind(id)
            .bind(exp_id)
            .execute(&mut *tx)
            .await?;
            result.assets_deleted = res.rows_affected() as i64;

            let res = sqlx::query(
                "UPDATE assets SET task_ids = array_remove(task_ids, $1) WHERE $1 = ANY(task_ids)",
            )
            .bind(id)
            .execute(&mut *tx)
            .await?;
            result.assets_detached = res.rows_affected() as i64;
        }
        if delete_findings {
            let res = sqlx::query("DELETE FROM findings WHERE task_id = $1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            result.findings_deleted = res.rows_affected() as i64;
        }
        if delete_llm_records {
            let res =
                sqlx::query("DELETE FROM llm_records WHERE COALESCE(task_id,'')=$1")
                    .bind(id.to_string())
                    .execute(&mut *tx)
                    .await?;
            result.llm_records_deleted = res.rows_affected() as i64;
        }

        revoke_task_pins_tx(&mut tx, id).await?;
        settle_task_target_requests_tx(&mut tx, id).await?;
        sqlx::query("DELETE FROM tasks WHERE id=$1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM explorations WHERE id=$1")
            .bind(exp_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(result)
    }

    pub async fn extend_task_timeout(
        &self,
        id: i64,
        add_seconds: i32,
    ) -> Result<(i32, Option<DateTime<Utc>>)> {
        if add_seconds <= 0 {
            return Err(DbError::InvalidArgument(
                "seconds must be positive".to_string(),
            ));
        }
        let row = sqlx::query(
            "UPDATE tasks
   SET timeout_seconds = CASE
           WHEN timeout_seconds > 0 THEN timeout_seconds + $2
           ELSE $2 END,
       deadline_at = CASE
           WHEN deadline_at IS NOT NULL THEN GREATEST(deadline_at, now()) + make_interval(secs => $2)
           WHEN first_run_at IS NOT NULL THEN now() + make_interval(secs => $2)
           ELSE NULL END
 WHERE id = $1 AND deleted_at IS NULL
 RETURNING timeout_seconds, deadline_at",
        )
        .bind(id)
        .bind(add_seconds)
        .fetch_one(&self.pool)
        .await?;
        Ok((row.try_get(0)?, row.try_get(1)?))
    }
}
