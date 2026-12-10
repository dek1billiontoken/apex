use std::collections::{BTreeSet, HashMap};
use std::io::Write;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{PgConnection, Postgres, Row, Transaction};
use url::Url;

use crate::assets::hosts_for_task_deletion;
use crate::db::{DB, coordinate_with_schema_migration};
use crate::error::{DbError, Result};
use crate::tasks::is_terminal;

pub const TASK_ARCHIVE_FORMAT_VERSION: i32 = 3;
pub const TASK_ARCHIVE_LEGACY_FORMAT_VERSION: i32 = 1;
pub const TASK_ARCHIVE_LLM_RECORDS_PATH: &str = "database/llm_records.ndjson";

pub fn is_task_archive_format_supported(version: i32) -> bool {
    (TASK_ARCHIVE_LEGACY_FORMAT_VERSION..=TASK_ARCHIVE_FORMAT_VERSION).contains(&version)
}

pub const ARCHIVE_QUEUED: &str = "archive_queued";
pub const ARCHIVING: &str = "archiving";
pub const ARCHIVE_FAILED: &str = "archive_failed";
pub const ARCHIVE_READY: &str = "ready";
pub const RESTORE_QUEUED: &str = "restore_queued";
pub const RESTORING: &str = "restoring";
pub const RESTORE_FAILED: &str = "restore_failed";
pub const DELETE_QUEUED: &str = "delete_queued";
pub const DELETING: &str = "deleting";
pub const DELETE_FAILED: &str = "delete_failed";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskArchive {
    pub id: i64,
    pub task_id: i64,
    pub state: String,
    pub phase: String,
    pub progress: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    pub warnings: Value,
    pub format_version: i32,
    #[serde(skip)]
    pub archive_path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub storage: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sha256: String,
    pub original_size: i64,
    pub compressed_size: i64,
    pub task_name: String,
    pub task_description: String,
    pub task_goal: String,
    pub original_status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category_id: Option<i64>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub category_name: String,
    pub source_task_ids: Vec<i64>,
    pub remaining_timeout_seconds: i64,
    pub data_counts: Value,
    pub aggregate_stats: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archived_at: Option<DateTime<Utc>>,
    pub requested_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TaskArchivePage {
    pub items: Vec<TaskArchive>,
    pub total: i64,
    pub page: i64,
    pub size: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskArchiveSnapshot {
    pub format_version: i32,
    pub created_at: DateTime<Utc>,
    pub task_id: i64,
    pub exploration_id: i64,
    pub source_task_ids: Vec<i64>,
    pub hosts: Vec<String>,
    pub exclusive_hosts: Vec<String>,
    pub exclusive_asset_ids: Vec<i64>,
    pub tables: HashMap<String, Value>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub streamed_tables: HashMap<String, String>,
    pub data_counts: HashMap<String, i64>,
    pub aggregate_stats: HashMap<String, Value>,
}

const ARCHIVE_BLOCKER_SCOPE: &str = "
FROM task_relations relation
JOIN tasks child ON child.id=relation.task_id AND child.deleted_at IS NULL
LEFT JOIN task_archives pending ON pending.task_id=child.id
WHERE (pending.id IS NULL OR pending.state NOT IN ('archive_queued','archiving'))";

pub(crate) const TASK_ARCHIVE_COLS: &str =
    "id, task_id, state, phase, progress, COALESCE(error,''), warnings,
format_version, COALESCE(archive_path,''), COALESCE(sha256,''), original_size,
compressed_size, COALESCE(task_name,''), COALESCE(task_description,''),
COALESCE(task_goal,''), COALESCE(original_status,''), category_id_snapshot,
COALESCE(category_name_snapshot,''), array_to_json(source_task_ids)::text,
remaining_timeout_seconds, data_counts, aggregate_stats, archived_at,
requested_at, created_at, updated_at";

pub(crate) fn scan_task_archive(row: &sqlx::postgres::PgRow) -> Result<TaskArchive> {
    let archive_path: String = row.try_get(8)?;
    let storage = if archive_path.is_empty() {
        String::new()
    } else if archive_path.starts_with("s3://") {
        "s3".to_string()
    } else {
        "local".to_string()
    };
    let sources_str: String = row.try_get(18)?;
    let source_task_ids: Vec<i64> = serde_json::from_str(&sources_str)?;
    let mut warnings: Value = row.try_get(6)?;
    if warnings.is_null() {
        warnings = serde_json::json!([]);
    }
    let mut data_counts: Value = row.try_get(20)?;
    if data_counts.is_null() {
        data_counts = serde_json::json!({});
    }
    let mut aggregate_stats: Value = row.try_get(21)?;
    if aggregate_stats.is_null() {
        aggregate_stats = serde_json::json!({});
    }
    Ok(TaskArchive {
        id: row.try_get(0)?,
        task_id: row.try_get(1)?,
        state: row.try_get(2)?,
        phase: row.try_get(3)?,
        progress: row.try_get(4)?,
        error: row.try_get(5)?,
        warnings,
        format_version: row.try_get(7)?,
        archive_path,
        storage,
        sha256: row.try_get(9)?,
        original_size: row.try_get(10)?,
        compressed_size: row.try_get(11)?,
        task_name: row.try_get(12)?,
        task_description: row.try_get(13)?,
        task_goal: row.try_get(14)?,
        original_status: row.try_get(15)?,
        category_id: row.try_get(16)?,
        category_name: row.try_get(17)?,
        source_task_ids,
        remaining_timeout_seconds: row.try_get(19)?,
        data_counts,
        aggregate_stats,
        archived_at: row.try_get(22)?,
        requested_at: row.try_get(23)?,
        created_at: row.try_get(24)?,
        updated_at: row.try_get(25)?,
    })
}

pub(crate) fn json_i64(value: &Value) -> Option<i64> {
    match value {
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Some(i)
            } else if let Some(f) = n.as_f64()
                && f == (f as i64) as f64
            {
                Some(f as i64)
            } else {
                None
            }
        }
        Value::String(s) => s.parse::<i64>().ok(),
        _ => None,
    }
}

pub(crate) fn raw_row_count(raw: Option<&Value>) -> i64 {
    raw.and_then(|v| v.as_array()).map_or(0, |a| a.len() as i64)
}

pub fn archive_asset_ids_query() -> &'static str {
    "SELECT id FROM assets WHERE $1=ANY(task_ids)
UNION SELECT link.asset_id FROM task_asset_links link WHERE link.task_id=$1
UNION SELECT anchor.asset_id FROM exploration_anchors anchor
      JOIN exploration_nodes node ON node.id=anchor.node_id WHERE node.exploration_id=$2
UNION SELECT value::bigint FROM findings finding
      CROSS JOIN LATERAL jsonb_array_elements_text(
        CASE WHEN jsonb_typeof(finding.asset_ids)='array' THEN finding.asset_ids ELSE '[]'::jsonb END
      ) value WHERE finding.task_id=$1 AND value ~ '^[0-9]+$'"
}

async fn query_archive_rows_i64(
    exec: &mut PgConnection,
    inner: &str,
    bind_a: i64,
    bind_b: Option<i64>,
) -> Result<(Value, i64)> {
    let q = format!("SELECT row_to_json(row_data)::text FROM ({inner}) row_data");
    let rows: Vec<String> = match bind_b {
        Some(b) => {
            sqlx::query_scalar(&q)
                .bind(bind_a)
                .bind(b)
                .fetch_all(exec)
                .await?
        }
        None => sqlx::query_scalar(&q).bind(bind_a).fetch_all(exec).await?,
    };
    let count = rows.len() as i64;
    let mut vals = Vec::with_capacity(rows.len());
    for raw in rows {
        vals.push(serde_json::from_str(&raw)?);
    }
    Ok((Value::Array(vals), count))
}

async fn query_archive_rows_str_i64(
    exec: &mut PgConnection,
    inner: &str,
    bind_a: &str,
    bind_b: Option<i64>,
) -> Result<(Value, i64)> {
    let q = format!("SELECT row_to_json(row_data)::text FROM ({inner}) row_data");
    let rows: Vec<String> = match bind_b {
        Some(b) => {
            sqlx::query_scalar(&q)
                .bind(bind_a)
                .bind(b)
                .fetch_all(exec)
                .await?
        }
        None => sqlx::query_scalar(&q).bind(bind_a).fetch_all(exec).await?,
    };
    let count = rows.len() as i64;
    let mut vals = Vec::with_capacity(rows.len());
    for raw in rows {
        vals.push(serde_json::from_str(&raw)?);
    }
    Ok((Value::Array(vals), count))
}

async fn stream_archive_rows_str<W: Write>(
    exec: &mut PgConnection,
    writer: &mut W,
    inner: &str,
    bind_a: &str,
) -> Result<i64> {
    let q = format!("SELECT row_to_json(row_data)::text FROM ({inner}) row_data");
    let rows: Vec<String> = sqlx::query_scalar(&q).bind(bind_a).fetch_all(exec).await?;
    let mut count = 0i64;
    for raw in rows {
        writer.write_all(raw.as_bytes())?;
        writer.write_all(b"\n")?;
        count += 1;
    }
    Ok(count)
}

async fn archive_asset_metadata(
    tx: &mut Transaction<'_, Postgres>,
    task_id: i64,
    exp_id: i64,
    asset_rows: &Value,
) -> Result<(Vec<i64>, Vec<i64>, Vec<String>, Vec<String>)> {
    let rows = asset_rows.as_array().cloned().unwrap_or_default();
    let mut all_hosts = BTreeSet::new();
    let mut asset_ids = Vec::with_capacity(rows.len());
    for row in &rows {
        if let Some(id_val) = row.get("id")
            && let Some(id) = json_i64(id_val)
        {
            asset_ids.push(id);
        }
        for key in ["domain", "ip"] {
            if let Some(val) = row.get(key).and_then(|v| v.as_str()) {
                let t = val.trim().to_lowercase();
                if !t.is_empty() {
                    all_hosts.insert(t);
                }
            }
        }
        if let Some(raw_url) = row.get("url").and_then(|v| v.as_str())
            && !raw_url.is_empty()
            && let Ok(parsed) = Url::parse(raw_url)
            && let Some(h) = parsed.host_str()
        {
            let h = h.to_lowercase();
            if !h.is_empty() {
                all_hosts.insert(h);
            }
        }
    }

    let exclusive_hosts = hosts_for_task_deletion(&mut **tx, task_id, exp_id).await?;
    let q = format!(
        "WITH candidate AS ({})
SELECT asset.id FROM assets asset JOIN candidate ON candidate.id=asset.id
WHERE asset.company_id IS NULL
AND NOT EXISTS (SELECT 1 FROM tasks task WHERE task.id<>$1 AND task.deleted_at IS NULL AND task.id=ANY(asset.task_ids))
AND NOT EXISTS (
 SELECT 1 FROM exploration_anchors anchor JOIN exploration_nodes node ON node.id=anchor.node_id
 JOIN tasks task ON task.exploration_id=node.exploration_id
 WHERE anchor.asset_id=asset.id AND task.id<>$1 AND task.deleted_at IS NULL
) ORDER BY asset.id",
        archive_asset_ids_query()
    );
    let exclusive_ids: Vec<i64> = sqlx::query_scalar(&q)
        .bind(task_id)
        .bind(exp_id)
        .fetch_all(&mut **tx)
        .await?;

    let hosts: Vec<String> = all_hosts.into_iter().collect();
    Ok((asset_ids, exclusive_ids, hosts, exclusive_hosts))
}

async fn task_archive_aggregates(
    tx: &mut Transaction<'_, Postgres>,
    task_id: i64,
    exp_id: i64,
) -> Result<HashMap<String, Value>> {
    let mut stats = HashMap::new();
    let task_id_str = task_id.to_string();
    let row = sqlx::query(
        "SELECT count(*),COALESCE(sum(input_tokens),0)::bigint,COALESCE(sum(output_tokens),0)::bigint,
COALESCE(sum(cache_read),0)::bigint,COALESCE(sum(cache_write),0)::bigint
FROM llm_usage WHERE COALESCE(task_id,'')=$1 OR exploration_id=$2",
    )
    .bind(&task_id_str)
    .bind(exp_id)
    .fetch_one(&mut **tx)
    .await?;

    let calls: i64 = row.try_get(0)?;
    let input: i64 = row.try_get(1)?;
    let output: i64 = row.try_get(2)?;
    let cache_read: i64 = row.try_get(3)?;
    let cache_write: i64 = row.try_get(4)?;
    stats.insert(
        "tokens".to_string(),
        serde_json::json!({
            "calls": calls,
            "input_tokens": input,
            "output_tokens": output,
            "cache_read_tokens": cache_read,
            "cache_write_tokens": cache_write,
        }),
    );

    let items: [(&str, &str, bool); 8] = [
        (
            "token_profiles",
            "SELECT COALESCE(jsonb_agg(to_jsonb(x)),'[]'::jsonb) FROM (
SELECT COALESCE(profile_name,'') profile_name,count(*) calls,1 tasks,
       COALESCE(sum(input_tokens),0) input_tokens,COALESCE(sum(output_tokens),0) output_tokens,
       COALESCE(sum(cache_read),0) cache_read_tokens,COALESCE(sum(cache_write),0) cache_write_tokens
FROM llm_usage WHERE COALESCE(task_id,'')=$1 OR exploration_id=$2
GROUP BY profile_name ORDER BY sum(input_tokens)+sum(output_tokens) DESC) x",
            true,
        ),
        (
            "token_daily",
            "SELECT COALESCE(jsonb_agg(to_jsonb(x)),'[]'::jsonb) FROM (
SELECT COALESCE(profile_name,'') profile_name,to_char(ts AT TIME ZONE 'UTC','YYYY-MM-DD') date,
       COALESCE(sum(input_tokens),0) input_tokens,COALESCE(sum(output_tokens),0) output_tokens,
       COALESCE(sum(cache_read),0) cache_read_tokens
FROM llm_usage WHERE COALESCE(task_id,'')=$1 OR exploration_id=$2
GROUP BY profile_name,date ORDER BY date) x",
            true,
        ),
        (
            "skills",
            "SELECT COALESCE(jsonb_object_agg(name,n),'{}'::jsonb) FROM (SELECT skill name,count(*) n FROM skill_usage WHERE (task_id=$1 OR exploration_id=$2) AND found GROUP BY skill) x",
            false,
        ),
        (
            "skill_stats",
            "SELECT COALESCE(jsonb_agg(to_jsonb(x)),'[]'::jsonb) FROM (
SELECT skill,count(*) calls,1 tasks,
       COALESCE(array_agg(DISTINCT agent_key) FILTER (WHERE agent_key IS NOT NULL),ARRAY[]::text[]) agents,
       max(ts) last_used
FROM skill_usage WHERE (task_id=$1 OR exploration_id=$2) AND found GROUP BY skill) x",
            false,
        ),
        (
            "missing_skill_stats",
            "SELECT COALESCE(jsonb_agg(to_jsonb(x)),'[]'::jsonb) FROM (
SELECT skill,count(*) calls,0 tasks,
       COALESCE(array_agg(DISTINCT agent_key) FILTER (WHERE agent_key IS NOT NULL),ARRAY[]::text[]) agents,
       max(ts) last_used
FROM skill_usage WHERE (task_id=$1 OR exploration_id=$2) AND NOT found GROUP BY skill) x",
            false,
        ),
        (
            "tools",
            "SELECT COALESCE(jsonb_object_agg(name,n),'{}'::jsonb) FROM (SELECT tool_key name,count(*) n FROM tool_usage WHERE task_id=$1 OR exploration_id=$2 GROUP BY tool_key) x",
            false,
        ),
        (
            "findings",
            "SELECT COALESCE(jsonb_object_agg(name,n),'{}'::jsonb) FROM (SELECT COALESCE(NULLIF(severity,''),'unknown') name,count(*) n FROM findings WHERE task_id=$1 GROUP BY severity) x",
            false,
        ),
        (
            "finding_stats",
            "SELECT jsonb_build_object(
 'total',count(*),'pending',count(*) FILTER (WHERE status='pending'),
 'submitted',count(*) FILTER (WHERE report_state='submitted'),
 'accepted',count(*) FILTER (WHERE report_state='accepted'),
 'critical',count(*) FILTER (WHERE severity='critical'),'high',count(*) FILTER (WHERE severity='high'),
 'medium',count(*) FILTER (WHERE severity='medium'),'low',count(*) FILTER (WHERE severity='low'),
 'vulnclasses',COALESCE(jsonb_agg(DISTINCT vulnclass) FILTER (WHERE vulnclass<>''),'[]'::jsonb))
FROM findings WHERE task_id=$1",
            false,
        ),
    ];

    for (name, query, str_first) in items {
        let val: Value = if str_first {
            sqlx::query_scalar(query)
                .bind(&task_id_str)
                .bind(exp_id)
                .fetch_one(&mut **tx)
                .await?
        } else if name == "findings" || name == "finding_stats" {
            sqlx::query_scalar(query)
                .bind(task_id)
                .fetch_one(&mut **tx)
                .await?
        } else {
            sqlx::query_scalar(query)
                .bind(task_id)
                .bind(exp_id)
                .fetch_one(&mut **tx)
                .await?
        };
        stats.insert(name.to_string(), val);
    }
    Ok(stats)
}

impl DB {
    pub async fn task_archive_blockers(&self) -> Result<HashMap<i64, i64>> {
        let q = format!(
            "SELECT relation.source_task_id, MIN(child.id){ARCHIVE_BLOCKER_SCOPE}
GROUP BY relation.source_task_id"
        );
        let rows = sqlx::query(&q).fetch_all(&self.pool).await?;
        let mut out = HashMap::with_capacity(rows.len());
        for r in rows {
            out.insert(r.try_get(0)?, r.try_get(1)?);
        }
        Ok(out)
    }

    pub async fn task_archive_blocker(&self, task_id: i64) -> Result<i64> {
        let q = format!(
            "SELECT MIN(child.id){ARCHIVE_BLOCKER_SCOPE}
AND relation.source_task_id=$1"
        );
        let dependent: Option<i64> = sqlx::query_scalar(&q)
            .bind(task_id)
            .fetch_one(&self.pool)
            .await?;
        Ok(dependent.unwrap_or(0))
    }

    pub async fn get_task_archive(&self, id: i64) -> Result<Option<TaskArchive>> {
        let q = format!("SELECT {TASK_ARCHIVE_COLS} FROM task_archives WHERE id=$1");
        let row = sqlx::query(&q).bind(id).fetch_optional(&self.pool).await?;
        row.as_ref().map(scan_task_archive).transpose()
    }

    pub async fn get_task_archive_by_task(&self, task_id: i64) -> Result<Option<TaskArchive>> {
        let q = format!("SELECT {TASK_ARCHIVE_COLS} FROM task_archives WHERE task_id=$1");
        let row = sqlx::query(&q)
            .bind(task_id)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(scan_task_archive).transpose()
    }

    pub async fn list_task_archives(
        &self,
        search: &str,
        state: &str,
        page: i64,
        size: i64,
    ) -> Result<TaskArchivePage> {
        let page = if page < 1 { 1 } else { page };
        let size = if size <= 0 || size > 100 { 20 } else { size };
        let search = search.trim();
        let state = state.trim();
        let where_clause = "WHERE ($1='' OR task_id::text ILIKE '%'||$1||'%' OR task_name ILIKE '%'||$1||'%' OR task_description ILIKE '%'||$1||'%')
AND ($2='' OR state=$2)";
        let cnt_q = format!("SELECT count(*) FROM task_archives {where_clause}");
        let total: i64 = sqlx::query_scalar(&cnt_q)
            .bind(search)
            .bind(state)
            .fetch_one(&self.pool)
            .await?;
        let q = format!(
            "SELECT {TASK_ARCHIVE_COLS} FROM task_archives {where_clause}
ORDER BY COALESCE(archived_at, requested_at) DESC, id DESC LIMIT $3 OFFSET $4"
        );
        let rows = sqlx::query(&q)
            .bind(search)
            .bind(state)
            .bind(size)
            .bind((page - 1) * size)
            .fetch_all(&self.pool)
            .await?;
        let mut items = Vec::with_capacity(rows.len());
        for r in &rows {
            items.push(scan_task_archive(r)?);
        }
        Ok(TaskArchivePage {
            items,
            total,
            page,
            size,
        })
    }

    pub async fn queue_task_archive(&self, task_id: i64) -> Result<TaskArchive> {
        let mut tx: Transaction<'_, Postgres> = self.pool.begin().await?;
        let row = sqlx::query(
            "SELECT COALESCE(t.name,''), t.description, t.goal, t.status,
 t.category_id, COALESCE(c.name,''), t.paused, t.queued, t.deadline_at
FROM tasks t LEFT JOIN task_categories c ON c.id=t.category_id
WHERE t.id=$1 AND t.deleted_at IS NULL FOR UPDATE OF t",
        )
        .bind(task_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            return Err(DbError::TaskArchiveNotFound);
        };
        let name: String = row.try_get(0)?;
        let description: String = row.try_get(1)?;
        let goal: String = row.try_get(2)?;
        let status: String = row.try_get(3)?;
        let category_id: Option<i64> = row.try_get(4)?;
        let category_name: String = row.try_get(5)?;
        let paused: bool = row.try_get(6)?;
        let queued: bool = row.try_get(7)?;
        let deadline: Option<DateTime<Utc>> = row.try_get(8)?;

        if queued {
            return Err(DbError::TaskArchiveQueued);
        }
        if !paused && !is_terminal(&status) {
            return Err(DbError::TaskArchiveIneligible);
        }
        let dependent: Option<i64> = sqlx::query_scalar(
            "SELECT child.id FROM task_relations relation
JOIN tasks child ON child.id=relation.task_id AND child.deleted_at IS NULL
LEFT JOIN task_archives pending ON pending.task_id=child.id
WHERE relation.source_task_id=$1
  AND (pending.id IS NULL OR pending.state NOT IN ('archive_queued','archiving'))
LIMIT 1",
        )
        .bind(task_id)
        .fetch_optional(&mut *tx)
        .await?;
        if dependent.is_some() {
            return Err(DbError::TaskArchiveDependent);
        }

        let sources: Vec<i64> = sqlx::query_scalar(
            "SELECT source_task_id FROM task_relations WHERE task_id=$1 ORDER BY created_at, source_task_id",
        )
        .bind(task_id)
        .fetch_all(&mut *tx)
        .await?;

        let remaining = if paused && let Some(dl) = deadline {
            (dl - Utc::now()).num_seconds().max(0)
        } else {
            0
        };

        sqlx::query(
            "INSERT INTO task_archives(
 task_id,state,phase,progress,error,warnings,format_version,task_name,
 task_description,task_goal,original_status,category_id_snapshot,
 category_name_snapshot,source_task_ids,remaining_timeout_seconds,requested_at)
VALUES ($1,$2,'queued',0,'','[]',$3,$4,$5,$6,$7,$8,$9,$10,$11,now())
	ON CONFLICT (task_id) DO UPDATE SET
	 state=CASE WHEN task_archives.state IN ('archive_failed') THEN EXCLUDED.state ELSE task_archives.state END,
	 phase=CASE WHEN task_archives.state IN ('archive_failed') THEN 'queued' ELSE task_archives.phase END,
	 progress=CASE WHEN task_archives.state IN ('archive_failed') THEN 0 ELSE task_archives.progress END,
	 error=CASE WHEN task_archives.state IN ('archive_failed') THEN '' ELSE task_archives.error END,
	 format_version=CASE WHEN task_archives.state IN ('archive_failed') THEN EXCLUDED.format_version ELSE task_archives.format_version END,
	 requested_at=CASE WHEN task_archives.state IN ('archive_failed') THEN now() ELSE task_archives.requested_at END",
        )
        .bind(task_id)
        .bind(ARCHIVE_QUEUED)
        .bind(TASK_ARCHIVE_FORMAT_VERSION)
        .bind(&name)
        .bind(&description)
        .bind(&goal)
        .bind(&status)
        .bind(category_id)
        .bind(&category_name)
        .bind(&sources)
        .bind(remaining)
        .execute(&mut *tx)
        .await?;

        let q = format!("SELECT {TASK_ARCHIVE_COLS} FROM task_archives WHERE task_id=$1");
        let item_row = sqlx::query(&q).bind(task_id).fetch_one(&mut *tx).await?;
        let item = scan_task_archive(&item_row)?;
        if item.state != ARCHIVE_QUEUED && item.state != ARCHIVE_FAILED {
            return Err(DbError::TaskArchiveState);
        }
        tx.commit().await?;
        Ok(item)
    }

    pub async fn queue_task_archive_restore(&self, id: i64) -> Result<TaskArchive> {
        let q = format!(
            "UPDATE task_archives
SET state=$2, phase='queued', progress=0, error='', requested_at=now()
WHERE id=$1 AND state IN ('ready','restore_failed') RETURNING {TASK_ARCHIVE_COLS}"
        );
        let row = sqlx::query(&q)
            .bind(id)
            .bind(RESTORE_QUEUED)
            .fetch_optional(&self.pool)
            .await?;
        match row {
            Some(r) => scan_task_archive(&r),
            None => Err(DbError::TaskArchiveState),
        }
    }

    pub async fn queue_task_archive_delete(&self, id: i64) -> Result<TaskArchive> {
        let mut tx: Transaction<'_, Postgres> = self.pool.begin().await?;
        let task_id: Option<i64> = sqlx::query_scalar(
            "SELECT task_id FROM task_archives WHERE id=$1 AND state IN ('ready','delete_failed') FOR UPDATE",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(task_id) = task_id else {
            return Err(DbError::TaskArchiveState);
        };
        let dependent: Option<i64> = sqlx::query_scalar(
            "SELECT task_id FROM task_archives
WHERE id<>$1 AND $2=ANY(source_task_ids) AND state NOT IN ('delete_queued','deleting') LIMIT 1",
        )
        .bind(id)
        .bind(task_id)
        .fetch_optional(&mut *tx)
        .await?;
        if dependent.is_some() {
            return Err(DbError::TaskArchiveDeleteBlocked);
        }
        let q = format!(
            "UPDATE task_archives
SET state=$2, phase='queued', progress=0, error='', requested_at=now()
WHERE id=$1 RETURNING {TASK_ARCHIVE_COLS}"
        );
        let row = sqlx::query(&q)
            .bind(id)
            .bind(DELETE_QUEUED)
            .fetch_one(&mut *tx)
            .await?;
        let item = scan_task_archive(&row)?;
        tx.commit().await?;
        Ok(item)
    }

    pub async fn recover_task_archive_jobs(&self) -> Result<()> {
        sqlx::query(
            "UPDATE task_archives SET
	 state=CASE state WHEN 'archiving' THEN 'archive_failed'
	                  WHEN 'restoring' THEN 'restore_queued'
	                  WHEN 'deleting' THEN 'delete_queued' ELSE state END,
	 phase='interrupted',
	 error=CASE WHEN state='archiving' THEN 'the previous archive process exited abnormally; please retry manually' ELSE '' END
	WHERE state IN ('archiving','restoring','deleting')",
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn claim_task_archive_job(&self) -> Result<Option<TaskArchive>> {
        let mut tx: Transaction<'_, Postgres> = self.pool.begin().await?;
        let row = sqlx::query(
            "SELECT id,state FROM task_archives
WHERE state IN ('archive_queued','restore_queued','delete_queued')
ORDER BY requested_at,id FOR UPDATE SKIP LOCKED LIMIT 1",
        )
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let id: i64 = row.try_get(0)?;
        let queued_state: String = row.try_get(1)?;
        let active = match queued_state.as_str() {
            ARCHIVE_QUEUED => ARCHIVING,
            RESTORE_QUEUED => RESTORING,
            DELETE_QUEUED => DELETING,
            _ => return Ok(None),
        };
        let q = format!(
            "UPDATE task_archives
SET state=$2,phase='starting',progress=1,error='' WHERE id=$1 RETURNING {TASK_ARCHIVE_COLS}"
        );
        let claimed = sqlx::query(&q)
            .bind(id)
            .bind(active)
            .fetch_one(&mut *tx)
            .await?;
        let item = scan_task_archive(&claimed)?;
        tx.commit().await?;
        Ok(Some(item))
    }

    pub async fn update_task_archive_progress(
        &self,
        id: i64,
        phase: &str,
        progress: i32,
    ) -> Result<()> {
        let progress = progress.clamp(0, 100);
        sqlx::query("UPDATE task_archives SET phase=$2,progress=$3 WHERE id=$1")
            .bind(id)
            .bind(phase)
            .bind(progress)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn append_task_archive_warning(&self, id: i64, warning: &str) -> Result<()> {
        if warning.trim().is_empty() {
            return Ok(());
        }
        sqlx::query(
            "UPDATE task_archives SET warnings=warnings || jsonb_build_array($2::text) WHERE id=$1",
        )
        .bind(id)
        .bind(warning)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn is_task_archive_restored(&self, id: i64) -> Result<bool> {
        let restored: Option<bool> = sqlx::query_scalar(
            "SELECT task.deleted_at IS NULL AND task.archived_at IS NULL
FROM task_archives archive JOIN tasks task ON task.id=archive.task_id WHERE archive.id=$1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        match restored {
            Some(b) => Ok(b),
            None => Err(DbError::TaskArchiveNotFound),
        }
    }

    pub async fn fail_task_archive_job(
        &self,
        id: i64,
        active_state: &str,
        cause: Option<&str>,
    ) -> Result<()> {
        let failed = match active_state {
            ARCHIVING => ARCHIVE_FAILED,
            RESTORING => RESTORE_FAILED,
            DELETING => DELETE_FAILED,
            _ => {
                return Err(DbError::InvalidArgument(format!(
                    "unknown active archive state {:?}",
                    active_state
                )));
            }
        };
        let message = cause.unwrap_or("unknown archive failure");
        sqlx::query(
            "UPDATE task_archives SET state=$2,phase='failed',error=$3 WHERE id=$1 AND state=$4",
        )
        .bind(id)
        .bind(failed)
        .bind(message)
        .bind(active_state)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn snapshot_task_archive(&self, task_id: i64) -> Result<TaskArchiveSnapshot> {
        self.snapshot_task_archive_internal::<std::io::Sink>(task_id, None)
            .await
    }

    pub async fn snapshot_task_archive_with_llm_records<W: Write>(
        &self,
        task_id: i64,
        llm_records: &mut W,
    ) -> Result<TaskArchiveSnapshot> {
        self.snapshot_task_archive_internal(task_id, Some(llm_records))
            .await
    }

    async fn snapshot_task_archive_internal<W: Write>(
        &self,
        task_id: i64,
        mut llm_records: Option<&mut W>,
    ) -> Result<TaskArchiveSnapshot> {
        let mut tx: Transaction<'_, Postgres> = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *tx)
            .await?;
        coordinate_with_schema_migration(&mut tx).await?;

        let exp_id: Option<i64> = sqlx::query_scalar(
            "SELECT exploration_id FROM tasks WHERE id=$1 AND deleted_at IS NULL",
        )
        .bind(task_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(exp_id) = exp_id else {
            return Err(DbError::TaskArchiveNotFound);
        };

        let task_id_str = task_id.to_string();
        let assets_q = format!(
            "SELECT asset.* FROM assets asset WHERE asset.id IN ({}) ORDER BY asset.id",
            archive_asset_ids_query()
        );

        enum QueryBind<'a> {
            OneI64(i64),
            TwoI64(i64, i64),
            OneStr(&'a str),
            StrAndI64(&'a str, i64),
        }

        let queries: Vec<(&str, &str, QueryBind<'_>)> = vec![
            (
                "tasks",
                "SELECT * FROM tasks WHERE id=$1",
                QueryBind::OneI64(task_id),
            ),
            (
                "explorations",
                "SELECT * FROM explorations WHERE id=$1",
                QueryBind::OneI64(exp_id),
            ),
            (
                "exploration_nodes",
                "SELECT * FROM exploration_nodes WHERE exploration_id=$1 ORDER BY id",
                QueryBind::OneI64(exp_id),
            ),
            (
                "exploration_edges",
                "SELECT * FROM exploration_edges WHERE exploration_id=$1 ORDER BY src_id,dst_id",
                QueryBind::OneI64(exp_id),
            ),
            (
                "exploration_anchors",
                "SELECT anchor.* FROM exploration_anchors anchor JOIN exploration_nodes node ON node.id=anchor.node_id WHERE node.exploration_id=$1 ORDER BY node_id,asset_id",
                QueryBind::OneI64(exp_id),
            ),
            (
                "task_constraints",
                "SELECT * FROM task_constraints WHERE exploration_id=$1 ORDER BY id",
                QueryBind::OneI64(exp_id),
            ),
            (
                "activity",
                "SELECT * FROM activity WHERE exploration_id=$1 ORDER BY id",
                QueryBind::OneI64(exp_id),
            ),
            (
                "task_relations",
                "SELECT * FROM task_relations WHERE task_id=$1 ORDER BY created_at,source_task_id",
                QueryBind::OneI64(task_id),
            ),
            (
                "task_asset_links",
                "SELECT * FROM task_asset_links WHERE task_id=$1 ORDER BY asset_id",
                QueryBind::OneI64(task_id),
            ),
            (
                "task_llm_profiles",
                "SELECT * FROM task_llm_profiles WHERE task_id=$1 ORDER BY position",
                QueryBind::OneI64(task_id),
            ),
            (
                "task_scope",
                "SELECT * FROM task_scope WHERE task_id=$1 ORDER BY id",
                QueryBind::OneI64(task_id),
            ),
            (
                "findings",
                "SELECT * FROM findings WHERE task_id=$1 ORDER BY id",
                QueryBind::OneI64(task_id),
            ),
            (
                "finding_traffic_bindings",
                "SELECT b.* FROM finding_traffic_bindings b JOIN findings f ON f.id=b.finding_id WHERE f.task_id=$1 ORDER BY b.finding_id,b.position,b.id",
                QueryBind::OneI64(task_id),
            ),
            (
                "traffic_evidence_snapshots",
                "SELECT s.* FROM traffic_evidence_snapshots s WHERE EXISTS(SELECT 1 FROM finding_traffic_bindings b JOIN findings f ON f.id=b.finding_id WHERE b.snapshot_id=s.id AND f.task_id=$1) ORDER BY s.id",
                QueryBind::OneI64(task_id),
            ),
            (
                "llm_records",
                "SELECT * FROM llm_records WHERE COALESCE(task_id,'')=$1 ORDER BY id",
                QueryBind::OneStr(&task_id_str),
            ),
            (
                "llm_usage",
                "SELECT * FROM llm_usage WHERE COALESCE(task_id,'')=$1 OR exploration_id=$2 ORDER BY id",
                QueryBind::StrAndI64(&task_id_str, exp_id),
            ),
            (
                "skill_usage",
                "SELECT * FROM skill_usage WHERE task_id=$1 OR exploration_id=$2 ORDER BY id",
                QueryBind::TwoI64(task_id, exp_id),
            ),
            (
                "tool_usage",
                "SELECT * FROM tool_usage WHERE task_id=$1 OR exploration_id=$2 ORDER BY id",
                QueryBind::TwoI64(task_id, exp_id),
            ),
            (
                "intercept_pending",
                "SELECT * FROM intercept_pending WHERE COALESCE(task_id,'')=$1 ORDER BY id",
                QueryBind::OneStr(&task_id_str),
            ),
            (
                "side_question_sessions",
                "SELECT * FROM side_question_sessions WHERE task_id=$1 ORDER BY session_key",
                QueryBind::OneI64(task_id),
            ),
            (
                "side_question_requests",
                "SELECT r.* FROM side_question_requests r JOIN side_question_sessions s ON s.session_key=r.session_key WHERE s.task_id=$1 ORDER BY r.ordinal",
                QueryBind::OneI64(task_id),
            ),
            ("assets", &assets_q, QueryBind::TwoI64(task_id, exp_id)),
        ];

        let mut tables = HashMap::with_capacity(queries.len());
        let mut counts = HashMap::with_capacity(queries.len());
        let mut streamed_tables = HashMap::new();

        for (name, query, bind) in queries {
            if name == "llm_records"
                && let Some(w) = llm_records.as_deref_mut()
            {
                let count = stream_archive_rows_str(&mut tx, w, query, &task_id_str).await?;
                tables.insert(name.to_string(), serde_json::json!([]));
                counts.insert(name.to_string(), count);
                streamed_tables.insert(name.to_string(), TASK_ARCHIVE_LLM_RECORDS_PATH.to_string());
                continue;
            }
            let (raw, count) = match bind {
                QueryBind::OneI64(a) => query_archive_rows_i64(&mut tx, query, a, None).await?,
                QueryBind::TwoI64(a, b) => {
                    query_archive_rows_i64(&mut tx, query, a, Some(b)).await?
                }
                QueryBind::OneStr(a) => query_archive_rows_str_i64(&mut tx, query, a, None).await?,
                QueryBind::StrAndI64(a, b) => {
                    query_archive_rows_str_i64(&mut tx, query, a, Some(b)).await?
                }
            };
            tables.insert(name.to_string(), raw);
            counts.insert(name.to_string(), count);
        }

        let assets_val = tables
            .get("assets")
            .cloned()
            .unwrap_or_else(|| serde_json::json!([]));
        let (_asset_ids, exclusive_asset_ids, hosts, exclusive_hosts) =
            archive_asset_metadata(&mut tx, task_id, exp_id, &assets_val).await?;
        let sources: Vec<i64> = sqlx::query_scalar(
            "SELECT source_task_id FROM task_relations WHERE task_id=$1 ORDER BY created_at,source_task_id",
        )
        .bind(task_id)
        .fetch_all(&mut *tx)
        .await?;
        let stats = task_archive_aggregates(&mut tx, task_id, exp_id).await?;
        tx.commit().await?;

        Ok(TaskArchiveSnapshot {
            format_version: TASK_ARCHIVE_FORMAT_VERSION,
            created_at: Utc::now(),
            task_id,
            exploration_id: exp_id,
            source_task_ids: sources,
            hosts,
            exclusive_hosts,
            exclusive_asset_ids,
            tables,
            streamed_tables,
            data_counts: counts,
            aggregate_stats: stats,
        })
    }
}
