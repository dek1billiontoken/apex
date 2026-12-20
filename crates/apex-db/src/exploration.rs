use std::collections::{HashMap, HashSet};
use std::time::Duration;

use chrono::{DateTime, NaiveDate, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row};

use crate::constants::{
    KIND_FACT, KIND_FINDING, KIND_GOAL, KIND_INTENT, REL_DERIVED_FROM, REL_YIELDS, STATE_ORIGIN,
};
use crate::db::{DB, utf8_clean};
use crate::error::{DbError, Result};
use crate::intent_schedule::{INTENT_READY_SQL, normalize_intent_schedule};

pub const INTENT_CLAIM_TTL: Duration = Duration::from_secs(90);
pub const INTENT_CLAIM_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);

pub fn new_unclaim_token() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Node {
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub finding_id: i64,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub finding_node_id: i64,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub traffic_count: i32,
    pub id: i64,
    pub kind: String,
    pub payload: Value,
    pub priority: i32,
    pub state: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub origin: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub owner: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub blocked_reason: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub delete_reason: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub anchors: Vec<i64>,
    pub created_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub source_task_id: i64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub inherited: bool,
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Activity {
    pub id: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<i64>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub worker: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tool: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tool_use_id: String,
    pub is_error: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub summary: String,
    #[serde(skip)]
    pub detail: String,
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub metadata: Value,
    pub created_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_tokens: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_tokens: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_read_tokens: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_write_tokens: Option<i32>,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub source_task_id: i64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub inherited: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub main_seg: Option<i32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TokenUsage {
    pub worker: String,
    pub input_tokens: i32,
    pub output_tokens: i32,
    pub cache_read_tokens: i32,
    pub cache_write_tokens: i32,
}

impl TokenUsage {
    pub fn add(&mut self, other: &TokenUsage) {
        self.input_tokens += other.input_tokens;
        self.output_tokens += other.output_tokens;
        self.cache_read_tokens += other.cache_read_tokens;
        self.cache_write_tokens += other.cache_write_tokens;
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionTokenUsage {
    pub session: String,
    pub input_tokens: i32,
    pub output_tokens: i32,
    pub cache_read_tokens: i32,
    pub cache_write_tokens: i32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DailyTokenBucket {
    pub day: String,
    pub input_tokens: i32,
    pub output_tokens: i32,
    pub cache_read_tokens: i32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IntentCleanup {
    pub intents: i64,
    pub facts: i64,
    pub findings: i64,
    pub activities: i64,
}

#[derive(Debug, Clone, Default)]
pub struct NodeFilter {
    pub kinds: Vec<String>,
    pub states: Vec<String>,
    pub query: String,
    pub asc: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Edge {
    pub from: i64,
    pub rel: String,
    pub to: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FactOnlyIntent {
    pub intent_id: i64,
    pub summary: String,
    pub facts: i64,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GoalCounts {
    pub total: i64,
    pub met: i64,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FindingSeverityCounts {
    pub critical: i64,
    pub high: i64,
    pub medium: i64,
    pub low: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TaskListMetrics {
    pub tokens: TokenUsage,
    pub last_activity: i64,
    pub goals: GoalCounts,
    pub running_intents: i64,
    pub findings: FindingSeverityCounts,
}

#[derive(Debug, Clone, Default)]
pub struct ActivitySessionFilter {
    pub worker: String,
    pub node_id: Option<i64>,
    pub main: bool,
    pub main_seg: Option<i32>,
}

impl ActivitySessionFilter {
    fn cond(&self, arg_start: usize) -> (String, Vec<FilterArg>) {
        if let Some(nid) = self.node_id {
            (format!(" AND node_id=${arg_start}"), vec![FilterArg::I64(nid)])
        } else if self.main {
            let seg = self.main_seg.unwrap_or(0);
            if seg == 0 {
                (
                    " AND worker='mainagent' AND COALESCE(main_seg,0)=0".to_string(),
                    vec![],
                )
            } else {
                (
                    format!(" AND worker='mainagent' AND main_seg=${arg_start}"),
                    vec![FilterArg::I32(seg)],
                )
            }
        } else if !self.worker.is_empty() {
            (
                format!(" AND worker=${arg_start}"),
                vec![FilterArg::Text(self.worker.clone())],
            )
        } else {
            (String::new(), vec![])
        }
    }
}

enum FilterArg {
    I64(i64),
    I32(i32),
    Text(String),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MainSession {
    pub seq: i32,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AssetRef {
    pub id: i64,
    pub kind: String,
    pub state: String,
    pub summary: String,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub source_task_id: i64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub inherited: bool,
}

pub const NODE_COLS: &str = "id, kind, payload, priority, state, COALESCE(origin,''), COALESCE(owner,''), COALESCE(blocked_reason,''), COALESCE(delete_reason,''), created_at";

pub fn scan_node(row: &PgRow) -> Result<Node> {
    Ok(Node {
        id: row.try_get(0)?,
        kind: row.try_get(1)?,
        payload: row.try_get(2)?,
        priority: row.try_get(3)?,
        state: row.try_get(4)?,
        origin: row.try_get(5)?,
        owner: row.try_get(6)?,
        blocked_reason: row.try_get(7)?,
        delete_reason: row.try_get(8)?,
        created_at: row.try_get(9)?,
        ..Default::default()
    })
}

pub fn scan_nodes(rows: &[PgRow]) -> Result<Vec<Node>> {
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(scan_node(r)?);
    }
    Ok(out)
}

#[derive(Debug, Clone)]
pub struct ExplorationStore<'a> {
    pub db: &'a DB,
    pub exp_id: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperatorActivityInsert {
    StateChanged,
    Inserted(i64),
    Duplicate(i64),
    Conflict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperatorActivityMode {
    Running,
    Paused,
}

impl DB {
    pub async fn token_daily_all(&self, mut days: i32) -> Result<Vec<DailyTokenBucket>> {
        if days <= 0 {
            days = 30;
        }
        let rows = sqlx::query(
            "SELECT TO_CHAR(DATE_TRUNC('day', created_at AT TIME ZONE 'UTC'), 'YYYY-MM-DD') AS day,
                    COALESCE(SUM(input_tokens), 0)::int,
                    COALESCE(SUM(output_tokens), 0)::int,
                    COALESCE(SUM(cache_read_tokens), 0)::int
             FROM activity
             WHERE kind = 'result'
               AND created_at >= NOW() - ($1 * INTERVAL '1 day')
             GROUP BY day
             ORDER BY day",
        )
        .bind(days)
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(DailyTokenBucket {
                day: r.try_get(0)?,
                input_tokens: r.try_get(1)?,
                output_tokens: r.try_get(2)?,
                cache_read_tokens: r.try_get(3)?,
            });
        }
        Ok(out)
    }

    pub async fn create_exploration(&self, description: &str, goal: &str) -> Result<i64> {
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO explorations(description, goal) VALUES ($1, $2) RETURNING id",
        )
        .bind(description)
        .bind(goal)
        .fetch_one(&self.pool)
        .await?;
        Ok(id)
    }

    pub fn exploration(&self, id: i64) -> ExplorationStore<'_> {
        ExplorationStore { db: self, exp_id: id }
    }

    pub async fn exploration_diag(&self, exp_id: i64) -> Result<(bool, i64, i64)> {
        let row = sqlx::query(
            "SELECT
                EXISTS(SELECT 1 FROM explorations WHERE id=$1),
                (SELECT COUNT(*) FROM tasks WHERE exploration_id=$1),
                COALESCE((SELECT MAX(id) FROM explorations),0)",
        )
        .bind(exp_id)
        .fetch_one(&self.pool)
        .await?;
        Ok((row.try_get(0)?, row.try_get(1)?, row.try_get(2)?))
    }

    pub async fn token_totals_all(&self) -> Result<HashMap<i64, TokenUsage>> {
        let rows = sqlx::query(
            "SELECT exploration_id,
                    COALESCE(SUM(input_tokens),0)::int,
                    COALESCE(SUM(output_tokens),0)::int,
                    COALESCE(SUM(cache_read_tokens),0)::int,
                    COALESCE(SUM(cache_write_tokens),0)::int
             FROM activity WHERE kind='result' GROUP BY exploration_id",
        )
        .fetch_all(&self.pool)
        .await?;

        let mut out = HashMap::with_capacity(rows.len());
        for r in rows {
            let eid: i64 = r.try_get(0)?;
            out.insert(
                eid,
                TokenUsage {
                    worker: String::new(),
                    input_tokens: r.try_get(1)?,
                    output_tokens: r.try_get(2)?,
                    cache_read_tokens: r.try_get(3)?,
                    cache_write_tokens: r.try_get(4)?,
                },
            );
        }
        Ok(out)
    }

    pub async fn last_activity_all(&self) -> Result<HashMap<i64, i64>> {
        let rows = sqlx::query(
            "SELECT exploration_id, EXTRACT(EPOCH FROM MAX(created_at))::bigint
             FROM activity GROUP BY exploration_id",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut out = HashMap::with_capacity(rows.len());
        for r in rows {
            out.insert(r.try_get(0)?, r.try_get(1)?);
        }
        Ok(out)
    }

    pub async fn task_list_metrics_all(&self) -> Result<HashMap<i64, TaskListMetrics>> {
        let rows = sqlx::query(TASK_LIST_METRICS_QUERY)
            .fetch_all(&self.pool)
            .await?;
        let mut out = HashMap::with_capacity(rows.len());
        for r in rows {
            let (eid, m) = scan_task_list_metrics(&r)?;
            out.insert(eid, m);
        }
        Ok(out)
    }

    pub async fn task_list_metrics(&self, exp_id: i64) -> Result<TaskListMetrics> {
        let sql = format!("{TASK_LIST_METRICS_QUERY} AND task.exploration_id=$1");
        let row = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(exp_id)
            .fetch_optional(&self.pool)
            .await?;
        match row {
            Some(r) => Ok(scan_task_list_metrics(&r)?.1),
            None => Ok(TaskListMetrics::default()),
        }
    }

    pub async fn goal_counts_all(&self) -> Result<HashMap<i64, GoalCounts>> {
        let rows = sqlx::query(
            "SELECT exploration_id,
                    COUNT(*) AS total,
                    COUNT(*) FILTER (WHERE state = 'met') AS met
             FROM exploration_nodes
             WHERE kind = 'goal'
             GROUP BY exploration_id",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut out = HashMap::with_capacity(rows.len());
        for r in rows {
            out.insert(
                r.try_get(0)?,
                GoalCounts {
                    total: r.try_get(1)?,
                    met: r.try_get(2)?,
                },
            );
        }
        Ok(out)
    }
}

const TASK_LIST_METRICS_QUERY: &str = "
SELECT task.exploration_id,
       COALESCE(token_metrics.input_tokens,0)::int,
       COALESCE(token_metrics.output_tokens,0)::int,
       COALESCE(token_metrics.cache_read_tokens,0)::int,
       COALESCE(token_metrics.cache_write_tokens,0)::int,
       COALESCE(latest_activity.created_at,0),
       COALESCE(goal_metrics.total,0),
       COALESCE(goal_metrics.met,0),
       COALESCE(intent_metrics.running,0),
       COALESCE(finding_metrics.critical,0),
       COALESCE(finding_metrics.high,0),
       COALESCE(finding_metrics.medium,0),
       COALESCE(finding_metrics.low,0)
FROM tasks task
LEFT JOIN LATERAL (
    SELECT SUM(input_tokens) AS input_tokens,
           SUM(output_tokens) AS output_tokens,
           SUM(cache_read_tokens) AS cache_read_tokens,
           SUM(cache_write_tokens) AS cache_write_tokens
    FROM activity
    WHERE exploration_id=task.exploration_id AND kind='result'
) token_metrics ON true
LEFT JOIN LATERAL (
    SELECT EXTRACT(EPOCH FROM activity.created_at)::bigint AS created_at
    FROM activity
    WHERE activity.exploration_id=task.exploration_id
    ORDER BY activity.created_at DESC
    LIMIT 1
) latest_activity ON true
LEFT JOIN LATERAL (
    SELECT COUNT(*) AS total,
           COUNT(*) FILTER (WHERE state='met') AS met
    FROM exploration_nodes
    WHERE exploration_id=task.exploration_id AND kind='goal'
) goal_metrics ON true
LEFT JOIN LATERAL (
    SELECT COUNT(*) AS running
    FROM exploration_nodes
    WHERE exploration_id=task.exploration_id AND kind='intent' AND state='running'
) intent_metrics ON true
LEFT JOIN LATERAL (
    SELECT COUNT(*) FILTER (WHERE severity='critical') AS critical,
           COUNT(*) FILTER (WHERE severity='high')     AS high,
           COUNT(*) FILTER (WHERE severity='medium')   AS medium,
           COUNT(*) FILTER (WHERE severity='low')      AS low
    FROM findings
    WHERE task_id=task.id
) finding_metrics ON true
WHERE task.deleted_at IS NULL";

fn scan_task_list_metrics(row: &PgRow) -> Result<(i64, TaskListMetrics)> {
    let eid: i64 = row.try_get(0)?;
    let metrics = TaskListMetrics {
        tokens: TokenUsage {
            worker: String::new(),
            input_tokens: row.try_get(1)?,
            output_tokens: row.try_get(2)?,
            cache_read_tokens: row.try_get(3)?,
            cache_write_tokens: row.try_get(4)?,
        },
        last_activity: row.try_get(5)?,
        goals: GoalCounts {
            total: row.try_get(6)?,
            met: row.try_get(7)?,
        },
        running_intents: row.try_get(8)?,
        findings: FindingSeverityCounts {
            critical: row.try_get(9)?,
            high: row.try_get(10)?,
            medium: row.try_get(11)?,
            low: row.try_get(12)?,
        },
    };
    Ok((eid, metrics))
}

impl<'a> ExplorationStore<'a> {
    pub fn id(&self) -> i64 {
        self.exp_id
    }

    pub async fn root(&self) -> Result<(String, String)> {
        let row = sqlx::query("SELECT COALESCE(description,''), goal FROM explorations WHERE id=$1")
            .bind(self.exp_id)
            .fetch_one(&self.db.pool)
            .await?;
        Ok((row.try_get(0)?, row.try_get(1)?))
    }

    pub async fn add_node(
        &self,
        kind: &str,
        payload: &Value,
        priority: i32,
        state: &str,
        origin: &str,
        anchors: &[i64],
    ) -> Result<i64> {
        let mut tx = self.db.pool.begin().await?;
        if kind == KIND_FACT && !anchors.is_empty() {
            check_fact_anchor_assets(&mut tx, anchors).await?;
        }
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
             VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
        )
        .bind(self.exp_id)
        .bind(kind)
        .bind(payload)
        .bind(priority)
        .bind(state)
        .bind(origin)
        .fetch_one(&mut *tx)
        .await?;

        for &a in anchors {
            sqlx::query(
                "INSERT INTO exploration_anchors(node_id, asset_id) VALUES ($1,$2) ON CONFLICT DO NOTHING",
            )
            .bind(id)
            .bind(a)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(id)
    }

    pub async fn add_intent(
        &self,
        payload: &Map<String, Value>,
        priority: i32,
        anchors: &[i64],
        origin: &str,
    ) -> Result<i64> {
        let origin = if origin.is_empty() { "planner" } else { origin };
        let normalized = normalize_intent_schedule(payload)?;
        self.add_node(
            KIND_INTENT,
            &Value::Object(normalized),
            priority,
            "open",
            origin,
            anchors,
        )
        .await
    }

    pub async fn add_goal(&self, payload: &Value, origin: &str) -> Result<i64> {
        self.add_node(KIND_GOAL, payload, 0, "open", origin, &[])
            .await
    }

    pub async fn origin_fact_id(&self) -> Result<i64> {
        let id: Option<i64> = sqlx::query_scalar(
            "SELECT id FROM exploration_nodes
             WHERE exploration_id=$1 AND kind='fact' AND state='origin'
             ORDER BY id LIMIT 1",
        )
        .bind(self.exp_id)
        .fetch_optional(&self.db.pool)
        .await?;
        Ok(id.unwrap_or(0))
    }

    pub async fn anchor(&self, node_id: i64, asset_id: i64) -> Result<()> {
        if node_id <= 0 || asset_id <= 0 {
            return Ok(());
        }
        sqlx::query(
            "INSERT INTO exploration_anchors(node_id, asset_id) VALUES ($1,$2) ON CONFLICT DO NOTHING",
        )
        .bind(node_id)
        .bind(asset_id)
        .execute(&self.db.pool)
        .await?;
        Ok(())
    }

    pub async fn link(&self, from: i64, rel: &str, to: i64) -> Result<()> {
        sqlx::query(
            "INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id) VALUES ($1,$2,$3,$4)
             ON CONFLICT (exploration_id, src_id, rel, dst_id) DO NOTHING",
        )
        .bind(self.exp_id)
        .bind(from)
        .bind(rel)
        .bind(to)
        .execute(&self.db.pool)
        .await?;
        Ok(())
    }

    pub async fn set_node_state(&self, id: i64, state: &str) -> Result<()> {
        sqlx::query(
            "UPDATE exploration_nodes
             SET state=$1, blocked_reason=NULL, content_version=content_version+1
             WHERE id=$2 AND exploration_id=$3",
        )
        .bind(state)
        .bind(id)
        .bind(self.exp_id)
        .execute(&self.db.pool)
        .await?;
        Ok(())
    }

    pub async fn update_goal_payload(&self, id: i64, text: &str, vulnclass: &str) -> Result<()> {
        let mut payload = serde_json::Map::new();
        payload.insert("text".to_string(), Value::String(text.to_string()));
        if !vulnclass.is_empty() {
            payload.insert("vulnclass".to_string(), Value::String(vulnclass.to_string()));
        }
        let res = sqlx::query(
            "UPDATE exploration_nodes SET payload=$1 WHERE id=$2 AND exploration_id=$3 AND kind='goal'",
        )
        .bind(Value::Object(payload))
        .bind(id)
        .bind(self.exp_id)
        .execute(&self.db.pool)
        .await?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound("goal does not exist".to_string()));
        }
        Ok(())
    }

    pub async fn delete_goal(&self, id: i64) -> Result<()> {
        let res = sqlx::query(
            "DELETE FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='goal'",
        )
        .bind(id)
        .bind(self.exp_id)
        .execute(&self.db.pool)
        .await?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound("goal does not exist".to_string()));
        }
        Ok(())
    }

    pub async fn reset_running_intents(&self) -> Result<i64> {
        let res = sqlx::query(
            "UPDATE exploration_nodes
             SET state='open', completed_at=NULL, blocked_reason=NULL, unclaim_token=NULL
             WHERE exploration_id=$1 AND kind='intent' AND state='running'
               AND (last_heartbeat_at IS NULL OR last_heartbeat_at < now() - $2 * INTERVAL '1 second')",
        )
        .bind(self.exp_id)
        .bind(INTENT_CLAIM_TTL.as_secs_f64())
        .execute(&self.db.pool)
        .await?;
        Ok(res.rows_affected() as i64)
    }

    pub async fn reopen_intent(&self, id: i64) -> Result<bool> {
        let res = sqlx::query(
            "UPDATE exploration_nodes
             SET state='open', completed_at=NULL, blocked_reason=NULL
             WHERE id=$1 AND exploration_id=$2 AND kind='intent'
               AND state IN ('blocked','exhausted','stopped')",
        )
        .bind(id)
        .bind(self.exp_id)
        .execute(&self.db.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn reopen_blocked_intents(&self) -> Result<i64> {
        let res = sqlx::query(
            "UPDATE exploration_nodes SET state='open', completed_at=NULL, blocked_reason=NULL
             WHERE exploration_id=$1 AND kind='intent' AND state='blocked'",
        )
        .bind(self.exp_id)
        .execute(&self.db.pool)
        .await?;
        Ok(res.rows_affected() as i64)
    }

    pub async fn set_intent_state(&self, id: i64, state: &str) -> Result<()> {
        let terminal = matches!(state, "done" | "blocked" | "exhausted" | "stopped");
        sqlx::query(
            "UPDATE exploration_nodes
             SET state=$1, blocked_reason=NULL, content_version=content_version+1,
                 completed_at = CASE WHEN $4 THEN now() ELSE NULL END
             WHERE id=$2 AND exploration_id=$3 AND kind='intent'",
        )
        .bind(state)
        .bind(id)
        .bind(self.exp_id)
        .bind(terminal)
        .execute(&self.db.pool)
        .await?;
        Ok(())
    }

    pub async fn compare_and_set_intent_state(
        &self,
        id: i64,
        expected: &str,
        state: &str,
    ) -> Result<bool> {
        let terminal = matches!(state, "done" | "blocked" | "exhausted" | "stopped");
        let res = sqlx::query(
            "UPDATE exploration_nodes
             SET state=$1, blocked_reason=NULL, content_version=content_version+1,
                 completed_at = CASE WHEN $5 THEN now() ELSE NULL END
             WHERE id=$2 AND exploration_id=$3 AND kind='intent' AND state=$4",
        )
        .bind(state)
        .bind(id)
        .bind(self.exp_id)
        .bind(expected)
        .bind(terminal)
        .execute(&self.db.pool)
        .await?;
        Ok(res.rows_affected() == 1)
    }

    pub async fn soft_delete_intent(&self, id: i64, reason: &str) -> Result<String> {
        let mut tx = self.db.pool.begin().await?;
        let row = sqlx::query(
            "SELECT state, payload FROM exploration_nodes
             WHERE id=$1 AND exploration_id=$2 AND kind='intent' FOR UPDATE",
        )
        .bind(id)
        .bind(self.exp_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            return Err(DbError::NotFound("intent not found".to_string()));
        };
        let state: String = row.try_get(0)?;
        let payload: Value = row.try_get(1)?;
        if !matches!(state.as_str(), "running" | "paused" | "open") {
            return Err(DbError::IntentStateConflict(format!(
                "intent state {state} cannot be deleted"
            )));
        }
        sqlx::query(
            "UPDATE exploration_nodes
             SET state='deleted', delete_reason=$3, blocked_reason=NULL,
                 content_version=content_version+1, completed_at=now()
             WHERE id=$1 AND exploration_id=$2",
        )
        .bind(id)
        .bind(self.exp_id)
        .bind(reason)
        .execute(&mut *tx)
        .await?;

        sqlx::query("DELETE FROM side_question_sessions WHERE intent_id=$1")
            .bind(id)
            .execute(&mut *tx)
            .await?;

        let summary = payload
            .get("summary")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        tx.commit().await?;
        Ok(summary)
    }

    pub async fn cancel_intent(&self, id: i64) -> Result<IntentCleanup> {
        let mut out = IntentCleanup::default();
        let mut tx = self.db.pool.begin().await?;
        let exists: Option<i32> = sqlx::query_scalar(
            "SELECT 1 FROM exploration_nodes
             WHERE id=$1 AND exploration_id=$2 AND kind='intent' FOR UPDATE",
        )
        .bind(id)
        .bind(self.exp_id)
        .fetch_optional(&mut *tx)
        .await?;
        if exists.is_none() {
            return Err(DbError::NotFound("intent not found".to_string()));
        }

        let mut kind_map: HashMap<i64, String> = HashMap::new();
        let mut protected: HashSet<i64> = HashSet::new();
        let nrows = sqlx::query(
            "SELECT id, kind, state FROM exploration_nodes WHERE exploration_id=$1",
        )
        .bind(self.exp_id)
        .fetch_all(&mut *tx)
        .await?;
        for r in nrows {
            let nid: i64 = r.try_get(0)?;
            let k: String = r.try_get(1)?;
            let st: String = r.try_get(2)?;
            if k == KIND_GOAL || (k == KIND_FACT && st == STATE_ORIGIN) {
                protected.insert(nid);
            }
            kind_map.insert(nid, k);
        }

        let mut parents_of: HashMap<i64, Vec<i64>> = HashMap::new();
        let mut down_of: HashMap<i64, Vec<i64>> = HashMap::new();
        let erows = sqlx::query(
            "SELECT src_id, rel, dst_id FROM exploration_edges WHERE exploration_id=$1",
        )
        .bind(self.exp_id)
        .fetch_all(&mut *tx)
        .await?;
        for r in erows {
            let src: i64 = r.try_get(0)?;
            let rel: String = r.try_get(1)?;
            let dst: i64 = r.try_get(2)?;
            parents_of.entry(dst).or_default().push(src);
            if rel == REL_YIELDS || rel == REL_DERIVED_FROM {
                down_of.entry(src).or_default().push(dst);
            }
        }

        let mut del: HashSet<i64> = HashSet::from([id]);
        loop {
            let mut changed = false;
            let current: Vec<i64> = del.iter().copied().collect();
            for src in current {
                if let Some(children) = down_of.get(&src) {
                    for &dst in children {
                        if del.contains(&dst) || protected.contains(&dst) {
                            continue;
                        }
                        let exclusive = parents_of
                            .get(&dst)
                            .map(|ps| ps.iter().all(|p| del.contains(p)))
                            .unwrap_or(true);
                        if exclusive {
                            del.insert(dst);
                            changed = true;
                        }
                    }
                }
            }
            if !changed {
                break;
            }
        }

        let mut ids = Vec::with_capacity(del.len());
        let mut intent_ids = Vec::new();
        let mut finding_ids = Vec::new();
        for nid in del {
            ids.push(nid);
            match kind_map.get(&nid).map(String::as_str) {
                Some(KIND_INTENT) => {
                    intent_ids.push(nid);
                    out.intents += 1;
                }
                Some(KIND_FACT) => {
                    out.facts += 1;
                }
                Some(KIND_FINDING) => {
                    finding_ids.push(nid);
                    out.findings += 1;
                }
                _ => {}
            }
        }

        for iid in intent_ids {
            let buckets = intent_token_rollup(&mut tx, self.exp_id, iid).await?;
            let res = sqlx::query("DELETE FROM activity WHERE exploration_id=$1 AND node_id=$2")
                .bind(self.exp_id)
                .bind(iid)
                .execute(&mut *tx)
                .await?;
            out.activities += res.rows_affected() as i64;

            for b in buckets {
                let metadata = serde_json::json!({
                    "cancelled_intent_id": iid,
                    "token_day": b.day.format("%Y-%m-%d").to_string(),
                    "token_rollup": true,
                });
                sqlx::query(
                    "INSERT INTO activity(
                        exploration_id, worker, kind, summary, metadata,
                        input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, created_at)
                     VALUES ($1,'token-ledger','result',$2,$3,$4,$5,$6,$7,$8)",
                )
                .bind(self.exp_id)
                .bind(format!("Token metering for cancelled intent #{iid}"))
                .bind(metadata)
                .bind(b.usage.input_tokens)
                .bind(b.usage.output_tokens)
                .bind(b.usage.cache_read_tokens)
                .bind(b.usage.cache_write_tokens)
                .bind(b.day)
                .execute(&mut *tx)
                .await?;
            }

            sqlx::query("DELETE FROM side_question_sessions WHERE intent_id=$1")
                .bind(iid)
                .execute(&mut *tx)
                .await?;
        }

        for fid in finding_ids {
            sqlx::query("DELETE FROM findings WHERE node_id=$1")
                .bind(fid)
                .execute(&mut *tx)
                .await?;
        }

        let mut removed = 0usize;
        for nid in &ids {
            let res = sqlx::query(
                "DELETE FROM exploration_nodes WHERE id=$1 AND exploration_id=$2",
            )
            .bind(*nid)
            .bind(self.exp_id)
            .execute(&mut *tx)
            .await?;
            removed += res.rows_affected() as usize;
        }
        if removed != ids.len() {
            return Err(DbError::Conflict(
                "intent cleanup changed concurrently".to_string(),
            ));
        }
        tx.commit().await?;
        Ok(out)
    }

    pub async fn list_by_kind(&self, kind: &str, mut limit: i64) -> Result<Vec<Node>> {
        if limit <= 0 {
            limit = 500;
        }
        let sql = format!(
            "SELECT {NODE_COLS} FROM exploration_nodes
             WHERE exploration_id=$1 AND kind=$2 ORDER BY id DESC LIMIT $3"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(self.exp_id)
            .bind(kind)
            .bind(limit)
            .fetch_all(&self.db.pool)
            .await?;
        scan_nodes(&rows)
    }

    pub async fn list_by_kind_page(
        &self,
        kind: &str,
        before: i64,
        mut limit: i64,
    ) -> Result<(Vec<Node>, bool)> {
        if limit <= 0 {
            limit = 300;
        }
        let sql = format!(
            "SELECT {NODE_COLS} FROM exploration_nodes
             WHERE exploration_id=$1 AND kind=$2 AND ($3 <= 0 OR id < $3)
             ORDER BY id DESC LIMIT $4"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(self.exp_id)
            .bind(kind)
            .bind(before)
            .bind(limit + 1)
            .fetch_all(&self.db.pool)
            .await?;
        let mut nodes = scan_nodes(&rows)?;
        let has_more = nodes.len() as i64 > limit;
        if has_more {
            nodes.truncate(limit as usize);
        }
        Ok((nodes, has_more))
    }

    pub async fn list_all_by_kind(&self, kind: &str, page_size: i64) -> Result<Vec<Node>> {
        let mut all = Vec::new();
        let mut before = 0i64;
        loop {
            let (page, has_more) = self.list_by_kind_page(kind, before, page_size).await?;
            let last_id = page.last().map(|n| n.id).unwrap_or(0);
            all.extend(page);
            if !has_more || last_id <= 0 || (before > 0 && last_id >= before) {
                return Ok(all);
            }
            before = last_id;
        }
    }

    pub async fn list_by_kind_page_filtered(
        &self,
        kind: &str,
        before: i64,
        limit: i64,
        q: &str,
    ) -> Result<Vec<Node>> {
        let rows = if q.is_empty() {
            let sql = format!(
                "SELECT {NODE_COLS} FROM exploration_nodes
                 WHERE exploration_id=$1 AND kind=$2 AND ($3 <= 0 OR id < $3)
                 ORDER BY id DESC LIMIT $4"
            );
            sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
                .bind(self.exp_id)
                .bind(kind)
                .bind(before)
                .bind(limit + 1)
                .fetch_all(&self.db.pool)
                .await?
        } else {
            let sql = format!(
                "SELECT {NODE_COLS} FROM exploration_nodes
                 WHERE exploration_id=$1 AND kind=$2 AND ($3 <= 0 OR id < $3)
                   AND payload->>'summary' ILIKE $4
                 ORDER BY id DESC LIMIT $5"
            );
            sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
                .bind(self.exp_id)
                .bind(kind)
                .bind(before)
                .bind(format!("%{q}%"))
                .bind(limit + 1)
                .fetch_all(&self.db.pool)
                .await?
        };
        scan_nodes(&rows)
    }

    pub async fn count_by_kind_filtered(&self, kind: &str, q: &str) -> Result<i64> {
        let n: i64 = if q.is_empty() {
            sqlx::query_scalar(
                "SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind=$2",
            )
            .bind(self.exp_id)
            .bind(kind)
            .fetch_one(&self.db.pool)
            .await?
        } else {
            sqlx::query_scalar(
                "SELECT COUNT(*) FROM exploration_nodes
                 WHERE exploration_id=$1 AND kind=$2 AND payload->>'summary' ILIKE $3",
            )
            .bind(self.exp_id)
            .bind(kind)
            .bind(format!("%{q}%"))
            .fetch_one(&self.db.pool)
            .await?
        };
        Ok(n)
    }

    pub async fn count_finished_intents(&self) -> Result<i64> {
        let n: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM exploration_nodes
             WHERE exploration_id=$1 AND kind='intent' AND state IN ('done','blocked','exhausted')",
        )
        .bind(self.exp_id)
        .fetch_one(&self.db.pool)
        .await?;
        Ok(n)
    }

    pub async fn count_open_intents(&self) -> Result<i64> {
        let n: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM exploration_nodes
             WHERE exploration_id=$1 AND kind='intent' AND state='open'",
        )
        .bind(self.exp_id)
        .fetch_one(&self.db.pool)
        .await?;
        Ok(n)
    }

    pub async fn get_node(&self, id: i64) -> Result<Option<Node>> {
        let sql = format!(
            "SELECT {NODE_COLS} FROM exploration_nodes WHERE id=$1 AND exploration_id=$2"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(id)
            .bind(self.exp_id)
            .fetch_optional(&self.db.pool)
            .await?;
        row.as_ref().map(scan_node).transpose()
    }

    pub async fn nodes(&self, mut limit: i64) -> Result<Vec<Node>> {
        if limit <= 0 {
            limit = 2000;
        }
        let sql = format!(
            "SELECT {NODE_COLS} FROM exploration_nodes WHERE exploration_id=$1 ORDER BY id LIMIT $2"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(self.exp_id)
            .bind(limit)
            .fetch_all(&self.db.pool)
            .await?;
        scan_nodes(&rows)
    }

    pub async fn nodes_page(
        &self,
        f: &NodeFilter,
        mut page: i64,
        mut size: i64,
    ) -> Result<(Vec<Node>, i64)> {
        if page < 1 {
            page = 1;
        }
        if size <= 0 {
            size = 20;
        }
        if size > 200 {
            size = 200;
        }
        let offset = (page - 1) * size;

        let mut conds = vec!["exploration_id=$1".to_string()];
        let mut args: Vec<FilterArg> = vec![FilterArg::I64(self.exp_id)];
        if !f.kinds.is_empty() {
            let mut marks = Vec::with_capacity(f.kinds.len());
            for v in &f.kinds {
                args.push(FilterArg::Text(v.clone()));
                marks.push(format!("${}", args.len()));
            }
            conds.push(format!("kind IN ({})", marks.join(",")));
        }
        if !f.states.is_empty() {
            let mut marks = Vec::with_capacity(f.states.len());
            for v in &f.states {
                args.push(FilterArg::Text(v.clone()));
                marks.push(format!("${}", args.len()));
            }
            conds.push(format!("state IN ({})", marks.join(",")));
        }
        let q_trim = f.query.trim();
        if !q_trim.is_empty() {
            args.push(FilterArg::Text(format!("%{q_trim}%")));
            let mark = format!("${}", args.len());
            let mut ors = vec![
                format!("payload::text ILIKE {mark}"),
                format!("COALESCE(origin,'') ILIKE {mark}"),
            ];
            let id_str = q_trim.strip_prefix('#').unwrap_or(q_trim);
            if !id_str.is_empty() {
                if let Ok(id) = id_str.parse::<i64>() {
                    args.push(FilterArg::I64(id));
                    ors.push(format!("id = ${}", args.len()));
                }
            }
            conds.push(format!("({})", ors.join(" OR ")));
        }

        let where_clause = format!(" WHERE {}", conds.join(" AND "));
        let count_sql = format!("SELECT COUNT(*) FROM exploration_nodes{where_clause}");
        let mut count_q = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(count_sql.as_str()));
        for a in &args {
            count_q = match a {
                FilterArg::I64(v) => count_q.bind(*v),
                FilterArg::I32(v) => count_q.bind(*v),
                FilterArg::Text(s) => count_q.bind(s.as_str()),
            };
        }
        let total = count_q.fetch_one(&self.db.pool).await?;

        let order = if f.asc { "ASC" } else { "DESC" };
        let limit_idx = args.len() + 1;
        let offset_idx = args.len() + 2;
        let data_sql = format!(
            "SELECT {NODE_COLS} FROM exploration_nodes{where_clause} ORDER BY id {order} LIMIT ${limit_idx} OFFSET ${offset_idx}"
        );
        let mut data_q = sqlx::query(sqlx::AssertSqlSafe(data_sql.as_str()));
        for a in &args {
            data_q = match a {
                FilterArg::I64(v) => data_q.bind(*v),
                FilterArg::I32(v) => data_q.bind(*v),
                FilterArg::Text(s) => data_q.bind(s.as_str()),
            };
        }
        let rows = data_q.bind(size).bind(offset).fetch_all(&self.db.pool).await?;
        Ok((scan_nodes(&rows)?, total))
    }

    pub async fn nodes_by_ids(&self, ids: &[i64]) -> Result<Vec<Node>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let sql = format!(
            "SELECT {NODE_COLS} FROM exploration_nodes
             WHERE exploration_id=$1 AND id = ANY($2::bigint[]) ORDER BY id"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(self.exp_id)
            .bind(ids)
            .fetch_all(&self.db.pool)
            .await?;
        scan_nodes(&rows)
    }

    pub async fn edges_touching(&self, ids: &[i64]) -> Result<Vec<Edge>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let rows = sqlx::query(
            "SELECT src_id, rel, dst_id FROM exploration_edges
             WHERE exploration_id=$1 AND (src_id = ANY($2::bigint[]) OR dst_id = ANY($2::bigint[]))",
        )
        .bind(self.exp_id)
        .bind(ids)
        .fetch_all(&self.db.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(Edge {
                from: r.try_get(0)?,
                rel: r.try_get(1)?,
                to: r.try_get(2)?,
            });
        }
        Ok(out)
    }

    pub async fn edges(&self, mut limit: i64) -> Result<Vec<Edge>> {
        if limit <= 0 {
            limit = 5000;
        }
        let rows = sqlx::query(
            "SELECT src_id, rel, dst_id FROM exploration_edges WHERE exploration_id=$1 LIMIT $2",
        )
        .bind(self.exp_id)
        .bind(limit)
        .fetch_all(&self.db.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(Edge {
                from: r.try_get(0)?,
                rel: r.try_get(1)?,
                to: r.try_get(2)?,
            });
        }
        Ok(out)
    }

    pub async fn facts_yielded(&self, intent_id: i64) -> Result<Vec<i64>> {
        let rows = sqlx::query_scalar(
            "SELECT n.id
             FROM exploration_edges e
             JOIN exploration_nodes n ON n.id=e.dst_id AND n.exploration_id=e.exploration_id
             WHERE e.exploration_id=$1 AND e.src_id=$2 AND e.rel=$3 AND n.kind=$4
             ORDER BY n.id",
        )
        .bind(self.exp_id)
        .bind(intent_id)
        .bind(REL_YIELDS)
        .bind(KIND_FACT)
        .fetch_all(&self.db.pool)
        .await?;
        Ok(rows)
    }

    pub async fn finding_lineage(&self, node_id: i64) -> Result<(Vec<Node>, Vec<Edge>)> {
        let node_sql = format!(
            "WITH RECURSIVE anc(id) AS (
                SELECT $2::bigint
              UNION
                SELECT e.src_id
                FROM exploration_edges e
                JOIN anc ON e.dst_id = anc.id
                WHERE e.exploration_id = $1
            )
            SELECT {NODE_COLS}
            FROM exploration_nodes
            WHERE exploration_id = $1 AND id IN (SELECT id FROM anc)
            ORDER BY id"
        );
        let node_rows = sqlx::query(sqlx::AssertSqlSafe(node_sql.as_str()))
            .bind(self.exp_id)
            .bind(node_id)
            .fetch_all(&self.db.pool)
            .await?;
        let nodes = scan_nodes(&node_rows)?;
        if nodes.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }
        let edge_rows = sqlx::query(
            "WITH RECURSIVE anc(id) AS (
                SELECT $2::bigint
              UNION
                SELECT e.src_id
                FROM exploration_edges e
                JOIN anc ON e.dst_id = anc.id
                WHERE e.exploration_id = $1
            )
            SELECT src_id, rel, dst_id
            FROM exploration_edges
            WHERE exploration_id = $1
              AND src_id IN (SELECT id FROM anc)
              AND dst_id IN (SELECT id FROM anc)",
        )
        .bind(self.exp_id)
        .bind(node_id)
        .fetch_all(&self.db.pool)
        .await?;
        let mut edges = Vec::with_capacity(edge_rows.len());
        for r in edge_rows {
            edges.push(Edge {
                from: r.try_get(0)?,
                rel: r.try_get(1)?,
                to: r.try_get(2)?,
            });
        }
        Ok((nodes, edges))
    }

    pub async fn finding_intents(&self) -> Result<HashMap<i64, i64>> {
        let rows = sqlx::query(
            "SELECT e.dst_id, e.src_id
             FROM exploration_edges e
             JOIN exploration_nodes n ON n.id = e.dst_id AND n.exploration_id = e.exploration_id
             WHERE e.exploration_id=$1 AND e.rel=$2 AND n.kind='finding'",
        )
        .bind(self.exp_id)
        .bind(REL_YIELDS)
        .fetch_all(&self.db.pool)
        .await?;
        let mut out = HashMap::with_capacity(rows.len());
        for r in rows {
            out.insert(r.try_get(0)?, r.try_get(1)?);
        }
        Ok(out)
    }

    pub async fn fact_only_intents(&self, mut limit: i64) -> Result<Vec<FactOnlyIntent>> {
        if limit <= 0 {
            limit = 10;
        }
        let rows = sqlx::query(
            "SELECT i.id, COALESCE(i.payload->>'summary',''), count(*)
             FROM exploration_edges e
             JOIN exploration_nodes i ON i.id=e.src_id AND i.exploration_id=e.exploration_id
             JOIN exploration_nodes d ON d.id=e.dst_id AND d.exploration_id=e.exploration_id
             WHERE e.exploration_id=$1 AND e.rel=$2 AND d.kind=$3
               AND i.state IN ('done','blocked','exhausted','stopped')
               AND NOT EXISTS (
                 SELECT 1 FROM exploration_edges e2
                 JOIN exploration_nodes f ON f.id=e2.dst_id AND f.exploration_id=e2.exploration_id
                 WHERE e2.exploration_id=e.exploration_id AND e2.src_id=e.src_id
                   AND e2.rel=$2 AND f.kind='finding')
             GROUP BY i.id, 2
             ORDER BY i.id DESC
             LIMIT $4",
        )
        .bind(self.exp_id)
        .bind(REL_YIELDS)
        .bind(KIND_FACT)
        .bind(limit)
        .fetch_all(&self.db.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(FactOnlyIntent {
                intent_id: r.try_get(0)?,
                summary: r.try_get(1)?,
                facts: r.try_get(2)?,
            });
        }
        Ok(out)
    }

    pub async fn finding_intents_terminal(&self) -> Result<HashMap<i64, i64>> {
        let rows = sqlx::query(
            "SELECT e.dst_id, e.src_id
             FROM exploration_edges e
             JOIN exploration_nodes finding ON finding.id=e.dst_id AND finding.exploration_id=e.exploration_id
             JOIN exploration_nodes intent ON intent.id=e.src_id AND intent.exploration_id=e.exploration_id
             WHERE e.exploration_id=$1 AND e.rel=$2 AND finding.kind='finding'
               AND intent.kind='intent' AND intent.state IN ('done','blocked','exhausted','stopped')",
        )
        .bind(self.exp_id)
        .bind(REL_YIELDS)
        .fetch_all(&self.db.pool)
        .await?;
        let mut out = HashMap::with_capacity(rows.len());
        for r in rows {
            out.insert(r.try_get(0)?, r.try_get(1)?);
        }
        Ok(out)
    }

    pub async fn frontier(&self, mut limit: i64) -> Result<Vec<Node>> {
        if limit <= 0 {
            limit = 50;
        }
        let sql = format!(
            "SELECT {NODE_COLS} FROM exploration_nodes
             WHERE exploration_id=$1 AND kind='intent' AND state='open'
             ORDER BY priority DESC, id ASC LIMIT $2"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(self.exp_id)
            .bind(limit)
            .fetch_all(&self.db.pool)
            .await?;
        scan_nodes(&rows)
    }

    pub async fn has_active_intent(&self) -> Result<bool> {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM exploration_nodes
             WHERE exploration_id=$1 AND kind='intent' AND state IN ('open','running'))",
        )
        .bind(self.exp_id)
        .fetch_one(&self.db.pool)
        .await?;
        Ok(exists)
    }

    pub async fn has_open_goal(&self) -> Result<bool> {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM exploration_nodes
             WHERE exploration_id=$1 AND kind='goal' AND state='open')",
        )
        .bind(self.exp_id)
        .fetch_one(&self.db.pool)
        .await?;
        Ok(exists)
    }

    pub async fn open_goal_fingerprint(&self) -> Result<String> {
        let ids: Vec<i64> = sqlx::query_scalar(
            "SELECT id FROM exploration_nodes
             WHERE exploration_id=$1 AND kind='goal' AND state='open' ORDER BY id",
        )
        .bind(self.exp_id)
        .fetch_all(&self.db.pool)
        .await?;
        Ok(ids
            .into_iter()
            .map(|id| id.to_string())
            .collect::<Vec<_>>()
            .join(","))
    }

    pub async fn claim_intent(&self, id: i64, owner: &str) -> Result<bool> {
        let tok = self.claim_intent_token(id, owner).await?;
        Ok(!tok.is_empty())
    }

    pub async fn claim_intent_token(&self, id: i64, owner: &str) -> Result<String> {
        let token = new_unclaim_token();
        let sql = format!(
            "UPDATE exploration_nodes SET state='running', owner=$1, unclaim_token=$4, last_heartbeat_at=now()
             WHERE id=$2 AND exploration_id=$3 AND kind='intent' AND state='open' AND {INTENT_READY_SQL}"
        );
        let res = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(owner)
            .bind(id)
            .bind(self.exp_id)
            .bind(&token)
            .execute(&self.db.pool)
            .await?;
        if res.rows_affected() != 1 {
            Ok(String::new())
        } else {
            Ok(token)
        }
    }

    pub async fn claim_paused_intent_token(&self, id: i64) -> Result<String> {
        let token = new_unclaim_token();
        let res = sqlx::query(
            "UPDATE exploration_nodes
             SET state='running', blocked_reason=NULL, content_version=content_version+1,
                 completed_at=NULL, unclaim_token=$3, last_heartbeat_at=now()
             WHERE id=$1 AND exploration_id=$2 AND kind='intent' AND state='paused'",
        )
        .bind(id)
        .bind(self.exp_id)
        .bind(&token)
        .execute(&self.db.pool)
        .await?;
        if res.rows_affected() != 1 {
            Ok(String::new())
        } else {
            Ok(token)
        }
    }

    pub async fn heartbeat_intent_claim(&self, id: i64, token: &str) -> Result<()> {
        let res = sqlx::query(
            "UPDATE exploration_nodes SET last_heartbeat_at=now()
             WHERE id=$1 AND exploration_id=$2 AND kind='intent' AND state='running' AND unclaim_token=$3",
        )
        .bind(id)
        .bind(self.exp_id)
        .bind(token)
        .execute(&self.db.pool)
        .await?;
        if res.rows_affected() != 1 {
            return Err(DbError::IntentClaimLost(format!(
                "heartbeat for intent {id} rejected"
            )));
        }
        Ok(())
    }

    pub async fn settle_intent_claim(&self, id: i64, token: &str, state: &str) -> Result<()> {
        let terminal = matches!(state, "done" | "blocked" | "exhausted" | "stopped");
        let res = sqlx::query(
            "UPDATE exploration_nodes
             SET state=$1, blocked_reason=NULL, content_version=content_version+1,
                 completed_at = CASE WHEN $5 THEN now() ELSE NULL END, unclaim_token=NULL
             WHERE id=$2 AND exploration_id=$3 AND kind='intent' AND state='running' AND unclaim_token=$4",
        )
        .bind(state)
        .bind(id)
        .bind(self.exp_id)
        .bind(token)
        .bind(terminal)
        .execute(&self.db.pool)
        .await?;
        self.settle_intent_claim_result(id, token, res.rows_affected())
            .await
    }

    pub async fn settle_intent_claim_blocked(
        &self,
        id: i64,
        token: &str,
        reason: &str,
    ) -> Result<()> {
        let res = sqlx::query(
            "UPDATE exploration_nodes
             SET state='blocked', blocked_reason=NULLIF($1,''), completed_at=now(), unclaim_token=NULL
             WHERE id=$2 AND exploration_id=$3 AND kind='intent' AND state='running' AND unclaim_token=$4",
        )
        .bind(reason)
        .bind(id)
        .bind(self.exp_id)
        .bind(token)
        .execute(&self.db.pool)
        .await?;
        self.settle_intent_claim_result(id, token, res.rows_affected())
            .await
    }

    async fn settle_intent_claim_result(
        &self,
        id: i64,
        token: &str,
        rows_affected: u64,
    ) -> Result<()> {
        if rows_affected == 1 {
            return Ok(());
        }
        let current: Option<Option<String>> = sqlx::query_scalar(
            "SELECT unclaim_token FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='intent'",
        )
        .bind(id)
        .bind(self.exp_id)
        .fetch_optional(&self.db.pool)
        .await?;
        if let Some(Some(cur)) = current {
            if cur == token {
                return Err(DbError::IntentStateConflict(format!(
                    "intent {id} is no longer in the running state"
                )));
            }
        }
        Err(DbError::IntentClaimLost(format!(
            "result write for intent {id} rejected"
        )))
    }

    pub async fn stats(&self) -> Result<HashMap<String, i64>> {
        let rows = sqlx::query(
            "SELECT kind, count(*) FROM exploration_nodes WHERE exploration_id=$1 GROUP BY kind",
        )
        .bind(self.exp_id)
        .fetch_all(&self.db.pool)
        .await?;
        let mut out = HashMap::with_capacity(rows.len());
        for r in rows {
            out.insert(r.try_get(0)?, r.try_get(1)?);
        }
        Ok(out)
    }

    pub async fn append_activity(&self, a: &Activity) -> Result<i64> {
        self.append_activity_conn(&self.db.pool, a).await
    }

    /// Appends one task-scoped operator message, keyed by request_id. The
    /// transaction lock serializes concurrent retries for the same task/key.
    pub async fn append_operator_activity_once(
        &self,
        task_id: i64,
        request_id: &str,
        intent_id: i64,
        mode: OperatorActivityMode,
        a: &Activity,
    ) -> Result<OperatorActivityInsert> {
        let mut tx = self.db.pool.begin().await?;
        let lock_key = format!("apex-operator-activity:{}:{request_id}", self.exp_id);
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(lock_key)
            .execute(&mut *tx)
            .await?;

        // Validate the current task and intent state before treating a retry
        // as a duplicate. In particular, a paused reply must not be accepted
        // after the task or intent has resumed or otherwise changed state.
        let eligible = sqlx::query_scalar::<_, i64>(
            "SELECT n.id FROM tasks t JOIN exploration_nodes n ON n.exploration_id=t.exploration_id
             WHERE t.id=$1 AND t.exploration_id=$2 AND n.id=$3 AND n.kind='intent'
               AND t.status NOT IN ('done','failed','timeout')
               AND (($4 AND (n.state='paused' OR (t.paused AND n.state='running')))
                    OR (NOT $4 AND NOT t.paused AND n.state='running'))
             FOR SHARE OF t,n",
        )
        .bind(task_id)
        .bind(self.exp_id)
        .bind(intent_id)
        .bind(mode == OperatorActivityMode::Paused)
        .fetch_optional(&mut *tx)
        .await?;
        if eligible.is_none() || a.node_id != Some(intent_id) {
            return Ok(OperatorActivityInsert::StateChanged);
        }

        let existing = sqlx::query(
            "SELECT id, node_id, summary, metadata->>'intent_id', metadata->>'reply_mode'
             FROM activity
             WHERE exploration_id=$1 AND worker='operator' AND kind='user'
               AND metadata->>'request_id'=$2
             ORDER BY id LIMIT 1",
        )
        .bind(self.exp_id)
        .bind(request_id)
        .fetch_optional(&mut *tx)
        .await?;

        if let Some(row) = existing {
            let id: i64 = row.try_get(0)?;
            let node_id: Option<i64> = row.try_get(1)?;
            let summary: Option<String> = row.try_get(2)?;
            let existing_intent_id: Option<String> = row.try_get(3)?;
            let existing_mode: Option<String> = row.try_get(4)?;
            let expected_mode = match mode {
                OperatorActivityMode::Running => "running",
                OperatorActivityMode::Paused => "paused",
            };
            if existing_mode.as_deref() != Some(expected_mode) {
                tx.commit().await?;
                return Ok(OperatorActivityInsert::StateChanged);
            }
            let expected_node_id = a.node_id;
            let same = node_id == expected_node_id
                && summary.as_deref().unwrap_or_default() == a.summary
                && existing_intent_id.as_deref() == Some(intent_id.to_string().as_str());
            if !same {
                tx.commit().await?;
                return Ok(OperatorActivityInsert::Conflict);
            }
            tx.commit().await?;
            return Ok(OperatorActivityInsert::Duplicate(id));
        }

        let id = self.append_activity_tx(&mut tx, a).await?;
        tx.commit().await?;
        Ok(OperatorActivityInsert::Inserted(id))
    }

    pub(crate) async fn append_activity_tx(
        &self,
        tx: &mut PgConnection,
        a: &Activity,
    ) -> Result<i64> {
        self.append_activity_conn(tx, a).await
    }

    async fn append_activity_conn<'c, E>(&self, exec: E, a: &Activity) -> Result<i64>
    where
        E: sqlx::Executor<'c, Database = sqlx::Postgres>,
    {
        let metadata = if a.metadata.is_null() {
            serde_json::json!({})
        } else {
            a.metadata.clone()
        };
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO activity(exploration_id, node_id, worker, kind, tool, tool_use_id, is_error, summary, detail, metadata, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, main_seg)
             VALUES ($1,$2,NULLIF($3,''),NULLIF($4,''),NULLIF($5,''),NULLIF($6,''),$7,NULLIF($8,''),NULLIF($9,''),$10,$11,$12,$13,$14,$15)
             RETURNING id",
        )
        .bind(self.exp_id)
        .bind(a.node_id)
        .bind(utf8_clean(&a.worker))
        .bind(utf8_clean(&a.kind))
        .bind(utf8_clean(&a.tool))
        .bind(utf8_clean(&a.tool_use_id))
        .bind(a.is_error)
        .bind(utf8_clean(&a.summary))
        .bind(utf8_clean(&a.detail))
        .bind(metadata)
        .bind(a.input_tokens)
        .bind(a.output_tokens)
        .bind(a.cache_read_tokens)
        .bind(a.cache_write_tokens)
        .bind(a.main_seg)
        .fetch_one(exec)
        .await?;
        Ok(id)
    }

    pub async fn token_total(&self) -> Result<TokenUsage> {
        let row = sqlx::query(
            "SELECT
                COALESCE(SUM(input_tokens),0)::int, COALESCE(SUM(output_tokens),0)::int,
                COALESCE(SUM(cache_read_tokens),0)::int, COALESCE(SUM(cache_write_tokens),0)::int
             FROM activity WHERE exploration_id=$1 AND kind='result'",
        )
        .bind(self.exp_id)
        .fetch_one(&self.db.pool)
        .await?;
        Ok(TokenUsage {
            worker: String::new(),
            input_tokens: row.try_get(0)?,
            output_tokens: row.try_get(1)?,
            cache_read_tokens: row.try_get(2)?,
            cache_write_tokens: row.try_get(3)?,
        })
    }

    pub async fn token_stats_by_worker(&self) -> Result<Vec<TokenUsage>> {
        let rows = sqlx::query(
            "SELECT COALESCE(worker,''),
                    COALESCE(SUM(input_tokens),0)::int, COALESCE(SUM(output_tokens),0)::int,
                    COALESCE(SUM(cache_read_tokens),0)::int, COALESCE(SUM(cache_write_tokens),0)::int
             FROM activity WHERE exploration_id=$1 AND kind='result'
             GROUP BY worker ORDER BY worker",
        )
        .bind(self.exp_id)
        .fetch_all(&self.db.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(TokenUsage {
                worker: r.try_get(0)?,
                input_tokens: r.try_get(1)?,
                output_tokens: r.try_get(2)?,
                cache_read_tokens: r.try_get(3)?,
                cache_write_tokens: r.try_get(4)?,
            });
        }
        Ok(out)
    }

    pub async fn token_stats_by_session(&self) -> Result<Vec<SessionTokenUsage>> {
        let rows = sqlx::query(
            "SELECT
                CASE
                    WHEN COALESCE(a.worker,'')='mainagent' THEN 'main:' || COALESCE(a.main_seg,0)::text
                    WHEN COALESCE(a.worker,'')='planner' THEN 'plan'
                    WHEN n.id IS NOT NULL THEN 'intent:' || n.id::text
                    ELSE ''
                END AS session_key,
                COALESCE(SUM(a.input_tokens),0)::int, COALESCE(SUM(a.output_tokens),0)::int,
                COALESCE(SUM(a.cache_read_tokens),0)::int, COALESCE(SUM(a.cache_write_tokens),0)::int
             FROM activity a
             LEFT JOIN exploration_nodes n
               ON n.id=a.node_id AND n.exploration_id=a.exploration_id AND n.kind='intent'
             WHERE a.exploration_id=$1 AND a.kind='result'
               AND (COALESCE(a.worker,'') IN ('mainagent','planner') OR n.id IS NOT NULL)
             GROUP BY session_key
             ORDER BY session_key",
        )
        .bind(self.exp_id)
        .fetch_all(&self.db.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(SessionTokenUsage {
                session: r.try_get(0)?,
                input_tokens: r.try_get(1)?,
                output_tokens: r.try_get(2)?,
                cache_read_tokens: r.try_get(3)?,
                cache_write_tokens: r.try_get(4)?,
            });
        }
        Ok(out)
    }

    pub async fn activity_list(
        &self,
        node_id: Option<i64>,
        since_id: i64,
        mut limit: i64,
    ) -> Result<(Vec<Activity>, i64)> {
        if limit <= 0 {
            limit = 300;
        }
        let cols = "id, node_id, COALESCE(worker,''), COALESCE(kind,''), COALESCE(tool,''), COALESCE(tool_use_id,''), is_error, COALESCE(summary,''), metadata, created_at, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, main_seg";
        let rows = if let Some(nid) = node_id {
            let sql = format!(
                "SELECT {cols} FROM activity WHERE exploration_id=$1 AND node_id=$2 AND id>$3 ORDER BY id LIMIT $4"
            );
            sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
                .bind(self.exp_id)
                .bind(nid)
                .bind(since_id)
                .bind(limit)
                .fetch_all(&self.db.pool)
                .await?
        } else {
            let sql = format!(
                "SELECT {cols} FROM activity WHERE exploration_id=$1 AND id>$2 ORDER BY id LIMIT $3"
            );
            sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
                .bind(self.exp_id)
                .bind(since_id)
                .bind(limit)
                .fetch_all(&self.db.pool)
                .await?
        };
        let mut out = Vec::with_capacity(rows.len());
        let mut cursor = since_id;
        for r in rows {
            let a = scan_activity_list_row(&r)?;
            if a.id > cursor {
                cursor = a.id;
            }
            out.push(a);
        }
        Ok((out, cursor))
    }

    pub async fn activity_containing_evidence(
        &self,
        node_id: i64,
        lines: &[String],
    ) -> Result<Option<(i64, DateTime<Utc>)>> {
        if node_id <= 0 || lines.is_empty() {
            return Ok(None);
        }
        let row = sqlx::query(
            "SELECT id, created_at FROM activity a
             WHERE exploration_id=$1 AND node_id=$2
               AND EXISTS (SELECT 1 FROM unnest($3::text[]) AS line
                           WHERE strpos(COALESCE(a.detail,''), line) > 0
                              OR strpos(COALESCE(a.summary,''), line) > 0)
             ORDER BY id DESC LIMIT 1",
        )
        .bind(self.exp_id)
        .bind(node_id)
        .bind(lines)
        .fetch_optional(&self.db.pool)
        .await?;
        match row {
            Some(r) => Ok(Some((r.try_get(0)?, r.try_get(1)?))),
            None => Ok(None),
        }
    }

    pub async fn tool_result_activity_containing_evidence(
        &self,
        node_id: i64,
        lines: &[String],
        quoted: &[String],
    ) -> Result<(i64, DateTime<Utc>, bool, bool, bool)> {
        if node_id <= 0 || lines.is_empty() {
            return Ok((0, DateTime::<Utc>::default(), false, false, false));
        }
        let rows = sqlx::query(
            "SELECT id, created_at,
                    array_to_string(ARRAY(SELECT line FROM unnest($3::text[]) AS line
                                          WHERE strpos(COALESCE(a.detail,''), line) > 0
                                             OR strpos(COALESCE(a.summary,''), line) > 0), E'\\n')
             FROM activity a
             WHERE exploration_id=$1 AND node_id=$2 AND kind='tool_result'
               AND EXISTS (SELECT 1 FROM unnest($3::text[]) AS line
                           WHERE strpos(COALESCE(a.detail,''), line) > 0
                              OR strpos(COALESCE(a.summary,''), line) > 0)
             ORDER BY id DESC LIMIT $4",
        )
        .bind(self.exp_id)
        .bind(node_id)
        .bind(lines)
        .bind(EVIDENCE_MAX_TOOL_RESULTS)
        .fetch_all(&self.db.pool)
        .await?;

        if rows.is_empty() {
            return Ok((0, DateTime::<Utc>::default(), false, false, false));
        }

        struct ResRow {
            id: i64,
            created_at: DateTime<Utc>,
            matched: Vec<String>,
        }
        let mut results = Vec::with_capacity(rows.len());
        for r in rows {
            let matched_str: String = r.try_get(2)?;
            results.push(ResRow {
                id: r.try_get(0)?,
                created_at: r.try_get(1)?,
                matched: matched_str.split('\n').map(|s| s.to_string()).collect(),
            });
        }

        let (inputs, complete) = self.tool_inputs_quoting(results[0].id, lines).await?;
        if !complete {
            return Ok((0, DateTime::<Utc>::default(), false, true, false));
        }
        let mut echoed = false;
        let mut incomplete = false;
        for r in results {
            if lines_in_tool_inputs(&r.matched, &inputs, r.id) {
                echoed = true;
                continue;
            }
            if self.tool_result_contains_quoted_lines(r.id, quoted).await? {
                return Ok((r.id, r.created_at, true, false, false));
            }
            incomplete = true;
        }
        Ok((
            0,
            DateTime::<Utc>::default(),
            false,
            echoed && !incomplete,
            incomplete,
        ))
    }

    pub async fn tool_result_contains_quoted_lines(
        &self,
        activity_id: i64,
        quoted: &[String],
    ) -> Result<bool> {
        let row = sqlx::query(
            "SELECT COALESCE(summary,''), COALESCE(detail,'') FROM activity
             WHERE exploration_id=$1 AND id=$2 AND kind='tool_result'",
        )
        .bind(self.exp_id)
        .bind(activity_id)
        .fetch_optional(&self.db.pool)
        .await?;
        let Some(r) = row else {
            return Ok(false);
        };
        let summary: String = r.try_get(0)?;
        let detail: String = r.try_get(1)?;
        Ok(evidence_lines_in(&detail, quoted) || evidence_lines_in(&summary, quoted))
    }

    async fn tool_inputs_quoting(
        &self,
        before_id: i64,
        lines: &[String],
    ) -> Result<(Vec<ToolInput>, bool)> {
        let anchors: Vec<String> = lines.iter().map(|l| json_safe_run(l)).collect();
        let rows = sqlx::query(
            "SELECT id, COALESCE(detail,'') FROM activity a
             WHERE exploration_id=$1 AND kind='tool_use' AND id < $2
               AND EXISTS (SELECT 1 FROM unnest($3::text[]) AS anchor WHERE strpos(COALESCE(a.detail,''), anchor) > 0)
             ORDER BY id DESC LIMIT $4",
        )
        .bind(self.exp_id)
        .bind(before_id)
        .bind(&anchors)
        .bind(EVIDENCE_MAX_TOOL_INPUTS + 1)
        .fetch_all(&self.db.pool)
        .await?;
        if rows.len() as i64 > EVIDENCE_MAX_TOOL_INPUTS {
            return Ok((Vec::new(), false));
        }
        let mut inputs = Vec::with_capacity(rows.len());
        for r in rows {
            let id: i64 = r.try_get(0)?;
            let detail: String = r.try_get(1)?;
            let text = format!("{detail}\n{}", json_strings(&detail));
            inputs.push(ToolInput { id, text });
        }
        Ok((inputs, true))
    }

    pub async fn activity_matches_provenance(
        &self,
        activity_id: i64,
        want_operator: bool,
    ) -> Result<bool> {
        if activity_id <= 0 {
            return Ok(false);
        }
        let sql = if want_operator {
            "SELECT EXISTS(SELECT 1 FROM activity WHERE exploration_id=$1 AND id=$2 AND worker='user' AND kind='user')"
        } else {
            "SELECT EXISTS(SELECT 1 FROM activity WHERE exploration_id=$1 AND id=$2 AND kind='tool_result')"
        };
        let ok: bool = sqlx::query_scalar(sql)
            .bind(self.exp_id)
            .bind(activity_id)
            .fetch_one(&self.db.pool)
            .await?;
        Ok(ok)
    }

    pub async fn operator_activity_containing_quote(
        &self,
        node_id: i64,
        quote: &str,
    ) -> Result<i64> {
        if node_id <= 0 || quote.is_empty() {
            return Ok(0);
        }
        let id: Option<i64> = sqlx::query_scalar(
            "SELECT id FROM activity
             WHERE exploration_id=$1 AND node_id=$2 AND worker='user' AND kind='user'
               AND (strpos(summary,$3)>0 OR strpos(detail,$3)>0)
             ORDER BY id DESC LIMIT 1",
        )
        .bind(self.exp_id)
        .bind(node_id)
        .bind(quote)
        .fetch_optional(&self.db.pool)
        .await?;
        Ok(id.unwrap_or(0))
    }

    pub async fn activity_list_for_terminal_intent(
        &self,
        node_id: i64,
        since_id: i64,
        mut limit: i64,
    ) -> Result<(Vec<Activity>, i64)> {
        if limit <= 0 {
            limit = 300;
        }
        let rows = sqlx::query(
            "SELECT a.id, a.node_id, COALESCE(a.worker,''), COALESCE(a.kind,''),
                    COALESCE(a.tool,''), COALESCE(a.tool_use_id,''), a.is_error, COALESCE(a.summary,''),
                    a.created_at, a.input_tokens, a.output_tokens, a.cache_read_tokens, a.cache_write_tokens
             FROM activity a
             JOIN exploration_nodes n ON n.id=a.node_id AND n.exploration_id=a.exploration_id
             WHERE a.exploration_id=$1 AND a.node_id=$2 AND a.id>$3
               AND n.kind='intent' AND n.state IN ('done','blocked','exhausted','stopped')
               AND a.kind NOT IN ('thinking','usage')
             ORDER BY a.id LIMIT $4",
        )
        .bind(self.exp_id)
        .bind(node_id)
        .bind(since_id)
        .bind(limit)
        .fetch_all(&self.db.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        let mut cursor = since_id;
        for r in rows {
            let a = Activity {
                id: r.try_get(0)?,
                node_id: r.try_get(1)?,
                worker: r.try_get(2)?,
                kind: r.try_get(3)?,
                tool: r.try_get(4)?,
                tool_use_id: r.try_get(5)?,
                is_error: r.try_get(6)?,
                summary: r.try_get(7)?,
                created_at: r.try_get(8)?,
                input_tokens: r.try_get(9)?,
                output_tokens: r.try_get(10)?,
                cache_read_tokens: r.try_get(11)?,
                cache_write_tokens: r.try_get(12)?,
                ..Default::default()
            };
            if a.id > cursor {
                cursor = a.id;
            }
            out.push(a);
        }
        Ok((out, cursor))
    }

    pub async fn activity_page(
        &self,
        f: &ActivitySessionFilter,
        before: i64,
        mut limit: i64,
    ) -> Result<(Vec<Activity>, bool)> {
        if limit <= 0 {
            limit = 200;
        }
        let cols = "id, node_id, COALESCE(worker,''), COALESCE(kind,''), COALESCE(tool,''), COALESCE(tool_use_id,''), is_error, COALESCE(summary,''), metadata, created_at, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, main_seg";
        let (cond, cargs) = f.cond(2);
        let before_idx = 2 + cargs.len();
        let limit_idx = before_idx + 1;
        let sql = format!(
            "SELECT {cols} FROM activity WHERE exploration_id=$1{cond} AND (${before_idx} <= 0 OR id < ${before_idx})
             ORDER BY id DESC LIMIT ${limit_idx}"
        );
        let mut q = sqlx::query(sqlx::AssertSqlSafe(sql.as_str())).bind(self.exp_id);
        for a in cargs {
            q = match a {
                FilterArg::I64(v) => q.bind(v),
                FilterArg::I32(v) => q.bind(v),
                FilterArg::Text(s) => q.bind(s),
            };
        }
        let rows = q.bind(before).bind(limit + 1).fetch_all(&self.db.pool).await?;
        let has_more = rows.len() as i64 > limit;
        let take = if has_more { limit as usize } else { rows.len() };
        let mut out = Vec::with_capacity(take);
        for r in rows[..take].iter().rev() {
            out.push(scan_activity_list_row(r)?);
        }
        Ok((out, has_more))
    }

    pub async fn activity_page_for_terminal_intent(
        &self,
        node_id: i64,
        before: i64,
        mut limit: i64,
    ) -> Result<(Vec<Activity>, bool)> {
        if limit <= 0 {
            limit = 200;
        }
        let rows = sqlx::query(
            "SELECT a.id, a.node_id, COALESCE(a.worker,''), COALESCE(a.kind,''),
                    COALESCE(a.tool,''), COALESCE(a.tool_use_id,''), a.is_error, COALESCE(a.summary,''),
                    a.created_at, a.input_tokens, a.output_tokens, a.cache_read_tokens, a.cache_write_tokens
             FROM activity a
             JOIN exploration_nodes n ON n.id=a.node_id AND n.exploration_id=a.exploration_id
             WHERE a.exploration_id=$1 AND a.node_id=$2
               AND n.kind='intent' AND n.state IN ('done','blocked','exhausted','stopped')
               AND a.kind NOT IN ('thinking','usage')
               AND ($3 <= 0 OR a.id < $3)
             ORDER BY a.id DESC LIMIT $4",
        )
        .bind(self.exp_id)
        .bind(node_id)
        .bind(before)
        .bind(limit + 1)
        .fetch_all(&self.db.pool)
        .await?;

        let has_more = rows.len() as i64 > limit;
        let take = if has_more { limit as usize } else { rows.len() };
        let mut out = Vec::with_capacity(take);
        for r in rows[..take].iter().rev() {
            out.push(Activity {
                id: r.try_get(0)?,
                node_id: r.try_get(1)?,
                worker: r.try_get(2)?,
                kind: r.try_get(3)?,
                tool: r.try_get(4)?,
                tool_use_id: r.try_get(5)?,
                is_error: r.try_get(6)?,
                summary: r.try_get(7)?,
                created_at: r.try_get(8)?,
                input_tokens: r.try_get(9)?,
                output_tokens: r.try_get(10)?,
                cache_read_tokens: r.try_get(11)?,
                cache_write_tokens: r.try_get(12)?,
                ..Default::default()
            });
        }
        Ok((out, has_more))
    }

    pub async fn activity_max_id(&self) -> Result<i64> {
        let max: Option<i64> =
            sqlx::query_scalar("SELECT MAX(id) FROM activity WHERE exploration_id=$1")
                .bind(self.exp_id)
                .fetch_one(&self.db.pool)
                .await?;
        Ok(max.unwrap_or(0))
    }

    pub async fn current_main_seg(&self) -> Result<i32> {
        let seg: i32 = sqlx::query_scalar(
            "SELECT COALESCE(MAX(seq),0)::int FROM main_sessions WHERE exploration_id=$1",
        )
        .bind(self.exp_id)
        .fetch_one(&self.db.pool)
        .await?;
        Ok(seg)
    }

    pub async fn list_main_sessions(&self) -> Result<Vec<MainSession>> {
        let rows = sqlx::query(
            "SELECT seq, created_at FROM main_sessions WHERE exploration_id=$1 ORDER BY seq DESC",
        )
        .bind(self.exp_id)
        .fetch_all(&self.db.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len() + 1);
        for r in rows {
            out.push(MainSession {
                seq: r.try_get(0)?,
                created_at: r.try_get(1)?,
            });
        }
        out.push(MainSession {
            seq: 0,
            created_at: DateTime::<Utc>::default(),
        });
        Ok(out)
    }

    pub async fn new_main_session(&self) -> Result<MainSession> {
        let row = sqlx::query(
            "INSERT INTO main_sessions(exploration_id, seq)
             VALUES ($1, COALESCE((SELECT MAX(seq) FROM main_sessions WHERE exploration_id=$1),0)+1)
             RETURNING seq, created_at",
        )
        .bind(self.exp_id)
        .fetch_one(&self.db.pool)
        .await?;
        Ok(MainSession {
            seq: row.try_get(0)?,
            created_at: row.try_get(1)?,
        })
    }

    pub async fn activity_detail(&self, id: i64) -> Result<String> {
        let d: Option<Option<String>> = sqlx::query_scalar(
            "SELECT detail FROM activity WHERE id=$1 AND exploration_id=$2",
        )
        .bind(id)
        .bind(self.exp_id)
        .fetch_optional(&self.db.pool)
        .await?;
        Ok(d.flatten().unwrap_or_default())
    }

    pub async fn activity_trace(&self, node_id: i64, mut limit: i64) -> Result<Vec<Activity>> {
        if limit <= 0 {
            limit = 500;
        }
        let sql = format!(
            "SELECT {TRACE_COLS} FROM activity
             WHERE exploration_id=$1 AND node_id=$2 AND kind NOT IN ('thinking','usage')
             ORDER BY id LIMIT $3"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(self.exp_id)
            .bind(node_id)
            .bind(limit)
            .fetch_all(&self.db.pool)
            .await?;
        scan_trace(&rows)
    }

    pub async fn activity_trace_for_terminal_intent(
        &self,
        node_id: i64,
        mut limit: i64,
    ) -> Result<Vec<Activity>> {
        if limit <= 0 {
            limit = 500;
        }
        let rows = sqlx::query(
            "SELECT a.id, a.node_id, COALESCE(a.worker,''), COALESCE(a.kind,''), COALESCE(a.tool,''), a.is_error, COALESCE(a.summary,'')
             FROM activity a
             JOIN exploration_nodes n ON n.id=a.node_id AND n.exploration_id=a.exploration_id
             WHERE a.exploration_id=$1 AND a.node_id=$2 AND n.kind='intent'
               AND n.state IN ('done','blocked','exhausted','stopped')
               AND a.kind NOT IN ('thinking','usage')
             ORDER BY a.id LIMIT $3",
        )
        .bind(self.exp_id)
        .bind(node_id)
        .bind(limit)
        .fetch_all(&self.db.pool)
        .await?;
        scan_trace(&rows)
    }

    pub async fn activity_trace_search(
        &self,
        node_id: Option<i64>,
        q: &str,
        mut limit: i64,
    ) -> Result<Vec<Activity>> {
        if limit <= 0 {
            limit = 100;
        }
        let like = format!("%{q}%");
        let rows = if let Some(nid) = node_id {
            let sql = format!(
                "SELECT {TRACE_COLS} FROM activity
                 WHERE exploration_id=$1 AND node_id=$2 AND kind NOT IN ('thinking','usage')
                   AND (summary ILIKE $3 OR detail ILIKE $3)
                 ORDER BY id LIMIT $4"
            );
            sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
                .bind(self.exp_id)
                .bind(nid)
                .bind(&like)
                .bind(limit)
                .fetch_all(&self.db.pool)
                .await?
        } else {
            let sql = format!(
                "SELECT {TRACE_COLS} FROM activity
                 WHERE exploration_id=$1 AND node_id IS NOT NULL AND kind NOT IN ('thinking','usage')
                   AND (summary ILIKE $2 OR detail ILIKE $2)
                 ORDER BY id LIMIT $3"
            );
            sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
                .bind(self.exp_id)
                .bind(&like)
                .bind(limit)
                .fetch_all(&self.db.pool)
                .await?
        };
        scan_trace(&rows)
    }

    pub async fn activity_trace_search_for_terminal_intent(
        &self,
        node_id: i64,
        q: &str,
        mut limit: i64,
    ) -> Result<Vec<Activity>> {
        if limit <= 0 {
            limit = 100;
        }
        let like = format!("%{q}%");
        let rows = sqlx::query(
            "SELECT a.id, a.node_id, COALESCE(a.worker,''), COALESCE(a.kind,''), COALESCE(a.tool,''), a.is_error, COALESCE(a.summary,'')
             FROM activity a
             JOIN exploration_nodes n ON n.id=a.node_id AND n.exploration_id=a.exploration_id
             WHERE a.exploration_id=$1 AND a.node_id=$2 AND n.kind='intent'
               AND n.state IN ('done','blocked','exhausted','stopped')
               AND a.kind NOT IN ('thinking','usage')
               AND (a.summary ILIKE $3 OR a.detail ILIKE $3)
             ORDER BY a.id LIMIT $4",
        )
        .bind(self.exp_id)
        .bind(node_id)
        .bind(&like)
        .bind(limit)
        .fetch_all(&self.db.pool)
        .await?;
        scan_trace(&rows)
    }

    pub async fn activity_trace_search_terminal_intents(
        &self,
        q: &str,
        mut limit: i64,
    ) -> Result<Vec<Activity>> {
        if limit <= 0 {
            limit = 100;
        }
        let like = format!("%{q}%");
        let rows = sqlx::query(
            "SELECT a.id, a.node_id, COALESCE(a.worker,''), COALESCE(a.kind,''), COALESCE(a.tool,''), a.is_error, COALESCE(a.summary,'')
             FROM activity a
             JOIN exploration_nodes n ON n.id=a.node_id AND n.exploration_id=a.exploration_id
             WHERE a.exploration_id=$1 AND n.kind='intent'
               AND n.state IN ('done','blocked','exhausted','stopped')
               AND a.kind NOT IN ('thinking','usage')
               AND (a.summary ILIKE $2 OR a.detail ILIKE $2)
             ORDER BY a.id LIMIT $3",
        )
        .bind(self.exp_id)
        .bind(&like)
        .bind(limit)
        .fetch_all(&self.db.pool)
        .await?;
        scan_trace(&rows)
    }

    pub async fn asset_refs(&self, asset_id: i64) -> Result<Vec<AssetRef>> {
        if asset_id <= 0 {
            return Ok(Vec::new());
        }
        let rows = sqlx::query(
            "SELECT en.id, en.kind, en.state, en.payload
             FROM exploration_anchors ea
             JOIN exploration_nodes en ON en.id = ea.node_id
             WHERE ea.asset_id = $1 AND en.exploration_id = $2 AND en.kind IN ('intent','fact','finding')
             ORDER BY en.id DESC",
        )
        .bind(asset_id)
        .bind(self.exp_id)
        .fetch_all(&self.db.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let payload: Value = r.try_get(3)?;
            let mut summary = String::new();
            for k in ["summary", "text"] {
                if let Some(s) = payload.get(k).and_then(|v| v.as_str()) {
                    if !s.trim().is_empty() {
                        summary = s.to_string();
                        break;
                    }
                }
            }
            out.push(AssetRef {
                id: r.try_get(0)?,
                kind: r.try_get(1)?,
                state: r.try_get(2)?,
                summary,
                ..Default::default()
            });
        }
        Ok(out)
    }

    pub async fn activity_trace_search_excluding(
        &self,
        exclude_node_id: i64,
        q: &str,
        mut limit: i64,
    ) -> Result<Vec<Activity>> {
        if exclude_node_id <= 0 {
            return self.activity_trace_search(None, q, limit).await;
        }
        if limit <= 0 {
            limit = 100;
        }
        let like = format!("%{q}%");
        let sql = format!(
            "SELECT {TRACE_COLS} FROM activity
             WHERE exploration_id=$1 AND node_id IS NOT NULL AND node_id <> $2
               AND kind NOT IN ('thinking','usage')
               AND (summary ILIKE $3 OR detail ILIKE $3)
             ORDER BY id LIMIT $4"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(self.exp_id)
            .bind(exclude_node_id)
            .bind(&like)
            .bind(limit)
            .fetch_all(&self.db.pool)
            .await?;
        scan_trace(&rows)
    }

    pub async fn activity_by_ids(&self, ids: &[i64]) -> Result<Vec<Activity>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let rows = sqlx::query(
            "SELECT id, node_id, COALESCE(kind,''), COALESCE(tool,''), is_error, COALESCE(detail,'')
             FROM activity WHERE exploration_id=$1 AND kind<>'thinking' AND id = ANY($2::bigint[]) ORDER BY id",
        )
        .bind(self.exp_id)
        .bind(ids)
        .fetch_all(&self.db.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(Activity {
                id: r.try_get(0)?,
                node_id: r.try_get(1)?,
                kind: r.try_get(2)?,
                tool: r.try_get(3)?,
                is_error: r.try_get(4)?,
                detail: r.try_get(5)?,
                ..Default::default()
            });
        }
        Ok(out)
    }

    pub async fn activity_by_ids_for_terminal_intents(
        &self,
        ids: &[i64],
    ) -> Result<Vec<Activity>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let rows = sqlx::query(
            "SELECT a.id, a.node_id, COALESCE(a.kind,''), COALESCE(a.tool,''), a.is_error, COALESCE(a.detail,'')
             FROM activity a
             JOIN exploration_nodes n ON n.id=a.node_id AND n.exploration_id=a.exploration_id
             WHERE a.exploration_id=$1 AND a.kind NOT IN ('thinking','usage') AND n.kind='intent'
               AND n.state IN ('done','blocked','exhausted','stopped')
               AND a.id = ANY($2::bigint[]) ORDER BY a.id",
        )
        .bind(self.exp_id)
        .bind(ids)
        .fetch_all(&self.db.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(Activity {
                id: r.try_get(0)?,
                node_id: r.try_get(1)?,
                kind: r.try_get(2)?,
                tool: r.try_get(3)?,
                is_error: r.try_get(4)?,
                detail: r.try_get(5)?,
                ..Default::default()
            });
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn add_standalone_finding(
        &self,
        task_id: Option<i64>,
        node_id: Option<i64>,
        vulnclass: &str,
        name: &str,
        severity: &str,
        summary: &str,
        evidence: &str,
        worker: &str,
        asset_ids: &[i64],
    ) -> Result<i64> {
        self.db
            .add_finding(
                task_id.unwrap_or(0),
                node_id.unwrap_or(0),
                vulnclass,
                name,
                severity,
                summary,
                evidence,
                worker,
                asset_ids,
            )
            .await
    }

    pub async fn update_node_payload(&self, id: i64, raw: &Value) -> Result<()> {
        sqlx::query(
            "UPDATE exploration_nodes SET payload=$1, content_version=content_version+1
             WHERE id=$2 AND exploration_id=$3",
        )
        .bind(raw)
        .bind(id)
        .bind(self.exp_id)
        .execute(&self.db.pool)
        .await?;
        Ok(())
    }
}

async fn check_fact_anchor_assets(tx: &mut PgConnection, ids: &[i64]) -> Result<()> {
    let found: Vec<i64> =
        sqlx::query_scalar("SELECT id FROM assets WHERE id = ANY($1::bigint[]) ORDER BY id FOR KEY SHARE")
            .bind(ids)
            .fetch_all(tx)
            .await?;
    let found_set: HashSet<i64> = found.into_iter().collect();
    let missing: Vec<i64> = ids.iter().copied().filter(|id| !found_set.contains(id)).collect();
    if !missing.is_empty() {
        return Err(DbError::InvalidArgument(format!(
            "asset IDs do not exist: {missing:?}; use existing IDs or register the assets first"
        )));
    }
    Ok(())
}

struct TokenUsageBucket {
    day: DateTime<Utc>,
    usage: TokenUsage,
}

async fn intent_token_rollup(
    tx: &mut PgConnection,
    exploration_id: i64,
    intent_id: i64,
) -> Result<Vec<TokenUsageBucket>> {
    let rows = sqlx::query(
        "SELECT kind, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, created_at
         FROM activity
         WHERE exploration_id=$1 AND node_id=$2 AND kind IN ('usage','result')
         ORDER BY id",
    )
    .bind(exploration_id)
    .bind(intent_id)
    .fetch_all(tx)
    .await?;

    let mut by_day: HashMap<NaiveDate, TokenUsage> = HashMap::new();
    let mut add = |at: DateTime<Utc>, usage: TokenUsage| {
        if usage.input_tokens == 0
            && usage.output_tokens == 0
            && usage.cache_read_tokens == 0
            && usage.cache_write_tokens == 0
        {
            return;
        }
        let day = at.naive_utc().date();
        let entry = by_day.entry(day).or_default();
        entry.add(&usage);
    };

    let mut pending = TokenUsage::default();
    let mut pending_at = DateTime::<Utc>::default();
    let mut has_pending = false;

    for r in rows {
        let kind: String = r.try_get(0)?;
        let input: Option<i32> = r.try_get(1)?;
        let output: Option<i32> = r.try_get(2)?;
        let read: Option<i32> = r.try_get(3)?;
        let write: Option<i32> = r.try_get(4)?;
        let created_at: DateTime<Utc> = r.try_get(5)?;

        let mut current = TokenUsage {
            worker: String::new(),
            input_tokens: input.unwrap_or(0),
            output_tokens: output.unwrap_or(0),
            cache_read_tokens: read.unwrap_or(0),
            cache_write_tokens: write.unwrap_or(0),
        };
        let has_current = input.is_some() || output.is_some() || read.is_some() || write.is_some();

        if kind == "usage" {
            if has_current {
                pending = current;
                pending_at = created_at;
                has_pending = true;
            }
            continue;
        }

        if has_current {
            if has_pending {
                if input.is_none() {
                    current.input_tokens = pending.input_tokens;
                }
                if output.is_none() {
                    current.output_tokens = pending.output_tokens;
                }
                if read.is_none() {
                    current.cache_read_tokens = pending.cache_read_tokens;
                }
                if write.is_none() {
                    current.cache_write_tokens = pending.cache_write_tokens;
                }
            }
            add(created_at, current);
        } else if has_pending {
            add(created_at, std::mem::take(&mut pending));
        }
        pending = TokenUsage::default();
        has_pending = false;
    }

    if has_pending {
        add(pending_at, pending);
    }

    let mut buckets: Vec<TokenUsageBucket> = by_day
        .into_iter()
        .map(|(d, usage)| TokenUsageBucket {
            day: Utc.from_utc_datetime(&d.and_hms_opt(0, 0, 0).unwrap()),
            usage,
        })
        .collect();
    buckets.sort_by_key(|b| b.day);
    Ok(buckets)
}

fn scan_activity_list_row(r: &PgRow) -> Result<Activity> {
    Ok(Activity {
        id: r.try_get(0)?,
        node_id: r.try_get(1)?,
        worker: r.try_get(2)?,
        kind: r.try_get(3)?,
        tool: r.try_get(4)?,
        tool_use_id: r.try_get(5)?,
        is_error: r.try_get(6)?,
        summary: r.try_get(7)?,
        metadata: r.try_get(8)?,
        created_at: r.try_get(9)?,
        input_tokens: r.try_get(10)?,
        output_tokens: r.try_get(11)?,
        cache_read_tokens: r.try_get(12)?,
        cache_write_tokens: r.try_get(13)?,
        main_seg: r.try_get(14)?,
        ..Default::default()
    })
}

const TRACE_COLS: &str =
    "id, node_id, COALESCE(worker,''), COALESCE(kind,''), COALESCE(tool,''), is_error, COALESCE(summary,'')";

fn scan_trace(rows: &[PgRow]) -> Result<Vec<Activity>> {
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(Activity {
            id: r.try_get(0)?,
            node_id: r.try_get(1)?,
            worker: r.try_get(2)?,
            kind: r.try_get(3)?,
            tool: r.try_get(4)?,
            is_error: r.try_get(5)?,
            summary: r.try_get(6)?,
            ..Default::default()
        });
    }
    Ok(out)
}

const EVIDENCE_MAX_TOOL_RESULTS: i64 = 20;
const EVIDENCE_MAX_TOOL_INPUTS: i64 = 500;
const EVIDENCE_WHOLE_LINE_RUNES: usize = 12;

pub fn evidence_lines_in(output: &str, quoted: &[String]) -> bool {
    let mut whole: Option<HashSet<&str>> = None;
    for q in quoted {
        let q = q.trim();
        if q.is_empty() {
            continue;
        }
        if q.chars().count() >= EVIDENCE_WHOLE_LINE_RUNES {
            if !output.contains(q) {
                return false;
            }
            continue;
        }
        let set = whole.get_or_insert_with(|| output.split('\n').map(str::trim).collect());
        if !set.contains(q) {
            return false;
        }
    }
    true
}

struct ToolInput {
    id: i64,
    text: String,
}

fn lines_in_tool_inputs(lines: &[String], inputs: &[ToolInput], before_id: i64) -> bool {
    for input in inputs {
        if input.id >= before_id {
            continue;
        }
        for line in lines {
            if !line.is_empty() && input.text.contains(line.as_str()) {
                return true;
            }
        }
    }
    false
}

pub fn json_safe_run(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut best = "";
    let mut start: Option<usize> = None;
    for i in 0..=bytes.len() {
        let safe = i < bytes.len()
            && bytes[i] >= 0x20
            && bytes[i] < 0x7f
            && !matches!(bytes[i], b'"' | b'\\' | b'/' | b'<' | b'>' | b'&');
        if safe && start.is_none() {
            start = Some(i);
        } else if !safe {
            if let Some(st) = start.take() {
                if i - st > best.len() {
                    best = &s[st..i];
                }
            }
        }
    }
    best.to_string()
}

pub fn json_strings(detail: &str) -> String {
    let Ok(v) = serde_json::from_str::<Value>(detail) else {
        return String::new();
    };
    let mut out = String::new();
    fn walk(x: &Value, out: &mut String) {
        match x {
            Value::String(s) => {
                out.push_str(s);
                out.push('\n');
            }
            Value::Array(arr) => {
                for e in arr {
                    walk(e, out);
                }
            }
            Value::Object(map) => {
                for e in map.values() {
                    walk(e, out);
                }
            }
            _ => {}
        }
    }
    walk(&v, &mut out);
    out
}
