use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::Row;
use sqlx::postgres::PgRow;

use crate::db::DB;
use crate::error::Result;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AgentTrigger {
    pub id: i64,
    pub agent_key: String,
    pub enabled: bool,
    pub interval_sec: i32,
    pub on_finding: bool,
    pub on_goal_met: bool,
    pub on_task_timeout: bool,
    pub on_tool_call: bool,
    pub on_task_create: bool,
    pub interval_message: String,
    pub finding_message: String,
    pub goal_message: String,
    pub task_timeout_message: String,
    pub tool_call_message: String,
    pub task_create_message: String,
    pub tool_names: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_fire: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TaskEvent {
    pub node_id: i64,
    pub task_id: i64,
    pub task_description: String,
    pub task_goal: String,
    pub summary: String,
    pub vulnclass: String,
    pub severity: String,
    pub tool: String,
    pub tool_input: String,
    pub tool_output: String,
    pub tool_is_err: bool,
}

const TRIGGER_COLS: &str = "id, agent_key, enabled, interval_sec, on_finding, on_goal_met, on_task_timeout, on_tool_call, on_task_create, interval_message, finding_message, goal_message, task_timeout_message, tool_call_message, task_create_message, tool_names, last_fire";

pub fn marshal_tool_names(names: &[String]) -> String {
    if names.is_empty() {
        return String::new();
    }
    serde_json::to_string(names).unwrap_or_default()
}

fn scan_trigger(row: &PgRow) -> Result<AgentTrigger> {
    let tool_names_str: String = row.try_get(15)?;
    let tool_names: Vec<String> = if tool_names_str.is_empty() {
        Vec::new()
    } else {
        serde_json::from_str(&tool_names_str).unwrap_or_default()
    };
    Ok(AgentTrigger {
        id: row.try_get(0)?,
        agent_key: row.try_get(1)?,
        enabled: row.try_get(2)?,
        interval_sec: row.try_get(3)?,
        on_finding: row.try_get(4)?,
        on_goal_met: row.try_get(5)?,
        on_task_timeout: row.try_get(6)?,
        on_tool_call: row.try_get(7)?,
        on_task_create: row.try_get(8)?,
        interval_message: row.try_get(9)?,
        finding_message: row.try_get(10)?,
        goal_message: row.try_get(11)?,
        task_timeout_message: row.try_get(12)?,
        tool_call_message: row.try_get(13)?,
        task_create_message: row.try_get(14)?,
        tool_names,
        last_fire: row.try_get(16)?,
    })
}

impl DB {
    pub async fn create_trigger(&self, t: &AgentTrigger) -> Result<AgentTrigger> {
        let sql = format!(
            "INSERT INTO agent_triggers(agent_key, enabled, interval_sec, on_finding, on_goal_met, on_task_timeout, on_tool_call, on_task_create, interval_message, finding_message, goal_message, task_timeout_message, tool_call_message, task_create_message, tool_names)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) RETURNING {TRIGGER_COLS}"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(&t.agent_key)
            .bind(t.enabled)
            .bind(t.interval_sec)
            .bind(t.on_finding)
            .bind(t.on_goal_met)
            .bind(t.on_task_timeout)
            .bind(t.on_tool_call)
            .bind(t.on_task_create)
            .bind(&t.interval_message)
            .bind(&t.finding_message)
            .bind(&t.goal_message)
            .bind(&t.task_timeout_message)
            .bind(&t.tool_call_message)
            .bind(&t.task_create_message)
            .bind(marshal_tool_names(&t.tool_names))
            .fetch_one(&self.pool)
            .await?;
        scan_trigger(&row)
    }

    pub async fn update_trigger(&self, t: &AgentTrigger) -> Result<()> {
        sqlx::query(
            "UPDATE agent_triggers
             SET enabled=$2, interval_sec=$3, on_finding=$4, on_goal_met=$5, on_task_timeout=$6,
                 on_tool_call=$7, on_task_create=$8, interval_message=$9, finding_message=$10,
                 goal_message=$11, task_timeout_message=$12, tool_call_message=$13,
                 task_create_message=$14, tool_names=$15
             WHERE id=$1",
        )
        .bind(t.id)
        .bind(t.enabled)
        .bind(t.interval_sec)
        .bind(t.on_finding)
        .bind(t.on_goal_met)
        .bind(t.on_task_timeout)
        .bind(t.on_tool_call)
        .bind(t.on_task_create)
        .bind(&t.interval_message)
        .bind(&t.finding_message)
        .bind(&t.goal_message)
        .bind(&t.task_timeout_message)
        .bind(&t.tool_call_message)
        .bind(&t.task_create_message)
        .bind(marshal_tool_names(&t.tool_names))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn delete_trigger(&self, id: i64) -> Result<()> {
        sqlx::query("DELETE FROM agent_triggers WHERE id=$1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn list_triggers_for(&self, agent_key: &str) -> Result<Vec<AgentTrigger>> {
        let sql = format!(
            "SELECT {TRIGGER_COLS} FROM agent_triggers WHERE agent_key=$1 ORDER BY id"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(agent_key)
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(scan_trigger).collect()
    }

    pub async fn list_enabled_triggers(&self) -> Result<Vec<AgentTrigger>> {
        let sql = format!("SELECT {TRIGGER_COLS} FROM agent_triggers WHERE enabled ORDER BY id");
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql.as_str())).fetch_all(&self.pool).await?;
        rows.iter().map(scan_trigger).collect()
    }

    pub async fn touch_trigger_fire(&self, id: i64) -> Result<()> {
        sqlx::query("UPDATE agent_triggers SET last_fire=now() WHERE id=$1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn delete_triggers_for_agent(&self, agent_key: &str) -> Result<()> {
        sqlx::query("DELETE FROM agent_triggers WHERE agent_key=$1")
            .bind(agent_key)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn get_sched_state(&self, key: &str) -> Result<String> {
        let v: Option<String> =
            sqlx::query_scalar("SELECT value FROM scheduler_state WHERE key=$1")
                .bind(key)
                .fetch_optional(&self.pool)
                .await?;
        Ok(v.unwrap_or_default())
    }

    pub async fn set_sched_state(&self, key: &str, value: &str) -> Result<()> {
        sqlx::query(
            "INSERT INTO scheduler_state(key,value) VALUES ($1,$2)
             ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value",
        )
        .bind(key)
        .bind(value)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn new_findings_since(&self, last_id: i64) -> Result<Vec<TaskEvent>> {
        let rows = sqlx::query(
            "SELECT n.id, t.id, t.description, t.goal, n.payload
             FROM exploration_nodes n JOIN tasks t ON t.exploration_id = n.exploration_id
             WHERE n.kind='finding' AND n.id > $1 AND t.deleted_at IS NULL
             ORDER BY n.id",
        )
        .bind(last_id)
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let payload: Value = r.try_get(4)?;
            out.push(TaskEvent {
                node_id: r.try_get(0)?,
                task_id: r.try_get(1)?,
                task_description: r.try_get(2)?,
                task_goal: r.try_get(3)?,
                summary: payload
                    .get("summary")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                vulnclass: payload
                    .get("vulnclass")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                severity: payload
                    .get("severity")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                ..Default::default()
            });
        }
        Ok(out)
    }

    pub async fn timed_out_tasks(&self) -> Result<Vec<TaskEvent>> {
        let rows = sqlx::query(
            "SELECT id, description, goal FROM tasks
             WHERE status='timeout' AND deleted_at IS NULL
             ORDER BY id",
        )
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let id: i64 = r.try_get(0)?;
            let goal: String = r.try_get(2)?;
            out.push(TaskEvent {
                node_id: id,
                task_id: id,
                task_description: r.try_get(1)?,
                task_goal: goal.clone(),
                summary: goal,
                ..Default::default()
            });
        }
        Ok(out)
    }

    pub async fn new_tasks_since(&self, last_id: i64) -> Result<Vec<TaskEvent>> {
        let rows = sqlx::query(
            "SELECT id, description, goal FROM tasks
             WHERE deleted_at IS NULL AND id > $1
             ORDER BY id",
        )
        .bind(last_id)
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let id: i64 = r.try_get(0)?;
            let goal: String = r.try_get(2)?;
            out.push(TaskEvent {
                node_id: id,
                task_id: id,
                task_description: r.try_get(1)?,
                task_goal: goal.clone(),
                summary: goal,
                ..Default::default()
            });
        }
        Ok(out)
    }

    pub async fn new_tool_calls_since(&self, last_id: i64) -> Result<Vec<TaskEvent>> {
        let rows = sqlx::query(
            "SELECT r.id, t.id, t.description, t.goal, r.tool, COALESCE(u.detail,''), COALESCE(r.detail,''), r.is_error
             FROM activity r
             JOIN tasks t ON t.exploration_id = r.exploration_id
             LEFT JOIN activity u ON u.exploration_id = r.exploration_id AND u.tool_use_id = r.tool_use_id AND u.kind='tool_use'
             WHERE r.kind='tool_result' AND r.id > $1 AND r.tool <> '' AND t.deleted_at IS NULL
             ORDER BY r.id",
        )
        .bind(last_id)
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(TaskEvent {
                node_id: r.try_get(0)?,
                task_id: r.try_get(1)?,
                task_description: r.try_get(2)?,
                task_goal: r.try_get(3)?,
                tool: r.try_get(4)?,
                tool_input: r.try_get(5)?,
                tool_output: r.try_get(6)?,
                tool_is_err: r.try_get(7)?,
                ..Default::default()
            });
        }
        Ok(out)
    }

    pub async fn met_goals(&self) -> Result<Vec<TaskEvent>> {
        let rows = sqlx::query(
            "SELECT n.id, t.id, t.description, t.goal, n.payload
             FROM exploration_nodes n JOIN tasks t ON t.exploration_id = n.exploration_id
             WHERE n.kind='goal' AND n.state='met' AND t.deleted_at IS NULL
             ORDER BY n.id",
        )
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let payload: Value = r.try_get(4)?;
            let text = payload
                .get("text")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .or_else(|| payload.get("summary").and_then(Value::as_str))
                .unwrap_or("")
                .to_string();
            out.push(TaskEvent {
                node_id: r.try_get(0)?,
                task_id: r.try_get(1)?,
                task_description: r.try_get(2)?,
                task_goal: r.try_get(3)?,
                summary: text,
                ..Default::default()
            });
        }
        Ok(out)
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_marshal_tool_names() {
        assert_eq!(marshal_tool_names(&[]), "");
        assert_eq!(
            marshal_tool_names(&["http".to_string(), "dns".to_string()]),
            r#"["http","dns"]"#
        );
    }
}
