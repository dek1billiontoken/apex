use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::Row;

use crate::db::DB;
use crate::error::Result;
use crate::secrets::{COL_TOOL_EXEC, open_secret, seal_secret};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tool {
    pub key: String,
    pub system: bool,
    pub description: String,
    pub schema: Value,
    #[serde(default)]
    pub agents: Vec<String>,
    pub enabled: bool,
    pub kind: String,
    pub exec: Value,
    pub deferred: bool,
    #[serde(default)]
    pub calls: i64,
}

const TOOL_COLS: &str =
    "key, system, description, schema, agents, enabled, kind, exec::text, deferred";

fn scan_tool(row: &sqlx::postgres::PgRow) -> Result<Tool> {
    let key: String = row.try_get(0)?;
    let system: bool = row.try_get(1)?;
    let description: String = row.try_get(2)?;
    let schema: Value = row.try_get(3)?;
    let agents_val: Value = row.try_get(4)?;
    let enabled: bool = row.try_get(5)?;
    let kind: String = row.try_get(6)?;
    let raw_exec: String = row.try_get(7)?;
    let deferred: bool = row.try_get(8)?;

    let exec_str = if !system {
        open_secret(&COL_TOOL_EXEC, &raw_exec)?
    } else {
        raw_exec
    };
    let exec: Value = serde_json::from_str(&exec_str).unwrap_or_else(|_| serde_json::json!({}));
    let agents: Vec<String> = serde_json::from_value(agents_val).unwrap_or_default();

    Ok(Tool {
        key,
        system,
        description,
        schema,
        agents,
        enabled,
        kind,
        exec,
        deferred,
        calls: 0,
    })
}

fn seal_tool_exec(exec: &Value) -> Result<String> {
    let raw = if exec.is_null() {
        "{}".to_string()
    } else {
        serde_json::to_string(exec)?
    };
    seal_secret(&COL_TOOL_EXEC, &raw)
}

impl DB {
    pub async fn seed_tool(
        &self,
        key: &str,
        desc: &str,
        schema: &Value,
        agents: &Value,
    ) -> Result<()> {
        let s = if schema.is_null() {
            serde_json::json!({})
        } else {
            schema.clone()
        };
        let a = if agents.is_null() {
            serde_json::json!([])
        } else {
            agents.clone()
        };
        sqlx::query(
            "INSERT INTO tools(key, system, description, schema, agents, enabled)
             VALUES ($1, true, $2, $3, $4, true)
             ON CONFLICT (key) DO NOTHING",
        )
        .bind(key)
        .bind(desc)
        .bind(s)
        .bind(a)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn add_agent_to_tool_binding(&self, agent_key: &str, keys: &[String]) -> Result<()> {
        for k in keys {
            sqlx::query(
                "UPDATE tools SET agents = agents || to_jsonb($1::text) WHERE key=$2 AND NOT (agents ? $1)",
            )
            .bind(agent_key)
            .bind(k)
            .execute(&self.pool)
            .await?;
        }
        Ok(())
    }

    pub async fn remove_agent_from_tool_bindings(&self, agent_key: &str) -> Result<()> {
        sqlx::query("UPDATE tools SET agents = agents - $1 WHERE agents ? $1")
            .bind(agent_key)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn remove_agent_from_tool(&self, agent_key: &str, tool_key: &str) -> Result<()> {
        sqlx::query("UPDATE tools SET agents = agents - $1 WHERE key=$2 AND agents ? $1")
            .bind(agent_key)
            .bind(tool_key)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn upsert_tool_force(
        &self,
        key: &str,
        desc: &str,
        schema: &Value,
        agents: &Value,
    ) -> Result<()> {
        let s = if schema.is_null() {
            serde_json::json!({})
        } else {
            schema.clone()
        };
        let a = if agents.is_null() {
            serde_json::json!([])
        } else {
            agents.clone()
        };
        sqlx::query(
            "INSERT INTO tools(key, system, description, schema, agents, enabled)
             VALUES ($1, true, $2, $3, $4, true)
             ON CONFLICT (key) DO UPDATE
               SET description = EXCLUDED.description,
                   schema      = EXCLUDED.schema,
                   agents      = EXCLUDED.agents,
                   enabled     = true",
        )
        .bind(key)
        .bind(desc)
        .bind(s)
        .bind(a)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn refresh_tool_defaults(&self, key: &str, desc: &str, schema: &Value) -> Result<()> {
        let s = if schema.is_null() {
            serde_json::json!({})
        } else {
            schema.clone()
        };
        sqlx::query(
            "UPDATE tools SET description=$2, schema=$3, updated_at=now() WHERE key=$1 AND system",
        )
        .bind(key)
        .bind(desc)
        .bind(s)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn list_tools(&self) -> Result<Vec<Tool>> {
        let sql = format!("SELECT {TOOL_COLS} FROM tools ORDER BY key");
        let rows = sqlx::query(&sql).fetch_all(&self.pool).await?;
        rows.iter().map(scan_tool).collect()
    }

    pub async fn get_tool(&self, key: &str) -> Result<Option<Tool>> {
        let sql = format!("SELECT {TOOL_COLS} FROM tools WHERE key=$1");
        let row = sqlx::query(&sql)
            .bind(key)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(scan_tool).transpose()
    }

    pub async fn create_custom_tool(&self, t: &Tool) -> Result<()> {
        let s = if t.schema.is_null() {
            serde_json::json!({})
        } else {
            t.schema.clone()
        };
        let exec = seal_tool_exec(&t.exec)?;
        let agents = serde_json::to_value(&t.agents)?;
        sqlx::query(
            "INSERT INTO tools(key, system, description, schema, agents, enabled, kind, exec, deferred)
             VALUES ($1, false, $2, $3, $4, $5, $6, $7::jsonb, $8)",
        )
        .bind(&t.key)
        .bind(&t.description)
        .bind(s)
        .bind(agents)
        .bind(t.enabled)
        .bind(&t.kind)
        .bind(&exec)
        .bind(t.deferred)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn update_custom_tool(&self, t: &Tool) -> Result<()> {
        let s = if t.schema.is_null() {
            serde_json::json!({})
        } else {
            t.schema.clone()
        };
        let exec = seal_tool_exec(&t.exec)?;
        let agents = serde_json::to_value(&t.agents)?;
        sqlx::query(
            "UPDATE tools SET description=$2, schema=$3, agents=$4, enabled=$5, kind=$6, exec=$7::jsonb, deferred=$8
             WHERE key=$1 AND system=false",
        )
        .bind(&t.key)
        .bind(&t.description)
        .bind(s)
        .bind(agents)
        .bind(t.enabled)
        .bind(&t.kind)
        .bind(&exec)
        .bind(t.deferred)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn delete_custom_tool(&self, key: &str) -> Result<()> {
        sqlx::query("DELETE FROM tools WHERE key=$1 AND system=false")
            .bind(key)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn list_custom_tools(&self) -> Result<Vec<Tool>> {
        let sql = format!("SELECT {TOOL_COLS} FROM tools WHERE system=false ORDER BY key");
        let rows = sqlx::query(&sql).fetch_all(&self.pool).await?;
        rows.iter().map(scan_tool).collect()
    }

    pub async fn update_tool(
        &self,
        key: &str,
        desc: &str,
        schema: &Value,
        agents: &Value,
        enabled: bool,
    ) -> Result<()> {
        let s = if schema.is_null() {
            serde_json::json!({})
        } else {
            schema.clone()
        };
        let a = if agents.is_null() {
            serde_json::json!([])
        } else {
            agents.clone()
        };
        sqlx::query(
            "UPDATE tools SET description=$2, schema=$3, agents=$4, enabled=$5 WHERE key=$1",
        )
        .bind(key)
        .bind(desc)
        .bind(s)
        .bind(a)
        .bind(enabled)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}
