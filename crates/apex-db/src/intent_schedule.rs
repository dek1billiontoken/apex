use chrono::{DateTime, Utc};
use serde_json::{Map, Value};

use crate::error::{DbError, Result};
use crate::exploration::{ExplorationStore, NODE_COLS, Node, scan_nodes};

pub const INTENT_READY_SQL: &str = "(NOT (payload ? 'not_before') OR
 (jsonb_typeof(payload->'not_before_unix') = 'number'
 AND payload->'not_before_unix' <= to_jsonb(extract(epoch FROM now()))))";

pub fn normalize_intent_schedule(payload: &Map<String, Value>) -> Result<Map<String, Value>> {
    let mut out = payload.clone();
    out.remove("not_before_unix");
    let Some(raw) = payload.get("not_before") else {
        return Ok(out);
    };
    let Some(s) = raw.as_str() else {
        return Err(DbError::InvalidArgument(
            "not_before must be an RFC3339 timestamp with timezone".to_string(),
        ));
    };
    if s.is_empty() {
        return Err(DbError::InvalidArgument(
            "not_before must be an RFC3339 timestamp with timezone".to_string(),
        ));
    }
    let due = DateTime::parse_from_rfc3339(s).map_err(|e| {
        DbError::InvalidArgument(format!(
            "not_before must be an RFC3339 timestamp with timezone: {e}"
        ))
    })?;
    let due_utc = due.with_timezone(&Utc);
    let mut sec = due_utc.timestamp();
    if due_utc.timestamp_subsec_nanos() != 0 {
        sec += 1;
    }
    out.insert(
        "not_before".to_string(),
        Value::String(due_utc.to_rfc3339()),
    );
    out.insert("not_before_unix".to_string(), Value::from(sec));
    Ok(out)
}

impl<'a> ExplorationStore<'a> {
    pub async fn ready_frontier(&self, mut limit: i64) -> Result<Vec<Node>> {
        if limit <= 0 {
            limit = 50;
        }
        let sql = format!(
            "SELECT {NODE_COLS} FROM exploration_nodes
             WHERE exploration_id=$1 AND kind='intent' AND state='open' AND {INTENT_READY_SQL}
             ORDER BY priority DESC,id ASC LIMIT $2"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(self.exp_id)
            .bind(limit)
            .fetch_all(&self.db.pool)
            .await?;
        scan_nodes(&rows)
    }

    pub async fn count_ready_intents(&self) -> Result<i64> {
        let sql = format!(
            "SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1
             AND kind='intent' AND state='open' AND {INTENT_READY_SQL}"
        );
        let n: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(self.exp_id)
            .fetch_one(&self.db.pool)
            .await?;
        Ok(n)
    }

    pub async fn has_runnable_or_running_intent(&self) -> Result<bool> {
        let sql = format!(
            "SELECT EXISTS(SELECT 1 FROM exploration_nodes
             WHERE exploration_id=$1 AND kind='intent'
             AND (state='running' OR (state='open' AND {INTENT_READY_SQL})))"
        );
        let exists: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(self.exp_id)
            .fetch_one(&self.db.pool)
            .await?;
        Ok(exists)
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_intent_schedule() {
        let mut m = Map::new();
        m.insert("not_before_unix".to_string(), Value::from(123));
        let out = normalize_intent_schedule(&m).unwrap();
        assert!(!out.contains_key("not_before_unix"));

        m.insert(
            "not_before".to_string(),
            Value::String("2026-12-09T10:00:00.250+00:00".to_string()),
        );
        let out = normalize_intent_schedule(&m).unwrap();
        let ts = DateTime::parse_from_rfc3339("2026-12-09T10:00:00+00:00")
            .unwrap()
            .timestamp();
        assert_eq!(out["not_before_unix"].as_i64(), Some(ts + 1));

        m.insert("not_before".to_string(), Value::String("not-a-date".to_string()));
        assert!(normalize_intent_schedule(&m).is_err());
    }
}
