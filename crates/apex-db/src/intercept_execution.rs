use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::db::DB;
use crate::error::{DbError, Result};
use crate::exploration::Activity;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InterceptExecution {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conversation_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    pub session: String,
    pub seq: i64,
    #[serde(skip)]
    pub items: Vec<Activity>,
}

impl DB {
    pub async fn get_intercept_execution(&self, id: i64) -> Result<Option<InterceptExecution>> {
        let Some(approval) = self.get_intercept_detail(id).await? else {
            return Ok(None);
        };
        let Some(ref audit) = approval.audit else {
            return Err(DbError::NotFound(
                "no uniquely relatable original tool call found; the record may have been deleted, or a legacy approval did not store the correlation ID".to_string(),
            ));
        };
        if audit.correlation != "exact" || audit.tool_use_id.is_empty() {
            return Err(DbError::NotFound(
                "no uniquely relatable original tool call found; the record may have been deleted, or a legacy approval did not store the correlation ID".to_string(),
            ));
        }

        let rows = if let Some(conv_id) = approval.row.pending.conversation_id {
            sqlx::query(
                "SELECT id, NULL::bigint, COALESCE(worker,''), kind, COALESCE(tool,''), tool_use_id, is_error, COALESCE(summary,''), created_at, NULL::integer
                 FROM conversation_activities WHERE conversation_id=$1 AND tool_use_id=$2 AND kind IN ('tool_use','tool_result') ORDER BY id LIMIT 3",
            )
            .bind(conv_id)
            .bind(&audit.tool_use_id)
            .fetch_all(&self.pool)
            .await?
        } else if let Some(ref tid_str) = approval.row.pending.task_id {
            let Ok(task_id) = tid_str.parse::<i64>() else {
                return Err(DbError::NotFound(
                    "no uniquely relatable original tool call found".to_string(),
                ));
            };
            if task_id <= 0 {
                return Err(DbError::NotFound(
                    "no uniquely relatable original tool call found".to_string(),
                ));
            }
            let exists: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1 AND archived_at IS NULL AND deleted_at IS NULL)",
            )
            .bind(task_id)
            .fetch_one(&self.pool)
            .await?;
            if !exists {
                return Err(DbError::NotFound(
                    "task has been deleted or archived".to_string(),
                ));
            }
            sqlx::query(
                "SELECT id, node_id, COALESCE(worker,''), kind, COALESCE(tool,''), tool_use_id, is_error, COALESCE(summary,''), created_at, main_seg
                 FROM activity WHERE exploration_id=(SELECT exploration_id FROM tasks WHERE id=$1 AND archived_at IS NULL AND deleted_at IS NULL)
                 AND tool_use_id=$2 AND kind IN ('tool_use','tool_result') ORDER BY id LIMIT 3",
            )
            .bind(task_id)
            .bind(&audit.tool_use_id)
            .fetch_all(&self.pool)
            .await?
        } else {
            return Err(DbError::NotFound(
                "no uniquely relatable original tool call found".to_string(),
            ));
        };

        let mut items = Vec::with_capacity(rows.len());
        for r in rows {
            items.push(Activity {
                id: r.try_get(0)?,
                node_id: r.try_get(1)?,
                worker: r.try_get(2)?,
                kind: r.try_get(3)?,
                tool: r.try_get(4)?,
                tool_use_id: r.try_get(5)?,
                is_error: r.try_get(6)?,
                summary: r.try_get(7)?,
                created_at: r.try_get(8)?,
                main_seg: r.try_get(9)?,
                ..Default::default()
            });
        }

        if items.is_empty() {
            return Err(DbError::NotFound(
                "the corresponding session or execution record has been deleted or does not exist"
                    .to_string(),
            ));
        }
        if items.len() > 2 {
            return Err(DbError::NotFound(
                "no uniquely relatable original tool call found".to_string(),
            ));
        }

        let call = &items[0];
        if call.kind != "tool_use" || call.tool != approval.row.pending.tool_name {
            return Err(DbError::NotFound(
                "no uniquely relatable original tool call found".to_string(),
            ));
        }
        if items.len() == 2 {
            let result = &items[1];
            if result.kind != "tool_result"
                || result.worker != call.worker
                || (!result.tool.is_empty() && result.tool != call.tool)
                || result.node_id != call.node_id
                || result.main_seg.unwrap_or(0) != call.main_seg.unwrap_or(0)
            {
                return Err(DbError::NotFound(
                    "no uniquely relatable original tool call found".to_string(),
                ));
            }
        }

        let session = if approval.row.pending.conversation_id.is_none() {
            if call.worker == "mainagent" {
                format!("main:{}", call.main_seg.unwrap_or(0))
            } else if call.worker == "planner" {
                "plan".to_string()
            } else if let Some(nid) = call.node_id {
                format!("intent:{nid}")
            } else {
                return Err(DbError::NotFound(
                    "no uniquely relatable original tool call found".to_string(),
                ));
            }
        } else {
            String::new()
        };

        Ok(Some(InterceptExecution {
            conversation_id: approval.row.pending.conversation_id,
            task_id: approval.row.pending.task_id,
            session,
            seq: call.id,
            items,
        }))
    }
}
