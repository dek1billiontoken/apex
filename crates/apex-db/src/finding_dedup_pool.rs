use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::error::Result;
use crate::exploration::{ExplorationStore, Node};

const PREFIXED_NODE_COLS: &str = "n.id, n.kind, n.payload, n.priority, n.state, \
    COALESCE(n.origin,''), COALESCE(n.owner,''), COALESCE(n.blocked_reason,''), \
    COALESCE(n.delete_reason,''), n.created_at";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FindingDedupMeta {
    pub asset_ids: Vec<i64>,
    pub status: String,
}

impl<'a> ExplorationStore<'a> {
    pub async fn findings_sharing_assets(
        &self,
        asset_ids: &[i64],
        exclude_task: i64,
        mut limit: i64,
    ) -> Result<Vec<Node>> {
        if asset_ids.is_empty() {
            return Ok(Vec::new());
        }
        if limit <= 0 {
            limit = 50;
        }

        let mut ors = Vec::with_capacity(asset_ids.len());
        let mut containments = Vec::with_capacity(asset_ids.len());
        for (i, id) in asset_ids.iter().enumerate() {
            containments.push(format!("[{id}]"));
            ors.push(format!("f.asset_ids @> ${}::jsonb", i + 2));
        }

        let limit_idx = asset_ids.len() + 2;
        let sql = format!(
            "SELECT {PREFIXED_NODE_COLS}, f.id, f.task_id
             FROM findings f
             JOIN exploration_nodes n ON n.id = f.node_id
             WHERE f.task_id <> $1 AND ({})
             ORDER BY f.id DESC LIMIT ${limit_idx}",
            ors.join(" OR ")
        );

        let mut q = sqlx::query(sqlx::AssertSqlSafe(sql.as_str())).bind(exclude_task);
        for c in &containments {
            q = q.bind(c.as_str());
        }
        q = q.bind(limit);

        let rows = q.fetch_all(&self.db.pool).await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(Node {
                id: r.try_get(0)?,
                kind: r.try_get(1)?,
                payload: r.try_get(2)?,
                priority: r.try_get(3)?,
                state: r.try_get(4)?,
                origin: r.try_get(5)?,
                owner: r.try_get(6)?,
                blocked_reason: r.try_get(7)?,
                delete_reason: r.try_get(8)?,
                created_at: r.try_get(9)?,
                finding_id: r.try_get(10)?,
                source_task_id: r.try_get(11)?,
                inherited: true,
                ..Default::default()
            });
        }
        Ok(out)
    }

    pub async fn finding_dedup_metadata(
        &self,
        finding_ids: &[i64],
    ) -> Result<HashMap<i64, FindingDedupMeta>> {
        let mut out = HashMap::new();
        if finding_ids.is_empty() {
            return Ok(out);
        }

        let mut seen = HashSet::new();
        let mut unique_ids = Vec::with_capacity(finding_ids.len());
        for &id in finding_ids {
            if id > 0 && seen.insert(id) {
                unique_ids.push(id);
            }
        }
        if unique_ids.is_empty() {
            return Ok(out);
        }

        let rows = sqlx::query(
            "SELECT id, COALESCE(asset_ids, '[]'::jsonb)::text, COALESCE(status, 'pending')
             FROM findings WHERE id = ANY($1::bigint[])",
        )
        .bind(&unique_ids)
        .fetch_all(&self.db.pool)
        .await?;

        for r in rows {
            let id: i64 = r.try_get(0)?;
            let raw_assets: String = r.try_get(1)?;
            let status: String = r.try_get(2)?;
            let asset_ids: Vec<i64> = serde_json::from_str(&raw_assets).unwrap_or_default();
            out.insert(id, FindingDedupMeta { asset_ids, status });
        }
        Ok(out)
    }
}
