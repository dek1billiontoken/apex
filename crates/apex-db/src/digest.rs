use std::collections::HashMap;

use serde_json::{Map, Value};
use sqlx::Row;

use crate::constants::{
    KIND_DIGEST, REL_COVERS, STATE_DIGEST_ACTIVE, STATE_DIGEST_SUPERSEDED,
};
use crate::error::Result;
use crate::exploration::{ExplorationStore, NODE_COLS, Node, scan_nodes};

#[derive(Debug, Clone, Default)]
pub struct StampOp {
    pub id: i64,
    pub set: bool,
    pub round: i64,
}

impl<'a> ExplorationStore<'a> {
    pub async fn bump_round(&self) -> Result<i64> {
        let r: i64 = sqlx::query_scalar(
            "UPDATE explorations SET round_no = round_no + 1 WHERE id=$1 RETURNING round_no",
        )
        .bind(self.exp_id)
        .fetch_one(&self.db.pool)
        .await?;
        Ok(r)
    }

    pub async fn round_no(&self) -> Result<i64> {
        let r: i64 = sqlx::query_scalar("SELECT round_no FROM explorations WHERE id=$1")
            .bind(self.exp_id)
            .fetch_one(&self.db.pool)
            .await?;
        Ok(r)
    }

    pub async fn cold_stamps(&self) -> Result<HashMap<i64, Option<i64>>> {
        let rows = sqlx::query(
            "SELECT id, cold_since_round FROM exploration_nodes
             WHERE exploration_id=$1 AND kind IN ('intent','fact')",
        )
        .bind(self.exp_id)
        .fetch_all(&self.db.pool)
        .await?;

        let mut out = HashMap::with_capacity(rows.len());
        for r in rows {
            let id: i64 = r.try_get(0)?;
            let cs: Option<i64> = r.try_get(1)?;
            out.insert(id, cs);
        }
        Ok(out)
    }

    pub async fn apply_stamp_ops(&self, ops: &[StampOp]) -> Result<()> {
        if ops.is_empty() {
            return Ok(());
        }
        let mut tx = self.db.pool.begin().await?;
        for o in ops {
            if o.set {
                sqlx::query(
                    "UPDATE exploration_nodes SET cold_since_round=$1 WHERE id=$2 AND exploration_id=$3",
                )
                .bind(o.round)
                .bind(o.id)
                .bind(self.exp_id)
                .execute(&mut *tx)
                .await?;
            } else {
                sqlx::query(
                    "UPDATE exploration_nodes SET cold_since_round=NULL WHERE id=$1 AND exploration_id=$2",
                )
                .bind(o.id)
                .bind(self.exp_id)
                .execute(&mut *tx)
                .await?;
            }
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn content_versions(&self) -> Result<HashMap<i64, i32>> {
        let rows = sqlx::query(
            "SELECT id, content_version FROM exploration_nodes WHERE exploration_id=$1",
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

    pub async fn active_digests(&self) -> Result<Vec<Node>> {
        let sql = format!(
            "SELECT {NODE_COLS} FROM exploration_nodes
             WHERE exploration_id=$1 AND kind=$2 AND state=$3 ORDER BY id"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(self.exp_id)
            .bind(KIND_DIGEST)
            .bind(STATE_DIGEST_ACTIVE)
            .fetch_all(&self.db.pool)
            .await?;
        scan_nodes(&rows)
    }

    pub async fn add_digest(
        &self,
        payload: &Map<String, Value>,
        member_ids: &[i64],
    ) -> Result<i64> {
        let raw = serde_json::to_string(payload)?;
        let mut tx = self.db.pool.begin().await?;
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
             VALUES ($1, $2, $3::jsonb, 0, $4, 'compactor') RETURNING id",
        )
        .bind(self.exp_id)
        .bind(KIND_DIGEST)
        .bind(&raw)
        .bind(STATE_DIGEST_ACTIVE)
        .fetch_one(&mut *tx)
        .await?;

        for &m in member_ids {
            if m == id {
                continue;
            }
            sqlx::query(
                "INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id) VALUES ($1,$2,$3,$4)
                 ON CONFLICT (exploration_id, src_id, rel, dst_id) DO NOTHING",
            )
            .bind(self.exp_id)
            .bind(id)
            .bind(REL_COVERS)
            .bind(m)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(id)
    }

    pub async fn covered_members(&self) -> Result<HashMap<i64, i64>> {
        let rows = sqlx::query(
            "SELECT e.dst_id, e.src_id
             FROM exploration_edges e
             JOIN exploration_nodes d ON d.id=e.src_id AND d.exploration_id=e.exploration_id
             WHERE e.exploration_id=$1 AND e.rel=$2 AND d.kind=$3 AND d.state=$4
             ORDER BY e.src_id",
        )
        .bind(self.exp_id)
        .bind(REL_COVERS)
        .bind(KIND_DIGEST)
        .bind(STATE_DIGEST_ACTIVE)
        .fetch_all(&self.db.pool)
        .await?;

        let mut out = HashMap::new();
        for r in rows {
            let member: i64 = r.try_get(0)?;
            let digest: i64 = r.try_get(1)?;
            out.entry(member).or_insert(digest);
        }
        Ok(out)
    }

    pub async fn digest_members(&self, digest_id: i64) -> Result<Vec<i64>> {
        let mut ids: Vec<i64> = sqlx::query_scalar(
            "SELECT dst_id FROM exploration_edges
             WHERE exploration_id=$1 AND src_id=$2 AND rel=$3",
        )
        .bind(self.exp_id)
        .bind(digest_id)
        .bind(REL_COVERS)
        .fetch_all(&self.db.pool)
        .await?;
        ids.sort_unstable();
        Ok(ids)
    }

    pub async fn supersede_digests(&self, ids: &[i64]) -> Result<()> {
        if ids.is_empty() {
            return Ok(());
        }
        let mut tx = self.db.pool.begin().await?;
        for &id in ids {
            sqlx::query(
                "DELETE FROM exploration_edges
                 WHERE exploration_id=$1 AND src_id=$2 AND rel=$3",
            )
            .bind(self.exp_id)
            .bind(id)
            .bind(REL_COVERS)
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "UPDATE exploration_nodes SET state=$1 WHERE id=$2 AND exploration_id=$3 AND kind=$4",
            )
            .bind(STATE_DIGEST_SUPERSEDED)
            .bind(id)
            .bind(self.exp_id)
            .bind(KIND_DIGEST)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn node_assets(&self, ids: &[i64]) -> Result<HashMap<i64, Vec<i64>>> {
        let mut out: HashMap<i64, Vec<i64>> = HashMap::new();
        if ids.is_empty() {
            return Ok(out);
        }
        let rows = sqlx::query(
            "SELECT a.node_id, a.asset_id
             FROM exploration_anchors a
             JOIN exploration_nodes n ON n.id=a.node_id
             WHERE n.exploration_id=$1 AND a.node_id = ANY($2::bigint[])",
        )
        .bind(self.exp_id)
        .bind(ids)
        .fetch_all(&self.db.pool)
        .await?;

        for r in rows {
            let node: i64 = r.try_get(0)?;
            let asset: i64 = r.try_get(1)?;
            out.entry(node).or_default().push(asset);
        }
        Ok(out)
    }
}
