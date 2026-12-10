use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::db::DB;
use crate::error::Result;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SkillGap {
    pub skill: String,
    pub agent_key: String,
    pub category_id: i64,
    pub misses: i64,
    pub hits: i64,
    pub last_seen: i64,
}

impl DB {
    pub async fn skill_gaps(&self, mut limit: i64) -> Result<Vec<SkillGap>> {
        if limit <= 0 {
            limit = 50;
        }
        let rows = sqlx::query(
            "SELECT su.skill,
                    COALESCE(su.agent_key,''),
                    COALESCE(t.category_id,0),
                    COUNT(*) FILTER (WHERE NOT su.found) AS misses,
                    COUNT(*) FILTER (WHERE su.found)     AS hits,
                    EXTRACT(EPOCH FROM MAX(su.ts))::bigint
             FROM skill_usage su
             LEFT JOIN tasks t ON t.id=su.task_id
             GROUP BY 1,2,3
             HAVING COUNT(*) FILTER (WHERE NOT su.found) > 0
             ORDER BY misses DESC, 6 DESC, 1
             LIMIT $1",
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(SkillGap {
                skill: r.try_get(0)?,
                agent_key: r.try_get(1)?,
                category_id: r.try_get(2)?,
                misses: r.try_get(3)?,
                hits: r.try_get(4)?,
                last_seen: r.try_get(5)?,
            });
        }
        Ok(out)
    }
}
