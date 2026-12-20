use std::collections::BTreeSet;

use sqlx::Row;
use url::Url;

use crate::assets::AssetStore;
use crate::error::Result;
use crate::task_scope::{Coverage, CoverageAsset, CoverageByType, DECLARED_SCOPE_FILTER, TaskScope};

pub const DIRECT_TASK_CONTEXT_CTE: &str = "
context_tasks AS (
  SELECT t.id AS task_id, t.exploration_id
  FROM tasks t
  WHERE t.id=$1 AND t.deleted_at IS NULL
  UNION ALL
  SELECT source.id, source.exploration_id
  FROM task_relations relation
  JOIN tasks source ON source.id=relation.source_task_id AND source.deleted_at IS NULL
  WHERE relation.task_id=$1
)";

pub(crate) fn context_coverage_cte() -> String {
    format!(
        "{},
target AS (
  SELECT DISTINCT a.id, a.type,
         COALESCE(a.url, a.domain, a.ip, a.app_name, a.root_domain, '') AS label
  FROM assets a
  JOIN task_scope ts ON (
       (ts.kind='company'     AND a.company_id = ts.company_id)
    OR (ts.kind='root_domain' AND a.root_domain = ts.domain)
    OR (ts.kind='subdomain'   AND a.domain = ts.domain)
    OR (ts.kind IN ('ip','cidr') AND ts.net >>= try_inet(a.ip))
    OR (ts.kind='icp' AND (
         lower(regexp_replace(COALESCE(a.icp,''), '[[:space:]]+', '', 'g')) = ts.value
         OR lower(regexp_replace(COALESCE(a.app_icp,''), '[[:space:]]+', '', 'g')) = ts.value
       ))
  )
  JOIN context_tasks ctx ON ctx.task_id=ts.task_id
  WHERE {}
  UNION
  SELECT a.id, a.type,
         COALESCE(a.url, a.domain, a.ip, a.app_name, a.root_domain, '') AS label
  FROM assets a
  JOIN exploration_anchors ea ON ea.asset_id=a.id
  JOIN exploration_nodes en ON en.id=ea.node_id AND en.kind='fact'
  JOIN context_tasks ctx ON ctx.exploration_id=en.exploration_id
),
tested AS (
  SELECT DISTINCT ea.asset_id
  FROM exploration_anchors ea
  JOIN exploration_nodes en ON en.id=ea.node_id AND en.kind='fact'
  JOIN context_tasks ctx ON ctx.exploration_id=en.exploration_id
)",
        DIRECT_TASK_CONTEXT_CTE, DECLARED_SCOPE_FILTER
    )
}

pub const SCOPE_TARGET_CTE: &str = "
context_tasks AS (
  SELECT t.id AS task_id
  FROM tasks t
  WHERE t.id=$1 AND t.deleted_at IS NULL
  UNION ALL
  SELECT source.id
  FROM task_relations relation
  JOIN tasks source ON source.id=relation.source_task_id AND source.deleted_at IS NULL
  WHERE relation.task_id=$1
),
target AS (
  SELECT DISTINCT a.id
  FROM assets a
  JOIN task_scope ts ON ts.approved_by_operator=true AND (
       (ts.kind='company'     AND a.company_id = ts.company_id)
    OR (ts.kind='root_domain' AND a.root_domain = ts.domain)
    OR (ts.kind='subdomain'   AND a.domain = ts.domain)
    OR (ts.kind IN ('ip','cidr') AND (ts.net >>= try_inet(a.ip) OR ts.net >>= try_inet(a.domain)))
    OR (ts.kind='icp' AND (
         lower(regexp_replace(COALESCE(a.icp,''), '[[:space:]]+', '', 'g')) = ts.value
         OR lower(regexp_replace(COALESCE(a.app_icp,''), '[[:space:]]+', '', 'g')) = ts.value
       ))
  )
  JOIN context_tasks ctx ON ctx.task_id=ts.task_id
)";

impl<'a> AssetStore<'a> {
    pub async fn list_task_scope_with_sources(&self, task_id: i64) -> Result<Vec<TaskScope>> {
        let q = format!(
            "WITH {}
SELECT ts.id, ts.task_id, ts.kind, COALESCE(ts.company_id,0), COALESCE(c.name,''), COALESCE(ts.domain,''),
       COALESCE(ts.net::text,''), COALESCE(ts.value,''), ts.source, COALESCE(ts.reason,''), COALESCE(ts.expanded,false),
       COALESCE(ts.approved_by_operator,false)
FROM task_scope ts
JOIN context_tasks ctx ON ctx.task_id=ts.task_id
LEFT JOIN companies c ON c.id=ts.company_id
ORDER BY CASE WHEN ts.task_id=$1 THEN 0 ELSE 1 END, ts.id",
            DIRECT_TASK_CONTEXT_CTE
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(q.as_str())).bind(task_id).fetch_all(&self.db.pool).await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let cid: i64 = r.try_get(3)?;
            out.push(TaskScope {
                id: r.try_get(0)?,
                task_id: r.try_get(1)?,
                kind: r.try_get(2)?,
                company_id: if cid > 0 { Some(cid) } else { None },
                company_name: r.try_get(4)?,
                domain: r.try_get(5)?,
                net: r.try_get(6)?,
                value: r.try_get(7)?,
                source: r.try_get(8)?,
                reason: r.try_get(9)?,
                expanded: r.try_get(10)?,
                approved_by_operator: r.try_get(11)?,
            });
        }
        Ok(out)
    }

    pub async fn task_coverage_with_sources(&self, task_id: i64) -> Result<Coverage> {
        let mut cov = Coverage {
            by_type: Vec::new(),
            ..Default::default()
        };
        let scope_q = format!(
            "WITH {}
SELECT count(*) FROM task_scope ts JOIN context_tasks ctx ON ctx.task_id=ts.task_id",
            DIRECT_TASK_CONTEXT_CTE
        );
        if let Ok(cnt) = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(scope_q.as_str()))
            .bind(task_id)
            .fetch_one(&self.db.pool)
            .await
        {
            cov.scope_rows = cnt;
        }
        let q = format!(
            "WITH {}
SELECT target.type, count(*) AS total,
       count(*) FILTER (WHERE target.id IN (SELECT asset_id FROM tested)) AS tested
FROM target GROUP BY target.type ORDER BY target.type",
            context_coverage_cte()
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(q.as_str())).bind(task_id).fetch_all(&self.db.pool).await?;
        for r in rows {
            let bt = CoverageByType {
                r#type: r.try_get(0)?,
                total: r.try_get(1)?,
                tested: r.try_get(2)?,
            };
            cov.denominator += bt.total;
            cov.tested += bt.tested;
            cov.by_type.push(bt);
        }
        if cov.denominator > 0 {
            cov.pct = Some(cov.tested as f64 / cov.denominator as f64);
        }
        Ok(cov)
    }

    pub async fn list_untested_assets_with_sources(
        &self,
        task_id: i64,
        typ: &str,
        limit: i64,
        offset: i64,
    ) -> Result<(Vec<CoverageAsset>, i64)> {
        let limit = if limit <= 0 { 10 } else { limit };
        let offset = if offset < 0 { 0 } else { offset };
        let cte = context_coverage_cte();

        let (total, rows) = if !typ.is_empty() {
            let cnt_q = format!(
                "WITH {cte}
SELECT count(*) FROM target WHERE target.id NOT IN (SELECT asset_id FROM tested) AND target.type = $2"
            );
            let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(cnt_q.as_str()))
                .bind(task_id)
                .bind(typ)
                .fetch_one(&self.db.pool)
                .await?;
            let q = format!(
                "WITH {cte}
SELECT target.id, target.type, target.label FROM target
WHERE target.id NOT IN (SELECT asset_id FROM tested) AND target.type = $2
ORDER BY target.id LIMIT $3 OFFSET $4"
            );
            let rows = sqlx::query(sqlx::AssertSqlSafe(q.as_str()))
                .bind(task_id)
                .bind(typ)
                .bind(limit)
                .bind(offset)
                .fetch_all(&self.db.pool)
                .await?;
            (total, rows)
        } else {
            let cnt_q = format!(
                "WITH {cte}
SELECT count(*) FROM target WHERE target.id NOT IN (SELECT asset_id FROM tested)"
            );
            let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(cnt_q.as_str()))
                .bind(task_id)
                .fetch_one(&self.db.pool)
                .await?;
            let q = format!(
                "WITH {cte}
SELECT target.id, target.type, target.label FROM target
WHERE target.id NOT IN (SELECT asset_id FROM tested)
ORDER BY target.id LIMIT $2 OFFSET $3"
            );
            let rows = sqlx::query(sqlx::AssertSqlSafe(q.as_str()))
                .bind(task_id)
                .bind(limit)
                .bind(offset)
                .fetch_all(&self.db.pool)
                .await?;
            (total, rows)
        };

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(CoverageAsset {
                id: r.try_get(0)?,
                r#type: r.try_get(1)?,
                label: r.try_get(2)?,
            });
        }
        Ok((out, total))
    }

    pub async fn hosts_by_task_with_sources(&self, task_id: i64) -> Result<Vec<String>> {
        let q = format!(
            "WITH {},
context_assets AS (
  SELECT DISTINCT a.id
  FROM assets a
  WHERE EXISTS (SELECT 1 FROM context_tasks ctx WHERE ctx.task_id=ANY(a.task_ids))
  UNION
  SELECT ea.asset_id
  FROM exploration_anchors ea
  JOIN exploration_nodes en ON en.id=ea.node_id
  JOIN context_tasks ctx ON ctx.exploration_id=en.exploration_id
  UNION
  SELECT DISTINCT a.id
  FROM assets a
  JOIN task_scope ts ON (
       (ts.kind='company'     AND a.company_id=ts.company_id)
    OR (ts.kind='root_domain' AND a.root_domain=ts.domain)
    OR (ts.kind='subdomain'   AND a.domain=ts.domain)
    OR (ts.kind IN ('ip','cidr') AND ts.net >>= try_inet(a.ip))
    OR (ts.kind='icp' AND (
         lower(regexp_replace(COALESCE(a.icp,''), '[[:space:]]+', '', 'g')) = ts.value
         OR lower(regexp_replace(COALESCE(a.app_icp,''), '[[:space:]]+', '', 'g')) = ts.value
       ))
  )
  JOIN context_tasks ctx ON ctx.task_id=ts.task_id
)
SELECT COALESCE(a.domain,''), COALESCE(a.ip,''), COALESCE(a.url,'')
FROM assets a JOIN context_assets ctx ON ctx.id=a.id",
            DIRECT_TASK_CONTEXT_CTE
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(q.as_str())).bind(task_id).fetch_all(&self.db.pool).await?;
        let mut hosts = BTreeSet::new();
        let mut add = |host: &str| {
            let h = host.trim().to_lowercase();
            if !h.is_empty() {
                hosts.insert(h);
            }
        };
        for r in rows {
            let domain: String = r.try_get(0)?;
            let ip: String = r.try_get(1)?;
            let raw_url: String = r.try_get(2)?;
            add(&domain);
            add(&ip);
            if let Ok(parsed) = Url::parse(&raw_url)
                && let Some(h) = parsed.host_str()
            {
                add(h);
            }
        }
        Ok(hosts.into_iter().collect())
    }
}
