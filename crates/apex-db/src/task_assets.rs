use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, Postgres, Row};
use std::collections::HashSet;

use crate::assets::{AssetStore, UpsertIPReq, UpsertRootDomainReq};
use crate::companies::{validate_company_scope_input_bounds, validate_parsed_scope_bounds};
use crate::company_scope::{ScopeInput, parse_scope_input};
use crate::error::{DbError, Result};
use crate::task_scope::{TaskScope, upsert_task_scope_result_conn};

pub const MAX_TASK_ASSET_MUTATION_COUNT: usize = 100;
pub const MAX_TASK_ASSET_SUMMARY_RUNES: usize = 500;
pub const DEFAULT_TASK_ASSET_SOURCE: &str = "system";
pub const MANUAL_TASK_SCOPE_SUMMARY: &str = "manually added on the test assets page";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TaskAssetMutation {
    pub requested: usize,
    pub attached: usize,
    pub existing: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TaskAssetScopeMutation {
    pub requested: usize,
    pub assets_linked: usize,
    pub assets_existing: usize,
    pub scopes_added: usize,
    pub scopes_existing: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IntentAsset {
    pub intent_id: i64,
    pub asset_id: i64,
    pub r#type: String,
    pub label: String,
    pub source: String,
    pub source_summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_node_id: Option<i64>,
    pub source_task_id: i64,
    pub inherited: bool,
}

fn normalize_task_asset_ids(ids: &[i64]) -> Result<Vec<i64>> {
    if ids.is_empty() {
        return Err(DbError::InvalidArgument(
            "asset_ids is required".to_string(),
        ));
    }
    let mut seen = HashSet::with_capacity(ids.len());
    let mut normalized = Vec::with_capacity(ids.len());
    for &id in ids {
        if id <= 0 {
            return Err(DbError::InvalidArgument(
                "asset id must be positive".to_string(),
            ));
        }
        if seen.insert(id) {
            normalized.push(id);
            if normalized.len() > MAX_TASK_ASSET_MUTATION_COUNT {
                return Err(DbError::InvalidArgument(format!(
                    "at most {} assets per request",
                    MAX_TASK_ASSET_MUTATION_COUNT
                )));
            }
        }
    }
    Ok(normalized)
}

fn normalize_task_asset_source(source: &str, summary: &str) -> Result<(String, String)> {
    let mut src = source.trim().to_lowercase();
    if src.is_empty() {
        src = DEFAULT_TASK_ASSET_SOURCE.to_string();
    }
    let sum = summary.trim().to_string();
    if sum.chars().count() > MAX_TASK_ASSET_SUMMARY_RUNES {
        return Err(DbError::InvalidArgument(format!(
            "source summary exceeds {} characters",
            MAX_TASK_ASSET_SUMMARY_RUNES
        )));
    }
    Ok((src, sum))
}

pub(crate) async fn set_task_asset_source_conn(
    exec: &mut PgConnection,
    task_id: i64,
    asset_id: i64,
    source: &str,
    summary: &str,
    source_node_id: Option<i64>,
) -> Result<()> {
    if task_id <= 0 || asset_id <= 0 {
        return Err(DbError::InvalidArgument(
            "task and asset ids must be positive".to_string(),
        ));
    }
    let (src, sum) = normalize_task_asset_source(source, summary)?;
    let res = sqlx::query(
        "INSERT INTO task_asset_links(task_id, asset_id, source, source_summary, source_node_id)
SELECT task.id, asset.id, $3, $4, $5
FROM tasks task
JOIN assets asset ON asset.id=$2 AND task.id=ANY(asset.task_ids)
WHERE task.id=$1 AND task.deleted_at IS NULL
ON CONFLICT (task_id, asset_id) DO UPDATE
SET source=EXCLUDED.source,
    source_summary=EXCLUDED.source_summary,
    source_node_id=COALESCE(EXCLUDED.source_node_id, task_asset_links.source_node_id)",
    )
    .bind(task_id)
    .bind(asset_id)
    .bind(&src)
    .bind(&sum)
    .bind(source_node_id)
    .execute(exec)
    .await?;
    if res.rows_affected() == 0 {
        return Err(DbError::InvalidArgument(
            "task or asset association does not exist".to_string(),
        ));
    }
    Ok(())
}

impl<'a> AssetStore<'a> {
    pub async fn set_task_asset_source(
        &self,
        task_id: i64,
        asset_id: i64,
        source: &str,
        summary: &str,
        source_node_id: Option<i64>,
    ) -> Result<()> {
        let mut conn = self.db.pool.acquire().await?;
        set_task_asset_source_conn(
            &mut conn,
            task_id,
            asset_id,
            source,
            summary,
            source_node_id,
        )
        .await
    }

    pub async fn register_task_asset_scopes(
        &self,
        task_id: i64,
        inputs: &[ScopeInput],
    ) -> Result<TaskAssetScopeMutation> {
        let mut mutation = TaskAssetScopeMutation {
            requested: inputs.len(),
            ..Default::default()
        };
        if task_id <= 0 {
            return Err(DbError::InvalidArgument(
                "task id must be positive".to_string(),
            ));
        }
        if inputs.is_empty() {
            return Err(DbError::InvalidArgument("scope is required".to_string()));
        }
        validate_company_scope_input_bounds(inputs)?;
        let mut parsed = Vec::with_capacity(inputs.len());
        for (idx, inp) in inputs.iter().enumerate() {
            let rule = parse_scope_input(inp).map_err(|e| {
                DbError::InvalidArgument(format!("scope entry {} is invalid: {e}", idx + 1))
            })?;
            parsed.push(rule);
        }
        validate_parsed_scope_bounds(&parsed)?;

        let mut tx: sqlx::Transaction<'_, Postgres> = self.db.pool.begin().await?;
        crate::assets::lock_company_scope_mutation_tx(&mut tx).await?;
        let task_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1 AND deleted_at IS NULL)",
        )
        .bind(task_id)
        .fetch_one(&mut *tx)
        .await?;
        if !task_exists {
            return Err(DbError::NotFound("task not found".to_string()));
        }

        for rule in parsed {
            let mut task_scope = TaskScope {
                task_id,
                source: "manual".to_string(),
                reason: MANUAL_TASK_SCOPE_SUMMARY.to_string(),
                ..Default::default()
            };
            let mut asset_id: i64 = 0;
            match rule.kind.as_str() {
                "domain" => {
                    task_scope.kind = "root_domain".to_string();
                    task_scope.domain = rule.domain.clone();
                    let row = sqlx::query(
                        "SELECT id, $2=ANY(task_ids) FROM assets WHERE type='root_domain' AND domain=$1",
                    )
                    .bind(&rule.domain)
                    .bind(task_id)
                    .fetch_optional(&mut *tx)
                    .await?;
                    let already_linked = if let Some(r) = row {
                        r.try_get::<bool, _>(1)?
                    } else {
                        false
                    };
                    asset_id = self
                        .upsert_root_domain_tx(
                            &mut tx,
                            UpsertRootDomainReq {
                                domain: rule.domain.clone(),
                                task_id,
                                ..Default::default()
                            },
                        )
                        .await?;
                    if already_linked {
                        mutation.assets_existing += 1;
                    } else {
                        mutation.assets_linked += 1;
                    }
                }
                "ip" => {
                    task_scope.kind = "ip".to_string();
                    task_scope.net = rule.net.clone();
                    let net_parsed: ipnet::IpNet = rule.net.parse().map_err(|_| {
                        DbError::InvalidArgument(format!("invalid IP: {}", rule.raw))
                    })?;
                    let ip_value = net_parsed.addr().to_string();
                    let row = sqlx::query(
                        "SELECT id, $2=ANY(task_ids) FROM assets WHERE type='ip' AND ip=$1",
                    )
                    .bind(&ip_value)
                    .bind(task_id)
                    .fetch_optional(&mut *tx)
                    .await?;
                    let already_linked = if let Some(r) = row {
                        r.try_get::<bool, _>(1)?
                    } else {
                        false
                    };
                    asset_id = self
                        .upsert_ip_tx(
                            &mut tx,
                            UpsertIPReq {
                                ip: ip_value,
                                task_id,
                                ..Default::default()
                            },
                        )
                        .await?;
                    if already_linked {
                        mutation.assets_existing += 1;
                    } else {
                        mutation.assets_linked += 1;
                    }
                }
                "cidr" => {
                    task_scope.kind = "cidr".to_string();
                    task_scope.net = rule.net;
                }
                "icp" | "keyword" => {
                    task_scope.kind = rule.kind;
                    task_scope.value = rule.value;
                }
                other => {
                    return Err(DbError::InvalidArgument(format!(
                        "unsupported scope kind {:?}",
                        other
                    )));
                }
            }

            if asset_id > 0 {
                set_task_asset_source_conn(
                    &mut tx,
                    task_id,
                    asset_id,
                    "manual",
                    MANUAL_TASK_SCOPE_SUMMARY,
                    None,
                )
                .await?;
            }
            let inserted = upsert_task_scope_result_conn(&mut tx, &task_scope).await?;
            if inserted {
                mutation.scopes_added += 1;
            } else {
                mutation.scopes_existing += 1;
            }
        }
        tx.commit().await?;
        Ok(mutation)
    }

    pub async fn attach_assets_to_task(
        &self,
        task_id: i64,
        asset_ids: &[i64],
        source_summary: &str,
    ) -> Result<TaskAssetMutation> {
        let asset_ids = normalize_task_asset_ids(asset_ids)?;
        let (_, summary) = normalize_task_asset_source("manual", source_summary)?;
        if summary.is_empty() {
            return Err(DbError::InvalidArgument(
                "source_summary is required".to_string(),
            ));
        }
        let mut mutation = TaskAssetMutation {
            requested: asset_ids.len(),
            ..Default::default()
        };
        let mut tx: sqlx::Transaction<'_, Postgres> = self.db.pool.begin().await?;

        let task_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1 AND deleted_at IS NULL)",
        )
        .bind(task_id)
        .fetch_one(&mut *tx)
        .await?;
        if !task_exists {
            return Err(DbError::NotFound("task not found".to_string()));
        }

        let r = sqlx::query(
            "SELECT count(*), count(*) FILTER (WHERE $1=ANY(task_ids))
FROM assets WHERE id=ANY($2::bigint[])",
        )
        .bind(task_id)
        .bind(&asset_ids)
        .fetch_one(&mut *tx)
        .await?;
        let found: i64 = r.try_get(0)?;
        let existing: i64 = r.try_get(1)?;
        if found as usize != asset_ids.len() {
            return Err(DbError::NotFound("asset not found".to_string()));
        }

        sqlx::query(
            "UPDATE assets
SET task_ids=CASE WHEN $1=ANY(task_ids) THEN task_ids ELSE array_append(task_ids,$1) END
WHERE id=ANY($2::bigint[])",
        )
        .bind(task_id)
        .bind(&asset_ids)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO task_asset_links(task_id, asset_id, source, source_summary)
SELECT $1, id, 'manual', $3 FROM assets WHERE id=ANY($2::bigint[])
ON CONFLICT (task_id, asset_id) DO UPDATE
SET source='manual', source_summary=EXCLUDED.source_summary, source_node_id=NULL",
        )
        .bind(task_id)
        .bind(&asset_ids)
        .bind(&summary)
        .execute(&mut *tx)
        .await?;

        mutation.existing = existing as usize;
        mutation.attached = asset_ids.len().saturating_sub(mutation.existing);
        tx.commit().await?;
        Ok(mutation)
    }

    pub async fn detach_asset_from_task(&self, task_id: i64, asset_id: i64) -> Result<bool> {
        if task_id <= 0 || asset_id <= 0 {
            return Err(DbError::InvalidArgument(
                "task and asset ids must be positive".to_string(),
            ));
        }
        let detached_id: Option<i64> = sqlx::query_scalar(
            "UPDATE assets SET task_ids=array_remove(task_ids,$1)
WHERE id=$2 AND $1=ANY(task_ids)
RETURNING id",
        )
        .bind(task_id)
        .bind(asset_id)
        .fetch_optional(&self.db.pool)
        .await?;
        Ok(detached_id == Some(asset_id))
    }

    pub async fn intent_assets(&self, task_id: i64) -> Result<Vec<IntentAsset>> {
        let rows = sqlx::query(
            "WITH context AS (
    SELECT task.id AS task_id, task.exploration_id, false AS inherited
    FROM tasks task
    WHERE task.id=$1 AND task.deleted_at IS NULL
    UNION ALL
    SELECT source.id, source.exploration_id, true
    FROM task_relations relation
    JOIN tasks source ON source.id=relation.source_task_id AND source.deleted_at IS NULL
    WHERE relation.task_id=$1
)
SELECT intent.id, asset.id, asset.type,
       CASE asset.type
         WHEN 'root_domain' THEN COALESCE(asset.domain,'')
         WHEN 'subdomain' THEN COALESCE(asset.domain,'')
         WHEN 'ip' THEN COALESCE(asset.ip,'')
         WHEN 'app' THEN COALESCE(asset.app_name,'')
         WHEN 'service' THEN COALESCE(NULLIF(asset.url,''), NULLIF(concat_ws(':', COALESCE(NULLIF(asset.domain,''), NULLIF(asset.ip,'')), asset.port::text),''), NULLIF(asset.service_name,''), '#' || asset.id::text)
         WHEN 'endpoint' THEN COALESCE(NULLIF(asset.url,''), '#' || asset.id::text)
         ELSE '#' || asset.id::text
       END,
       COALESCE(link.source,'anchor'),
       COALESCE(NULLIF(link.source_summary,''), 'intent anchored this asset on the blackboard'),
       link.source_node_id, context.task_id, context.inherited
FROM context
JOIN exploration_nodes intent ON intent.exploration_id=context.exploration_id AND intent.kind='intent'
JOIN exploration_anchors anchor ON anchor.node_id=intent.id
JOIN assets asset ON asset.id=anchor.asset_id
LEFT JOIN task_asset_links link ON link.task_id=context.task_id AND link.asset_id=asset.id
WHERE NOT context.inherited OR intent.state IN ('done','blocked','exhausted','stopped')
ORDER BY context.inherited, intent.id DESC, asset.id",
        )
        .bind(task_id)
        .fetch_all(&self.db.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(IntentAsset {
                intent_id: r.try_get(0)?,
                asset_id: r.try_get(1)?,
                r#type: r.try_get(2)?,
                label: r.try_get(3)?,
                source: r.try_get(4)?,
                source_summary: r.try_get(5)?,
                source_node_id: r.try_get(6)?,
                source_task_id: r.try_get(7)?,
                inherited: r.try_get(8)?,
            });
        }
        Ok(out)
    }
}
