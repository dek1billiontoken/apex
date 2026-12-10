use std::collections::{BTreeMap, HashMap};
use std::sync::LazyLock;

use regex::Regex;
use sha2::{Digest, Sha256};
use sqlx::PgConnection;

use crate::error::{DbError, Result};

pub const LLM_RECORDS_MIGRATION: &str = "0001_llm_records.sql";
pub const LLM_USAGE_MIGRATION: &str = "0002_llm_usage.sql";

pub const EMBEDDED_MIGRATIONS: &[(&str, &str)] = &[
    (
        "0001_llm_records.sql",
        include_str!("../migrations/0001_llm_records.sql"),
    ),
    (
        "0002_llm_usage.sql",
        include_str!("../migrations/0002_llm_usage.sql"),
    ),
    (
        "0003_task_scope_icp_index.sql",
        include_str!("../migrations/0003_task_scope_icp_index.sql"),
    ),
    (
        "0004_llm_usage_ts_index.sql",
        include_str!("../migrations/0004_llm_usage_ts_index.sql"),
    ),
    (
        "0005_traffic_rewrite_rules.sql",
        include_str!("../migrations/0005_traffic_rewrite_rules.sql"),
    ),
    (
        "0006_activity_outbox.sql",
        include_str!("../migrations/0006_activity_outbox.sql"),
    ),
    (
        "0007_finding_report_state.sql",
        include_str!("../migrations/0007_finding_report_state.sql"),
    ),
    (
        "0008_traffic_evidence_rewrite_flag.sql",
        include_str!("../migrations/0008_traffic_evidence_rewrite_flag.sql"),
    ),
    (
        "0009_llm_context.sql",
        include_str!("../migrations/0009_llm_context.sql"),
    ),
    (
        "0010_dashboard_usage_indexes.sql",
        include_str!("../migrations/0010_dashboard_usage_indexes.sql"),
    ),
    (
        "0011_traffic_tamper_hooks.sql",
        include_str!("../migrations/0011_traffic_tamper_hooks.sql"),
    ),
    (
        "0012_lesson_withdrawn.sql",
        include_str!("../migrations/0012_lesson_withdrawn.sql"),
    ),
    (
        "0013_lesson_evidence_history.sql",
        include_str!("../migrations/0013_lesson_evidence_history.sql"),
    ),
    (
        "0014_bedrock_gateway_profiles.sql",
        include_str!("../migrations/0014_bedrock_gateway_profiles.sql"),
    ),
    (
        "0015_chat_bridges.sql",
        include_str!("../migrations/0015_chat_bridges.sql"),
    ),
    (
        "0016_chat_bridge_access.sql",
        include_str!("../migrations/0016_chat_bridge_access.sql"),
    ),
    (
        "0017_legacy_fact_capture_provenance.sql",
        include_str!("../migrations/0017_legacy_fact_capture_provenance.sql"),
    ),
    (
        "0018_chat_bridge_share_text.sql",
        include_str!("../migrations/0018_chat_bridge_share_text.sql"),
    ),
    (
        "0019_chat_bridge_approvals.sql",
        include_str!("../migrations/0019_chat_bridge_approvals.sql"),
    ),
    (
        "0020_chat_bridge_chat_type_backfill.sql",
        include_str!("../migrations/0020_chat_bridge_chat_type_backfill.sql"),
    ),
    (
        "0021_planner_progress.sql",
        include_str!("../migrations/0021_planner_progress.sql"),
    ),
    (
        "0022_target_gate_backfill.sql",
        include_str!("../migrations/0022_target_gate_backfill.sql"),
    ),
    (
        "0023_task_scope_operator_approval.sql",
        include_str!("../migrations/0023_task_scope_operator_approval.sql"),
    ),
    (
        "0024_task_scope_egress.sql",
        include_str!("../migrations/0024_task_scope_egress.sql"),
    ),
    (
        "0025_company_scope_approved.sql",
        include_str!("../migrations/0025_company_scope_approved.sql"),
    ),
    (
        "0026_asset_intercept_domain_suffix.sql",
        include_str!("../migrations/0026_asset_intercept_domain_suffix.sql"),
    ),
    (
        "0027_intercept_pending_summary.sql",
        include_str!("../migrations/0027_intercept_pending_summary.sql"),
    ),
    (
        "0028_proxy_pool.sql",
        include_str!("../migrations/0028_proxy_pool.sql"),
    ),
    (
        "0029_users.sql",
        include_str!("../migrations/0029_users.sql"),
    ),
    (
        "0030_coverage_mode_frontier.sql",
        include_str!("../migrations/0030_coverage_mode_frontier.sql"),
    ),
];

const SCHEMA_MIGRATIONS_TABLE: &str = r#"
CREATE TABLE IF NOT EXISTS schema_migrations (
    version    INTEGER PRIMARY KEY,
    name       TEXT,
    checksum   TEXT,
    applied_at TIMESTAMPTZ DEFAULT now()
);
"#;

static MIGRATION_NAME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([0-9]{4})_[a-z0-9_]+\.sql$").unwrap());

#[derive(Debug, Clone)]
pub struct Migration {
    pub version: i32,
    pub name: String,
    pub sql: String,
    pub checksum: String,
}

pub fn load_migrations(files: &[(&str, &str)]) -> Result<Vec<Migration>> {
    let mut out = Vec::new();
    let mut seen: HashMap<i32, String> = HashMap::new();
    for &(name, content) in files {
        if !name.ends_with(".sql") {
            continue;
        }
        let caps = MIGRATION_NAME_RE.captures(name).ok_or_else(|| {
            DbError::Migration(format!("migration file {name}: name must be NNNN_slug.sql"))
        })?;
        let version: i32 = caps[1]
            .parse()
            .map_err(|_| DbError::Migration(format!("migration file {name}: invalid version")))?;
        if version == 0 {
            return Err(DbError::Migration(format!(
                "migration file {name}: version must be > 0"
            )));
        }
        if let Some(prev) = seen.get(&version) {
            return Err(DbError::Migration(format!(
                "migration version {version:04} is used by both {prev} and {name}"
            )));
        }
        seen.insert(version, name.to_string());
        let sum = Sha256::digest(content.as_bytes());
        out.push(Migration {
            version,
            name: name.to_string(),
            sql: content.to_string(),
            checksum: hex::encode(sum),
        });
    }
    out.sort_by_key(|m| m.version);
    Ok(out)
}

pub async fn apply_migrations(conn: &mut PgConnection, files: &[(&str, &str)]) -> Result<()> {
    let migrations = load_migrations(files)?;
    sqlx::raw_sql(SCHEMA_MIGRATIONS_TABLE)
        .execute(&mut *conn)
        .await
        .map_err(|e| DbError::Migration(format!("create schema_migrations: {e}")))?;

    #[derive(Clone)]
    struct AppliedRow {
        name: String,
        checksum: String,
    }

    let rows: Vec<(i32, String, String)> = sqlx::query_as(
        "SELECT version, COALESCE(name,''), COALESCE(checksum,'') FROM schema_migrations ORDER BY version",
    )
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| DbError::Migration(format!("read schema_migrations: {e}")))?;

    let mut applied: BTreeMap<i32, AppliedRow> = BTreeMap::new();
    let mut applied_versions = Vec::with_capacity(rows.len());
    for (v, name, checksum) in rows {
        applied.insert(v, AppliedRow { name, checksum });
        applied_versions.push(v);
    }

    let by_version: HashMap<i32, &Migration> = migrations.iter().map(|m| (m.version, m)).collect();
    for &v in &applied_versions {
        let r = &applied[&v];
        let m = by_version.get(&v).ok_or_else(|| {
            DbError::Migration(format!(
                "migration {v:04} ({}) is applied in the database but missing from this binary",
                r.name
            ))
        })?;
        if r.name != m.name {
            return Err(DbError::Migration(format!(
                "migration {v:04}: database records file {} but this binary has {}",
                r.name, m.name
            )));
        }
        if r.checksum != m.checksum {
            return Err(DbError::Migration(format!(
                "migration {v:04} ({}): checksum changed since it was applied (database {}, file {}); published migrations must not be edited",
                m.name, r.checksum, m.checksum
            )));
        }
    }

    if let Some(&max_version) = applied_versions.last() {
        for m in &migrations {
            if !applied.contains_key(&m.version) && m.version < max_version {
                return Err(DbError::Migration(format!(
                    "migration {} ({:04}) is older than the applied migration {} ({:04}); migrations must be appended, never inserted",
                    m.name, m.version, applied[&max_version].name, max_version
                )));
            }
        }
    }

    for m in &migrations {
        if applied.contains_key(&m.version) {
            continue;
        }
        apply_migration(&mut *conn, m).await.map_err(|e| {
            DbError::Migration(format!("migration {:04} ({}): {e}", m.version, m.name))
        })?;
    }

    Ok(())
}

async fn apply_migration(conn: &mut PgConnection, m: &Migration) -> Result<()> {
    use sqlx::Connection;
    let mut tx = conn.begin().await?;
    sqlx::raw_sql(&m.sql).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO schema_migrations(version, name, checksum) VALUES ($1, $2, $3)")
        .bind(m.version)
        .bind(&m.name)
        .bind(&m.checksum)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

pub fn embedded_migration_sql(name: &str) -> Result<&'static str> {
    EMBEDDED_MIGRATIONS
        .iter()
        .find(|&&(n, _)| n == name)
        .map(|&(_, s)| s)
        .ok_or_else(|| DbError::NotFound(format!("migration {name} not found")))
}

impl crate::db::DB {
    pub(crate) async fn exec_embedded_migration(&self, name: &str) -> Result<()> {
        let content = embedded_migration_sql(name)?;
        let mut tx = self.pool.begin().await?;
        crate::db::coordinate_with_schema_migration(&mut tx).await?;
        sqlx::raw_sql(content).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(())
    }
}
