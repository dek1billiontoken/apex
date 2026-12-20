use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{PgConnection, Postgres, Row};

use crate::assets::AssetStore;
use crate::constants::REL_DERIVED_FROM;
use crate::db::{DB, utf8_clean};
use crate::error::{DbError, Result};
use crate::exploration::{Activity, ExplorationStore};
use crate::finding_assets::asset_id_containments;
use crate::finding_traffic::{lock_finding_evidence_tx, with_evidence_tx};

#[derive(Debug, Clone)]
pub enum SqlArg {
    Text(String),
    I64(i64),
    TextArray(Vec<String>),
}

impl SqlArg {
    pub fn bind_to<'q>(
        &'q self,
        q: sqlx::query::Query<'q, Postgres, sqlx::postgres::PgArguments>,
    ) -> sqlx::query::Query<'q, Postgres, sqlx::postgres::PgArguments> {
        match self {
            SqlArg::Text(s) => q.bind(s.as_str()),
            SqlArg::I64(v) => q.bind(*v),
            SqlArg::TextArray(arr) => q.bind(arr),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DBFinding {
    pub traffic_count: i64,
    pub evidence_version: i64,
    pub report_evidence_version: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub traffic_bindings: Vec<crate::finding_traffic::FindingTrafficBinding>,

    pub id: i64,
    pub task_id: Option<i64>,
    pub node_id: Option<i64>,
    pub vuln_class: String,
    pub name: String,
    pub severity: String,
    pub summary: String,
    pub evidence: String,
    pub worker: String,
    pub asset_ids: Vec<i64>,
    pub status: String,
    pub report_state: String,
    pub poe_level: i32,
    pub verification_status: String,
    pub verification_note: String,
    pub report: String,
    pub created_at: DateTime<Utc>,
    pub task_description: String,

    pub counterevidence: String,
    pub confidence_rationale: String,
}

pub const FINDING_PENDING: &str = "pending";
pub const FINDING_IN_PROGRESS: &str = "in_progress";
pub const FINDING_CONFIRMED: &str = "confirmed";
pub const FINDING_RESOLVED: &str = "resolved";
pub const FINDING_FIXED: &str = "fixed";
pub const FINDING_FALSE_POSITIVE: &str = "false_positive";
pub const FINDING_IGNORED: &str = "ignored";
pub const FINDING_DUPLICATE: &str = "duplicate";
pub const FINDING_RISK_ACCEPTED: &str = "risk_accepted";

pub fn valid_finding_status(s: &str) -> bool {
    matches!(
        s,
        FINDING_PENDING
            | FINDING_IN_PROGRESS
            | FINDING_CONFIRMED
            | FINDING_RESOLVED
            | FINDING_FIXED
            | FINDING_FALSE_POSITIVE
            | FINDING_IGNORED
            | FINDING_DUPLICATE
            | FINDING_RISK_ACCEPTED
    )
}

pub fn finding_status_invalidates_goal(status: &str) -> bool {
    matches!(
        status,
        FINDING_FALSE_POSITIVE | FINDING_IGNORED | FINDING_DUPLICATE
    )
}

pub const FINDING_REPORT_NONE: &str = "none";
pub const FINDING_REPORT_SUBMITTED: &str = "submitted";
pub const FINDING_REPORT_ACCEPTED: &str = "accepted";
pub const FINDING_REPORT_REJECTED: &str = "rejected";
pub const FINDING_REPORT_DUPLICATE: &str = "duplicate";

pub fn valid_finding_report_state(s: &str) -> bool {
    matches!(
        s,
        FINDING_REPORT_NONE
            | FINDING_REPORT_SUBMITTED
            | FINDING_REPORT_ACCEPTED
            | FINDING_REPORT_REJECTED
            | FINDING_REPORT_DUPLICATE
    )
}

pub const SEVERITY_CRITICAL: &str = "critical";
pub const SEVERITY_HIGH: &str = "high";
pub const SEVERITY_MEDIUM: &str = "medium";
pub const SEVERITY_LOW: &str = "low";

pub fn valid_severity(s: &str) -> bool {
    matches!(
        s,
        SEVERITY_CRITICAL | SEVERITY_HIGH | SEVERITY_MEDIUM | SEVERITY_LOW
    )
}

pub const FINDING_UNASSIGNED_TASK: &str = "__unassigned__";

const FINDING_SELECT_COLS: &str = "f.id, f.task_id, f.node_id, f.vulnclass, COALESCE(f.name, ''), f.severity, f.summary,
       f.evidence, f.worker, f.asset_ids::text, COALESCE(f.status, 'pending'), COALESCE(f.report_state, 'none'), f.created_at,
       COALESCE(t.description, '') AS task_description, f.evidence_version, f.report_evidence_version,
       f.poe_level::int, COALESCE(f.verification_status, 'unverified'), COALESCE(f.verification_note, ''),
       COALESCE(f.counterevidence, ''), COALESCE(f.confidence_rationale, ''),
       (SELECT count(*) FROM finding_traffic_bindings b WHERE b.finding_id=f.id)";

const FINDING_TRAFFIC_COUNT_COL: &str =
    "(SELECT count(*) FROM finding_traffic_bindings b WHERE b.finding_id=findings.id)";

fn scan_finding_row(r: &sqlx::postgres::PgRow, include_report: bool) -> Result<DBFinding> {
    let aids_json: String = r.try_get(9)?;
    let asset_ids: Vec<i64> = serde_json::from_str(&aids_json).unwrap_or_default();
    let report = if include_report { r.try_get(22)? } else { String::new() };
    Ok(DBFinding {
        id: r.try_get(0)?,
        task_id: r.try_get(1)?,
        node_id: r.try_get(2)?,
        vuln_class: r.try_get(3)?,
        name: r.try_get(4)?,
        severity: r.try_get(5)?,
        summary: r.try_get(6)?,
        evidence: r.try_get(7)?,
        worker: r.try_get(8)?,
        asset_ids,
        status: r.try_get(10)?,
        report_state: r.try_get(11)?,
        created_at: r.try_get(12)?,
        task_description: r.try_get(13)?,
        evidence_version: r.try_get(14)?,
        report_evidence_version: r.try_get(15)?,
        poe_level: r.try_get(16)?,
        verification_status: r.try_get(17)?,
        verification_note: r.try_get(18)?,
        counterevidence: r.try_get(19)?,
        confidence_rationale: r.try_get(20)?,
        traffic_count: r.try_get(21)?,
        report,
        traffic_bindings: Vec::new(),
    })
}

#[derive(Debug, Clone, Default)]
pub struct FindingFilter {
    pub severity: String,
    pub status: String,
    pub report_state: String,
    pub verification_status: String,
    pub vuln_class: String,
    pub task_id: String,
    pub query: String,
    pub sort: String,
    pub asset_scope: String,
    pub company: String,

    pub(crate) asset_ids: Vec<i64>,
    pub(crate) asset_none: bool,
    pub(crate) asset_miss: bool,

    pub(crate) company_id: i64,
    pub(crate) company_asset_ids: Vec<i64>,
    pub(crate) company_miss: bool,
}

impl FindingFilter {
    pub fn where_clause(&self) -> (String, Vec<SqlArg>) {
        let mut conds: Vec<String> = Vec::new();
        let mut args: Vec<SqlArg> = Vec::new();

        let mut add = |col: &str, val: &str| {
            if val.is_empty() {
                return;
            }
            args.push(SqlArg::Text(val.to_string()));
            conds.push(format!("f.{col} = ${}", args.len()));
        };

        add("severity", &self.severity);
        add("status", &self.status);
        add("report_state", &self.report_state);
        add("verification_status", &self.verification_status);
        add("vulnclass", &self.vuln_class);

        if self.task_id == FINDING_UNASSIGNED_TASK {
            conds.push("(f.task_id IS NULL OR t.id IS NULL)".to_string());
        } else if let Ok(tid) = self.task_id.parse::<i64>()
            && tid > 0
        {
            args.push(SqlArg::I64(tid));
            conds.push(format!("f.task_id = ${}", args.len()));
        }

        if self.asset_miss {
            conds.push("FALSE".to_string());
        } else if self.asset_none {
            conds.push(
                "(
			jsonb_array_length(COALESCE(f.asset_ids, '[]'::jsonb)) = 0
			OR NOT EXISTS (
				SELECT 1 FROM jsonb_array_elements_text(f.asset_ids) e(v)
				JOIN assets a ON a.id = e.v::bigint
			)
		)"
                .to_string(),
            );
        } else if !self.asset_ids.is_empty() {
            args.push(SqlArg::TextArray(asset_id_containments(&self.asset_ids)));
            conds.push(format!("f.asset_ids @> ANY(${}::jsonb[])", args.len()));
        }

        if self.company_miss {
            conds.push("FALSE".to_string());
        } else if self.company_id > 0 {
            let anchored = if !self.company_asset_ids.is_empty() {
                args.push(SqlArg::TextArray(asset_id_containments(
                    &self.company_asset_ids,
                )));
                format!("f.asset_ids @> ANY(${}::jsonb[])", args.len())
            } else {
                "FALSE".to_string()
            };
            args.push(SqlArg::I64(self.company_id));
            conds.push(format!(
                "({anchored}
			OR ((
				jsonb_array_length(COALESCE(f.asset_ids, '[]'::jsonb)) = 0
				OR NOT EXISTS (
					SELECT 1 FROM jsonb_array_elements_text(f.asset_ids) e(v)
					JOIN assets a ON a.id = e.v::bigint
				)
			) AND EXISTS (
				SELECT 1 FROM task_scope ts
				WHERE ts.task_id = f.task_id AND ts.kind = 'company' AND ts.company_id = ${}
			)))",
                args.len()
            ));
        }

        let q = self.query.trim();
        if !q.is_empty() {
            let escaped = q
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_");
            args.push(SqlArg::Text(format!("%{escaped}%")));
            let ph = format!("${}", args.len());
            conds.push(format!(
                "(
			COALESCE(f.name, '') ILIKE {ph} ESCAPE '\\' OR
			f.vulnclass ILIKE {ph} ESCAPE '\\' OR
			f.summary ILIKE {ph} ESCAPE '\\' OR
			f.evidence ILIKE {ph} ESCAPE '\\' OR
			COALESCE(f.report, '') ILIKE {ph} ESCAPE '\\'
		)"
            ));
        }

        if conds.is_empty() {
            (String::new(), args)
        } else {
            (format!(" WHERE {}", conds.join(" AND ")), args)
        }
    }

    pub fn order_by(&self) -> &'static str {
        if self.sort == "severity" {
            "CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, f.created_at DESC, f.id DESC"
        } else {
            "f.created_at DESC, f.id DESC"
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FindingGroup {
    pub task_id: Option<i64>,
    pub task_name: String,
    pub task_description: String,
    pub task_status: String,
    pub count: i64,
    pub critical: i64,
    pub high: i64,
    pub medium: i64,
    pub low: i64,
    pub last_found_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FindingReportStateBatchResult {
    pub id: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub from: String,
    pub found: bool,
    pub changed: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FindingTaskOption {
    pub id: i64,
    pub name: String,
    pub description: String,
    pub count: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FindingStats {
    pub total: i64,
    pub pending: i64,
    pub submitted: i64,
    pub accepted: i64,
    pub critical: i64,
    pub high: i64,
    pub medium: i64,
    pub low: i64,
    pub vulnclasses: Vec<String>,
    pub tasks: Vec<FindingTaskOption>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FindingMeta {
    pub traffic_count: i64,
    pub id: i64,
    pub status: String,
    pub asset_ids: Vec<i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FindingQuality {
    pub meta: FindingMeta,
    pub poe_level: i32,
    pub verification_status: String,
    pub verification_note: String,
    pub counterevidence: String,
    pub confidence_rationale: String,
    pub report: String,
    pub evidence_version: i64,
    pub report_evidence_version: i64,
}

impl FindingQuality {
    pub fn report_stale(&self) -> bool {
        !self.report.is_empty() && self.evidence_version != self.report_evidence_version
    }
}

impl DB {
    #[allow(clippy::too_many_arguments)]
    pub async fn add_finding(
        &self,
        task_id: i64,
        node_id: i64,
        vuln_class: &str,
        name: &str,
        severity: &str,
        summary: &str,
        evidence: &str,
        worker: &str,
        asset_ids: &[i64],
    ) -> Result<i64> {
        let aids_json = serde_json::to_string(asset_ids)?;
        let tid = (task_id > 0).then_some(task_id);
        let nid = (node_id > 0).then_some(node_id);
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO findings (task_id, node_id, vulnclass, name, severity, summary, evidence, worker, asset_ids)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb) RETURNING id",
        )
        .bind(tid)
        .bind(nid)
        .bind(vuln_class)
        .bind(name)
        .bind(severity)
        .bind(summary)
        .bind(evidence)
        .bind(worker)
        .bind(&aids_json)
        .fetch_one(&self.pool)
        .await?;
        Ok(id)
    }

    pub async fn list_findings(&self, mut limit: i64) -> Result<Vec<DBFinding>> {
        if limit <= 0 {
            limit = 500;
        }
        let sql = format!(
            "SELECT {FINDING_SELECT_COLS}
             FROM findings f
             LEFT JOIN tasks t ON f.task_id = t.id
             ORDER BY f.created_at DESC
             LIMIT $1"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql.as_str())).bind(limit).fetch_all(&self.pool).await?;
        rows.iter().map(|r| scan_finding_row(r, false)).collect()
    }

    pub async fn list_findings_page(
        &self,
        f: FindingFilter,
        mut page: i64,
        mut page_size: i64,
    ) -> Result<(Vec<DBFinding>, i64)> {
        if page <= 0 {
            page = 1;
        }
        if page_size <= 0 {
            page_size = 20;
        }
        let f = self.apply_asset_scope(f).await?;
        let (where_clause, args) = f.where_clause();

        let count_sql = format!(
            "SELECT COUNT(*) FROM findings f LEFT JOIN tasks t ON f.task_id=t.id{where_clause}"
        );
        let mut cq = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(count_sql.as_str()));
        for arg in &args {
            cq = match arg {
                SqlArg::Text(s) => cq.bind(s.as_str()),
                SqlArg::I64(v) => cq.bind(*v),
                SqlArg::TextArray(arr) => cq.bind(arr),
            };
        }
        let total: i64 = cq.fetch_one(&self.pool).await?;
        if total == 0 || page > (total - 1) / page_size + 1 {
            return Ok((Vec::new(), total));
        }

        let order = f.order_by();
        let data_sql = format!(
            "SELECT {FINDING_SELECT_COLS}
             FROM findings f
             LEFT JOIN tasks t ON f.task_id = t.id{where_clause}
             ORDER BY {order}
             LIMIT ${} OFFSET ${}",
            args.len() + 1,
            args.len() + 2
        );
        let mut dq = sqlx::query(sqlx::AssertSqlSafe(data_sql.as_str()));
        for arg in &args {
            dq = arg.bind_to(dq);
        }
        dq = dq.bind(page_size).bind((page - 1) * page_size);
        let rows = dq.fetch_all(&self.pool).await?;
        let out = rows
            .iter()
            .map(|r| scan_finding_row(r, false))
            .collect::<Result<Vec<_>>>()?;
        Ok((out, total))
    }

    pub async fn list_findings_filtered(
        &self,
        f: FindingFilter,
        mut limit: i64,
    ) -> Result<Vec<DBFinding>> {
        if limit <= 0 {
            limit = 500;
        }
        let f = self.apply_asset_scope(f).await?;
        let (where_clause, args) = f.where_clause();
        let sql = format!(
            "SELECT {FINDING_SELECT_COLS}
             FROM findings f
             LEFT JOIN tasks t ON f.task_id = t.id{where_clause}
             ORDER BY {}
             LIMIT ${}",
            f.order_by(),
            args.len() + 1
        );
        let mut q = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()));
        for arg in &args {
            q = arg.bind_to(q);
        }
        q = q.bind(limit);
        let rows = q.fetch_all(&self.pool).await?;
        rows.iter().map(|r| scan_finding_row(r, false)).collect()
    }

    pub async fn list_finding_groups(
        &self,
        f: FindingFilter,
        mut page: i64,
        mut page_size: i64,
    ) -> Result<(Vec<FindingGroup>, i64, i64)> {
        if page <= 0 {
            page = 1;
        }
        if page_size <= 0 {
            page_size = 10;
        }
        let f = self.apply_asset_scope(f).await?;
        let (where_clause, args) = f.where_clause();
        let grouped = format!(
            " FROM findings f LEFT JOIN tasks t ON f.task_id=t.id{where_clause} GROUP BY t.id, t.name, t.description, t.status, t.paused, t.queued"
        );

        let count_sql = format!(
            "SELECT COUNT(*), COALESCE(SUM(finding_count),0)::bigint FROM (SELECT COUNT(*) AS finding_count{grouped}) grouped_findings"
        );
        let mut cq = sqlx::query(sqlx::AssertSqlSafe(count_sql.as_str()));
        for arg in &args {
            cq = arg.bind_to(cq);
        }
        let crow = cq.fetch_one(&self.pool).await?;
        let group_total: i64 = crow.try_get(0)?;
        let finding_total: i64 = crow.try_get(1)?;
        if group_total == 0 || page > (group_total - 1) / page_size + 1 {
            return Ok((Vec::new(), group_total, finding_total));
        }

        let order = if f.sort == "severity" {
            "MAX(CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END) DESC, MAX(f.created_at) DESC, t.id DESC NULLS LAST"
        } else {
            "MAX(f.created_at) DESC, t.id DESC NULLS LAST"
        };
        let sql = format!(
            "SELECT t.id, COALESCE(t.name,''), COALESCE(t.description,''), COALESCE(
                CASE
                    WHEN t.status IN ('done','failed','timeout') THEN t.status
                    WHEN t.queued THEN 'queued'
                    WHEN t.paused THEN 'paused'
                    ELSE t.status
                END, ''),
                COUNT(*),
                COUNT(*) FILTER (WHERE f.severity='critical'),
                COUNT(*) FILTER (WHERE f.severity='high'),
                COUNT(*) FILTER (WHERE f.severity='medium'),
                COUNT(*) FILTER (WHERE f.severity='low'),
                MAX(f.created_at){grouped}
                ORDER BY {order} LIMIT ${} OFFSET ${}",
            args.len() + 1,
            args.len() + 2
        );
        let mut dq = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()));
        for arg in &args {
            dq = arg.bind_to(dq);
        }
        dq = dq.bind(page_size).bind((page - 1) * page_size);
        let rows = dq.fetch_all(&self.pool).await?;

        let mut groups = Vec::with_capacity(rows.len());
        for r in rows {
            groups.push(FindingGroup {
                task_id: r.try_get(0)?,
                task_name: r.try_get(1)?,
                task_description: r.try_get(2)?,
                task_status: r.try_get(3)?,
                count: r.try_get(4)?,
                critical: r.try_get(5)?,
                high: r.try_get(6)?,
                medium: r.try_get(7)?,
                low: r.try_get(8)?,
                last_found_at: r.try_get(9)?,
            });
        }
        Ok((groups, group_total, finding_total))
    }

    pub async fn list_findings_for_export(
        &self,
        f: FindingFilter,
        ids: &[i64],
    ) -> Result<Vec<DBFinding>> {
        let order = "ORDER BY CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, f.created_at DESC";
        let cols = format!("{FINDING_SELECT_COLS}, COALESCE(f.report, '')");

        let rows = if !ids.is_empty() {
            let sql = format!(
                "SELECT {cols} FROM findings f LEFT JOIN tasks t ON f.task_id = t.id WHERE f.id = ANY($1::bigint[]) {order}"
            );
            sqlx::query(sqlx::AssertSqlSafe(sql.as_str())).bind(ids).fetch_all(&self.pool).await?
        } else {
            let scoped = self.apply_asset_scope(f).await?;
            let (where_clause, args) = scoped.where_clause();
            let sql = format!(
                "SELECT {cols} FROM findings f LEFT JOIN tasks t ON f.task_id = t.id{where_clause} {order}"
            );
            let mut q = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()));
            for arg in &args {
                q = arg.bind_to(q);
            }
            q.fetch_all(&self.pool).await?
        };

        rows.iter().map(|r| scan_finding_row(r, true)).collect()
    }

    pub async fn finding_stats(&self) -> Result<FindingStats> {
        self.finding_stats_for_company("").await
    }

    pub async fn finding_stats_for_company(&self, company: &str) -> Result<FindingStats> {
        let mut st = FindingStats::default();
        let f = self
            .resolve_company(FindingFilter {
                company: company.to_string(),
                ..Default::default()
            })
            .await?;
        let (where_clause, args) = f.where_clause();
        let and = if where_clause.is_empty() {
            " WHERE ".to_string()
        } else {
            format!("{where_clause} AND ")
        };
        let from = " FROM findings f LEFT JOIN tasks t ON f.task_id = t.id";

        let agg_sql = format!(
            "SELECT
                COUNT(*),
                COUNT(*) FILTER (WHERE f.status = 'pending'),
                COUNT(*) FILTER (WHERE f.report_state = 'submitted'),
                COUNT(*) FILTER (WHERE f.report_state = 'accepted'),
                COUNT(*) FILTER (WHERE f.severity = 'critical'),
                COUNT(*) FILTER (WHERE f.severity = 'high'),
                COUNT(*) FILTER (WHERE f.severity = 'medium'),
                COUNT(*) FILTER (WHERE f.severity = 'low'){from}{where_clause}"
        );
        let mut aq = sqlx::query(sqlx::AssertSqlSafe(agg_sql.as_str()));
        for arg in &args {
            aq = arg.bind_to(aq);
        }
        let arow = aq.fetch_one(&self.pool).await?;
        st.total = arow.try_get(0)?;
        st.pending = arow.try_get(1)?;
        st.submitted = arow.try_get(2)?;
        st.accepted = arow.try_get(3)?;
        st.critical = arow.try_get(4)?;
        st.high = arow.try_get(5)?;
        st.medium = arow.try_get(6)?;
        st.low = arow.try_get(7)?;

        let vc_sql = format!(
            "SELECT DISTINCT f.vulnclass{from}{and}f.vulnclass <> '' ORDER BY f.vulnclass"
        );
        let mut vq = sqlx::query_scalar::<_, String>(sqlx::AssertSqlSafe(vc_sql.as_str()));
        for arg in &args {
            vq = match arg {
                SqlArg::Text(s) => vq.bind(s.as_str()),
                SqlArg::I64(v) => vq.bind(*v),
                SqlArg::TextArray(arr) => vq.bind(arr),
            };
        }
        st.vulnclasses = vq.fetch_all(&self.pool).await?;

        let task_sql = format!(
            "SELECT f.task_id, COALESCE(t.name, ''), COALESCE(t.description, ''), COUNT(*){from}{and}f.task_id IS NOT NULL
             GROUP BY f.task_id, t.name, t.description
             ORDER BY MAX(f.created_at) DESC"
        );
        let mut tq = sqlx::query(sqlx::AssertSqlSafe(task_sql.as_str()));
        for arg in &args {
            tq = arg.bind_to(tq);
        }
        let trows = tq.fetch_all(&self.pool).await?;
        for r in trows {
            st.tasks.push(FindingTaskOption {
                id: r.try_get(0)?,
                name: r.try_get(1)?,
                description: r.try_get(2)?,
                count: r.try_get(3)?,
            });
        }

        if !company.trim().is_empty() {
            return Ok(st);
        }

        let archived = self.archived_task_aggregates().await?;
        let mut vc_set: BTreeSet<String> = st.vulnclasses.iter().cloned().collect();
        for agg in archived {
            let cold = &agg.finding_stats;
            st.total += cold.total;
            st.pending += cold.pending;
            st.submitted += cold.submitted;
            st.accepted += cold.accepted;
            st.critical += cold.critical;
            st.high += cold.high;
            st.medium += cold.medium;
            st.low += cold.low;
            for vc in &cold.vulnclasses {
                if !vc.is_empty() {
                    vc_set.insert(vc.clone());
                }
            }
        }
        st.vulnclasses = vc_set.into_iter().collect();
        Ok(st)
    }

    pub async fn get_finding(&self, id: i64) -> Result<Option<DBFinding>> {
        let sql = format!(
            "SELECT {FINDING_SELECT_COLS}, COALESCE(f.report, '')
             FROM findings f
             LEFT JOIN tasks t ON f.task_id = t.id
             WHERE f.id = $1"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        row.map(|r| scan_finding_row(&r, true)).transpose()
    }

    pub async fn delete_finding(&self, id: i64) -> Result<u64> {
        with_evidence_tx(self, |mut tx| async move {
            match lock_finding_evidence_tx(&mut tx, id, None).await {
                Ok(()) => {}
                Err(DbError::FindingNotFound) => return Ok((0, tx)),
                Err(e) => return Err(e),
            }
            let node_id: Option<i64> =
                sqlx::query_scalar("DELETE FROM findings WHERE id=$1 RETURNING node_id")
                    .bind(id)
                    .fetch_one(&mut *tx)
                    .await?;
            if let Some(nid) = node_id {
                sqlx::query("DELETE FROM exploration_nodes WHERE id=$1 AND kind='finding'")
                    .bind(nid)
                    .execute(&mut *tx)
                    .await?;
            }
            Ok((1, tx))
        })
        .await
    }

    pub async fn delete_findings_by_task(&self, task_id: i64) -> Result<u64> {
        let res = sqlx::query("DELETE FROM findings WHERE task_id=$1")
            .bind(task_id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected())
    }

    pub async fn set_finding_status(&self, id: i64, status: &str) -> Result<u64> {
        let mut tx = self.pool.begin().await?;
        let row: Option<Option<i64>> =
            sqlx::query_scalar("UPDATE findings SET status=$1 WHERE id=$2 RETURNING node_id")
                .bind(status)
                .bind(id)
                .fetch_optional(&mut *tx)
                .await?;
        let Some(node_id) = row else {
            return Ok(0);
        };
        if let Some(nid) = node_id {
            sqlx::query(
                "UPDATE exploration_nodes
                 SET payload = jsonb_set(payload, '{status}', to_jsonb($1::text))
                 WHERE id = $2",
            )
            .bind(status)
            .bind(nid)
            .execute(&mut *tx)
            .await?;
            if finding_status_invalidates_goal(status) {
                reopen_goals_proved_by_node_tx(&mut tx, nid).await?;
            }
        }
        tx.commit().await?;
        Ok(1)
    }

    pub async fn set_finding_report_state(&self, id: i64, state: &str) -> Result<u64> {
        self.set_finding_col(id, "report_state", "report_state", state)
            .await
    }

    pub async fn set_finding_report_states(
        &self,
        ids: &[i64],
        state: &str,
    ) -> Result<Vec<FindingReportStateBatchResult>> {
        let ids_owned = ids.to_vec();
        let state_owned = state.to_string();
        with_evidence_tx(self, |mut tx| async move {
            let mut out = Vec::with_capacity(ids_owned.len());
            for id in ids_owned {
                let (from, found, changed) =
                    set_finding_report_state_tx(&mut tx, id, &state_owned).await?;
                out.push(FindingReportStateBatchResult {
                    id,
                    from,
                    found,
                    changed,
                });
            }
            Ok((out, tx))
        })
        .await
    }

    pub async fn set_finding_report_by_node_id(&self, node_id: i64, report: &str) -> Result<u64> {
        self.set_finding_report_version_by_node_id(node_id, report, None)
            .await
    }

    async fn set_finding_col(
        &self,
        id: i64,
        col: &str,
        json_key: &str,
        val: &str,
    ) -> Result<u64> {
        let sql = format!("UPDATE findings SET {col}=$1 WHERE id=$2 RETURNING node_id");
        let row: Option<Option<i64>> = sqlx::query_scalar(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(val)
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        let Some(node_id) = row else {
            return Ok(0);
        };
        if let Some(nid) = node_id {
            let node_sql = format!(
                "UPDATE exploration_nodes SET payload = jsonb_set(payload, '{{{json_key}}}', to_jsonb($1::text)) WHERE id = $2"
            );
            let _ = sqlx::query(sqlx::AssertSqlSafe(node_sql.as_str()))
                .bind(val)
                .bind(nid)
                .execute(&self.pool)
                .await;
        }
        Ok(1)
    }

    pub async fn set_finding_severity(&self, id: i64, severity: &str) -> Result<u64> {
        self.set_finding_col(id, "severity", "severity", severity)
            .await
    }

    pub async fn set_finding_name(&self, id: i64, name: &str) -> Result<u64> {
        self.set_finding_col(id, "name", "name", name).await
    }

    pub async fn set_finding_vuln_class(&self, id: i64, vuln_class: &str) -> Result<u64> {
        self.set_finding_col(id, "vulnclass", "vulnclass", vuln_class)
            .await
    }

    pub async fn finding_meta_by_node_id(
        &self,
        task_id: i64,
    ) -> Result<std::collections::HashMap<i64, FindingMeta>> {
        let mut out = std::collections::HashMap::new();
        if task_id <= 0 {
            return Ok(out);
        }
        let sql = format!(
            "SELECT node_id, id, COALESCE(status,'pending'), asset_ids::text, {FINDING_TRAFFIC_COUNT_COL}
             FROM findings WHERE task_id=$1 AND node_id IS NOT NULL"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(task_id)
            .fetch_all(&self.pool)
            .await?;
        for r in rows {
            let nid: i64 = r.try_get(0)?;
            let aids_json: String = r.try_get(3)?;
            let asset_ids: Vec<i64> = serde_json::from_str(&aids_json).unwrap_or_default();
            out.insert(
                nid,
                FindingMeta {
                    id: r.try_get(1)?,
                    status: r.try_get(2)?,
                    asset_ids,
                    traffic_count: r.try_get(4)?,
                },
            );
        }
        Ok(out)
    }

    pub async fn finding_quality_by_node_id(
        &self,
        task_id: i64,
    ) -> Result<std::collections::HashMap<i64, FindingQuality>> {
        let mut out = std::collections::HashMap::new();
        if task_id <= 0 {
            return Ok(out);
        }
        let sql = format!(
            "SELECT node_id, id, COALESCE(status,'pending'), asset_ids::text, {FINDING_TRAFFIC_COUNT_COL},
                    COALESCE(poe_level,0)::int, COALESCE(verification_status,'unverified'), COALESCE(verification_note,''), COALESCE(counterevidence,''), COALESCE(confidence_rationale,''),
                    evidence_version, report_evidence_version, COALESCE(report,'')
             FROM findings WHERE task_id=$1 AND node_id IS NOT NULL"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(task_id)
            .fetch_all(&self.pool)
            .await?;
        for r in rows {
            let nid: i64 = r.try_get(0)?;
            let aids_json: String = r.try_get(3)?;
            let asset_ids: Vec<i64> = serde_json::from_str(&aids_json).unwrap_or_default();
            out.insert(
                nid,
                FindingQuality {
                    meta: FindingMeta {
                        id: r.try_get(1)?,
                        status: r.try_get(2)?,
                        asset_ids,
                        traffic_count: r.try_get(4)?,
                    },
                    poe_level: r.try_get(5)?,
                    verification_status: r.try_get(6)?,
                    verification_note: r.try_get(7)?,
                    counterevidence: r.try_get(8)?,
                    confidence_rationale: r.try_get(9)?,
                    evidence_version: r.try_get(10)?,
                    report_evidence_version: r.try_get(11)?,
                    report: r.try_get(12)?,
                },
            );
        }
        Ok(out)
    }
}

impl<'a> AssetStore<'a> {
    pub async fn finding_meta_by_node_id(
        &self,
        task_id: i64,
    ) -> Result<std::collections::HashMap<i64, FindingMeta>> {
        self.db.finding_meta_by_node_id(task_id).await
    }
}

async fn set_finding_report_state_tx(
    conn: &mut PgConnection,
    id: i64,
    state: &str,
) -> Result<(String, bool, bool)> {
    let row = sqlx::query(
        "SELECT COALESCE(report_state,'none'), node_id FROM findings WHERE id=$1 FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(row) = row else {
        return Ok((String::new(), false, false));
    };
    let from: String = row.try_get(0)?;
    let node_id: Option<i64> = row.try_get(1)?;
    if from == state {
        return Ok((from, true, false));
    }
    sqlx::query("UPDATE findings SET report_state=$2 WHERE id=$1")
        .bind(id)
        .bind(state)
        .execute(&mut *conn)
        .await?;
    if let Some(nid) = node_id {
        sqlx::query(
            "UPDATE exploration_nodes
             SET payload = jsonb_set(payload, '{report_state}', to_jsonb($1::text))
             WHERE id = $2",
        )
        .bind(state)
        .bind(nid)
        .execute(&mut *conn)
        .await?;
    }
    Ok((from, true, true))
}

pub async fn reopen_goals_proved_by_node_tx(
    conn: &mut PgConnection,
    node_id: i64,
) -> Result<()> {
    sqlx::query(
        "UPDATE exploration_nodes g
         SET state='open'
         WHERE g.kind='goal' AND g.state='met'
           AND EXISTS (SELECT 1 FROM exploration_edges e WHERE e.src_id=$1 AND e.rel='proves' AND e.dst_id=g.id)",
    )
    .bind(node_id)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

impl<'a> ExplorationStore<'a> {
    pub async fn add_finding_follow_up_intent(
        &self,
        finding_id: i64,
        finding_node_id: i64,
        description: &str,
        mut audit: Activity,
    ) -> Result<(i64, Activity)> {
        let mut tx = self.db.pool.begin().await?;
        let live_node_id: Option<i64> = sqlx::query_scalar(
            "SELECT n.id
             FROM findings f
             JOIN tasks t ON t.id=f.task_id
             JOIN exploration_nodes n ON n.id=f.node_id AND n.exploration_id=t.exploration_id
             WHERE f.id=$1 AND f.node_id=$2 AND t.exploration_id=$3 AND n.kind='finding'
             FOR SHARE OF f, t, n",
        )
        .bind(finding_id)
        .bind(finding_node_id)
        .bind(self.exp_id)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(live_node_id) = live_node_id else {
            return Err(DbError::FindingOriginUnavailable);
        };

        let anchors: Vec<i64> = sqlx::query_scalar(
            "SELECT asset_id FROM exploration_anchors WHERE node_id=$1 ORDER BY asset_id",
        )
        .bind(live_node_id)
        .fetch_all(&mut *tx)
        .await?;

        let mut payload = serde_json::json!({
            "summary": description,
            "source_finding_id": finding_id,
            "source_finding_node_id": live_node_id,
        });
        if !anchors.is_empty() {
            payload["asset_ids"] = serde_json::json!(anchors);
        }
        let intent_id: i64 = sqlx::query_scalar(
            "INSERT INTO exploration_nodes(exploration_id,kind,payload,priority,state,origin)
             VALUES ($1,'intent',$2::jsonb,10,'open','human') RETURNING id",
        )
        .bind(self.exp_id)
        .bind(payload.to_string())
        .fetch_one(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO exploration_anchors(node_id,asset_id)
             SELECT $1, asset_id FROM exploration_anchors WHERE node_id=$2
             ON CONFLICT DO NOTHING",
        )
        .bind(intent_id)
        .bind(live_node_id)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO exploration_edges(exploration_id,src_id,rel,dst_id)
             VALUES ($1,$2,$3,$4)",
        )
        .bind(self.exp_id)
        .bind(live_node_id)
        .bind(REL_DERIVED_FROM)
        .bind(intent_id)
        .execute(&mut *tx)
        .await?;

        audit.node_id = Some(intent_id);
        let summary = audit.summary.trim();
        audit.summary = if summary.is_empty() {
            String::new()
        } else {
            format!("{summary} #{intent_id}")
        };
        let metadata = if audit.metadata.is_null() {
            Value::Object(Default::default())
        } else {
            audit.metadata.clone()
        };

        let row = sqlx::query(
            "INSERT INTO activity(exploration_id, node_id, worker, kind, tool, tool_use_id, is_error, summary, detail, metadata, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens)
             VALUES ($1,$2,NULLIF($3,''),NULLIF($4,''),NULLIF($5,''),NULLIF($6,''),$7,NULLIF($8,''),NULLIF($9,''),$10,$11,$12,$13,$14)
             RETURNING id, created_at",
        )
        .bind(self.exp_id)
        .bind(audit.node_id)
        .bind(utf8_clean(&audit.worker))
        .bind(utf8_clean(&audit.kind))
        .bind(utf8_clean(&audit.tool))
        .bind(utf8_clean(&audit.tool_use_id))
        .bind(audit.is_error)
        .bind(utf8_clean(&audit.summary))
        .bind(utf8_clean(&audit.detail))
        .bind(&metadata)
        .bind(audit.input_tokens)
        .bind(audit.output_tokens)
        .bind(audit.cache_read_tokens)
        .bind(audit.cache_write_tokens)
        .fetch_one(&mut *tx)
        .await?;

        audit.id = row.try_get(0)?;
        audit.created_at = row.try_get(1)?;
        audit.metadata = metadata;

        tx.commit().await?;
        Ok((intent_id, audit))
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_finding_status_and_severity_validators() {
        assert!(valid_finding_status(FINDING_CONFIRMED));
        assert!(valid_finding_status(FINDING_FALSE_POSITIVE));
        assert!(!valid_finding_status("unknown"));

        assert!(finding_status_invalidates_goal(FINDING_FALSE_POSITIVE));
        assert!(finding_status_invalidates_goal(FINDING_IGNORED));
        assert!(!finding_status_invalidates_goal(FINDING_CONFIRMED));

        assert!(valid_finding_report_state(FINDING_REPORT_NONE));
        assert!(valid_finding_report_state(FINDING_REPORT_SUBMITTED));
        assert!(!valid_finding_report_state("deleted"));

        assert!(valid_severity("critical"));
        assert!(valid_severity("low"));
        assert!(!valid_severity("extreme"));
    }

    #[test]
    fn test_report_stale() {
        let mut f = FindingQuality::default();
        assert!(!f.report_stale());
        f.report = "report body".to_string();
        f.evidence_version = 2;
        f.report_evidence_version = 2;
        assert!(!f.report_stale());
        f.evidence_version = 3;
        assert!(f.report_stale());
    }
}
