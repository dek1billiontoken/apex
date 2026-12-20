use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, Postgres, Row};

use crate::assets::{AssetStore, parse_url, normalize_url};
use crate::companies::CompanyStore;
use crate::company_scope::{ScopeInput, parse_scope_input};
use crate::nkey::{domain_key, root_domain};
use crate::error::{DbError, Result};
use crate::task_scope_egress::snapshot_company_egress;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TaskScope {
    pub id: i64,
    pub task_id: i64,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub company_id: Option<i64>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub company_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub domain: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub net: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub value: String,
    pub source: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub expanded: bool,
    pub approved_by_operator: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

pub fn strip_host_port(v: &str) -> String {
    let v = v.trim();
    if let Ok(sock) = v.parse::<std::net::SocketAddr>() {
        return sock.ip().to_string();
    }
    if let Some((host, port)) = v.rsplit_once(':')
        && !host.contains(':')
        && !port.is_empty()
        && port.chars().all(|c| c.is_ascii_digit())
    {
        return host.to_string();
    }
    if v.starts_with('[')
        && let Some(end) = v.find(']')
    {
        let rest = &v[end + 1..];
        if rest.starts_with(':') && rest[1..].chars().all(|c| c.is_ascii_digit()) {
            return v[1..end].to_string();
        }
    }
    v.to_string()
}

pub fn ip_to_host_cidr(ip: &str) -> String {
    let ip = ip.trim();
    match ip.parse::<IpAddr>() {
        Ok(IpAddr::V4(_)) => format!("{ip}/32"),
        Ok(IpAddr::V6(_)) => format!("{ip}/128"),
        Err(_) => String::new(),
    }
}

pub(crate) const DECLARED_SCOPE_FILTER: &str = "(ts.source <> 'auto' OR EXISTS (
    SELECT 1 FROM task_scope d
    WHERE d.task_id = ts.task_id AND d.source <> 'auto' AND (
         (d.kind IN ('root_domain','subdomain') AND ts.domain IS NOT NULL
          AND (ts.domain = d.domain OR right(ts.domain, length(d.domain)+1) = '.' || d.domain))
      OR (d.kind IN ('ip','cidr') AND ts.net IS NOT NULL AND ts.net <<= d.net)
    )
  ))";

pub(crate) fn cov_target_cte() -> String {
    format!(
        "target AS (
  SELECT DISTINCT a.id, a.type,
         COALESCE(a.url, a.domain, a.ip, a.app_name, a.root_domain, '') AS label
  FROM assets a
  JOIN task_scope ts ON ts.task_id = $1 AND (
       (ts.kind='company'     AND a.company_id = ts.company_id)
    OR (ts.kind='root_domain' AND a.root_domain = ts.domain)
    OR (ts.kind='subdomain'   AND a.domain = ts.domain)
    OR (ts.kind IN ('ip','cidr') AND ts.net >>= try_inet(a.ip))
    OR (ts.kind='icp' AND (
         lower(regexp_replace(COALESCE(a.icp,''), '[[:space:]]+', '', 'g')) = ts.value
         OR lower(regexp_replace(COALESCE(a.app_icp,''), '[[:space:]]+', '', 'g')) = ts.value
       ))
  ) AND {}
),
tested AS (
  SELECT DISTINCT ea.asset_id
  FROM exploration_anchors ea
  JOIN exploration_nodes en ON en.id = ea.node_id
  WHERE en.exploration_id = $2 AND en.kind = 'fact'
)",
        DECLARED_SCOPE_FILTER
    )
}

pub(crate) async fn upsert_task_scope_result_conn(
    exec: &mut PgConnection,
    ts: &TaskScope,
) -> Result<bool> {
    if ts.task_id <= 0 || ts.kind.is_empty() {
        return Ok(false);
    }
    let domain_val = if ts.domain.is_empty() {
        None
    } else {
        Some(ts.domain.as_str())
    };
    let net_val = if ts.net.is_empty() {
        None
    } else {
        Some(ts.net.as_str())
    };
    let company_val = ts.company_id.filter(|&id| id > 0);
    let value_val = if ts.value.is_empty() {
        None
    } else {
        Some(ts.value.as_str())
    };
    let src = if ts.source.is_empty() {
        "auto"
    } else {
        ts.source.as_str()
    };

    let res = if ts.approved_by_operator {
        sqlx::query(
            "INSERT INTO task_scope(task_id, kind, company_id, domain, net, value, source, reason, expanded, approved_by_operator)
VALUES ($1,$2,$3,$4,$5::cidr,$6,$7,NULLIF($8,''),false,true)
ON CONFLICT (task_id, kind, COALESCE(domain,''), COALESCE(net::text,''), COALESCE(company_id,0), COALESCE(value,''))
DO UPDATE SET approved_by_operator = TRUE, source = 'manual', expanded = FALSE",
        )
        .bind(ts.task_id)
        .bind(&ts.kind)
        .bind(company_val)
        .bind(domain_val)
        .bind(net_val)
        .bind(value_val)
        .bind(src)
        .bind(&ts.reason)
        .execute(exec)
        .await?
    } else {
        sqlx::query(
            "INSERT INTO task_scope(task_id, kind, company_id, domain, net, value, source, reason, expanded, approved_by_operator)
VALUES ($1,$2,$3,$4,$5::cidr,$6,$7,NULLIF($8,''),$9,$10)
ON CONFLICT DO NOTHING",
        )
        .bind(ts.task_id)
        .bind(&ts.kind)
        .bind(company_val)
        .bind(domain_val)
        .bind(net_val)
        .bind(value_val)
        .bind(src)
        .bind(&ts.reason)
        .bind(ts.expanded)
        .bind(false)
        .execute(exec)
        .await?
    };
    Ok(res.rows_affected() > 0)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CoverageAsset {
    pub id: i64,
    pub r#type: String,
    pub label: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CoverageByType {
    pub r#type: String,
    pub total: i64,
    pub tested: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Coverage {
    pub enabled: bool,
    pub scope_rows: i64,
    pub denominator: i64,
    pub tested: i64,
    pub pct: Option<f64>,
    pub by_type: Vec<CoverageByType>,
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    pub ledger: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CoverageGraphNode {
    pub key: String,
    pub kind: String,
    pub label: String,
    pub tested: bool,
    pub in_scope: bool,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub asset_id: i64,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub company_id: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub domain: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub root_domain: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ip: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub url: String,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub port: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub service_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub app_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub page_title: String,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub status_code: i32,
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}
fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CoverageGraphEdge {
    pub src: String,
    pub dst: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CoverageGraphData {
    pub nodes: Vec<CoverageGraphNode>,
    pub edges: Vec<CoverageGraphEdge>,
}

pub(crate) fn asset_key(id: i64) -> String {
    format!("a:{id}")
}

pub(crate) fn company_key(id: i64) -> String {
    format!("c:{id}")
}

pub(crate) fn host_port_of(n: &CoverageGraphNode) -> (String, i32) {
    let mut host = n.domain.clone();
    let mut port = n.port;
    if host.is_empty() && !n.url.is_empty() {
        let norm = normalize_url(&n.url);
        let (h, p, _) = parse_url(&norm);
        host = h;
        if port == 0 {
            port = p;
        }
    }
    if host.is_empty() {
        host = n.ip.clone();
    }
    (host, port)
}

pub(crate) fn coverage_node_label(n: &CoverageGraphNode) -> String {
    match n.kind.as_str() {
        "endpoint" | "service" if !n.url.is_empty() => return n.url.clone(),
        "app" if !n.app_name.is_empty() => return n.app_name.clone(),
        _ => {}
    }
    for v in [&n.url, &n.domain, &n.ip, &n.app_name, &n.root_domain] {
        if !v.is_empty() {
            return v.clone();
        }
    }
    n.key.clone()
}

pub fn scope_row_covers(existing: &TaskScope, cand: &TaskScope) -> bool {
    match cand.kind.as_str() {
        "root_domain" | "subdomain" => {
            if existing.domain.is_empty() || cand.domain.is_empty() {
                return false;
            }
            if existing.kind == "root_domain" {
                return cand.domain == existing.domain
                    || cand.domain.ends_with(&format!(".{}", existing.domain));
            }
            if existing.kind == "subdomain" {
                return cand.domain == existing.domain;
            }
            false
        }
        "ip" | "cidr" => {
            if existing.net.is_empty() || cand.net.is_empty() {
                return false;
            }
            let Ok(e_net) = existing.net.parse::<IpNet>() else {
                return false;
            };
            let Ok(c_net) = cand.net.parse::<IpNet>() else {
                return false;
            };
            e_net.contains(&c_net)
        }
        "company" => {
            existing.kind == "company"
                && existing.company_id.is_some()
                && existing.company_id == cand.company_id
        }
        "icp" | "keyword" => {
            existing.kind == cand.kind && existing.value.eq_ignore_ascii_case(&cand.value)
        }
        _ => false,
    }
}

impl<'a> AssetStore<'a> {
    pub async fn upsert_task_scope_result(&self, ts: &TaskScope) -> Result<bool> {
        let mut conn = self.db.pool.acquire().await?;
        upsert_task_scope_result_conn(&mut conn, ts).await
    }

    pub async fn upsert_task_scope(&self, ts: &TaskScope) -> Result<()> {
        self.upsert_task_scope_result(ts).await?;
        Ok(())
    }

    pub async fn add_auto_scope(
        &self,
        task_id: i64,
        asset_type: &str,
        domain: &str,
        raw_url: &str,
        ip: &str,
    ) -> Result<()> {
        if task_id <= 0 {
            return Ok(());
        }
        match asset_type {
            "root_domain" => {
                let d = domain_key(domain);
                if !d.is_empty() {
                    return self
                        .upsert_task_scope(&TaskScope {
                            task_id,
                            kind: "root_domain".to_string(),
                            domain: d,
                            ..Default::default()
                        })
                        .await;
                }
            }
            "subdomain" => {
                let d = domain_key(domain);
                if !d.is_empty() {
                    return self
                        .upsert_task_scope(&TaskScope {
                            task_id,
                            kind: "subdomain".to_string(),
                            domain: d,
                            ..Default::default()
                        })
                        .await;
                }
            }
            "service" | "endpoint" => {
                let mut host = domain.to_string();
                if host.is_empty() && !raw_url.is_empty() {
                    let norm = normalize_url(raw_url);
                    let (h, _, _) = parse_url(&norm);
                    host = h;
                }
                host = domain_key(&host);
                if !host.is_empty() && host.parse::<IpAddr>().is_err() {
                    return self
                        .upsert_task_scope(&TaskScope {
                            task_id,
                            kind: "subdomain".to_string(),
                            domain: host,
                            ..Default::default()
                        })
                        .await;
                }
                let c = ip_to_host_cidr(ip);
                if !c.is_empty() {
                    return self
                        .upsert_task_scope(&TaskScope {
                            task_id,
                            kind: "ip".to_string(),
                            net: c,
                            ..Default::default()
                        })
                        .await;
                }
            }
            "ip" => {
                let c = ip_to_host_cidr(ip);
                if !c.is_empty() {
                    return self
                        .upsert_task_scope(&TaskScope {
                            task_id,
                            kind: "ip".to_string(),
                            net: c,
                            ..Default::default()
                        })
                        .await;
                }
            }
            _ => {}
        }
        Ok(())
    }

    pub async fn add_operator_scope(
        &self,
        task_id: i64,
        kind: &str,
        value: &str,
        reason: &str,
    ) -> Result<TaskScope> {
        let mut tx: sqlx::Transaction<'_, Postgres> = self.db.pool.begin().await?;
        let ts = self
            .add_scope_internal_conn(&mut tx, task_id, kind, value, reason, "manual", true)
            .await?;
        tx.commit().await?;
        Ok(ts)
    }

    pub async fn add_agent_scope(
        &self,
        task_id: i64,
        kind: &str,
        value: &str,
        reason: &str,
        source: &str,
    ) -> Result<TaskScope> {
        let mut conn = self.db.pool.acquire().await?;
        self.add_scope_internal_conn(&mut conn, task_id, kind, value, reason, source, false)
            .await
    }

    pub(crate) async fn add_scope_internal_conn(
        &self,
        exec: &mut PgConnection,
        task_id: i64,
        kind: &str,
        value: &str,
        reason: &str,
        source: &str,
        approved_by_operator: bool,
    ) -> Result<TaskScope> {
        let src = if source.is_empty() { "agent" } else { source };
        let mut ts = TaskScope {
            task_id,
            kind: kind.to_string(),
            source: src.to_string(),
            reason: reason.to_string(),
            approved_by_operator,
            ..Default::default()
        };
        if task_id <= 0 {
            return Err(DbError::InvalidArgument("task_id is required".to_string()));
        }
        let value = value.trim();
        if value.is_empty() {
            return Err(DbError::InvalidArgument(
                "value must not be empty".to_string(),
            ));
        }

        match kind {
            "company" => {
                let cs = CompanyStore { db: self.db };
                let comp = if let Ok(id) = value.parse::<i64>() {
                    cs.get_company(id).await?
                } else {
                    cs.get_company_by_name(value).await?
                };
                let Some(comp) = comp else {
                    return Err(DbError::InvalidArgument(format!(
                        "company does not exist: {} (confirm with list_companies first, or create the company)",
                        value
                    )));
                };
                ts.company_id = Some(comp.id);
            }
            "root_domain" => {
                let d = domain_key(&strip_host_port(value));
                let (root, _) = root_domain(&d);
                let final_root = if root.is_empty() { d } else { root };
                if final_root.is_empty() {
                    return Err(DbError::InvalidArgument(format!(
                        "invalid root domain: {value}"
                    )));
                }
                ts.domain = final_root;
            }
            "subdomain" => {
                let d = domain_key(&strip_host_port(value));
                if d.is_empty() {
                    return Err(DbError::InvalidArgument(format!(
                        "invalid subdomain: {value}"
                    )));
                }
                ts.domain = d;
            }
            "ip" | "cidr" => {
                let v = if !value.contains('/') {
                    ts.kind = "ip".to_string();
                    ip_to_host_cidr(&strip_host_port(value))
                } else {
                    ts.kind = "cidr".to_string();
                    value.to_string()
                };
                if v.is_empty() || v.parse::<IpNet>().is_err() {
                    return Err(DbError::InvalidArgument(format!(
                        "invalid ip/cidr: {value}"
                    )));
                }
                ts.net = v;
            }
            "icp" | "keyword" => {
                let parsed = parse_scope_input(&ScopeInput {
                    kind: kind.to_string(),
                    value: value.to_string(),
                })?;
                ts.value = parsed.value;
            }
            _ => {
                return Err(DbError::InvalidArgument(format!(
                    "unsupported kind: {} (company/root_domain/subdomain/ip/cidr/icp/keyword)",
                    kind
                )));
            }
        }

        if src == "agent" {
            let expanded = match self.is_scope_expansion(task_id, &ts).await {
                Ok(b) => b,
                Err(_) => true,
            };
            ts.expanded = expanded;
        }
        upsert_task_scope_result_conn(exec, &ts).await?;
        if approved_by_operator && ts.kind == "company"
            && let Some(cid) = ts.company_id
        {
            snapshot_company_egress(exec, task_id, &[cid])
                .await
                .map_err(|e| {
                    DbError::Other(format!("record company egress snapshot: {e}"))
                })?;
        }
        Ok(ts)
    }

    async fn is_scope_expansion(&self, task_id: i64, candidate: &TaskScope) -> Result<bool> {
        let existing = self.list_task_scope(task_id).await?;
        let declared: Vec<&TaskScope> = existing.iter().filter(|r| r.source != "auto").collect();
        if declared.is_empty() {
            return Ok(false);
        }
        for r in &declared {
            if scope_row_covers(r, candidate) {
                return Ok(false);
            }
        }
        if !candidate.domain.is_empty() {
            for r in &declared {
                if r.kind == "company"
                    && let Some(cid) = r.company_id
                    && cid > 0
                {
                    let matched: Option<i32> = sqlx::query_scalar(
                        "SELECT 1 FROM company_scope WHERE company_id=$1 AND kind='domain' AND ($2 = domain OR right($2, length(domain)+1) = '.' || domain) LIMIT 1",
                    )
                    .bind(cid)
                    .bind(&candidate.domain)
                    .fetch_optional(&self.db.pool)
                    .await?;
                    if matched == Some(1) {
                        return Ok(false);
                    }
                }
            }
        }
        Ok(true)
    }

    pub async fn delete_task_scope(&self, task_id: i64, scope_id: i64) -> Result<bool> {
        let mut tx: sqlx::Transaction<'_, Postgres> = self.db.pool.begin().await?;
        let row = sqlx::query(
            "DELETE FROM task_scope WHERE id=$1 AND task_id=$2 RETURNING kind, company_id",
        )
        .bind(scope_id)
        .bind(task_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            return Ok(false);
        };
        let kind: String = row.try_get(0)?;
        let company_id: Option<i64> = row.try_get(1)?;
        if kind == "company"
            && let Some(cid) = company_id
        {
            sqlx::query("DELETE FROM task_scope_egress WHERE task_id=$1 AND company_id=$2")
                .bind(task_id)
                .bind(cid)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(true)
    }

    pub async fn list_task_scope(&self, task_id: i64) -> Result<Vec<TaskScope>> {
        let rows = sqlx::query(
            "SELECT ts.id, ts.kind, COALESCE(ts.company_id,0), COALESCE(c.name,''), COALESCE(ts.domain,''),
       COALESCE(ts.net::text,''), COALESCE(ts.value,''), ts.source, COALESCE(ts.reason,''), COALESCE(ts.expanded,false),
       COALESCE(ts.approved_by_operator,false)
FROM task_scope ts
LEFT JOIN companies c ON c.id=ts.company_id
WHERE ts.task_id=$1 ORDER BY ts.id",
        )
        .bind(task_id)
        .fetch_all(&self.db.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let cid: i64 = r.try_get(2)?;
            out.push(TaskScope {
                id: r.try_get(0)?,
                task_id,
                kind: r.try_get(1)?,
                company_id: if cid > 0 { Some(cid) } else { None },
                company_name: r.try_get(3)?,
                domain: r.try_get(4)?,
                net: r.try_get(5)?,
                value: r.try_get(6)?,
                source: r.try_get(7)?,
                reason: r.try_get(8)?,
                expanded: r.try_get(9)?,
                approved_by_operator: r.try_get(10)?,
            });
        }
        Ok(out)
    }

    pub async fn coverage_enabled(&self, task_id: i64) -> Result<bool> {
        if task_id <= 0 {
            return Ok(true);
        }
        let enabled: Option<bool> =
            sqlx::query_scalar("SELECT COALESCE(coverage_enabled,true) FROM tasks WHERE id=$1")
                .bind(task_id)
                .fetch_optional(&self.db.pool)
                .await?;
        Ok(enabled.unwrap_or(true))
    }

    pub async fn task_coverage(&self, task_id: i64, exp_id: i64) -> Result<Coverage> {
        let mut cov = Coverage {
            by_type: Vec::new(),
            ..Default::default()
        };
        if let Ok(cnt) = sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM task_scope WHERE task_id=$1",
        )
        .bind(task_id)
        .fetch_one(&self.db.pool)
        .await
        {
            cov.scope_rows = cnt;
        }
        let q = format!(
            "WITH {}
SELECT t.type, count(*) AS total,
       count(*) FILTER (WHERE t.id IN (SELECT asset_id FROM tested)) AS tested
FROM target t GROUP BY t.type ORDER BY t.type",
            cov_target_cte()
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(q.as_str()))
            .bind(task_id)
            .bind(exp_id)
            .fetch_all(&self.db.pool)
            .await?;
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

    pub async fn build_coverage_graph(&self, task_id: i64) -> Result<CoverageGraphData> {
        let mut g = CoverageGraphData::default();
        if task_id <= 0 {
            return Ok(g);
        }
        let q = format!(
            "WITH {}
SELECT a.id, a.type, COALESCE(a.company_id,0),
       COALESCE(a.domain,''), COALESCE(a.root_domain,''), COALESCE(a.ip,''),
       COALESCE(a.url,''), COALESCE(a.port,0), COALESCE(a.service_type,''),
       COALESCE(a.app_name,''), COALESCE(a.page_title,''), COALESCE(a.status_code,0),
       (a.id IN (SELECT asset_id FROM tested)) AS tested
FROM assets a JOIN target t ON t.id = a.id
ORDER BY a.id",
            crate::task_assets_context::context_coverage_cte()
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(q.as_str())).bind(task_id).fetch_all(&self.db.pool).await?;

        let mut by_key: HashMap<String, usize> = HashMap::new();
        let mut root_by_domain: HashMap<String, String> = HashMap::new();
        let mut sub_by_domain: HashMap<String, String> = HashMap::new();
        let mut ip_by_addr: HashMap<String, String> = HashMap::new();
        let mut svc_by_host_port: HashMap<String, String> = HashMap::new();
        let mut svc_by_host: HashMap<String, String> = HashMap::new();
        let mut company_ids: HashSet<i64> = HashSet::new();

        let add_node = |g: &mut CoverageGraphData,
                        by_key: &mut HashMap<String, usize>,
                        n: CoverageGraphNode|
         -> usize {
            if let Some(&idx) = by_key.get(&n.key) {
                return idx;
            }
            let idx = g.nodes.len();
            let k = n.key.clone();
            g.nodes.push(n);
            by_key.insert(k, idx);
            idx
        };

        for r in rows {
            let asset_id: i64 = r.try_get(0)?;
            let company_id: i64 = r.try_get(2)?;
            let mut n = CoverageGraphNode {
                key: asset_key(asset_id),
                kind: r.try_get(1)?,
                asset_id,
                company_id,
                domain: r.try_get(3)?,
                root_domain: r.try_get(4)?,
                ip: r.try_get(5)?,
                url: r.try_get(6)?,
                port: r.try_get(7)?,
                service_type: r.try_get(8)?,
                app_name: r.try_get(9)?,
                page_title: r.try_get(10)?,
                status_code: r.try_get(11)?,
                tested: r.try_get(12)?,
                in_scope: true,
                ..Default::default()
            };
            n.label = coverage_node_label(&n);
            let idx = add_node(&mut g, &mut by_key, n);
            let p = &g.nodes[idx];
            match p.kind.as_str() {
                "root_domain" if !p.domain.is_empty() => {
                    root_by_domain.insert(p.domain.clone(), p.key.clone());
                }
                "subdomain" if !p.domain.is_empty() => {
                    sub_by_domain.insert(p.domain.clone(), p.key.clone());
                }
                "ip" if !p.ip.is_empty() => {
                    ip_by_addr.insert(p.ip.clone(), p.key.clone());
                }
                "service" => {
                    let (host, port) = host_port_of(p);
                    if !host.is_empty() {
                        svc_by_host.insert(host.clone(), p.key.clone());
                        svc_by_host_port.insert(format!("{host}|{port}"), p.key.clone());
                    }
                }
                _ => {}
            }
            if company_id > 0 {
                company_ids.insert(company_id);
            }
        }

        let mut missing_roots = HashSet::new();
        for n in &g.nodes {
            if n.kind == "subdomain"
                && !n.root_domain.is_empty()
                && !root_by_domain.contains_key(&n.root_domain)
            {
                missing_roots.insert(n.root_domain.clone());
            }
        }
        let mut roots: Vec<String> = missing_roots.into_iter().collect();
        roots.sort();
        let mut root_rows: BTreeMap<String, (i64, i64)> = BTreeMap::new();
        if !roots.is_empty() {
            let rrows = sqlx::query(
                "SELECT domain, id, COALESCE(company_id,0) FROM assets
WHERE type='root_domain' AND domain=ANY($1::text[]) ORDER BY id",
            )
            .bind(&roots)
            .fetch_all(&self.db.pool)
            .await?;
            for r in rrows {
                let domain: String = r.try_get(0)?;
                let id: i64 = r.try_get(1)?;
                let cid: i64 = r.try_get(2)?;
                root_rows.entry(domain).or_insert((id, cid));
            }
        }
        for root in roots {
            let node = if let Some(&(id, cid)) = root_rows.get(&root)
                && id > 0
            {
                if cid > 0 {
                    company_ids.insert(cid);
                }
                CoverageGraphNode {
                    key: asset_key(id),
                    kind: "root_domain".to_string(),
                    asset_id: id,
                    company_id: cid,
                    domain: root.clone(),
                    label: root.clone(),
                    ..Default::default()
                }
            } else {
                CoverageGraphNode {
                    key: format!("r:{root}"),
                    kind: "root_domain".to_string(),
                    domain: root.clone(),
                    label: root.clone(),
                    ..Default::default()
                }
            };
            let key = node.key.clone();
            add_node(&mut g, &mut by_key, node);
            root_by_domain.insert(root, key);
        }

        let ids: Vec<i64> = company_ids
            .into_iter()
            .filter(|id| !by_key.contains_key(&company_key(*id)))
            .collect();
        if !ids.is_empty() {
            let crows = sqlx::query(
                "SELECT id, name FROM companies WHERE id=ANY($1::bigint[]) ORDER BY id",
            )
            .bind(&ids)
            .fetch_all(&self.db.pool)
            .await?;
            for r in crows {
                let id: i64 = r.try_get(0)?;
                let name: String = r.try_get(1)?;
                add_node(
                    &mut g,
                    &mut by_key,
                    CoverageGraphNode {
                        key: company_key(id),
                        kind: "company".to_string(),
                        company_id: id,
                        label: name,
                        asset_id: 0,
                        ..Default::default()
                    },
                );
            }
        }

        let first_of = |keys: &[Option<&str>]| -> Option<String> {
            for k in keys.iter().flatten() {
                if !k.is_empty() && by_key.contains_key(*k) {
                    return Some((*k).to_string());
                }
            }
            None
        };

        let mut new_edges = Vec::new();
        for n in &g.nodes {
            let mut try_link = |parent_key: Option<&str>| {
                if let Some(pk) = parent_key
                    && !pk.is_empty()
                    && pk != n.key
                    && by_key.contains_key(pk)
                {
                    new_edges.push(CoverageGraphEdge {
                        src: n.key.clone(),
                        dst: pk.to_string(),
                    });
                }
            };
            match n.kind.as_str() {
                "subdomain" => {
                    try_link(root_by_domain.get(&n.root_domain).map(String::as_str));
                }
                "root_domain" | "app" | "ip" => {
                    if n.company_id > 0 {
                        let ck = company_key(n.company_id);
                        try_link(Some(ck.as_str()));
                    }
                }
                "service" => {
                    let parent = first_of(&[
                        sub_by_domain.get(&n.domain).map(String::as_str),
                        ip_by_addr.get(&n.ip).map(String::as_str),
                        root_by_domain.get(&n.root_domain).map(String::as_str),
                    ]);
                    try_link(parent.as_deref());
                }
                "endpoint" => {
                    let (host, port) = host_port_of(n);
                    let hp_key = format!("{host}|{port}");
                    let parent = first_of(&[
                        svc_by_host_port.get(&hp_key).map(String::as_str),
                        svc_by_host.get(&host).map(String::as_str),
                        sub_by_domain.get(&host).map(String::as_str),
                        sub_by_domain.get(&n.domain).map(String::as_str),
                        ip_by_addr.get(&host).map(String::as_str),
                        ip_by_addr.get(&n.ip).map(String::as_str),
                        root_by_domain.get(&n.root_domain).map(String::as_str),
                    ]);
                    try_link(parent.as_deref());
                }
                _ => {}
            }
        }
        g.edges = new_edges;
        Ok(g)
    }

    pub async fn list_untested_assets(
        &self,
        task_id: i64,
        exp_id: i64,
        typ: &str,
        limit: i64,
        offset: i64,
    ) -> Result<(Vec<CoverageAsset>, i64)> {
        let limit = if limit <= 0 { 10 } else { limit };
        let offset = if offset < 0 { 0 } else { offset };
        let cte = cov_target_cte();
        let (total, rows) = if !typ.is_empty() {
            let cnt_q = format!(
                "WITH {cte}
SELECT count(*) FROM target t WHERE t.id NOT IN (SELECT asset_id FROM tested) AND t.type = $3"
            );
            let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(cnt_q.as_str()))
                .bind(task_id)
                .bind(exp_id)
                .bind(typ)
                .fetch_one(&self.db.pool)
                .await
                .unwrap_or(0);
            let q = format!(
                "WITH {cte}
SELECT t.id, t.type, t.label FROM target t
WHERE t.id NOT IN (SELECT asset_id FROM tested) AND t.type = $3
ORDER BY t.id LIMIT $4 OFFSET $5"
            );
            let rows = sqlx::query(sqlx::AssertSqlSafe(q.as_str()))
                .bind(task_id)
                .bind(exp_id)
                .bind(typ)
                .bind(limit)
                .bind(offset)
                .fetch_all(&self.db.pool)
                .await?;
            (total, rows)
        } else {
            let cnt_q = format!(
                "WITH {cte}
SELECT count(*) FROM target t WHERE t.id NOT IN (SELECT asset_id FROM tested)"
            );
            let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(cnt_q.as_str()))
                .bind(task_id)
                .bind(exp_id)
                .fetch_one(&self.db.pool)
                .await
                .unwrap_or(0);
            let q = format!(
                "WITH {cte}
SELECT t.id, t.type, t.label FROM target t
WHERE t.id NOT IN (SELECT asset_id FROM tested)
ORDER BY t.id LIMIT $3 OFFSET $4"
            );
            let rows = sqlx::query(sqlx::AssertSqlSafe(q.as_str()))
                .bind(task_id)
                .bind(exp_id)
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
}
