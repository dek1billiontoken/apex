use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, Row};

use crate::db::DB;
use crate::error::Result;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeEgress {
    pub kind: String,
    pub value: String,
}

pub const SNAPSHOT_COMPANY_EGRESS_SQL: &str = "
INSERT INTO task_scope_egress(task_id, kind, value, company_id)
SELECT $1, e.kind, e.value, e.company_id
FROM (
    SELECT 'domain' AS kind, lower(trim(cs.domain)) AS value, cs.company_id
    FROM company_scope cs
    JOIN unnest($2::bigint[]) AS ids(id) ON ids.id = cs.company_id
    WHERE cs.kind = 'domain' AND COALESCE(cs.domain, '') <> ''
      AND cs.approved_by_operator = TRUE
    UNION ALL
    SELECT 'cidr', cs.net::text, cs.company_id
    FROM company_scope cs
    JOIN unnest($2::bigint[]) AS ids(id) ON ids.id = cs.company_id
    WHERE cs.kind IN ('ip', 'cidr') AND cs.net IS NOT NULL
      AND cs.approved_by_operator = TRUE
) e
WHERE e.value <> ''
ON CONFLICT DO NOTHING";

pub(crate) async fn snapshot_company_egress(
    exec: &mut PgConnection,
    task_id: i64,
    company_ids: &[i64],
) -> Result<()> {
    if task_id <= 0 || company_ids.is_empty() {
        return Ok(());
    }
    sqlx::query(SNAPSHOT_COMPANY_EGRESS_SQL)
        .bind(task_id)
        .bind(company_ids)
        .execute(exec)
        .await?;
    Ok(())
}

impl DB {
    pub async fn company_egress_for_task(
        &self,
        task_id: i64,
        company_id: i64,
    ) -> Result<Vec<ScopeEgress>> {
        let rows = sqlx::query(
            "SELECT kind, value FROM task_scope_egress
WHERE task_id=$1 AND company_id=$2
ORDER BY kind, value",
        )
        .bind(task_id)
        .bind(company_id)
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(ScopeEgress {
                kind: r.try_get(0)?,
                value: r.try_get(1)?,
            });
        }
        Ok(out)
    }

    pub async fn task_egress_grants(&self, task_id: i64) -> Result<Vec<ScopeEgress>> {
        if task_id <= 0 {
            return Ok(Vec::new());
        }
        let mut seen_dom = HashSet::new();
        let mut seen_cidr = HashSet::new();
        let mut out = Vec::new();

        let mut add = |kind: &str, raw_val: &str| {
            let value = if kind == "domain" {
                let mut v = raw_val.trim().to_lowercase();
                if let Some(stripped) = v.strip_prefix("*.") {
                    v = stripped.to_string();
                }
                if let Some(stripped) = v.strip_prefix('.') {
                    v = stripped.to_string();
                }
                v
            } else {
                raw_val.trim().to_string()
            };
            if value.is_empty() {
                return;
            }
            let inserted = if kind == "domain" {
                seen_dom.insert(value.clone())
            } else {
                seen_cidr.insert(value.clone())
            };
            if inserted {
                out.push(ScopeEgress {
                    kind: kind.to_string(),
                    value,
                });
            }
        };

        let rows = sqlx::query(
            "SELECT kind, COALESCE(domain,''), COALESCE(net::text,''), COALESCE(value,''), COALESCE(company_id,0) FROM task_scope WHERE task_id=$1 AND approved_by_operator=true AND COALESCE(expanded,false)=false",
        )
        .bind(task_id)
        .fetch_all(&self.pool)
        .await?;

        let mut company_ids = Vec::new();
        let mut seen_comp = HashSet::new();
        for r in rows {
            let Ok(kind) = r.try_get::<String, _>(0) else {
                continue;
            };
            let dom: String = r.try_get(1).unwrap_or_default();
            let net_str: String = r.try_get(2).unwrap_or_default();
            let val: String = r.try_get(3).unwrap_or_default();
            let comp_id: i64 = r.try_get(4).unwrap_or(0);
            match kind.as_str() {
                "company" => {
                    if comp_id > 0 && seen_comp.insert(comp_id) {
                        company_ids.push(comp_id);
                    }
                }
                "domain" | "root_domain" | "subdomain" => {
                    if !dom.is_empty() {
                        add("domain", &dom);
                    } else {
                        add("domain", &val);
                    }
                }
                "cidr" | "ip" | "ip_range" => {
                    if !net_str.is_empty() {
                        add("cidr", &net_str);
                    } else {
                        add("cidr", &val);
                    }
                }
                _ => {}
            }
        }

        for cid in company_ids {
            let entries = self.company_egress_for_task(task_id, cid).await?;
            for e in entries {
                add(&e.kind, &e.value);
            }
        }

        Ok(out)
    }
}
