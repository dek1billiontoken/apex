use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{Executor, Postgres, Row, Transaction};
use url::Url;

use crate::companies::{
    COMPANY_SCOPE_MUTATION_LOCK, CompanyStore, resolve_company_with_icp,
};
use crate::db::DB;
use crate::error::{DbError, Result};
use crate::nkey::{default_port, domain_key, root_domain};

pub const ASSET_SELECT_COLS: &str = "SELECT id, type, company_id, array_to_json(task_ids)::text,
       COALESCE(domain,''), COALESCE(root_domain,''), COALESCE(ip,''),
       COALESCE(c_segment::text,''), port,
       COALESCE(icp,''), array_to_json(bound_domains)::text, array_to_json(open_ports)::text, COALESCE(record_type,''),
       array_to_json(record_value)::text, COALESCE(bundle_id,''), COALESCE(app_name,''),
       COALESCE(category,''), COALESCE(app_description,''), COALESCE(app_icp,''),
       COALESCE(url,''), COALESCE(service_type,''), COALESCE(service_name,''),
       COALESCE(favicon_mmh3,''), status_code, content_length,
       COALESCE(page_title,''), array_to_json(technologies)::text, array_to_json(auth)::text,
       COALESCE(method,''), array_to_json(params)::text, extra, last_seen::text
FROM assets";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Asset {
    pub id: i64,
    pub r#type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub company_id: Option<i64>,
    #[serde(default)]
    pub task_ids: Vec<i64>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub domain: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub root_domain: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ip: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub c_segment: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<i32>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub icp: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bound_domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub open_ports: Vec<serde_json::Map<String, Value>>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub record_type: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub record_value: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub bundle_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub app_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub category: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub app_description: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub app_icp: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub service_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub service_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub favicon_mmh3: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_length: Option<i64>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub page_title: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub technologies: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub auth: Vec<serde_json::Map<String, Value>>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub method: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub params: Vec<serde_json::Map<String, Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra: Option<serde_json::Map<String, Value>>,
    #[serde(default)]
    pub last_seen: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub task_source: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub task_source_summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_source_node_id: Option<i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuthItem {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub r#type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub username: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub token: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ParamItem {
    pub location: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub value: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub r#type: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PortService {
    pub port: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub service: String,
}

#[derive(Debug, Clone)]
pub struct AssetStore<'a> {
    pub db: &'a DB,
}

impl DB {
    pub fn assets(&self) -> AssetStore<'_> {
        AssetStore { db: self }
    }
}

impl<'a> AssetStore<'a> {
    pub fn companies(&self) -> CompanyStore<'a> {
        CompanyStore { db: self.db }
    }
}

pub(crate) async fn lock_company_scope_mutation_tx(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(COMPANY_SCOPE_MUTATION_LOCK)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

// =====================================================================
// Helpers
// =====================================================================

pub fn calc_c_segment(ip_str: &str) -> String {
    if ip_str.is_empty() {
        return String::new();
    }
    let Ok(ip) = ip_str.parse::<IpAddr>() else {
        return String::new();
    };
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            format!("{}.{}.{}.0/24", octets[0], octets[1], octets[2])
        }
        IpAddr::V6(_) => {
            let cidr = format!("{ip_str}/48");
            cidr.parse::<IpNet>()
                .map(|n| n.trunc().to_string())
                .unwrap_or_default()
        }
    }
}

pub fn normalize_url(raw: &str) -> String {
    match Url::parse(raw) {
        Ok(mut u) => {
            let _ = u.set_username("");
            let _ = u.set_password(None);
            let mut s = u.to_string();
            if s.ends_with('/') && u.path() == "/" && u.query().is_none() {
                s.pop();
            }
            s
        }
        Err(_) => strip_url_userinfo(raw),
    }
}

pub fn strip_url_userinfo(raw: &str) -> String {
    let Some(i) = raw.find("://") else {
        return raw.to_string();
    };
    let rest = &raw[i + 3..];
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let Some(at) = rest[..auth_end].rfind('@') else {
        return raw.to_string();
    };
    format!("{}{}", &raw[..i + 3], &rest[at + 1..])
}

pub fn parse_url(raw: &str) -> (String, i32, String) {
    let Ok(u) = Url::parse(raw) else {
        return (String::new(), 0, String::new());
    };
    let domain = u
        .host_str()
        .unwrap_or("")
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_lowercase();
    let scheme = u.scheme().to_lowercase();
    let port_str = u.port().map(|p| p.to_string()).unwrap_or_default();
    let port = default_port(&scheme, &port_str);
    let service_name = match scheme.as_str() {
        "https" => "HTTPS".to_string(),
        "http" => "HTTP".to_string(),
        other => other.to_uppercase(),
    };
    (domain, port, service_name)
}

pub fn marshal_jsonb_array(items: &[serde_json::Map<String, Value>]) -> Result<Vec<Value>> {
    Ok(items.iter().cloned().map(Value::Object).collect())
}

pub fn marshal_port_services(ps: &[PortService]) -> Result<Vec<Value>> {
    let mut out = Vec::with_capacity(ps.len());
    for p in ps {
        let mut m = serde_json::Map::new();
        m.insert("port".into(), Value::from(p.port));
        m.insert("service".into(), Value::from(p.service.clone()));
        out.push(Value::Object(m));
    }
    Ok(out)
}

fn task_ids_param(task_id: i64) -> Vec<i64> {
    if task_id > 0 {
        vec![task_id]
    } else {
        Vec::new()
    }
}

fn nullable_int(v: i32) -> Option<i32> {
    if v == 0 {
        None
    } else {
        Some(v)
    }
}

pub fn validate_asset_ip(value: &str) -> Result<()> {
    if value.is_empty() || value.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    Err(DbError::InvalidArgument(format!(
        "invalid asset ip: ip must be an IPv4/IPv6 address, got {value:?}. If this is a hostname, use type=subdomain and fill the domain field instead; if you really need to register the address, resolve its A/AAAA records first, then fill ip with the resolved address"
    )))
}

// =====================================================================
// UpsertRootDomain
// =====================================================================

#[derive(Debug, Clone, Default)]
pub struct UpsertRootDomainReq {
    pub domain: String,
    pub icp: String,
    pub task_id: i64,
}

impl<'a> AssetStore<'a> {
    pub async fn upsert_root_domain(&self, req: UpsertRootDomainReq) -> Result<i64> {
        let mut tx = self.db.pool.begin().await?;
        lock_company_scope_mutation_tx(&mut tx).await?;
        let id = self.upsert_root_domain_tx(&mut tx, req).await?;
        tx.commit().await?;
        Ok(id)
    }

    pub(crate) async fn upsert_root_domain_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        req: UpsertRootDomainReq,
    ) -> Result<i64> {
        let domain = domain_key(&req.domain);
        if domain.is_empty() {
            return Err(DbError::InvalidArgument("domain is required".into()));
        }
        let company_id = resolve_company_with_icp(&mut **tx, &domain, "", &req.icp).await?;
        let task_ids = task_ids_param(req.task_id);
        let icp_val = if req.icp.is_empty() {
            None
        } else {
            Some(req.icp.as_str())
        };
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO assets(type, domain, root_domain, icp, company_id, company_source, task_ids)
             VALUES ('root_domain', $1, $1, $2, $3, 'scope', $4)
             ON CONFLICT (domain) WHERE type = 'root_domain' DO UPDATE SET
                 icp        = COALESCE(EXCLUDED.icp, assets.icp),
                 company_id = CASE
                     WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
                     ELSE COALESCE(EXCLUDED.company_id, assets.company_id)
                 END,
                 company_source = CASE
                     WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
                     WHEN EXCLUDED.company_id IS NOT NULL THEN 'scope'
                     ELSE assets.company_source
                 END,
                 task_ids   = (SELECT ARRAY(SELECT DISTINCT unnest(assets.task_ids || EXCLUDED.task_ids))),
                 extra      = assets.extra || EXCLUDED.extra,
                 last_seen  = now()
             RETURNING id",
        )
        .bind(&domain)
        .bind(icp_val)
        .bind(company_id)
        .bind(&task_ids)
        .fetch_one(&mut **tx)
        .await?;
        Ok(id)
    }

    // =====================================================================
    // UpsertIP
    // =====================================================================

    pub async fn upsert_ip(&self, req: UpsertIPReq) -> Result<i64> {
        let mut tx = self.db.pool.begin().await?;
        lock_company_scope_mutation_tx(&mut tx).await?;
        let id = self.upsert_ip_tx(&mut tx, req).await?;
        tx.commit().await?;
        Ok(id)
    }

    pub(crate) async fn upsert_ip_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        req: UpsertIPReq,
    ) -> Result<i64> {
        if req.ip.is_empty() {
            return Err(DbError::InvalidArgument("ip is required".into()));
        }
        validate_asset_ip(&req.ip)?;
        let cseg = calc_c_segment(&req.ip);
        let company_id = resolve_company_with_icp(&mut **tx, "", &req.ip, "").await?;
        let task_ids = task_ids_param(req.task_id);
        let open_ports = marshal_port_services(&req.open_ports)?;
        let cseg_val = if cseg.is_empty() {
            None
        } else {
            Some(cseg.as_str())
        };
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO assets(type, ip, c_segment, bound_domains, open_ports, company_id, company_source, task_ids)
             VALUES ('ip', $1, $2::cidr, $3, $4::jsonb[], $5, 'scope', $6)
             ON CONFLICT (ip) WHERE type = 'ip' DO UPDATE SET
                 bound_domains = (SELECT ARRAY(SELECT DISTINCT unnest(assets.bound_domains || EXCLUDED.bound_domains))),
                 open_ports    = (
                     SELECT ARRAY(
                         SELECT DISTINCT ON ((elem->>'port')::int) elem
                         FROM unnest(assets.open_ports || EXCLUDED.open_ports) AS elem
                         ORDER BY (elem->>'port')::int,
                                  CASE WHEN elem->>'service' IS NOT NULL AND elem->>'service' <> '' THEN 0 ELSE 1 END
                     )
                 ),
                 c_segment  = COALESCE(assets.c_segment, EXCLUDED.c_segment),
                 company_id = CASE
                     WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
                     ELSE COALESCE(EXCLUDED.company_id, assets.company_id)
                 END,
                 company_source = CASE
                     WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
                     WHEN EXCLUDED.company_id IS NOT NULL THEN 'scope'
                     ELSE assets.company_source
                 END,
                 task_ids   = (SELECT ARRAY(SELECT DISTINCT unnest(assets.task_ids || EXCLUDED.task_ids))),
                 last_seen  = now()
             RETURNING id",
        )
        .bind(&req.ip)
        .bind(cseg_val)
        .bind(&req.bound_domains)
        .bind(&open_ports)
        .bind(company_id)
        .bind(&task_ids)
        .fetch_one(&mut **tx)
        .await?;
        Ok(id)
    }

    pub async fn append_ip_port(&self, ip_str: &str, port: i32, service_name: &str) -> Result<()> {
        if ip_str.is_empty() || port == 0 {
            return Ok(());
        }
        let entry = serde_json::json!({"port": port, "service": service_name});
        sqlx::query(
            "UPDATE assets SET
                open_ports = (
                    SELECT ARRAY(
                        SELECT DISTINCT ON ((elem->>'port')::int) elem
                        FROM unnest(open_ports || ARRAY[$1::jsonb]) AS elem
                        ORDER BY (elem->>'port')::int,
                                 CASE WHEN elem->>'service' IS NOT NULL AND elem->>'service' <> '' THEN 0 ELSE 1 END
                    )
                ),
                last_seen = now()
             WHERE type = 'ip' AND ip = $2",
        )
        .bind(entry)
        .bind(ip_str)
        .execute(&self.db.pool)
        .await?;
        Ok(())
    }

    pub async fn append_ip_bound_domain(&self, ip_str: &str, domain: &str) -> Result<()> {
        if ip_str.is_empty() || domain.is_empty() {
            return Ok(());
        }
        sqlx::query(
            "UPDATE assets SET
                bound_domains = (SELECT ARRAY(SELECT DISTINCT unnest(bound_domains || ARRAY[$1::text]))),
                last_seen = now()
             WHERE type = 'ip' AND ip = $2",
        )
        .bind(domain)
        .bind(ip_str)
        .execute(&self.db.pool)
        .await?;
        Ok(())
    }

    // =====================================================================
    // UpsertSubdomain
    // =====================================================================

    pub async fn upsert_subdomain(&self, req: UpsertSubdomainReq) -> Result<i64> {
        let mut tx = self.db.pool.begin().await?;
        lock_company_scope_mutation_tx(&mut tx).await?;
        let id = self.upsert_subdomain_tx(&mut tx, req).await?;
        tx.commit().await?;
        Ok(id)
    }

    pub(crate) async fn upsert_subdomain_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        req: UpsertSubdomainReq,
    ) -> Result<i64> {
        let domain = domain_key(&req.domain);
        if domain.is_empty() {
            return Err(DbError::InvalidArgument("domain is required".into()));
        }
        let (mut root, _) = root_domain(&domain);
        if root.is_empty() {
            root = domain.clone();
        }
        let mut company_id = resolve_company_with_icp(&mut **tx, &root, "", &req.icp).await?;

        let _ = self
            .upsert_root_domain_tx(
                tx,
                UpsertRootDomainReq {
                    domain: root.clone(),
                    icp: String::new(),
                    task_id: req.task_id,
                },
            )
            .await;

        let mut ip_str = String::new();
        if req.record_type == "A" || req.record_type == "AAAA" {
            for rv in &req.record_value {
                for part in rv.split(',') {
                    let candidate = part.trim();
                    if candidate.is_empty() || candidate.parse::<IpAddr>().is_err() {
                        continue;
                    }
                    if ip_str.is_empty() {
                        ip_str = candidate.to_string();
                    }
                    let _ = self
                        .upsert_ip_tx(
                            tx,
                            UpsertIPReq {
                                ip: candidate.to_string(),
                                bound_domains: vec![domain.clone()],
                                open_ports: Vec::new(),
                                task_id: req.task_id,
                            },
                        )
                        .await;
                }
            }
        }

        let cseg = calc_c_segment(&ip_str);
        if company_id.is_none() && !ip_str.is_empty() {
            company_id = resolve_company_with_icp(&mut **tx, "", &ip_str, "")
                .await
                .ok()
                .flatten();
        }
        let task_ids = task_ids_param(req.task_id);
        let icp_val = if req.icp.is_empty() {
            None
        } else {
            Some(req.icp.as_str())
        };
        let cseg_val = if cseg.is_empty() {
            None
        } else {
            Some(cseg.as_str())
        };
        let ip_val = if ip_str.is_empty() {
            None
        } else {
            Some(ip_str.as_str())
        };

        let id: i64 = sqlx::query_scalar(
            "INSERT INTO assets(type, domain, root_domain, record_type, record_value, ip, c_segment, icp, company_id, company_source, task_ids)
             VALUES ('subdomain', $1, $2, $3, $4, $5, $6::cidr, $7, $8, 'scope', $9)
             ON CONFLICT (domain, COALESCE(record_type,'')) WHERE type = 'subdomain' DO UPDATE SET
                 ip           = COALESCE(EXCLUDED.ip, assets.ip),
                 c_segment    = COALESCE(EXCLUDED.c_segment, assets.c_segment),
                 icp          = COALESCE(EXCLUDED.icp, assets.icp),
                 company_id   = CASE
                     WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
                     ELSE COALESCE(EXCLUDED.company_id, assets.company_id)
                 END,
                 company_source = CASE
                     WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
                     WHEN EXCLUDED.company_id IS NOT NULL THEN 'scope'
                     ELSE assets.company_source
                 END,
                 task_ids     = (SELECT ARRAY(SELECT DISTINCT unnest(assets.task_ids || EXCLUDED.task_ids))),
                 record_value = (SELECT ARRAY(SELECT DISTINCT unnest(assets.record_value || EXCLUDED.record_value))),
                 extra        = assets.extra || EXCLUDED.extra,
                 last_seen    = now()
             RETURNING id",
        )
        .bind(&domain)
        .bind(&root)
        .bind(&req.record_type)
        .bind(&req.record_value)
        .bind(ip_val)
        .bind(cseg_val)
        .bind(icp_val)
        .bind(company_id)
        .bind(&task_ids)
        .fetch_one(&mut **tx)
        .await?;
        Ok(id)
    }

    // =====================================================================
    // UpsertApp
    // =====================================================================

    pub async fn upsert_app(&self, req: UpsertAppReq) -> Result<i64> {
        let mut tx = self.db.pool.begin().await?;
        lock_company_scope_mutation_tx(&mut tx).await?;
        let id = self.upsert_app_tx(&mut tx, req).await?;
        tx.commit().await?;
        Ok(id)
    }

    pub(crate) async fn upsert_app_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        req: UpsertAppReq,
    ) -> Result<i64> {
        if req.name.is_empty() {
            return Err(DbError::InvalidArgument("app name is required".into()));
        }
        let task_ids = task_ids_param(req.task_id);
        let bundle_val = if req.bundle_id.is_empty() {
            None
        } else {
            Some(req.bundle_id.as_str())
        };
        let cat_val = if req.category.is_empty() {
            None
        } else {
            Some(req.category.as_str())
        };
        let desc_val = if req.description.is_empty() {
            None
        } else {
            Some(req.description.as_str())
        };
        let icp_val = if req.icp.is_empty() {
            None
        } else {
            Some(req.icp.as_str())
        };
        let (company_id_val, company_source) = if let Some(cid) = req.company_id {
            (Some(cid), "explicit")
        } else {
            let cid = resolve_company_with_icp(&mut **tx, "", "", &req.icp).await?;
            (cid, "scope")
        };

        let id: i64 = if bundle_val.is_some() {
            sqlx::query_scalar(
                "INSERT INTO assets(type, bundle_id, app_name, category, app_description, app_icp, company_id, company_source, task_ids)
                 VALUES ('app', $1, $2, $3, $4, $5, $6, $7, $8)
                 ON CONFLICT (bundle_id) WHERE type = 'app' AND bundle_id IS NOT NULL DO UPDATE SET
                     app_name        = COALESCE(EXCLUDED.app_name, assets.app_name),
                     category        = COALESCE(EXCLUDED.category, assets.category),
                     app_description = COALESCE(EXCLUDED.app_description, assets.app_description),
                     app_icp         = COALESCE(EXCLUDED.app_icp, assets.app_icp),
                     company_id      = CASE
                         WHEN EXCLUDED.company_source = 'explicit' THEN EXCLUDED.company_id
                         WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
                         ELSE COALESCE(EXCLUDED.company_id, assets.company_id)
                     END,
                     company_source  = CASE
                         WHEN EXCLUDED.company_source = 'explicit' THEN 'explicit'
                         WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
                         WHEN EXCLUDED.company_id IS NOT NULL THEN 'scope'
                         ELSE assets.company_source
                     END,
                     task_ids        = (SELECT ARRAY(SELECT DISTINCT unnest(assets.task_ids || EXCLUDED.task_ids))),
                     last_seen       = now()
                 RETURNING id",
            )
            .bind(bundle_val)
            .bind(&req.name)
            .bind(cat_val)
            .bind(desc_val)
            .bind(icp_val)
            .bind(company_id_val)
            .bind(company_source)
            .bind(&task_ids)
            .fetch_one(&mut **tx)
            .await?
        } else {
            sqlx::query_scalar(
                "INSERT INTO assets(type, bundle_id, app_name, category, app_description, app_icp, company_id, company_source, task_ids)
                 VALUES ('app', NULL, $1, $2, $3, $4, $5, $6, $7)
                 ON CONFLICT (app_name) WHERE type = 'app' AND bundle_id IS NULL DO UPDATE SET
                     category        = COALESCE(EXCLUDED.category, assets.category),
                     app_description = COALESCE(EXCLUDED.app_description, assets.app_description),
                     app_icp         = COALESCE(EXCLUDED.app_icp, assets.app_icp),
                     company_id      = CASE
                         WHEN EXCLUDED.company_source = 'explicit' THEN EXCLUDED.company_id
                         WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
                         ELSE COALESCE(EXCLUDED.company_id, assets.company_id)
                     END,
                     company_source  = CASE
                         WHEN EXCLUDED.company_source = 'explicit' THEN 'explicit'
                         WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
                         WHEN EXCLUDED.company_id IS NOT NULL THEN 'scope'
                         ELSE assets.company_source
                     END,
                     task_ids        = (SELECT ARRAY(SELECT DISTINCT unnest(assets.task_ids || EXCLUDED.task_ids))),
                     last_seen       = now()
                 RETURNING id",
            )
            .bind(&req.name)
            .bind(cat_val)
            .bind(desc_val)
            .bind(icp_val)
            .bind(company_id_val)
            .bind(company_source)
            .bind(&task_ids)
            .fetch_one(&mut **tx)
            .await?
        };
        Ok(id)
    }

    // =====================================================================
    // UpsertHTTPService
    // =====================================================================

    pub async fn upsert_http_service(&self, req: UpsertHTTPServiceReq) -> Result<i64> {
        let mut tx = self.db.pool.begin().await?;
        lock_company_scope_mutation_tx(&mut tx).await?;
        let id = self.upsert_http_service_tx(&mut tx, req).await?;
        tx.commit().await?;
        Ok(id)
    }

    pub(crate) async fn upsert_http_service_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        req: UpsertHTTPServiceReq,
    ) -> Result<i64> {
        if req.url.is_empty() {
            return Err(DbError::InvalidArgument("url is required".into()));
        }
        validate_asset_ip(&req.ip)?;
        let norm_url = normalize_url(&req.url);
        let (domain, port, service_name) = parse_url(&norm_url);
        let (mut root, _) = root_domain(&domain);
        if root.is_empty() {
            root = domain.clone();
        }
        let cseg = calc_c_segment(&req.ip);
        let company_id = resolve_company_with_icp(&mut **tx, &root, &req.ip, "").await?;
        let task_ids = task_ids_param(req.task_id);
        let auth_json = marshal_jsonb_array(&req.auth)?;

        let domain_val = if domain.is_empty() {
            None
        } else {
            Some(domain.as_str())
        };
        let ip_val = if req.ip.is_empty() {
            None
        } else {
            Some(req.ip.as_str())
        };
        let cseg_val = if cseg.is_empty() {
            None
        } else {
            Some(cseg.as_str())
        };
        let title_val = if req.page_title.is_empty() {
            None
        } else {
            Some(req.page_title.as_str())
        };
        let favicon_val = if req.favicon_mmh3.is_empty() {
            None
        } else {
            Some(req.favicon_mmh3.as_str())
        };

        let id: i64 = sqlx::query_scalar(
            "INSERT INTO assets(
                type, url, service_type, service_name, domain, ip, port, root_domain,
                c_segment, favicon_mmh3, technologies, status_code, content_length, page_title,
                auth, company_id, company_source, task_ids
            )
            VALUES (
                'service', $1, 'http', $2, $3, $4, $5, $6,
                $7::cidr, $8, $9, $10, $11, $12,
                $13::jsonb[], $14, 'scope', $15
            )
            ON CONFLICT (url) WHERE type = 'service' AND service_type = 'http' DO UPDATE SET
                status_code    = COALESCE(EXCLUDED.status_code,    assets.status_code),
                content_length = COALESCE(EXCLUDED.content_length, assets.content_length),
                page_title     = COALESCE(EXCLUDED.page_title,     assets.page_title),
                favicon_mmh3   = COALESCE(EXCLUDED.favicon_mmh3,   assets.favicon_mmh3),
                ip             = COALESCE(EXCLUDED.ip,             assets.ip),
                c_segment      = COALESCE(EXCLUDED.c_segment,      assets.c_segment),
                technologies   = (SELECT ARRAY(SELECT DISTINCT unnest(assets.technologies || EXCLUDED.technologies))),
                auth           = (
                    SELECT ARRAY(
                        SELECT DISTINCT ON (elem::text) elem
                        FROM unnest(assets.auth || EXCLUDED.auth) AS elem
                    )
                ),
                task_ids       = (SELECT ARRAY(SELECT DISTINCT unnest(assets.task_ids || EXCLUDED.task_ids))),
                company_id     = CASE
                    WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
                    ELSE COALESCE(EXCLUDED.company_id, assets.company_id)
                END,
                company_source = CASE
                    WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
                    WHEN EXCLUDED.company_id IS NOT NULL THEN 'scope'
                    ELSE assets.company_source
                END,
                last_seen      = now()
            RETURNING id",
        )
        .bind(&norm_url)
        .bind(&service_name)
        .bind(domain_val)
        .bind(ip_val)
        .bind(nullable_int(port))
        .bind(&root)
        .bind(cseg_val)
        .bind(favicon_val)
        .bind(&req.technologies)
        .bind(req.status_code)
        .bind(req.content_length)
        .bind(title_val)
        .bind(&auth_json)
        .bind(company_id)
        .bind(&task_ids)
        .fetch_one(&mut **tx)
        .await?;

        self.link_host_assets_tx(tx, &domain, &root, req.task_id)
            .await;
        if !req.ip.is_empty() {
            let bound_domains = if domain.is_empty() {
                Vec::new()
            } else {
                vec![domain]
            };
            let open_ports = if port > 0 {
                vec![PortService {
                    port,
                    service: service_name,
                }]
            } else {
                Vec::new()
            };
            let _ = self
                .upsert_ip_tx(
                    tx,
                    UpsertIPReq {
                        ip: req.ip,
                        bound_domains,
                        open_ports,
                        task_id: req.task_id,
                    },
                )
                .await;
        }
        Ok(id)
    }

    // =====================================================================
    // UpsertOtherService
    // =====================================================================

    pub async fn upsert_other_service(&self, req: UpsertOtherServiceReq) -> Result<i64> {
        let mut tx = self.db.pool.begin().await?;
        lock_company_scope_mutation_tx(&mut tx).await?;
        let id = self.upsert_other_service_tx(&mut tx, req).await?;
        tx.commit().await?;
        Ok(id)
    }

    pub(crate) async fn upsert_other_service_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        req: UpsertOtherServiceReq,
    ) -> Result<i64> {
        if req.domain.is_empty() && req.ip.is_empty() {
            return Err(DbError::InvalidArgument(
                "domain or ip is required".into(),
            ));
        }
        validate_asset_ip(&req.ip)?;
        if req.port == 0 {
            return Err(DbError::InvalidArgument("port is required".into()));
        }
        if req.service_name.is_empty() {
            return Err(DbError::InvalidArgument(
                "service_name is required".into(),
            ));
        }
        let service_name = req.service_name.trim().to_lowercase();
        let domain = domain_key(&req.domain);
        let mut root = String::new();
        if !domain.is_empty() {
            let (r, _) = root_domain(&domain);
            root = if r.is_empty() { domain.clone() } else { r };
        }
        let cseg = calc_c_segment(&req.ip);
        let company_id = resolve_company_with_icp(&mut **tx, &root, &req.ip, "").await?;
        let task_ids = task_ids_param(req.task_id);
        let auth_json = marshal_jsonb_array(&req.auth)?;

        let domain_val = if domain.is_empty() {
            None
        } else {
            Some(domain.as_str())
        };
        let root_val = if root.is_empty() {
            None
        } else {
            Some(root.as_str())
        };
        let ip_val = if req.ip.is_empty() {
            None
        } else {
            Some(req.ip.as_str())
        };
        let cseg_val = if cseg.is_empty() {
            None
        } else {
            Some(cseg.as_str())
        };

        let id: i64 = sqlx::query_scalar(
            "INSERT INTO assets(
                type, service_type, service_name, domain, ip, port, root_domain,
                c_segment, auth, company_id, company_source, task_ids
            )
            VALUES ('service', 'other', $1, $2, $3, $4, $5, $6::cidr, $7::jsonb[], $8, 'scope', $9)
            ON CONFLICT (COALESCE(domain,''), COALESCE(ip,''), port, service_name) WHERE type = 'service' AND service_type = 'other' DO UPDATE SET
                domain     = COALESCE(EXCLUDED.domain,     assets.domain),
                ip         = COALESCE(EXCLUDED.ip,         assets.ip),
                c_segment  = COALESCE(EXCLUDED.c_segment,  assets.c_segment),
                auth       = (
                    SELECT ARRAY(
                        SELECT DISTINCT ON (elem::text) elem
                        FROM unnest(assets.auth || EXCLUDED.auth) AS elem
                    )
                ),
                task_ids   = (SELECT ARRAY(SELECT DISTINCT unnest(assets.task_ids || EXCLUDED.task_ids))),
                company_id = CASE
                    WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
                    ELSE COALESCE(EXCLUDED.company_id, assets.company_id)
                END,
                company_source = CASE
                    WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
                    WHEN EXCLUDED.company_id IS NOT NULL THEN 'scope'
                    ELSE assets.company_source
                END,
                last_seen  = now()
            RETURNING id",
        )
        .bind(&service_name)
        .bind(domain_val)
        .bind(ip_val)
        .bind(req.port)
        .bind(root_val)
        .bind(cseg_val)
        .bind(&auth_json)
        .bind(company_id)
        .bind(&task_ids)
        .fetch_one(&mut **tx)
        .await?;

        if !req.ip.is_empty() && req.port > 0 {
            let bound_domains = if domain.is_empty() {
                Vec::new()
            } else {
                vec![domain.clone()]
            };
            let _ = self
                .upsert_ip_tx(
                    tx,
                    UpsertIPReq {
                        ip: req.ip,
                        bound_domains,
                        open_ports: vec![PortService {
                            port: req.port,
                            service: service_name,
                        }],
                        task_id: req.task_id,
                    },
                )
                .await;
        }
        self.link_host_assets_tx(tx, &domain, &root, req.task_id)
            .await;
        Ok(id)
    }

    async fn link_host_assets_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        domain: &str,
        root_domain_str: &str,
        task_id: i64,
    ) {
        if !root_domain_str.is_empty() {
            let _ = self
                .upsert_root_domain_tx(
                    tx,
                    UpsertRootDomainReq {
                        domain: root_domain_str.to_string(),
                        icp: String::new(),
                        task_id,
                    },
                )
                .await;
        }
        if !domain.is_empty()
            && domain != root_domain_str
            && domain.parse::<IpAddr>().is_err()
        {
            let _ = self
                .upsert_subdomain_tx(
                    tx,
                    UpsertSubdomainReq {
                        domain: domain.to_string(),
                        record_type: String::new(),
                        record_value: Vec::new(),
                        icp: String::new(),
                        task_id,
                    },
                )
                .await;
        }
    }

    // =====================================================================
    // UpsertEndpoint
    // =====================================================================

    pub async fn upsert_endpoint(&self, req: UpsertEndpointReq) -> Result<i64> {
        let mut tx = self.db.pool.begin().await?;
        lock_company_scope_mutation_tx(&mut tx).await?;
        let id = self.upsert_endpoint_tx(&mut tx, req).await?;
        tx.commit().await?;
        Ok(id)
    }

    pub(crate) async fn upsert_endpoint_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        req: UpsertEndpointReq,
    ) -> Result<i64> {
        if req.url.is_empty() {
            return Err(DbError::InvalidArgument("url is required".into()));
        }
        if req.method.is_empty() {
            return Err(DbError::InvalidArgument("method is required".into()));
        }
        validate_asset_ip(&req.ip)?;
        let method = req.method.to_uppercase();
        let norm_url = normalize_url(&req.url);
        let (domain, port, _) = parse_url(&norm_url);
        let (mut root, _) = root_domain(&domain);
        if root.is_empty() {
            root = domain.clone();
        }
        let cseg = calc_c_segment(&req.ip);
        let company_id = resolve_company_with_icp(&mut **tx, &root, &req.ip, "").await?;
        let task_ids = task_ids_param(req.task_id);
        let params_json = marshal_jsonb_array(&req.params)?;

        let domain_val = if domain.is_empty() {
            None
        } else {
            Some(domain.as_str())
        };
        let root_val = if root.is_empty() {
            None
        } else {
            Some(root.as_str())
        };
        let ip_val = if req.ip.is_empty() {
            None
        } else {
            Some(req.ip.as_str())
        };
        let cseg_val = if cseg.is_empty() {
            None
        } else {
            Some(cseg.as_str())
        };

        let id: i64 = sqlx::query_scalar(
            "INSERT INTO assets(
                type, url, method, domain, ip, port, root_domain,
                params, company_id, company_source, task_ids, c_segment
            )
            VALUES ('endpoint', $1, $2, $3, $4, $5, $6, $7::jsonb[], $8, 'scope', $9, $10::cidr)
            ON CONFLICT (url, method) WHERE type = 'endpoint' DO UPDATE SET
                params     = (
                    SELECT ARRAY(
                        SELECT DISTINCT ON ((elem->>'location'), (elem->>'name')) elem
                        FROM unnest(assets.params || EXCLUDED.params) AS elem
                        ORDER BY (elem->>'location'), (elem->>'name'), elem::text DESC
                    )
                ),
                ip         = COALESCE(EXCLUDED.ip,        assets.ip),
                c_segment  = COALESCE(EXCLUDED.c_segment, assets.c_segment),
                task_ids   = (SELECT ARRAY(SELECT DISTINCT unnest(assets.task_ids || EXCLUDED.task_ids))),
                company_id = CASE
                    WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
                    ELSE COALESCE(EXCLUDED.company_id, assets.company_id)
                END,
                company_source = CASE
                    WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
                    WHEN EXCLUDED.company_id IS NOT NULL THEN 'scope'
                    ELSE assets.company_source
                END,
                last_seen  = now()
            RETURNING id",
        )
        .bind(&norm_url)
        .bind(&method)
        .bind(domain_val)
        .bind(ip_val)
        .bind(nullable_int(port))
        .bind(root_val)
        .bind(&params_json)
        .bind(company_id)
        .bind(&task_ids)
        .bind(cseg_val)
        .fetch_one(&mut **tx)
        .await?;

        self.link_host_assets_tx(tx, &domain, &root, req.task_id)
            .await;
        if !req.ip.is_empty() {
            let _ = self
                .upsert_ip_tx(
                    tx,
                    UpsertIPReq {
                        ip: req.ip,
                        bound_domains: Vec::new(),
                        open_ports: Vec::new(),
                        task_id: req.task_id,
                    },
                )
                .await;
        }
        Ok(id)
    }

    // =====================================================================
    // Query helpers
    // =====================================================================

    pub async fn query_by_type(
        &self,
        typ: &str,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<Asset>> {
        let limit = if limit <= 0 { 50 } else { limit };
        let offset = if offset < 0 { 0 } else { offset };
        let q = format!(
            "{ASSET_SELECT_COLS} WHERE type = $1 ORDER BY last_seen DESC, id DESC LIMIT $2 OFFSET $3"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(q.as_str()))
            .bind(typ)
            .bind(limit)
            .bind(offset)
            .fetch_all(&self.db.pool)
            .await?;
        scan_assets(&rows)
    }

    pub async fn count_by_type(&self, typ: &str) -> Result<i64> {
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM assets WHERE type = $1")
            .bind(typ)
            .fetch_one(&self.db.pool)
            .await?;
        Ok(n)
    }

    pub async fn query_by_company(
        &self,
        company_id: i64,
        typ: &str,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<Asset>> {
        let mut q = format!("{ASSET_SELECT_COLS} WHERE company_id = $1");
        let mut idx = 2usize;
        if !typ.is_empty() {
            q.push_str(&format!(" AND type = ${idx}"));
            idx += 1;
        }
        q.push_str(" ORDER BY last_seen DESC, id DESC");
        if limit > 0 {
            q.push_str(&format!(" LIMIT ${idx}"));
            idx += 1;
        }
        if offset > 0 {
            q.push_str(&format!(" OFFSET ${idx}"));
        }
        let mut query = sqlx::query(sqlx::AssertSqlSafe(q.as_str())).bind(company_id);
        if !typ.is_empty() {
            query = query.bind(typ);
        }
        if limit > 0 {
            query = query.bind(limit);
        }
        if offset > 0 {
            query = query.bind(offset);
        }
        let rows = query.fetch_all(&self.db.pool).await?;
        scan_assets(&rows)
    }

    pub async fn count_by_company(&self, company_id: i64, typ: &str) -> Result<i64> {
        if typ.is_empty() {
            let n: i64 = sqlx::query_scalar("SELECT count(*) FROM assets WHERE company_id = $1")
                .bind(company_id)
                .fetch_one(&self.db.pool)
                .await?;
            Ok(n)
        } else {
            let n: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM assets WHERE company_id = $1 AND type = $2",
            )
            .bind(company_id)
            .bind(typ)
            .fetch_one(&self.db.pool)
            .await?;
            Ok(n)
        }
    }

    pub async fn query_by_task(
        &self,
        task_id: i64,
        typ: &str,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<Asset>> {
        let mut q = format!("{ASSET_SELECT_COLS} WHERE $1 = ANY(task_ids)");
        let mut idx = 2usize;
        if !typ.is_empty() {
            q.push_str(&format!(" AND type = ${idx}"));
            idx += 1;
        }
        q.push_str(" ORDER BY last_seen DESC, id DESC");
        if limit > 0 {
            q.push_str(&format!(" LIMIT ${idx}"));
            idx += 1;
        }
        if offset > 0 {
            q.push_str(&format!(" OFFSET ${idx}"));
        }
        let mut query = sqlx::query(sqlx::AssertSqlSafe(q.as_str())).bind(task_id);
        if !typ.is_empty() {
            query = query.bind(typ);
        }
        if limit > 0 {
            query = query.bind(limit);
        }
        if offset > 0 {
            query = query.bind(offset);
        }
        let rows = query.fetch_all(&self.db.pool).await?;
        let mut assets = scan_assets(&rows)?;
        self.hydrate_task_asset_sources(task_id, &mut assets)
            .await?;
        Ok(assets)
    }

    pub async fn count_by_task(&self, task_id: i64, typ: &str) -> Result<i64> {
        if typ.is_empty() {
            let n: i64 = sqlx::query_scalar("SELECT count(*) FROM assets WHERE $1 = ANY(task_ids)")
                .bind(task_id)
                .fetch_one(&self.db.pool)
                .await?;
            Ok(n)
        } else {
            let n: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM assets WHERE $1 = ANY(task_ids) AND type = $2",
            )
            .bind(task_id)
            .bind(typ)
            .fetch_one(&self.db.pool)
            .await?;
            Ok(n)
        }
    }

    pub async fn counts_by_type_for_task(&self, task_id: i64) -> Result<HashMap<String, i64>> {
        let rows =
            sqlx::query("SELECT type, COUNT(*) FROM assets WHERE $1 = ANY(task_ids) GROUP BY type")
                .bind(task_id)
                .fetch_all(&self.db.pool)
                .await?;
        scan_type_counts(&rows)
    }

    pub async fn delete_by_task_id(&self, task_id: i64) -> Result<u64> {
        let res = sqlx::query("DELETE FROM assets WHERE task_ids = ARRAY[$1]::bigint[]")
            .bind(task_id)
            .execute(&self.db.pool)
            .await?;
        let deleted = res.rows_affected();
        sqlx::query(
            "UPDATE assets SET task_ids = array_remove(task_ids, $1) WHERE $1 = ANY(task_ids)",
        )
        .bind(task_id)
        .execute(&self.db.pool)
        .await?;
        Ok(deleted)
    }

    pub async fn hosts_by_task(&self, task_id: i64) -> Result<Vec<String>> {
        let rows = sqlx::query(
            "SELECT COALESCE(domain,''), COALESCE(ip,''), COALESCE(url,'')
             FROM assets WHERE $1 = ANY(task_ids)",
        )
        .bind(task_id)
        .fetch_all(&self.db.pool)
        .await?;

        let mut hosts = BTreeSet::new();
        let mut add = |host: &str| {
            let h = host.trim().to_lowercase();
            if !h.is_empty() {
                hosts.insert(h);
            }
        };
        for row in &rows {
            let domain: String = row.try_get(0)?;
            let ip: String = row.try_get(1)?;
            let raw_url: String = row.try_get(2)?;
            add(&domain);
            add(&ip);
            if let Ok(u) = Url::parse(&raw_url) {
                if let Some(h) = u.host_str() {
                    add(h.trim_start_matches('[').trim_end_matches(']'));
                }
            }
        }
        Ok(hosts.into_iter().collect())
    }

    pub async fn hosts_for_task_deletion(
        &self,
        task_id: i64,
        exploration_id: i64,
    ) -> Result<Vec<String>> {
        hosts_for_task_deletion(&self.db.pool, task_id, exploration_id).await
    }

    pub async fn get_by_ids(&self, ids: &[i64]) -> Result<Vec<Asset>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let q = format!(
            "{ASSET_SELECT_COLS} WHERE id = ANY($1::bigint[]) ORDER BY last_seen DESC"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(q.as_str())).bind(ids).fetch_all(&self.db.pool).await?;
        scan_assets(&rows)
    }

    pub async fn delete_by_company_id(&self, company_id: i64) -> Result<u64> {
        let res = sqlx::query("DELETE FROM assets WHERE company_id = $1")
            .bind(company_id)
            .execute(&self.db.pool)
            .await?;
        Ok(res.rows_affected())
    }

    pub async fn delete_by_host(&self, host: &str) -> Result<HashMap<String, i64>> {
        let h = domain_key(host);
        if h.is_empty() {
            return Err(DbError::InvalidArgument("host is required".into()));
        }
        let rows = sqlx::query(
            "DELETE FROM assets WHERE domain = $1 OR root_domain = $1 OR ip = $1 RETURNING type",
        )
        .bind(&h)
        .fetch_all(&self.db.pool)
        .await?;
        let mut counts = HashMap::new();
        for row in &rows {
            let t: String = row.try_get(0)?;
            *counts.entry(t).or_insert(0) += 1;
        }
        Ok(counts)
    }

    pub async fn delete_by_ids(&self, ids: &[i64]) -> Result<u64> {
        if ids.is_empty() {
            return Ok(0);
        }
        let res = sqlx::query("DELETE FROM assets WHERE id = ANY($1::bigint[])")
            .bind(ids)
            .execute(&self.db.pool)
            .await?;
        Ok(res.rows_affected())
    }

    pub async fn counts_by_type(&self) -> Result<HashMap<String, i64>> {
        let rows = sqlx::query("SELECT type, COUNT(*) FROM assets GROUP BY type")
            .fetch_all(&self.db.pool)
            .await?;
        scan_type_counts(&rows)
    }
}

pub(crate) async fn hosts_for_task_deletion<'e, E>(
    exec: E,
    task_id: i64,
    exploration_id: i64,
) -> Result<Vec<String>>
where
    E: Executor<'e, Database = Postgres>,
{
    let rows = sqlx::query(
        "WITH current_assets AS (
          SELECT id FROM assets WHERE $1 = ANY(task_ids)
          UNION
          SELECT ea.asset_id
          FROM exploration_anchors ea
          JOIN exploration_nodes n ON n.id=ea.node_id
          WHERE n.exploration_id=$2
        ),
        other_assets AS (
          SELECT DISTINCT a.id
          FROM assets a
          WHERE EXISTS (
            SELECT 1 FROM tasks t
            WHERE t.id<>$1 AND t.deleted_at IS NULL AND t.id=ANY(a.task_ids)
          ) OR EXISTS (
            SELECT 1
            FROM exploration_anchors ea
            JOIN exploration_nodes n ON n.id=ea.node_id
            JOIN tasks t ON t.exploration_id=n.exploration_id
            WHERE ea.asset_id=a.id AND t.id<>$1 AND t.deleted_at IS NULL
          )
        )
        SELECT COALESCE(a.domain,''), COALESCE(a.ip,''), COALESCE(a.url,''), true
        FROM assets a JOIN current_assets c ON c.id=a.id
        UNION ALL
        SELECT COALESCE(a.domain,''), COALESCE(a.ip,''), COALESCE(a.url,''), false
        FROM assets a JOIN other_assets o ON o.id=a.id",
    )
    .bind(task_id)
    .bind(exploration_id)
    .fetch_all(exec)
    .await?;

    let mut candidates = BTreeSet::new();
    let mut protected = BTreeSet::new();
    let add = |dst: &mut BTreeSet<String>, raw: &str| {
        let r = raw.trim().to_lowercase();
        if !r.is_empty() {
            dst.insert(r);
        }
    };
    for row in &rows {
        let domain: String = row.try_get(0)?;
        let ip: String = row.try_get(1)?;
        let raw_url: String = row.try_get(2)?;
        let candidate: bool = row.try_get(3)?;
        let dst = if candidate {
            &mut candidates
        } else {
            &mut protected
        };
        add(dst, &domain);
        add(dst, &ip);
        if let Ok(u) = Url::parse(&raw_url) {
            if let Some(h) = u.host_str() {
                add(dst, h.trim_start_matches('[').trim_end_matches(']'));
            }
        }
    }
    Ok(candidates
        .into_iter()
        .filter(|h| !protected.contains(h))
        .collect())
}

fn scan_type_counts(rows: &[sqlx::postgres::PgRow]) -> Result<HashMap<String, i64>> {
    let mut out = HashMap::new();
    for row in rows {
        let typ: String = row.try_get(0)?;
        let cnt: i64 = row.try_get(1)?;
        out.insert(typ, cnt);
    }
    Ok(out)
}

pub(crate) fn scan_assets(rows: &[sqlx::postgres::PgRow]) -> Result<Vec<Asset>> {
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let task_ids_raw: Option<String> = row.try_get(3)?;
        let bound_domains_raw: Option<String> = row.try_get(10)?;
        let open_ports_raw: Option<String> = row.try_get(11)?;
        let record_value_raw: Option<String> = row.try_get(13)?;
        let techs_raw: Option<String> = row.try_get(26)?;
        let auth_raw: Option<String> = row.try_get(27)?;
        let params_raw: Option<String> = row.try_get(29)?;
        let extra: Option<Value> = row.try_get(30)?;

        let a = Asset {
            id: row.try_get(0)?,
            r#type: row.try_get(1)?,
            company_id: row.try_get(2)?,
            task_ids: task_ids_raw
                .as_deref()
                .and_then(|s| serde_json::from_str(s).ok())
                .unwrap_or_default(),
            domain: row.try_get(4)?,
            root_domain: row.try_get(5)?,
            ip: row.try_get(6)?,
            c_segment: row.try_get(7)?,
            port: row.try_get(8)?,
            icp: row.try_get(9)?,
            bound_domains: bound_domains_raw
                .as_deref()
                .and_then(|s| serde_json::from_str(s).ok())
                .unwrap_or_default(),
            open_ports: open_ports_raw
                .as_deref()
                .and_then(|s| serde_json::from_str(s).ok())
                .unwrap_or_default(),
            record_type: row.try_get(12)?,
            record_value: record_value_raw
                .as_deref()
                .and_then(|s| serde_json::from_str(s).ok())
                .unwrap_or_default(),
            bundle_id: row.try_get(14)?,
            app_name: row.try_get(15)?,
            category: row.try_get(16)?,
            app_description: row.try_get(17)?,
            app_icp: row.try_get(18)?,
            url: row.try_get(19)?,
            service_type: row.try_get(20)?,
            service_name: row.try_get(21)?,
            favicon_mmh3: row.try_get(22)?,
            status_code: row.try_get(23)?,
            content_length: row.try_get(24)?,
            page_title: row.try_get(25)?,
            technologies: techs_raw
                .as_deref()
                .and_then(|s| serde_json::from_str(s).ok())
                .unwrap_or_default(),
            auth: auth_raw
                .as_deref()
                .and_then(|s| serde_json::from_str(s).ok())
                .unwrap_or_default(),
            method: row.try_get(28)?,
            params: params_raw
                .as_deref()
                .and_then(|s| serde_json::from_str(s).ok())
                .unwrap_or_default(),
            extra: extra.and_then(|v| v.as_object().cloned()),
            last_seen: row.try_get(31)?,
            task_source: String::new(),
            task_source_summary: String::new(),
            task_source_node_id: None,
        };
        out.push(a);
    }
    Ok(out)
}

#[derive(Debug, Clone, Default)]
pub struct UpsertIPReq {
    pub ip: String,
    pub bound_domains: Vec<String>,
    pub open_ports: Vec<PortService>,
    pub task_id: i64,
}

#[derive(Debug, Clone, Default)]
pub struct UpsertSubdomainReq {
    pub domain: String,
    pub record_type: String,
    pub record_value: Vec<String>,
    pub icp: String,
    pub task_id: i64,
}

#[derive(Debug, Clone, Default)]
pub struct UpsertAppReq {
    pub name: String,
    pub bundle_id: String,
    pub category: String,
    pub description: String,
    pub icp: String,
    pub company_id: Option<i64>,
    pub task_id: i64,
}

#[derive(Debug, Clone, Default)]
pub struct UpsertHTTPServiceReq {
    pub url: String,
    pub technologies: Vec<String>,
    pub status_code: Option<i32>,
    pub content_length: Option<i64>,
    pub page_title: String,
    pub favicon_mmh3: String,
    pub auth: Vec<serde_json::Map<String, Value>>,
    pub ip: String,
    pub task_id: i64,
}

#[derive(Debug, Clone, Default)]
pub struct UpsertOtherServiceReq {
    pub domain: String,
    pub ip: String,
    pub port: i32,
    pub service_name: String,
    pub auth: Vec<serde_json::Map<String, Value>>,
    pub task_id: i64,
}

#[derive(Debug, Clone, Default)]
pub struct UpsertEndpointReq {
    pub url: String,
    pub method: String,
    pub params: Vec<serde_json::Map<String, Value>>,
    pub ip: String,
    pub task_id: i64,
}

impl<'a> AssetStore<'a> {
    pub(crate) async fn hydrate_task_asset_sources(
        &self,
        task_id: i64,
        assets: &mut [Asset],
    ) -> Result<()> {
        if assets.is_empty() {
            return Ok(());
        }
        let ids: Vec<i64> = assets.iter().map(|a| a.id).collect();
        let rows = sqlx::query(
            "SELECT asset_id, source, source_summary, source_node_id
             FROM task_asset_links
             WHERE task_id=$1 AND asset_id=ANY($2::bigint[])",
        )
        .bind(task_id)
        .bind(&ids)
        .fetch_all(&self.db.pool)
        .await?;

        let mut by_id: HashMap<i64, (String, String, Option<i64>)> =
            HashMap::with_capacity(rows.len());
        for row in &rows {
            let asset_id: i64 = row.try_get(0)?;
            let source: String = row.try_get(1)?;
            let summary: String = row.try_get(2)?;
            let source_node_id: Option<i64> = row.try_get(3)?;
            by_id.insert(asset_id, (source, summary, source_node_id));
        }
        for asset in assets.iter_mut() {
            if let Some((source, summary, node_id)) = by_id.get(&asset.id) {
                asset.task_source = source.clone();
                asset.task_source_summary = summary.clone();
                asset.task_source_node_id = *node_id;
            }
        }
        Ok(())
    }
}
