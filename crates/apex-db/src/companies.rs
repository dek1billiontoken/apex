use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use sqlx::{Executor, Postgres, Row, Transaction};

use crate::company_scope::{
    ParsedScope, ScopeInput, normalize_icp, parse_scope_input,
};
use crate::db::DB;
use crate::error::{DbError, Result};

pub const MAX_COMPANY_SCOPE_RAW_RUNES: usize = 1024;
pub const MAX_COMPANY_SCOPE_VALUE_RUNES: usize = 1024;
pub const COMPANY_SCOPE_MUTATION_LOCK: i64 = 7_337_741_003;
const MALFORMED_IP_ASSETS_SAMPLED: i64 = 5;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Company {
    pub id: i64,
    pub name: String,
    pub nkey: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logo: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScopeRule {
    pub id: i64,
    pub company_id: i64,
    pub kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub domain: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub net: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub value: String,
    pub raw: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompanyWithScope {
    #[serde(flatten)]
    pub company: Company,
    pub scope: Vec<ScopeRule>,
    pub asset_count: i64,
}

#[derive(Debug, Clone)]
pub struct CompanyStore<'a> {
    pub db: &'a DB,
}

impl DB {
    pub fn companies(&self) -> CompanyStore<'_> {
        CompanyStore { db: self }
    }
}

pub fn company_nkey(name: &str) -> String {
    name.to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn validate_company_scope_input_bounds(inputs: &[ScopeInput]) -> Result<()> {
    for (i, input) in inputs.iter().enumerate() {
        if input.value.chars().count() > MAX_COMPANY_SCOPE_RAW_RUNES {
            return Err(DbError::InvalidArgument(format!(
                "company scope rule #{} raw value is too long: at most {MAX_COMPANY_SCOPE_RAW_RUNES} characters",
                i + 1
            )));
        }
    }
    Ok(())
}

fn parse_scope_inputs(inputs: &[ScopeInput]) -> (Vec<ParsedScope>, usize, Vec<String>) {
    let mut rules = Vec::with_capacity(inputs.len());
    let mut invalid = 0;
    let mut validation_errors = Vec::new();
    for input in inputs {
        match parse_scope_input(input) {
            Ok(r) => rules.push(r),
            Err(e) => {
                invalid += 1;
                validation_errors.push(format!("{}: {e}", input.value));
            }
        }
    }
    (rules, invalid, validation_errors)
}

pub fn validate_parsed_scope_bounds(rules: &[ParsedScope]) -> Result<()> {
    for (i, rule) in rules.iter().enumerate() {
        if rule.raw.chars().count() > MAX_COMPANY_SCOPE_RAW_RUNES {
            return Err(DbError::InvalidArgument(format!(
                "company scope rule #{} raw value is too long: at most {MAX_COMPANY_SCOPE_RAW_RUNES} characters",
                i + 1
            )));
        }
        if rule.value.chars().count() > MAX_COMPANY_SCOPE_VALUE_RUNES {
            return Err(DbError::InvalidArgument(format!(
                "company scope rule #{} normalized value is too long: at most {MAX_COMPANY_SCOPE_VALUE_RUNES} characters",
                i + 1
            )));
        }
    }
    Ok(())
}

async fn ensure_company_exists_tx(
    tx: &mut Transaction<'_, Postgres>,
    company_id: i64,
) -> Result<()> {
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM companies WHERE id = $1)")
            .bind(company_id)
            .fetch_one(&mut **tx)
            .await?;
    if !exists {
        return Err(DbError::NotFound("company not found".into()));
    }
    Ok(())
}

async fn lock_company_scope_mutation(tx: &mut Transaction<'_, Postgres>) -> Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(COMPANY_SCOPE_MUTATION_LOCK)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

async fn insert_scope_rule_tx(
    tx: &mut Transaction<'_, Postgres>,
    company_id: i64,
    rule: &ParsedScope,
    reason: &str,
    approved: bool,
) -> Result<bool> {
    let on_conflict = if approved {
        "DO UPDATE SET approved_by_operator = TRUE WHERE NOT company_scope.approved_by_operator"
    } else {
        "DO NOTHING"
    };
    let res = match rule.kind.as_str() {
        "domain" => {
            let sql = format!(
                "INSERT INTO company_scope(company_id, kind, domain, raw, reason, approved_by_operator)
                 VALUES ($1, 'domain', $2, $3, $4, $5)
                 ON CONFLICT ON CONSTRAINT uq_sv2_domain {on_conflict}"
            );
            sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
                .bind(company_id)
                .bind(&rule.domain)
                .bind(&rule.raw)
                .bind(reason)
                .bind(approved)
                .execute(&mut **tx)
                .await?
        }
        "ip" | "cidr" => {
            let sql = format!(
                "INSERT INTO company_scope(company_id, kind, net, raw, reason, approved_by_operator)
                 VALUES ($1, $2, $3::cidr, $4, $5, $6)
                 ON CONFLICT ON CONSTRAINT uq_sv2_net {on_conflict}"
            );
            sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
                .bind(company_id)
                .bind(&rule.kind)
                .bind(&rule.net)
                .bind(&rule.raw)
                .bind(reason)
                .bind(approved)
                .execute(&mut **tx)
                .await?
        }
        "icp" | "keyword" => {
            let sql = format!(
                "INSERT INTO company_scope(company_id, kind, value, raw, reason, approved_by_operator)
                 VALUES ($1, $2, $3, $4, $5, $6)
                 ON CONFLICT (company_id, kind, value) WHERE kind IN ('icp','keyword') {on_conflict}"
            );
            sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
                .bind(company_id)
                .bind(&rule.kind)
                .bind(&rule.value)
                .bind(&rule.raw)
                .bind(reason)
                .bind(approved)
                .execute(&mut **tx)
                .await?
        }
        other => {
            return Err(DbError::InvalidArgument(format!(
                "unsupported company scope kind {other:?}"
            )));
        }
    };
    Ok(res.rows_affected() > 0)
}

async fn insert_scope_rules_tx(
    tx: &mut Transaction<'_, Postgres>,
    company_id: i64,
    rules: &[ParsedScope],
    reason: &str,
    approved: bool,
) -> Result<(usize, usize, bool)> {
    let mut added = 0;
    let mut skipped = 0;
    let mut needs_attribution = false;
    for rule in rules {
        let inserted = insert_scope_rule_tx(tx, company_id, rule, reason, approved).await?;
        if !inserted {
            skipped += 1;
            continue;
        }
        added += 1;
        if rule.kind != "keyword" {
            needs_attribution = true;
        }
    }
    Ok((added, skipped, needs_attribution))
}

pub(crate) async fn recompute_attribution_tx(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<String> {
    sqlx::query(
        "UPDATE assets
         SET company_id = NULL, company_source = 'scope'
         WHERE company_source = 'scope'",
    )
    .execute(&mut **tx)
    .await?;

    sqlx::query(
        "WITH matched AS (
            SELECT DISTINCT ON (a.id) a.id AS asset_id, cs.company_id
            FROM assets a
            JOIN company_scope cs ON cs.kind = 'domain' AND a.root_domain = cs.domain
            WHERE a.company_id IS NULL
              AND a.type IN ('root_domain','subdomain','service','endpoint')
              AND a.root_domain IS NOT NULL
            ORDER BY a.id, length(cs.domain) DESC, cs.company_id
        )
        UPDATE assets a
        SET company_id = matched.company_id, company_source = 'scope'
        FROM matched
        WHERE a.id = matched.asset_id",
    )
    .execute(&mut **tx)
    .await?;

    sqlx::query(
        "WITH matched AS (
            SELECT DISTINCT ON (a.id) a.id AS asset_id, cs.company_id
            FROM assets a
            JOIN company_scope cs ON cs.kind IN ('ip','cidr') AND cs.net >>= try_inet(a.ip)
            WHERE a.company_id IS NULL
              AND a.type IN ('ip','subdomain','service','endpoint')
              AND a.ip IS NOT NULL
            ORDER BY a.id, masklen(cs.net) DESC, cs.company_id
        )
        UPDATE assets a
        SET company_id = matched.company_id, company_source = 'scope'
        FROM matched
        WHERE a.id = matched.asset_id",
    )
    .execute(&mut **tx)
    .await?;

    sqlx::query(
        "WITH matched AS (
            SELECT DISTINCT ON (a.id) a.id AS asset_id, cs.company_id
            FROM assets a
            JOIN company_scope cs ON cs.kind = 'icp'
              AND (
                lower(regexp_replace(COALESCE(a.icp,''), '[[:space:]]+', '', 'g')) = cs.value
                OR lower(regexp_replace(COALESCE(a.app_icp,''), '[[:space:]]+', '', 'g')) = cs.value
              )
            WHERE a.company_id IS NULL
              AND (COALESCE(a.icp,'') <> '' OR COALESCE(a.app_icp,'') <> '')
            ORDER BY a.id, cs.company_id
        )
        UPDATE assets a
        SET company_id = matched.company_id, company_source = 'scope'
        FROM matched
        WHERE a.id = matched.asset_id",
    )
    .execute(&mut **tx)
    .await?;

    malformed_ip_asset_warning(&mut **tx).await
}

async fn malformed_ip_asset_warning<'e, E>(exec: E) -> Result<String>
where
    E: Executor<'e, Database = Postgres>,
{
    let rows = sqlx::query(
        "SELECT id, ip, (count(*) OVER ())::bigint AS total
         FROM assets
         WHERE ip IS NOT NULL AND ip <> '' AND try_inet(ip) IS NULL
           AND type IN ('ip','subdomain','service','endpoint')
         ORDER BY id
         LIMIT $1",
    )
    .bind(MALFORMED_IP_ASSETS_SAMPLED)
    .fetch_all(exec)
    .await?;

    if rows.is_empty() {
        return Ok(String::new());
    }
    let mut total = 0i64;
    let mut samples = Vec::with_capacity(rows.len());
    for r in rows {
        let id: i64 = r.try_get(0)?;
        let ip: String = r.try_get(1)?;
        total = r.try_get(2)?;
        samples.push(format!("#{id} {ip}"));
    }
    Ok(malformed_ip_asset_warning_text(total, &samples))
}

pub fn malformed_ip_asset_warning_text(total: i64, samples: &[String]) -> String {
    let mut warning = format!(
        "{total} assets have an ip field that is not a valid IP; skipped for IP/CIDR scope matching (these assets will not be attributed to a company by subnet rules): {}",
        samples.join(", ")
    );
    if total as usize > samples.len() {
        warning.push_str(&format!(" and {} more", total as usize - samples.len()));
    }
    warning
}

#[derive(Debug, Clone, Default)]
pub struct ScopeMutationReport {
    pub added: usize,
    pub skipped: usize,
    pub invalid: usize,
    pub validation_errors: Vec<String>,
}

impl<'a> CompanyStore<'a> {
    pub async fn upsert_company(&self, name: &str, logo: &str) -> Result<(i64, bool)> {
        let nkey = company_nkey(name);
        let logo_opt = if logo.is_empty() { None } else { Some(logo) };
        let row = sqlx::query(
            "INSERT INTO companies(name, nkey, logo)
             VALUES ($1, $2, $3)
             ON CONFLICT (nkey) DO UPDATE SET
                 name = EXCLUDED.name,
                 logo = COALESCE(EXCLUDED.logo, companies.logo),
                 updated_at = now()
             RETURNING id, (xmax = 0)",
        )
        .bind(name)
        .bind(&nkey)
        .bind(logo_opt)
        .fetch_one(&self.db.pool)
        .await?;
        Ok((row.try_get(0)?, row.try_get(1)?))
    }

    pub async fn create_company_with_scope(
        &self,
        name: &str,
        logo: &str,
        inputs: &[ScopeInput],
        reason: &str,
        approved: bool,
    ) -> Result<(i64, ScopeMutationReport)> {
        validate_company_scope_input_bounds(inputs)?;
        let (rules, invalid, validation_errors) = parse_scope_inputs(inputs);
        validate_parsed_scope_bounds(&rules)?;

        let mut tx = self.db.pool.begin().await?;
        lock_company_scope_mutation(&mut tx).await?;

        let nkey = company_nkey(name);
        let logo_opt = if logo.is_empty() { None } else { Some(logo) };
        let id_opt: Option<i64> = sqlx::query_scalar(
            "INSERT INTO companies(name, nkey, logo)
             VALUES ($1, $2, $3)
             ON CONFLICT (nkey) DO NOTHING
             RETURNING id",
        )
        .bind(name)
        .bind(&nkey)
        .bind(logo_opt)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(id) = id_opt else {
            return Err(DbError::Conflict("company name already exists".into()));
        };

        let (added, skipped, needs_attribution) =
            insert_scope_rules_tx(&mut tx, id, &rules, reason, approved).await?;
        if needs_attribution {
            let _warning = recompute_attribution_tx(&mut tx).await?;
        }
        tx.commit().await?;
        Ok((
            id,
            ScopeMutationReport {
                added,
                skipped,
                invalid,
                validation_errors,
            },
        ))
    }

    pub async fn get_company(&self, id: i64) -> Result<Option<Company>> {
        let row = sqlx::query(
            "SELECT id, name, nkey, logo, created_at::text, updated_at::text
             FROM companies WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.db.pool)
        .await?;
        row.map(|r| {
            Ok(Company {
                id: r.try_get(0)?,
                name: r.try_get(1)?,
                nkey: r.try_get(2)?,
                logo: r.try_get(3)?,
                created_at: r.try_get(4)?,
                updated_at: r.try_get(5)?,
            })
        })
        .transpose()
    }

    pub async fn get_company_by_name(&self, name: &str) -> Result<Option<Company>> {
        let nkey = company_nkey(name);
        let row = sqlx::query(
            "SELECT id, name, nkey, logo, created_at::text, updated_at::text
             FROM companies WHERE nkey = $1",
        )
        .bind(&nkey)
        .fetch_optional(&self.db.pool)
        .await?;
        row.map(|r| {
            Ok(Company {
                id: r.try_get(0)?,
                name: r.try_get(1)?,
                nkey: r.try_get(2)?,
                logo: r.try_get(3)?,
                created_at: r.try_get(4)?,
                updated_at: r.try_get(5)?,
            })
        })
        .transpose()
    }

    pub async fn upsert_by_name(&self, name: &str) -> Result<i64> {
        let (id, _) = self.upsert_company(name, "").await?;
        Ok(id)
    }

    pub async fn delete_company(&self, id: i64) -> Result<()> {
        let _ = self.delete_company_with_assets(id, false).await?;
        Ok(())
    }

    pub async fn delete_company_with_assets(&self, id: i64, delete_assets: bool) -> Result<u64> {
        let mut tx = self.db.pool.begin().await?;
        lock_company_scope_mutation(&mut tx).await?;
        let mut assets_deleted = 0;
        if delete_assets {
            let res = sqlx::query("DELETE FROM assets WHERE company_id = $1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            assets_deleted = res.rows_affected();
        }
        let res = sqlx::query("DELETE FROM companies WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound("company not found".into()));
        }
        let _warning = recompute_attribution_tx(&mut tx).await?;
        tx.commit().await?;
        Ok(assets_deleted)
    }

    pub async fn list_companies(&self) -> Result<Vec<CompanyWithScope>> {
        let rows = sqlx::query(
            "SELECT c.id, c.name, c.nkey, c.logo, c.created_at::text, c.updated_at::text,
                    COUNT(DISTINCT a.id)::bigint AS asset_count
             FROM companies c
             LEFT JOIN assets a ON a.company_id = c.id
             GROUP BY c.id
             ORDER BY c.name",
        )
        .fetch_all(&self.db.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let id: i64 = r.try_get(0)?;
            let company = Company {
                id,
                name: r.try_get(1)?,
                nkey: r.try_get(2)?,
                logo: r.try_get(3)?,
                created_at: r.try_get(4)?,
                updated_at: r.try_get(5)?,
            };
            let asset_count: i64 = r.try_get(6)?;
            out.push(CompanyWithScope {
                company,
                scope: Vec::new(),
                asset_count,
            });
        }
        for cws in &mut out {
            cws.scope = self.get_scope(cws.company.id).await?;
        }
        Ok(out)
    }

    pub async fn get_scope(&self, company_id: i64) -> Result<Vec<ScopeRule>> {
        let rows = sqlx::query(
            "SELECT id, company_id, kind,
                    COALESCE(domain,''), COALESCE(net::text,''), COALESCE(value,''), raw, COALESCE(reason,'')
             FROM company_scope
             WHERE company_id = $1
             ORDER BY id",
        )
        .bind(company_id)
        .fetch_all(&self.db.pool)
        .await?;

        rows.into_iter()
            .map(|r| {
                Ok(ScopeRule {
                    id: r.try_get(0)?,
                    company_id: r.try_get(1)?,
                    kind: r.try_get(2)?,
                    domain: r.try_get(3)?,
                    net: r.try_get(4)?,
                    value: r.try_get(5)?,
                    raw: r.try_get(6)?,
                    reason: r.try_get(7)?,
                })
            })
            .collect()
    }

    pub async fn add_scope(
        &self,
        company_id: i64,
        lines: &[String],
        reason: &str,
        approved: bool,
    ) -> Result<ScopeMutationReport> {
        let inputs: Vec<ScopeInput> = lines
            .iter()
            .map(|l| ScopeInput {
                kind: String::new(),
                value: l.clone(),
            })
            .collect();
        self.add_scope_inputs_checked(company_id, &inputs, reason, approved)
            .await
    }

    pub async fn add_scope_inputs_checked(
        &self,
        company_id: i64,
        inputs: &[ScopeInput],
        reason: &str,
        approved: bool,
    ) -> Result<ScopeMutationReport> {
        validate_company_scope_input_bounds(inputs)?;
        let (rules, invalid, validation_errors) = parse_scope_inputs(inputs);
        validate_parsed_scope_bounds(&rules)?;

        let mut tx = self.db.pool.begin().await?;
        lock_company_scope_mutation(&mut tx).await?;
        ensure_company_exists_tx(&mut tx, company_id).await?;
        if rules.is_empty() {
            tx.commit().await?;
            return Ok(ScopeMutationReport {
                added: 0,
                skipped: 0,
                invalid,
                validation_errors,
            });
        }
        let (added, skipped, needs_attribution) =
            insert_scope_rules_tx(&mut tx, company_id, &rules, reason, approved).await?;
        if needs_attribution {
            let _warning = recompute_attribution_tx(&mut tx).await.map_err(|e| {
                DbError::Other(format!("failed to recompute company attribution: {e}"))
            })?;
        }
        tx.commit().await?;
        Ok(ScopeMutationReport {
            added,
            skipped,
            invalid,
            validation_errors,
        })
    }

    pub async fn recompute_attribution(&self) -> Result<()> {
        let mut tx = self.db.pool.begin().await?;
        lock_company_scope_mutation(&mut tx).await?;
        let _warning = recompute_attribution_tx(&mut tx).await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn malformed_ip_asset_warning(&self) -> Result<String> {
        malformed_ip_asset_warning(&self.db.pool).await
    }

    pub async fn update_scope(
        &self,
        company_id: i64,
        lines: &[String],
        reason: &str,
        approved: bool,
    ) -> Result<ScopeMutationReport> {
        let inputs: Vec<ScopeInput> = lines
            .iter()
            .map(|l| ScopeInput {
                kind: String::new(),
                value: l.clone(),
            })
            .collect();
        self.update_scope_inputs_checked(company_id, &inputs, reason, approved)
            .await
    }

    pub async fn update_scope_inputs_checked(
        &self,
        company_id: i64,
        inputs: &[ScopeInput],
        reason: &str,
        approved: bool,
    ) -> Result<ScopeMutationReport> {
        validate_company_scope_input_bounds(inputs)?;
        let (rules, invalid, validation_errors) = parse_scope_inputs(inputs);
        if invalid > 0 {
            return Err(DbError::InvalidArgument(format!(
                "company scope contains {invalid} invalid rules; the existing scope was not overwritten"
            )));
        }
        validate_parsed_scope_bounds(&rules)?;

        let mut tx = self.db.pool.begin().await?;
        lock_company_scope_mutation(&mut tx).await?;
        ensure_company_exists_tx(&mut tx, company_id).await?;
        sqlx::query("DELETE FROM company_scope WHERE company_id = $1")
            .bind(company_id)
            .execute(&mut *tx)
            .await?;
        let (added, skipped, _) =
            insert_scope_rules_tx(&mut tx, company_id, &rules, reason, approved).await?;
        let _warning = recompute_attribution_tx(&mut tx).await.map_err(|e| {
            DbError::Other(format!("failed to recompute company attribution: {e}"))
        })?;
        tx.commit().await?;
        Ok(ScopeMutationReport {
            added,
            skipped,
            invalid,
            validation_errors,
        })
    }

    pub async fn resolve_company(&self, root_domain: &str, ip_str: &str) -> Result<Option<i64>> {
        self.resolve_company_with_icp(root_domain, ip_str, "").await
    }

    pub async fn resolve_company_with_icp(
        &self,
        root_domain: &str,
        ip_str: &str,
        icp: &str,
    ) -> Result<Option<i64>> {
        let mut conn = self.db.pool.acquire().await?;
        resolve_company_with_icp(&mut conn, root_domain, ip_str, icp).await
    }
}

pub(crate) async fn resolve_company_with_icp(
    exec: &mut sqlx::PgConnection,
    root_domain: &str,
    ip_str: &str,
    icp: &str,
) -> Result<Option<i64>>
{
    if !root_domain.is_empty() {
        let cid: Option<i64> = sqlx::query_scalar(
            "SELECT company_id FROM company_scope
             WHERE kind = 'domain' AND domain = $1
             ORDER BY length(domain) DESC, company_id
             LIMIT 1",
        )
        .bind(root_domain)
        .fetch_optional(&mut *exec)
        .await?;
        if cid.is_some() {
            return Ok(cid);
        }
    }
    if !ip_str.is_empty() && ip_str.parse::<IpAddr>().is_ok() {
        let cid: Option<i64> = sqlx::query_scalar(
            "SELECT company_id FROM company_scope
             WHERE kind IN ('ip','cidr') AND net >>= $1::inet
             ORDER BY masklen(net) DESC, company_id
             LIMIT 1",
        )
        .bind(ip_str)
        .fetch_optional(&mut *exec)
        .await?;
        if cid.is_some() {
            return Ok(cid);
        }
    }
    let normalized = normalize_icp(icp);
    if !normalized.is_empty() {
        let cid: Option<i64> = sqlx::query_scalar(
            "SELECT company_id FROM company_scope
             WHERE kind = 'icp' AND value = $1
             ORDER BY company_id
             LIMIT 1",
        )
        .bind(&normalized)
        .fetch_optional(&mut *exec)
        .await?;
        if cid.is_some() {
            return Ok(cid);
        }
    }
    Ok(None)
}
