use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

use crate::error::{created_json, ok_json, ApiError, ApiResult};
use crate::Server;

#[derive(Deserialize, Default, Debug, Clone)]
pub struct AssetsQuery {
    #[serde(default)]
    pub r#type: Option<String>,
    #[serde(default)]
    pub company_id: Option<i64>,
    #[serde(default)]
    pub task_id: Option<i64>,
    #[serde(default)]
    pub dsl: Option<String>,
    #[serde(default)]
    pub limit: Option<i64>,
    #[serde(default)]
    pub offset: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedAssetsQuery {
    pub typ: String,
    pub dsl: String,
    pub company_id: i64,
    pub task_id: i64,
    pub limit: i64,
    pub offset: i64,
}

pub fn resolve_assets_query(q: &AssetsQuery) -> ResolvedAssetsQuery {
    let typ = q.r#type.as_deref().unwrap_or("").trim().to_string();
    let dsl = q.dsl.as_deref().unwrap_or("").trim().to_string();
    let company_id = q.company_id.unwrap_or(0).max(0);
    let task_id = q.task_id.unwrap_or(0).max(0);
    let limit = match q.limit {
        Some(n) if n > 0 => n,
        Some(_) => 50,
        None => 200,
    };
    let offset = q.offset.unwrap_or(0).max(0);
    ResolvedAssetsQuery {
        typ,
        dsl,
        company_id,
        task_id,
        limit,
        offset,
    }
}

pub fn format_assets_list_response(assets: Vec<apex_db::assets::Asset>, total: i64) -> Value {
    json!({
        "count": assets.len(),
        "total": total,
        "assets": assets,
    })
}

fn contains_ci(haystack: &str, needle: &str) -> bool {
    haystack.to_lowercase().contains(&needle.to_lowercase())
}

fn eval_dsl_expr(expr: &apex_db::asset_dsl::Expr, asset: &apex_db::assets::Asset) -> bool {
    let field = expr.field.to_lowercase();
    if field.is_empty() {
        let needle = &expr.value;
        return [
            asset.domain.as_str(),
            asset.root_domain.as_str(),
            asset.ip.as_str(),
            asset.url.as_str(),
            asset.page_title.as_str(),
            asset.icp.as_str(),
            asset.service_name.as_str(),
            asset.app_name.as_str(),
            asset.app_description.as_str(),
        ]
        .iter()
        .any(|s| contains_ci(s, needle))
            || asset.technologies.iter().any(|t| contains_ci(t, needle))
            || asset.bound_domains.iter().any(|d| contains_ci(d, needle));
    }

    if field == "task_id" {
        let Ok(n) = expr.value.parse::<i64>() else {
            return false;
        };
        let has = asset.task_ids.contains(&n);
        return match expr.op.as_str() {
            "=" | "==" => has,
            "!=" => !has,
            _ => false,
        };
    }

    if field == "company_id" {
        let Ok(n) = expr.value.parse::<i64>() else {
            return false;
        };
        let matches = asset.company_id == Some(n);
        return match expr.op.as_str() {
            "=" | "==" => matches,
            "!=" => !matches,
            _ => false,
        };
    }

    if matches!(field.as_str(), "port" | "status" | "status_code") {
        let Ok(target) = expr.value.parse::<i32>() else {
            return false;
        };
        let val = if field == "port" {
            asset.port
        } else {
            asset.status_code
        };
        return match expr.op.as_str() {
            "=" | "==" => val == Some(target),
            "!=" => val != Some(target),
            ">" => val.is_some_and(|v| v > target),
            ">=" => val.is_some_and(|v| v >= target),
            "<" => val.is_some_and(|v| v < target),
            "<=" => val.is_some_and(|v| v <= target),
            _ => false,
        };
    }

    if matches!(field.as_str(), "tech" | "technology" | "technologies") {
        return match expr.op.as_str() {
            "==" => asset.technologies.iter().any(|t| t == &expr.value),
            "!=" => !asset.technologies.iter().any(|t| t == &expr.value),
            "=" => asset.technologies.iter().any(|t| contains_ci(t, &expr.value)),
            _ => false,
        };
    }

    let str_val = match field.as_str() {
        "domain" => asset.domain.as_str(),
        "root_domain" => asset.root_domain.as_str(),
        "ip" => asset.ip.as_str(),
        "url" => asset.url.as_str(),
        "page_title" | "title" => asset.page_title.as_str(),
        "icp" => asset.icp.as_str(),
        "service_name" => asset.service_name.as_str(),
        "app_name" => asset.app_name.as_str(),
        "bundle_id" => asset.bundle_id.as_str(),
        "category" => asset.category.as_str(),
        "app_icp" => asset.app_icp.as_str(),
        "method" => asset.method.as_str(),
        "service_type" => asset.service_type.as_str(),
        "record_type" => asset.record_type.as_str(),
        _ => return false,
    };

    match expr.op.as_str() {
        "=" => contains_ci(str_val, &expr.value),
        "==" => str_val == expr.value,
        "!=" => !contains_ci(str_val, &expr.value),
        _ => false,
    }
}

fn eval_dsl_node(node: &apex_db::asset_dsl::AstNode, asset: &apex_db::assets::Asset) -> bool {
    match node {
        apex_db::asset_dsl::AstNode::And(children) => {
            children.iter().all(|c| eval_dsl_node(c, asset))
        }
        apex_db::asset_dsl::AstNode::Or(children) => {
            children.iter().any(|c| eval_dsl_node(c, asset))
        }
        apex_db::asset_dsl::AstNode::Leaf(expr) => eval_dsl_expr(expr, asset),
    }
}

/// Evaluates an `apex_db::asset_dsl` query against an in-memory slice of assets
/// using the exact same grammar and validation rules as Postgres DSL execution.
pub fn filter_assets_by_dsl(
    assets: &[apex_db::assets::Asset],
    dsl: &str,
) -> ApiResult<Vec<apex_db::assets::Asset>> {
    apex_db::asset_dsl::validate_dsl(dsl)?;
    let ast = apex_db::asset_dsl::parse_dsl(dsl)?;
    let Some(node) = ast else {
        return Ok(assets.to_vec());
    };
    Ok(assets
        .iter()
        .filter(|a| eval_dsl_node(&node, a))
        .cloned()
        .collect())
}

pub async fn list_assets(
    State(srv): State<Arc<Server>>,
    Query(q): Query<AssetsQuery>,
) -> ApiResult<Json<Value>> {
    let r = resolve_assets_query(&q);
    let store = srv.db().assets();
    let (items, total) = if !r.dsl.is_empty() {
        apex_db::asset_dsl::validate_dsl(&r.dsl)?;
        let items = store
            .query_dsl_for_company(&r.dsl, &r.typ, r.task_id, r.company_id, r.limit, r.offset)
            .await?;
        let total = store
            .count_dsl_for_company(&r.dsl, &r.typ, r.task_id, r.company_id)
            .await?;
        (items, total)
    } else if r.task_id > 0 && r.company_id > 0 {
        let items = store
            .query_dsl_for_company("", &r.typ, r.task_id, r.company_id, r.limit, r.offset)
            .await?;
        let total = store
            .count_dsl_for_company("", &r.typ, r.task_id, r.company_id)
            .await?;
        (items, total)
    } else if r.task_id > 0 {
        let items = store
            .query_by_task(r.task_id, &r.typ, r.limit, r.offset)
            .await?;
        let total = store.count_by_task(r.task_id, &r.typ).await?;
        (items, total)
    } else if r.company_id > 0 {
        let items = store
            .query_by_company(r.company_id, &r.typ, r.limit, r.offset)
            .await?;
        let total = store.count_by_company(r.company_id, &r.typ).await?;
        (items, total)
    } else {
        let items = store.query_by_type(&r.typ, r.limit, r.offset).await?;
        let total = store.count_by_type(&r.typ).await?;
        (items, total)
    };
    ok_json(format_assets_list_response(items, total))
}

pub async fn asset_counts(
    State(srv): State<Arc<Server>>,
    Query(q): Query<AssetsQuery>,
) -> ApiResult<Json<Value>> {
    let store = srv.db().assets();
    let counts = if let Some(tid) = q.task_id {
        store.counts_by_type_for_task(tid).await?
    } else {
        store.counts_by_type().await?
    };
    ok_json(counts)
}

#[derive(Deserialize)]
pub struct InsertAssetsBody {
    #[serde(default)]
    pub task_id: Option<i64>,
    #[serde(default)]
    pub root_domains: Vec<String>,
    #[serde(default)]
    pub subdomains: Vec<String>,
    #[serde(default)]
    pub ips: Vec<String>,
}

pub async fn insert_assets(
    State(srv): State<Arc<Server>>,
    Json(body): Json<InsertAssetsBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let store = srv.db().assets();
    let tid = body.task_id.unwrap_or(0);
    let mut inserted = 0usize;
    for d in &body.root_domains {
        let req = apex_db::assets::UpsertRootDomainReq {
            domain: d.clone(),
            task_id: tid,
            ..Default::default()
        };
        if store.upsert_root_domain(req).await.is_ok() {
            inserted += 1;
        }
    }
    for sub in &body.subdomains {
        let req = apex_db::assets::UpsertSubdomainReq {
            domain: sub.clone(),
            task_id: tid,
            ..Default::default()
        };
        if store.upsert_subdomain(req).await.is_ok() {
            inserted += 1;
        }
    }
    for ip in &body.ips {
        let req = apex_db::assets::UpsertIPReq {
            ip: ip.clone(),
            task_id: tid,
            ..Default::default()
        };
        if store.upsert_ip(req).await.is_ok() {
            inserted += 1;
        }
    }
    created_json(json!({ "ok": true, "inserted": inserted }))
}

#[derive(Deserialize, Default)]
pub struct DeleteAssetsBody {
    #[serde(default)]
    pub ids: Vec<i64>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub task_id: Option<i64>,
    #[serde(default)]
    pub company_id: Option<i64>,
}

pub async fn delete_assets(
    State(srv): State<Arc<Server>>,
    Json(body): Json<DeleteAssetsBody>,
) -> ApiResult<Json<Value>> {
    let store = srv.db().assets();
    let mut deleted = 0u64;
    if !body.ids.is_empty() {
        deleted += store.delete_by_ids(&body.ids).await?;
    }
    if let Some(host) = body.host.as_deref().filter(|s| !s.is_empty()) {
        let m = store.delete_by_host(host).await?;
        deleted += m.values().sum::<i64>() as u64;
    }
    if let Some(tid) = body.task_id {
        deleted += store.delete_by_task_id(tid).await?;
    }
    if let Some(cid) = body.company_id {
        deleted += store.delete_by_company_id(cid).await?;
    }
    ok_json(json!({ "deleted": deleted }))
}

pub async fn list_companies(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let companies = srv.db().companies().list_companies().await?;
    ok_json(companies)
}

#[derive(Deserialize)]
pub struct CreateCompanyBody {
    pub name: String,
    #[serde(default)]
    pub logo: String,
    #[serde(default)]
    pub scope: Vec<apex_db::company_scope::ScopeInput>,
}

pub async fn create_company(
    State(srv): State<Arc<Server>>,
    Json(body): Json<CreateCompanyBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    if body.name.trim().is_empty() {
        return Err(ApiError::bad_request("name is required"));
    }
    let cs = srv.db().companies();
    let cid = if body.scope.is_empty() {
        let (id, _) = cs.upsert_company(&body.name, &body.logo).await?;
        id
    } else {
        cs.create_company_with_scope(&body.name, &body.logo, &body.scope, "operator", true)
            .await?
            .0
    };
    let company = cs
        .get_company(cid)
        .await?
        .ok_or_else(|| ApiError::internal("created company missing"))?;
    created_json(company)
}

pub async fn get_company(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let cs = srv.db().companies();
    let company = cs
        .get_company(id)
        .await?
        .ok_or_else(|| ApiError::not_found("company not found"))?;
    let scope = cs.get_scope(id).await?;
    ok_json(json!({ "company": company, "scope": scope }))
}

pub async fn delete_company(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    srv.db().companies().delete_company(id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct AddCompanyScopeBody {
    pub scope: Vec<apex_db::company_scope::ScopeInput>,
}

pub async fn add_company_scope(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(body): Json<AddCompanyScopeBody>,
) -> ApiResult<Json<Value>> {
    let cs = srv.db().companies();
    cs.add_scope_inputs_checked(id, &body.scope, "operator", true).await?;
    let scope = cs.get_scope(id).await?;
    ok_json(scope)
}

pub async fn reattribute(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    srv.db().companies().recompute_attribution().await?;
    ok_json(json!({ "ok": true }))
}


#[cfg(test)]
mod tests {
    use super::*;
    use apex_db::assets::Asset;

    fn sample_assets() -> Vec<Asset> {
        vec![
            Asset {
                id: 1,
                r#type: "service".into(),
                company_id: Some(10),
                task_ids: vec![1, 2],
                domain: "api.acme.example".into(),
                root_domain: "acme.example".into(),
                ip: "10.0.1.10".into(),
                port: Some(443),
                url: "https://api.acme.example/v1".into(),
                status_code: Some(200),
                page_title: "Acme API Gateway".into(),
                technologies: vec!["nginx".into(), "OpenSSL".into()],
                ..Default::default()
            },
            Asset {
                id: 2,
                r#type: "service".into(),
                company_id: Some(10),
                task_ids: vec![2],
                domain: "admin.acme.example".into(),
                root_domain: "acme.example".into(),
                ip: "10.0.1.20".into(),
                port: Some(8443),
                url: "https://admin.acme.example".into(),
                status_code: Some(403),
                page_title: "Admin Console".into(),
                technologies: vec!["Apache".into(), "React".into()],
                ..Default::default()
            },
            Asset {
                id: 3,
                r#type: "ip".into(),
                company_id: Some(20),
                task_ids: vec![3],
                ip: "192.168.50.5".into(),
                port: Some(22),
                service_name: "openssh".into(),
                bound_domains: vec!["bastion.other.example".into()],
                ..Default::default()
            },
        ]
    }

    #[test]
    fn resolve_assets_query_parses_dsl_and_defaults() {
        let q: AssetsQuery = serde_json::from_value(json!({
            "dsl": "  domain=acme AND status>=200  ",
            "type": "service",
            "company_id": 10,
            "task_id": 2,
            "limit": 50,
            "offset": 100
        }))
        .unwrap();
        let r = resolve_assets_query(&q);
        assert_eq!(r.dsl, "domain=acme AND status>=200");
        assert_eq!(r.typ, "service");
        assert_eq!(r.company_id, 10);
        assert_eq!(r.task_id, 2);
        assert_eq!(r.limit, 50);
        assert_eq!(r.offset, 100);

        let empty = resolve_assets_query(&AssetsQuery {
            limit: Some(0),
            offset: Some(-5),
            ..Default::default()
        });
        assert_eq!(empty.limit, 50);
        assert_eq!(empty.offset, 0);
        assert_eq!(empty.dsl, "");
    }

    #[test]
    fn format_assets_list_response_returns_count_total_and_assets() {
        let page = vec![sample_assets().remove(0)];
        let resp = format_assets_list_response(page, 42);
        assert_eq!(resp["count"], json!(1));
        assert_eq!(resp["total"], json!(42));
        assert_eq!(resp["assets"].as_array().unwrap().len(), 1);
        assert_eq!(resp["assets"][0]["domain"], json!("api.acme.example"));
    }

    #[test]
    fn dsl_filtering_supports_predicates_boolean_logic_and_full_text() {
        let assets = sample_assets();

        // Compound field + numeric comparison.
        let m1 = filter_assets_by_dsl(&assets, "domain=acme AND status=200").unwrap();
        assert_eq!(m1.iter().map(|a| a.id).collect::<Vec<_>>(), vec![1]);

        // Status range + OR with parentheses.
        let m2 =
            filter_assets_by_dsl(&assets, "(status>=400 OR port=22) AND ip!=10.0.1.10").unwrap();
        assert_eq!(m2.iter().map(|a| a.id).collect::<Vec<_>>(), vec![2, 3]);

        // Array technology match (case-insensitive `=` vs exact `==`).
        let m3 = filter_assets_by_dsl(&assets, "tech=openssl").unwrap();
        assert_eq!(m3.iter().map(|a| a.id).collect::<Vec<_>>(), vec![1]);
        let m4 = filter_assets_by_dsl(&assets, "tech==OpenSSL").unwrap();
        assert_eq!(m4.iter().map(|a| a.id).collect::<Vec<_>>(), vec![1]);

        // Company and task filters.
        let m5 = filter_assets_by_dsl(&assets, "company_id=10 AND task_id=2").unwrap();
        assert_eq!(m5.iter().map(|a| a.id).collect::<Vec<_>>(), vec![1, 2]);

        // Quoted value + free-text bare token matching bound_domains/page_title.
        let m6 = filter_assets_by_dsl(&assets, r#"title="Admin Console""#).unwrap();
        assert_eq!(m6.iter().map(|a| a.id).collect::<Vec<_>>(), vec![2]);
        let m7 = filter_assets_by_dsl(&assets, "bastion").unwrap();
        assert_eq!(m7.iter().map(|a| a.id).collect::<Vec<_>>(), vec![3]);

        // Blank DSL returns all assets unchanged.
        let all = filter_assets_by_dsl(&assets, "   ").unwrap();
        assert_eq!(all.len(), 3);
    }

    #[test]
    fn invalid_dsl_returns_bad_request() {
        let assets = sample_assets();
        let err = filter_assets_by_dsl(&assets, "(domain=acme").unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);

        let err2 = filter_assets_by_dsl(&assets, "port=notanumber").unwrap_err();
        assert_eq!(err2.status, StatusCode::BAD_REQUEST);
    }
}
