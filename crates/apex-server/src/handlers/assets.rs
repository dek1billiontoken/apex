use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

use crate::error::{created_json, ok_json, ApiError, ApiResult};
use crate::Server;

#[derive(Deserialize, Default)]
pub struct AssetsQuery {
    #[serde(default)]
    pub r#type: Option<String>,
    #[serde(default)]
    pub company_id: Option<i64>,
    #[serde(default)]
    pub task_id: Option<i64>,
    #[serde(default)]
    pub limit: Option<i64>,
    #[serde(default)]
    pub offset: Option<i64>,
}

pub async fn list_assets(
    State(srv): State<Arc<Server>>,
    Query(q): Query<AssetsQuery>,
) -> ApiResult<Json<Value>> {
    let typ = q.r#type.as_deref().unwrap_or("");
    let limit = q.limit.unwrap_or(200);
    let offset = q.offset.unwrap_or(0);
    let store = srv.db().assets();
    let items = if let Some(tid) = q.task_id {
        store.query_by_task(tid, typ, limit, offset).await?
    } else if let Some(cid) = q.company_id {
        store.query_by_company(cid, typ, limit, offset).await?
    } else {
        store.query_by_type(typ, limit, offset).await?
    };
    ok_json(items)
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
