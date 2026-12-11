use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use url::Url;

use apex_db::assets::{
    AssetStore, UpsertAppReq, UpsertHTTPServiceReq, UpsertIPReq, UpsertOtherServiceReq,
    UpsertSubdomainReq,
};
use apex_db::config::MCPServer;
use apex_db::DB;

use crate::error::{ok_json, ApiError, ApiResult};
use crate::Server;

pub const SCOPESENTRY_MCP_NAME: &str = "ScopeSentry";
pub const SYNC_MAX_PER_TYPE: usize = 5000;
pub const SYNC_DEFAULT_PAGE: usize = 100;
pub const SYNC_MAX_PAGE_SIZE: usize = 500;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScopeSentryDatasourceReq {
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub api_key: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ScopeSentryListQuery {
    #[serde(default)]
    pub page: Option<usize>,
    #[serde(default)]
    pub size: Option<usize>,
    #[serde(default)]
    pub search: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct ScopeSentrySyncReq {
    pub dimension: String,
    pub targets: Vec<String>,
    #[serde(default)]
    pub asset_types: Vec<String>,
    #[serde(default)]
    pub create_company: bool,
    #[serde(default)]
    pub page_size: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeSentrySyncResp {
    pub synced: BTreeMap<String, usize>,
    pub companies: Vec<String>,
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopeSentryParsedAsset {
    Subdomain {
        host: String,
        record_type: String,
        record_value: Vec<String>,
        ips: Vec<String>,
    },
    App {
        name: String,
        category: String,
        description: String,
        icp: String,
    },
    HttpService {
        url: String,
        technologies: Vec<String>,
        status_code: Option<i32>,
        page_title: String,
        favicon_mmh3: String,
        ip: String,
    },
    OtherService {
        domain: String,
        ip: String,
        port: i32,
        service_name: String,
    },
    Skip,
}

/// Returns the MCP server row with `name`, if configured.
pub async fn find_mcp_by_name(db: &DB, name: &str) -> Result<Option<MCPServer>, ApiError> {
    let all = db.list_mcp().await?;
    Ok(all.into_iter().find(|m| m.name == name))
}

/// Reports whether the JSON env/header map contains at least one non-empty value.
pub fn env_has_value(env: &Value) -> bool {
    let Some(obj) = env.as_object() else {
        return false;
    };
    obj.values()
        .any(|v| v.as_str().is_some_and(|s| !s.trim().is_empty()))
}

/// Extracts string HTTP headers from an MCP `env` JSON object.
pub fn env_to_headers(env: &Value) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Some(obj) = env.as_object() {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                if !s.trim().is_empty() {
                    out.insert(k.clone(), s.to_string());
                }
            }
        }
    }
    out
}

/// Validates and normalizes a `ScopeSentrySyncReq`, applying defaults for
/// `asset_types` and `page_size`.
pub fn validate_sync_req(req: &mut ScopeSentrySyncReq) -> Result<(), ApiError> {
    if req.dimension != "project" && req.dimension != "task" {
        return Err(ApiError::bad_request("dimension must be project or task"));
    }
    if req.targets.is_empty() {
        return Err(ApiError::bad_request("targets cannot be empty"));
    }
    if req.asset_types.is_empty() {
        req.asset_types = vec![
            "subdomain".to_string(),
            "service".to_string(),
            "app".to_string(),
        ];
    }
    if req.page_size == 0 || req.page_size > SYNC_MAX_PAGE_SIZE {
        req.page_size = SYNC_DEFAULT_PAGE;
    }
    Ok(())
}

/// Maps an external sync asset type (`subdomain | service | app`) to ScopeSentry's
/// `list_assets` `asset_type` parameter.
pub fn map_asset_type(asset_type: &str) -> Option<&'static str> {
    match asset_type {
        "subdomain" => Some("subdomain"),
        "service" => Some("asset"),
        "app" => Some("app"),
        _ => None,
    }
}

pub fn parse_project_meta(text: &str) -> Result<(String, Vec<String>), String> {
    #[derive(Deserialize)]
    struct ProjectMeta {
        #[serde(default)]
        name: String,
        #[serde(default)]
        target: String,
    }
    let p: ProjectMeta = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let roots = p
        .target
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    Ok((p.name, roots))
}

pub fn parse_projects_list(text: &str) -> Result<(Value, Value), String> {
    #[derive(Deserialize)]
    struct Env {
        #[serde(default)]
        result: BTreeMap<String, Value>,
        #[serde(default)]
        tag: Value,
    }
    let env: Env = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let projects = env
        .result
        .get("All")
        .cloned()
        .unwrap_or_else(|| Value::Array(Vec::new()));
    Ok((projects, env.tag))
}

pub fn parse_tasks_list(text: &str) -> Result<Value, String> {
    #[derive(Deserialize)]
    struct Env {
        #[serde(default)]
        list: Option<Value>,
    }
    let env: Env = serde_json::from_str(text).map_err(|e| e.to_string())?;
    Ok(env.list.unwrap_or_else(|| Value::Array(Vec::new())))
}

pub fn parse_list_assets_page(text: &str) -> Result<Vec<Value>, String> {
    #[derive(Deserialize)]
    struct Env {
        #[serde(default)]
        list: Vec<Value>,
    }
    let env: Env = serde_json::from_str(text).map_err(|e| e.to_string())?;
    Ok(env.list)
}

/// Parses one raw ScopeSentry asset JSON object into a typed asset payload.
pub fn parse_scopesentry_asset(
    asset_type: &str,
    raw: &Value,
) -> Result<ScopeSentryParsedAsset, String> {
    match asset_type {
        "subdomain" => {
            #[derive(Deserialize)]
            struct Sub {
                #[serde(default)]
                host: String,
                #[serde(default, rename = "type")]
                record_type: String,
                #[serde(default)]
                value: Vec<String>,
                #[serde(default)]
                ip: Vec<String>,
            }
            let it: Sub = serde_json::from_value(raw.clone())
                .map_err(|e| format!("subdomain parse failed: {e}"))?;
            if it.host.trim().is_empty() {
                return Ok(ScopeSentryParsedAsset::Skip);
            }
            Ok(ScopeSentryParsedAsset::Subdomain {
                host: it.host,
                record_type: it.record_type,
                record_value: it.value,
                ips: it.ip,
            })
        }
        "app" => {
            #[derive(Deserialize)]
            struct App {
                #[serde(default)]
                name: String,
                #[serde(default)]
                category: String,
                #[serde(default)]
                description: String,
                #[serde(default)]
                icp: String,
            }
            let it: App = serde_json::from_value(raw.clone())
                .map_err(|e| format!("app parse failed: {e}"))?;
            if it.name.trim().is_empty() {
                return Ok(ScopeSentryParsedAsset::Skip);
            }
            Ok(ScopeSentryParsedAsset::App {
                name: it.name,
                category: it.category,
                description: it.description,
                icp: it.icp,
            })
        }
        "service" => {
            #[derive(Deserialize)]
            struct Service {
                #[serde(default)]
                domain: String,
                #[serde(default)]
                ip: String,
                #[serde(default)]
                port: String,
                #[serde(default)]
                service: String,
                #[serde(default)]
                url: String,
                #[serde(default)]
                title: String,
                #[serde(default)]
                status: Option<i32>,
                #[serde(default)]
                products: Vec<String>,
                #[serde(default)]
                icon: String,
            }
            let it: Service = serde_json::from_value(raw.clone())
                .map_err(|e| format!("service parse failed: {e}"))?;
            if it.service == "http" || !it.url.is_empty() {
                if it.url.trim().is_empty() {
                    return Ok(ScopeSentryParsedAsset::Skip);
                }
                Ok(ScopeSentryParsedAsset::HttpService {
                    url: it.url,
                    technologies: it.products,
                    status_code: it.status,
                    page_title: it.title,
                    favicon_mmh3: it.icon,
                    ip: it.ip,
                })
            } else {
                let port = it.port.trim().parse::<i32>().unwrap_or(0);
                Ok(ScopeSentryParsedAsset::OtherService {
                    domain: it.domain,
                    ip: it.ip,
                    port,
                    service_name: it.service,
                })
            }
        }
        _ => Ok(ScopeSentryParsedAsset::Skip),
    }
}

/// Maps and upserts one ScopeSentry asset JSON into `AssetStore`.
/// Returns `Some(error_message)` on failure, or `None` on success/skip.
pub async fn ss_ingest(
    store: &AssetStore<'_>,
    asset_type: &str,
    raw: &Value,
    synced: &mut BTreeMap<String, usize>,
) -> Option<String> {
    let parsed = match parse_scopesentry_asset(asset_type, raw) {
        Ok(p) => p,
        Err(e) => return Some(e),
    };
    match parsed {
        ScopeSentryParsedAsset::Skip => None,
        ScopeSentryParsedAsset::Subdomain {
            host,
            record_type,
            record_value,
            ips,
        } => {
            if let Err(e) = store
                .upsert_subdomain(UpsertSubdomainReq {
                    domain: host.clone(),
                    record_type,
                    record_value,
                    ..Default::default()
                })
                .await
            {
                return Some(format!("subdomain {host}: {e}"));
            }
            *synced.entry("subdomain".to_string()).or_insert(0) += 1;
            for ip in ips {
                if !ip.trim().is_empty()
                    && store
                        .upsert_ip(UpsertIPReq {
                            ip,
                            bound_domains: vec![host.clone()],
                            ..Default::default()
                        })
                        .await
                        .is_ok()
                {
                    *synced.entry("ip".to_string()).or_insert(0) += 1;
                }
            }
            None
        }
        ScopeSentryParsedAsset::App {
            name,
            category,
            description,
            icp,
        } => {
            if let Err(e) = store
                .upsert_app(UpsertAppReq {
                    name: name.clone(),
                    category,
                    description,
                    icp,
                    ..Default::default()
                })
                .await
            {
                return Some(format!("app {name}: {e}"));
            }
            *synced.entry("app".to_string()).or_insert(0) += 1;
            None
        }
        ScopeSentryParsedAsset::HttpService {
            url,
            technologies,
            status_code,
            page_title,
            favicon_mmh3,
            ip,
        } => {
            if let Err(e) = store
                .upsert_http_service(UpsertHTTPServiceReq {
                    url: url.clone(),
                    technologies,
                    status_code,
                    page_title,
                    favicon_mmh3,
                    ip,
                    ..Default::default()
                })
                .await
            {
                return Some(format!("service {url}: {e}"));
            }
            *synced.entry("service".to_string()).or_insert(0) += 1;
            None
        }
        ScopeSentryParsedAsset::OtherService {
            domain,
            ip,
            port,
            service_name,
        } => {
            if let Err(e) = store
                .upsert_other_service(UpsertOtherServiceReq {
                    domain,
                    ip: ip.clone(),
                    port,
                    service_name,
                    ..Default::default()
                })
                .await
            {
                return Some(format!("service {ip}:{port}: {e}"));
            }
            *synced.entry("service".to_string()).or_insert(0) += 1;
            None
        }
    }
}

/// Lightweight HTTP/JSON-RPC client for ScopeSentry MCP.
pub struct ScopeSentryMcpClient {
    url: Url,
    headers: BTreeMap<String, String>,
    timeout: Duration,
}

impl ScopeSentryMcpClient {
    pub fn from_mcp(m: &MCPServer) -> Result<Self, ApiError> {
        if m.url.trim().is_empty() {
            return Err(ApiError::new(
                StatusCode::BAD_GATEWAY,
                format!(
                    "data source {} has no URL configured; configure it first",
                    SCOPESENTRY_MCP_NAME
                ),
            ));
        }
        let url = Url::parse(m.url.trim()).map_err(|e| {
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                format!("invalid ScopeSentry MCP URL: {e}"),
            )
        })?;
        let secs = if m.timeout_seconds > 0 {
            u64::try_from(m.timeout_seconds).unwrap_or(60)
        } else {
            60
        };
        Ok(Self {
            url,
            headers: env_to_headers(&m.env),
            timeout: Duration::from_secs(secs),
        })
    }

    async fn rpc_post(&self, method: &str, params: Value) -> Result<Value, String> {
        if !self.url.scheme().eq_ignore_ascii_case("http") {
            return Err(format!(
                "ScopeSentry MCP direct client supports http:// URLs (got {})",
                self.url.scheme()
            ));
        }
        let host = self
            .url
            .host_str()
            .ok_or_else(|| "ScopeSentry URL has no host".to_string())?;
        let port = self.url.port().unwrap_or(80);
        let path = match self.url.query() {
            Some(q) => format!("{}?{}", self.url.path(), q),
            None => {
                if self.url.path().is_empty() {
                    "/".to_string()
                } else {
                    self.url.path().to_string()
                }
            }
        };
        let host_hdr = match self.url.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.to_string(),
        };
        let payload = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        let body_bytes = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
        let mut req = format!(
            "POST {path} HTTP/1.1\r\nHost: {host_hdr}\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
            body_bytes.len()
        );
        for (k, v) in &self.headers {
            if !k.contains('\r') && !k.contains('\n') && !v.contains('\r') && !v.contains('\n') {
                req.push_str(&format!("{k}: {v}\r\n"));
            }
        }
        req.push_str("\r\n");

        let mut stream = tokio::time::timeout(self.timeout, TcpStream::connect((host, port)))
            .await
            .map_err(|_| "ScopeSentry connect timeout".to_string())?
            .map_err(|e| format!("ScopeSentry connect failed: {e}"))?;

        tokio::time::timeout(self.timeout, async {
            stream.write_all(req.as_bytes()).await?;
            stream.write_all(&body_bytes).await
        })
        .await
        .map_err(|_| "ScopeSentry write timeout".to_string())?
        .map_err(|e| format!("ScopeSentry write failed: {e}"))?;

        let mut raw = Vec::with_capacity(8192);
        tokio::time::timeout(self.timeout, stream.read_to_end(&mut raw))
            .await
            .map_err(|_| "ScopeSentry read timeout".to_string())?
            .map_err(|e| format!("ScopeSentry read failed: {e}"))?;

        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| "malformed HTTP response from ScopeSentry".to_string())?;
        let body = &raw[split + 4..];
        let rpc: Value =
            serde_json::from_slice(body).map_err(|e| format!("invalid MCP JSON: {e}"))?;
        if let Some(err) = rpc.get("error") {
            return Err(format!("MCP RPC error: {err}"));
        }
        Ok(rpc.get("result").cloned().unwrap_or(Value::Null))
    }

    pub async fn list_tools(&self) -> Result<Vec<String>, String> {
        let res = self.rpc_post("tools/list", json!({})).await?;
        let tools = res
            .get("tools")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|t| t.get("name").and_then(|n| n.as_str()).map(ToString::to_string))
                    .collect()
            })
            .unwrap_or_default();
        Ok(tools)
    }

    pub async fn call_tool(&self, name: &str, arguments: Value) -> Result<String, String> {
        let res = self
            .rpc_post(
                "tools/call",
                json!({
                    "name": name,
                    "arguments": arguments,
                }),
            )
            .await?;
        if let Some(content) = res.get("content").and_then(|c| c.as_array()) {
            for item in content {
                if let Some(text) = item.get("text").and_then(|t| t.as_str()) {
                    return Ok(text.to_string());
                }
            }
        }
        serde_json::to_string(&res).map_err(|e| e.to_string())
    }
}

/// Paginates through `list_assets` until an empty/short page or `SYNC_MAX_PER_TYPE`.
pub async fn ss_page_all(
    client: &ScopeSentryMcpClient,
    ss_type: &str,
    filter: &BTreeMap<String, Vec<String>>,
    page_size: usize,
) -> Result<(Vec<Value>, bool), String> {
    let mut items = Vec::new();
    let mut truncated = false;
    for page in 1.. {
        let mut args = json!({
            "asset_type": ss_type,
            "pageIndex": page,
            "pageSize": page_size,
        });
        if !filter.is_empty() {
            args["filter"] = json!(filter);
        }
        let text = client.call_tool("list_assets", args).await?;
        let page_items = parse_list_assets_page(&text)?;
        if page_items.is_empty() {
            break;
        }
        let page_len = page_items.len();
        items.extend(page_items);
        if items.len() >= SYNC_MAX_PER_TYPE {
            items.truncate(SYNC_MAX_PER_TYPE);
            truncated = true;
            break;
        }
        if page_len < page_size {
            break;
        }
    }
    Ok((items, truncated))
}

pub async fn sync_ss_status(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let m = find_mcp_by_name(srv.db(), SCOPESENTRY_MCP_NAME).await?;
    let Some(m) = m else {
        return ok_json(json!({
            "exists": false,
            "configured": false,
            "enabled": false,
            "reachable": false,
            "tools": [],
        }));
    };
    let configured = !m.url.is_empty() && env_has_value(&m.env);
    let mut reachable = false;
    if configured && m.enabled {
        if let Ok(cl) = ScopeSentryMcpClient::from_mcp(&m) {
            if cl.list_tools().await.is_ok() {
                reachable = true;
            }
        }
    }
    ok_json(json!({
        "exists": true,
        "configured": configured,
        "enabled": m.enabled,
        "reachable": reachable,
        "url": m.url,
        "tools": m.tools,
    }))
}

pub async fn sync_ss_datasource(
    State(srv): State<Arc<Server>>,
    Json(body): Json<ScopeSentryDatasourceReq>,
) -> ApiResult<Json<Value>> {
    let url = body.url.trim().to_string();
    let api_key = body.api_key.trim().to_string();

    let mut m = find_mcp_by_name(srv.db(), SCOPESENTRY_MCP_NAME)
        .await?
        .unwrap_or_else(|| MCPServer {
            id: 0,
            name: SCOPESENTRY_MCP_NAME.to_string(),
            transport: "http".to_string(),
            command: String::new(),
            args: json!([]),
            env: json!({ "X-API-Key": "" }),
            url: String::new(),
            enabled: false,
            insecure: false,
            timeout_seconds: 120,
            last_connect_at: None,
            last_connect_ok: None,
            last_connect_err: None,
            tools: Vec::new(),
        });

    if !url.is_empty() {
        m.url = url;
    }
    if !api_key.is_empty() {
        m.env = json!({ "X-API-Key": api_key });
    }
    m.enabled = !m.url.is_empty() && env_has_value(&m.env);

    let id = srv.db().save_mcp(&m).await?;
    Ok(Json(json!({ "id": id, "enabled": m.enabled })))
}

pub async fn sync_ss_projects(
    State(srv): State<Arc<Server>>,
    Query(q): Query<ScopeSentryListQuery>,
) -> ApiResult<Json<Value>> {
    let m = find_mcp_by_name(srv.db(), SCOPESENTRY_MCP_NAME)
        .await?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                format!("data source {} does not exist; create it first", SCOPESENTRY_MCP_NAME),
            )
        })?;
    let client = ScopeSentryMcpClient::from_mcp(&m)?;
    let mut args = json!({
        "pageIndex": q.page.filter(|&p| p > 0).unwrap_or(1),
        "pageSize": q.size.filter(|&s| s > 0).unwrap_or(50),
    });
    if let Some(search) = q.search.as_deref().filter(|s| !s.is_empty()) {
        args["search"] = json!(search);
    }
    let text = client
        .call_tool("list_projects_data", args)
        .await
        .map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, format!("list_projects_data failed: {e}")))?;
    let (projects, tag) = parse_projects_list(&text)
        .map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, format!("failed to parse the project list: {e}")))?;
    ok_json(json!({ "projects": projects, "tag": tag }))
}

pub async fn sync_ss_tasks(
    State(srv): State<Arc<Server>>,
    Query(q): Query<ScopeSentryListQuery>,
) -> ApiResult<Json<Value>> {
    let m = find_mcp_by_name(srv.db(), SCOPESENTRY_MCP_NAME)
        .await?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                format!("data source {} does not exist; create it first", SCOPESENTRY_MCP_NAME),
            )
        })?;
    let client = ScopeSentryMcpClient::from_mcp(&m)?;
    let mut args = json!({
        "pageIndex": q.page.filter(|&p| p > 0).unwrap_or(1),
        "pageSize": q.size.filter(|&s| s > 0).unwrap_or(50),
    });
    if let Some(search) = q.search.as_deref().filter(|s| !s.is_empty()) {
        args["search"] = json!(search);
    }
    let text = client
        .call_tool("list_tasks", args)
        .await
        .map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, format!("list_tasks failed: {e}")))?;
    let tasks = parse_tasks_list(&text)
        .map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, format!("failed to parse the task list: {e}")))?;
    ok_json(json!({ "tasks": tasks }))
}

pub async fn sync_ss_run(
    State(srv): State<Arc<Server>>,
    Json(mut req): Json<ScopeSentrySyncReq>,
) -> ApiResult<Json<Value>> {
    validate_sync_req(&mut req)?;

    let m = find_mcp_by_name(srv.db(), SCOPESENTRY_MCP_NAME)
        .await?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                format!("data source {} does not exist; create it first", SCOPESENTRY_MCP_NAME),
            )
        })?;
    let client = ScopeSentryMcpClient::from_mcp(&m)?;

    let assets = srv.db().assets();
    let companies_store = srv.db().companies();

    let mut synced = BTreeMap::from([
        ("subdomain".to_string(), 0usize),
        ("app".to_string(), 0usize),
        ("service".to_string(), 0usize),
        ("ip".to_string(), 0usize),
    ]);
    let mut companies = Vec::new();
    let mut warnings = Vec::new();
    let mut errors = Vec::new();
    let mut made_company = false;

    for target in &req.targets {
        let mut filter = BTreeMap::new();
        match req.dimension.as_str() {
            "project" => {
                filter.insert("project".to_string(), vec![target.clone()]);
                if req.create_company {
                    match client
                        .call_tool("get_project", json!({ "id": target }))
                        .await
                        .and_then(|t| parse_project_meta(&t))
                    {
                        Err(e) => warnings.push(format!(
                            "failed to fetch details of project {target}: {e}"
                        )),
                        Ok((name, roots)) if !name.is_empty() => {
                            match companies_store.upsert_by_name(&name).await {
                                Err(e) => warnings.push(format!(
                                    "failed to create company {name}: {e}"
                                )),
                                Ok(cid) => {
                                    companies.push(name.clone());
                                    made_company = true;
                                    if !roots.is_empty() {
                                        let reason = format!("scopesentry:{name}");
                                        let _ = companies_store
                                            .add_scope(cid, &roots, &reason, false)
                                            .await;
                                    }
                                }
                            }
                        }
                        Ok(_) => {}
                    }
                }
            }
            "task" => {
                filter.insert("task".to_string(), vec![target.clone()]);
            }
            _ => {}
        }

        for at in &req.asset_types {
            let Some(ss_type) = map_asset_type(at) else {
                warnings.push(format!("unknown asset type, skipped: {at}"));
                continue;
            };
            match ss_page_all(&client, ss_type, &filter, req.page_size).await {
                Err(e) => errors.push(format!("{at}({target}) fetch failed: {e}")),
                Ok((items, truncated)) => {
                    if truncated {
                        warnings.push(format!(
                            "{at}({target}) hit the {SYNC_MAX_PER_TYPE}-entry cap, truncated"
                        ));
                    }
                    for raw in &items {
                        if let Some(err) = ss_ingest(&assets, at, raw, &mut synced).await {
                            errors.push(err);
                        }
                    }
                }
            }
        }
    }

    if made_company {
        let _ = companies_store.recompute_attribution().await;
    }

    ok_json(ScopeSentrySyncResp {
        synced,
        companies,
        warnings,
        errors,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sync_req_validation_and_defaults() {
        let mut bad_dim = ScopeSentrySyncReq {
            dimension: "unknown".into(),
            targets: vec!["t1".into()],
            ..Default::default()
        };
        assert!(validate_sync_req(&mut bad_dim).is_err());

        let mut empty_targets = ScopeSentrySyncReq {
            dimension: "project".into(),
            targets: vec![],
            ..Default::default()
        };
        assert!(validate_sync_req(&mut empty_targets).is_err());

        let mut ok_req = ScopeSentrySyncReq {
            dimension: "project".into(),
            targets: vec!["proj-1".into()],
            asset_types: vec![],
            create_company: true,
            page_size: 9999,
        };
        validate_sync_req(&mut ok_req).unwrap();
        assert_eq!(ok_req.asset_types, vec!["subdomain", "service", "app"]);
        assert_eq!(ok_req.page_size, SYNC_DEFAULT_PAGE);
    }

    #[test]
    fn env_header_detection_and_asset_type_mapping() {
        assert!(!env_has_value(&json!({ "X-API-Key": "   " })));
        assert!(env_has_value(&json!({ "X-API-Key": "secret-token" })));
        let hdrs = env_to_headers(&json!({ "X-API-Key": "abc", "EMPTY": "  " }));
        assert_eq!(hdrs.get("X-API-Key").map(String::as_str), Some("abc"));
        assert!(!hdrs.contains_key("EMPTY"));

        assert_eq!(map_asset_type("subdomain"), Some("subdomain"));
        assert_eq!(map_asset_type("service"), Some("asset"));
        assert_eq!(map_asset_type("app"), Some("app"));
        assert_eq!(map_asset_type("unknown"), None);
    }

    #[test]
    fn scopesentry_payload_parsers_handle_projects_tasks_and_assets() {
        let (name, roots) =
            parse_project_meta(r#"{"name":"Acme Corp","target":"acme.com\n\n  api.acme.com  "}"#)
                .unwrap();
        assert_eq!(name, "Acme Corp");
        assert_eq!(roots, vec!["acme.com", "api.acme.com"]);

        let (projects, tag) =
            parse_projects_list(r#"{"result":{"All":[{"id":"1","name":"P1"}]},"tag":{"prod":1}}"#)
                .unwrap();
        assert_eq!(projects.as_array().unwrap().len(), 1);
        assert_eq!(tag["prod"], 1);

        let tasks = parse_tasks_list(r#"{"list":[{"name":"scan-1"}]}"#).unwrap();
        assert_eq!(tasks.as_array().unwrap().len(), 1);

        let page = parse_list_assets_page(r#"{"list":[{"host":"a.acme.com"}]}"#).unwrap();
        assert_eq!(page.len(), 1);
    }

    #[test]
    fn parse_scopesentry_asset_handles_all_kinds_and_skips_empty() {
        let sub = parse_scopesentry_asset(
            "subdomain",
            &json!({"host":"a.acme.com","type":"A","value":["1.2.3.4"],"ip":["1.2.3.4"]}),
        )
        .unwrap();
        assert_eq!(
            sub,
            ScopeSentryParsedAsset::Subdomain {
                host: "a.acme.com".into(),
                record_type: "A".into(),
                record_value: vec!["1.2.3.4".into()],
                ips: vec!["1.2.3.4".into()],
            }
        );

        let empty_sub = parse_scopesentry_asset("subdomain", &json!({"host":""})).unwrap();
        assert_eq!(empty_sub, ScopeSentryParsedAsset::Skip);

        let http_svc = parse_scopesentry_asset(
            "service",
            &json!({"service":"http","url":"https://a.acme.com","status":200,"products":["nginx"]}),
        )
        .unwrap();
        assert!(matches!(http_svc, ScopeSentryParsedAsset::HttpService { .. }));

        let other_svc = parse_scopesentry_asset(
            "service",
            &json!({"service":"ssh","ip":"1.2.3.4","port":"22","domain":"a.acme.com"}),
        )
        .unwrap();
        assert_eq!(
            other_svc,
            ScopeSentryParsedAsset::OtherService {
                domain: "a.acme.com".into(),
                ip: "1.2.3.4".into(),
                port: 22,
                service_name: "ssh".into(),
            }
        );

        // Malformed payload returns descriptive parse error.
        assert!(parse_scopesentry_asset("app", &json!({"name": 123})).is_err());
    }
}
