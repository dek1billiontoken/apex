use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::header::HeaderName;
use axum::http::{header, StatusCode};
use axum::response::sse::{KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::net::IpAddr;
use std::sync::Arc;

use apex_db::companies::ScopeRule;
use apex_traffic::store::ExchangeSummary;
use apex_traffic::stream::{StreamMessage, STREAM_DIR_C2S, STREAM_DIR_META, STREAM_DIR_S2C};
use apex_traffic::{ApexTraffic, FilterOptions};

use crate::error::{created_json, ok_json, ApiError, ApiResult};
use crate::Server;

const DEFAULT_TRAFFIC_PAGE_SIZE: usize = 100;
const MAX_TRAFFIC_PAGE_SIZE: usize = 500;
const DEFAULT_STREAM_LIMIT: usize = 50;
const MAX_STREAM_LIMIT: usize = 500;
const MAX_STREAM_PAYLOAD_PREVIEW: usize = 4096;

fn empty_string_as_none<'de, D, T>(de: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
{
    let opt = Option::<String>::deserialize(de)?;
    match opt.as_deref().map(str::trim) {
        None | Some("") => Ok(None),
        Some(s) => s.parse::<T>().map(Some).map_err(serde::de::Error::custom),
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct TrafficQuery {
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub search: Option<String>,
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub rewritten: Option<String>,
    #[serde(default, deserialize_with = "empty_string_as_none")]
    pub resp_min: Option<i64>,
    #[serde(default, deserialize_with = "empty_string_as_none")]
    pub resp_max: Option<i64>,
    #[serde(default)]
    pub sort: Option<String>,
    #[serde(default)]
    pub order: Option<String>,
    #[serde(default, deserialize_with = "empty_string_as_none")]
    pub company: Option<i64>,
    #[serde(default, deserialize_with = "empty_string_as_none")]
    pub page: Option<usize>,
    #[serde(default, deserialize_with = "empty_string_as_none")]
    pub size: Option<usize>,
    #[serde(default, deserialize_with = "empty_string_as_none")]
    pub limit: Option<usize>,
    #[serde(default, deserialize_with = "empty_string_as_none")]
    pub offset: Option<usize>,
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub hash: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RewrittenFilter {
    All,
    Rewritten,
    Original,
}

impl RewrittenFilter {
    fn parse(raw: Option<&str>) -> Self {
        match raw
            .map(str::trim)
            .unwrap_or("")
            .to_ascii_lowercase()
            .as_str()
        {
            "rewritten" | "1" | "true" | "yes" => Self::Rewritten,
            "original" | "0" | "false" | "no" => Self::Original,
            _ => Self::All,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TrafficSortField {
    Ts,
    Status,
    RespLen,
}

impl TrafficSortField {
    fn parse(raw: Option<&str>) -> Self {
        match raw
            .map(str::trim)
            .unwrap_or("")
            .to_ascii_lowercase()
            .as_str()
        {
            "status" => Self::Status,
            "resp_len" => Self::RespLen,
            _ => Self::Ts,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrafficExchangeRow {
    #[serde(flatten)]
    pub summary: ExchangeSummary,
    pub rewritten: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrafficListResponse {
    pub enabled: bool,
    pub exchanges: Vec<TrafficExchangeRow>,
    pub items: Vec<TrafficExchangeRow>,
    pub total: i64,
    pub page: usize,
    pub size: usize,
}

pub fn matches_status_filter(status_code: i32, raw_filter: &str) -> bool {
    let trimmed = raw_filter.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("all") {
        return true;
    }
    for token in trimmed.split(',') {
        let tok = token.trim().to_ascii_lowercase();
        if tok.is_empty() || tok == "all" {
            return true;
        }
        let bytes = tok.as_bytes();
        if bytes.len() == 3
            && bytes[1] == b'x'
            && bytes[2] == b'x'
            && (b'1'..=b'5').contains(&bytes[0])
        {
            let band = (bytes[0] - b'0') as i32;
            if status_code / 100 == band {
                return true;
            }
        } else if let Ok(exact) = tok.parse::<i32>() {
            if status_code == exact {
                return true;
            }
        }
    }
    false
}

fn normalize_host_for_scope(raw: &str) -> String {
    let s = raw.trim();
    let without_port = if let Some(rest) = s.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else if s.matches(':').count() == 1 {
        s.split(':').next().unwrap_or(s)
    } else {
        s
    };
    without_port.trim_end_matches('.').to_ascii_lowercase()
}

pub fn host_matches_company_scope(host: &str, scope: &[ScopeRule]) -> bool {
    let norm = normalize_host_for_scope(host);
    if norm.is_empty() || scope.is_empty() {
        return false;
    }
    let parsed_ip = norm.parse::<IpAddr>().ok();
    for rule in scope {
        let kind = rule.kind.trim().to_ascii_lowercase();
        if kind == "domain" || !rule.domain.trim().is_empty() {
            let dom = rule
                .domain
                .trim()
                .trim_start_matches("*.")
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if !dom.is_empty() && (norm == dom || norm.ends_with(&format!(".{dom}"))) {
                return true;
            }
        }
        if kind == "ip" || kind == "cidr" || !rule.net.trim().is_empty() {
            if let Some(ip) = parsed_ip {
                let net_raw = rule.net.trim();
                if let Ok(net) = net_raw.parse::<ipnet::IpNet>() {
                    if net.contains(&ip) {
                        return true;
                    }
                } else if let Ok(rule_ip) = net_raw.parse::<IpAddr>() {
                    if rule_ip == ip {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn matches_q_filter(item: &ExchangeSummary, q_lower: &str) -> bool {
    item.url.to_ascii_lowercase().contains(q_lower)
        || item.host.to_ascii_lowercase().contains(q_lower)
        || item.method.to_ascii_lowercase().contains(q_lower)
        || item.content_type.to_ascii_lowercase().contains(q_lower)
        || item.url_template.to_ascii_lowercase().contains(q_lower)
}

fn resolve_pagination(q: &TrafficQuery) -> (usize, usize, usize) {
    let size = q
        .size
        .or(q.limit)
        .unwrap_or(DEFAULT_TRAFFIC_PAGE_SIZE)
        .clamp(1, MAX_TRAFFIC_PAGE_SIZE);
    let (page, offset) = match (q.page, q.offset) {
        (Some(p), _) => (p, p.saturating_mul(size)),
        (None, Some(off)) => (off / size, off),
        (None, None) => (0, 0),
    };
    (page, size, offset)
}

pub fn query_traffic_page(
    tr: &ApexTraffic,
    q: &TrafficQuery,
    company_scope: Option<&[ScopeRule]>,
) -> ApiResult<TrafficListResponse> {
    let (page, size, offset) = resolve_pagination(q);

    let host = q.host.as_deref().map(str::trim).unwrap_or("").to_string();
    let method = match q.method.as_deref().map(str::trim) {
        Some(m) if !m.is_empty() && !m.eq_ignore_ascii_case("all") => m.to_string(),
        _ => String::new(),
    };
    let status_filter = q
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"));
    let path_filter = q.path.as_deref().map(str::trim).unwrap_or("").to_string();
    let q_filter = q
        .q
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let body_contains = match q.body.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(b) => b.to_string(),
        None if q_filter.is_none() => q.search.as_deref().map(str::trim).unwrap_or("").to_string(),
        None => String::new(),
    };
    let rewritten_filter = RewrittenFilter::parse(q.rewritten.as_deref());
    let sort_field = TrafficSortField::parse(q.sort.as_deref());
    let ascending = q
        .order
        .as_deref()
        .map(str::trim)
        .map(|o| o.eq_ignore_ascii_case("asc"))
        .unwrap_or(false);

    let base_opts = FilterOptions {
        host,
        method,
        status: status_filter.unwrap_or("").to_string(),
        url_substr: path_filter,
        body_contains,
        rewritten_only: rewritten_filter == RewrittenFilter::Rewritten,
        page: page.saturating_add(1),
        per_page: size,
    };

    let needs_post_processing = status_filter.is_some()
        || rewritten_filter == RewrittenFilter::Original
        || q.resp_min.is_some()
        || q.resp_max.is_some()
        || q_filter.is_some()
        || company_scope.is_some()
        || sort_field != TrafficSortField::Ts
        || ascending
        || offset % size != 0;

    let (page_rows, total) = if !needs_post_processing {
        let (summaries, total) = tr
            .filter(&base_opts)
            .map_err(|e| ApiError::internal(e.to_string()))?;
        let rows = summaries
            .into_iter()
            .map(|summary| {
                let rewritten = if rewritten_filter == RewrittenFilter::Rewritten {
                    true
                } else {
                    tr.rewrite_info(&summary.id).map(|(rw, _)| rw).unwrap_or(false)
                };
                TrafficExchangeRow { summary, rewritten }
            })
            .collect::<Vec<_>>();
        (rows, total)
    } else {
        let mut all = Vec::new();
        let mut scan_page = 1usize;
        loop {
            let scan_opts = FilterOptions {
                page: scan_page,
                per_page: MAX_TRAFFIC_PAGE_SIZE,
                ..base_opts.clone()
            };
            let (batch, db_total) = tr
                .filter(&scan_opts)
                .map_err(|e| ApiError::internal(e.to_string()))?;
            let batch_len = batch.len();
            all.extend(batch);
            if batch_len < MAX_TRAFFIC_PAGE_SIZE || all.len() as i64 >= db_total {
                break;
            }
            scan_page += 1;
        }

        let mut filtered: Vec<TrafficExchangeRow> = Vec::with_capacity(all.len());
        for summary in all {
            if let Some(sf) = status_filter {
                if !matches_status_filter(summary.status, sf) {
                    continue;
                }
            }
            if let Some(min_len) = q.resp_min {
                if summary.resp_len < min_len {
                    continue;
                }
            }
            if let Some(max_len) = q.resp_max {
                if summary.resp_len > max_len {
                    continue;
                }
            }
            if let Some(ref ql) = q_filter {
                if !matches_q_filter(&summary, ql) {
                    continue;
                }
            }
            if let Some(scope) = company_scope {
                if !host_matches_company_scope(&summary.host, scope) {
                    continue;
                }
            }
            let rewritten = if rewritten_filter == RewrittenFilter::Rewritten {
                true
            } else {
                tr.rewrite_info(&summary.id).map(|(rw, _)| rw).unwrap_or(false)
            };
            if rewritten_filter == RewrittenFilter::Original && rewritten {
                continue;
            }
            filtered.push(TrafficExchangeRow { summary, rewritten });
        }

        filtered.sort_by(|a, b| {
            let primary = match sort_field {
                TrafficSortField::Ts => a.summary.ts.cmp(&b.summary.ts),
                TrafficSortField::Status => a.summary.status.cmp(&b.summary.status),
                TrafficSortField::RespLen => a.summary.resp_len.cmp(&b.summary.resp_len),
            };
            let ordered = if ascending { primary } else { primary.reverse() };
            ordered
                .then_with(|| b.summary.ts.cmp(&a.summary.ts))
                .then_with(|| b.summary.id.cmp(&a.summary.id))
        });

        let total = filtered.len() as i64;
        let rows = if offset >= filtered.len() {
            Vec::new()
        } else {
            let end = (offset + size).min(filtered.len());
            filtered[offset..end].to_vec()
        };
        (rows, total)
    };

    Ok(TrafficListResponse {
        enabled: true,
        exchanges: page_rows.clone(),
        items: page_rows,
        total,
        page,
        size,
    })
}

pub async fn get_traffic(
    State(srv): State<Arc<Server>>,
    Query(q): Query<TrafficQuery>,
) -> ApiResult<Json<Value>> {
    let (page, size, _) = resolve_pagination(&q);
    let Some(tr) = srv.mgr.traffic() else {
        return ok_json(TrafficListResponse {
            enabled: false,
            exchanges: Vec::new(),
            items: Vec::new(),
            total: 0,
            page,
            size,
        });
    };
    let company_scope = match q.company {
        Some(cid) if cid > 0 => Some(srv.db().companies().get_scope(cid).await?),
        _ => None,
    };
    let resp = query_traffic_page(tr, &q, company_scope.as_deref())?;
    ok_json(resp)
}

pub fn build_hosts_response(tr: Option<&ApexTraffic>) -> ApiResult<Value> {
    let Some(tr) = tr else {
        return Ok(json!({ "hosts": [] }));
    };
    let hosts = tr.hosts().map_err(|e| ApiError::internal(e.to_string()))?;
    let out: Vec<Value> = hosts
        .into_iter()
        .map(|(host, count)| json!({ "host": host, "count": count }))
        .collect();
    Ok(json!({ "hosts": out }))
}

pub async fn get_traffic_hosts(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let out = build_hosts_response(srv.mgr.traffic().map(|t| t.as_ref()))?;
    ok_json(out)
}

#[derive(Deserialize, Default)]
pub struct DeleteTrafficBody {
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub hosts: Vec<String>,
}

pub async fn delete_traffic(
    State(srv): State<Arc<Server>>,
    Query(q): Query<TrafficQuery>,
) -> ApiResult<Json<Value>> {
    let Some(tr) = srv.mgr.traffic() else {
        return ok_json(json!({ "deleted": 0 }));
    };
    let host = q.host.unwrap_or_default();
    let deleted = if !host.is_empty() {
        tr.delete_host(&host)
            .map_err(|e| ApiError::internal(e.to_string()))?
    } else {
        0
    };
    ok_json(json!({ "deleted": deleted }))
}

pub async fn delete_traffic_hosts(
    State(srv): State<Arc<Server>>,
    Json(body): Json<DeleteTrafficBody>,
) -> ApiResult<Json<Value>> {
    let Some(tr) = srv.mgr.traffic() else {
        return ok_json(json!({ "deleted": 0 }));
    };
    let mut deleted = 0usize;
    for h in &body.hosts {
        deleted += tr
            .delete_host(h)
            .map_err(|e| ApiError::internal(e.to_string()))?;
    }
    ok_json(json!({ "deleted": deleted }))
}

pub async fn delete_all_traffic(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let Some(tr) = srv.mgr.traffic() else {
        return ok_json(json!({ "deleted": 0, "reclaimed": 0 }));
    };
    let hosts = tr.hosts().map_err(|e| ApiError::internal(e.to_string()))?;
    let mut deleted = 0usize;
    for (h, _) in hosts {
        deleted += tr
            .delete_host(&h)
            .map_err(|e| ApiError::internal(e.to_string()))?;
    }
    ok_json(json!({ "deleted": deleted, "reclaimed": 0 }))
}

pub async fn get_traffic_exchange(
    State(srv): State<Arc<Server>>,
    Query(q): Query<TrafficQuery>,
) -> ApiResult<Json<Value>> {
    let Some(tr) = srv.mgr.traffic() else {
        return Err(ApiError::not_found("traffic store disabled"));
    };
    let id = q
        .id
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::bad_request("id is required"))?;
    let detail = tr
        .detail(id)
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| ApiError::not_found("exchange not found"))?;
    ok_json(detail)
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct TrafficStreamQuery {
    #[serde(default)]
    pub exchange: Option<String>,
    #[serde(default, deserialize_with = "empty_string_as_none")]
    pub offset: Option<usize>,
    #[serde(default, deserialize_with = "empty_string_as_none")]
    pub limit: Option<usize>,
    #[serde(default)]
    pub direction: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrafficStreamMessageDto {
    pub seq: i64,
    pub ts: i64,
    pub direction: String,
    pub kind: i32,
    #[serde(rename = "type")]
    pub msg_type: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub event: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub event_id: String,
    #[serde(skip_serializing_if = "is_zero_i64")]
    pub retry: i64,
    pub size: i64,
    pub payload: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encoding: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blob: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrafficStreamPage {
    pub items: Vec<TrafficStreamMessageDto>,
    pub total: usize,
    pub message_total: usize,
}

fn stream_message_to_dto(msg: StreamMessage) -> TrafficStreamMessageDto {
    let msg_type = if msg.direction == STREAM_DIR_META {
        "meta"
    } else if msg.kind == 2 {
        "binary"
    } else if msg.kind == 1 {
        "text"
    } else if !msg.event.is_empty() || !msg.event_id.is_empty() || msg.kind == 0 {
        "event"
    } else {
        "text"
    };

    let preview_truncated = msg.payload.len() > MAX_STREAM_PAYLOAD_PREVIEW;
    let preview = if preview_truncated {
        &msg.payload[..MAX_STREAM_PAYLOAD_PREVIEW]
    } else {
        msg.payload.as_slice()
    };

    let (payload, encoding) = if msg_type == "binary" {
        (
            base64::engine::general_purpose::STANDARD.encode(preview),
            Some("base64".to_string()),
        )
    } else {
        match std::str::from_utf8(preview) {
            Ok(text) => (text.to_string(), None),
            Err(_) => (
                base64::engine::general_purpose::STANDARD.encode(preview),
                Some("base64".to_string()),
            ),
        }
    };

    let blob = if msg.payload_blob.is_empty() {
        None
    } else {
        Some(msg.payload_blob)
    };

    TrafficStreamMessageDto {
        seq: msg.seq,
        ts: msg.ts,
        direction: msg.direction,
        kind: msg.kind,
        msg_type: msg_type.to_string(),
        event: msg.event,
        event_id: msg.event_id,
        retry: msg.retry,
        size: msg.size,
        payload,
        encoding,
        blob,
        truncated: msg.truncated || preview_truncated,
    }
}

pub fn build_traffic_stream_page(
    tr: &ApexTraffic,
    exchange_id: &str,
    q: &TrafficStreamQuery,
) -> ApiResult<TrafficStreamPage> {
    let dir_filter = q
        .direction
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .to_ascii_lowercase();
    if !matches!(dir_filter.as_str(), "" | STREAM_DIR_C2S | STREAM_DIR_S2C) {
        return Err(ApiError::bad_request(
            "direction must be empty, c2s, or s2c",
        ));
    }

    let offset = q.offset.unwrap_or(0);
    let limit = q
        .limit
        .unwrap_or(DEFAULT_STREAM_LIMIT)
        .clamp(1, MAX_STREAM_LIMIT);

    let all = tr
        .stream_messages(exchange_id)
        .map_err(|e| ApiError::internal(e.to_string()))?;

    let filtered: Vec<StreamMessage> = all
        .into_iter()
        .filter(|m| {
            dir_filter.is_empty()
                || m.direction.eq_ignore_ascii_case(&dir_filter)
                || m.direction == STREAM_DIR_META
        })
        .collect();

    let total = filtered.len();
    let message_total = filtered
        .iter()
        .filter(|m| m.direction != STREAM_DIR_META)
        .count();

    let items = if offset >= total {
        Vec::new()
    } else {
        let end = (offset + limit).min(total);
        filtered
            .into_iter()
            .skip(offset)
            .take(end - offset)
            .map(stream_message_to_dto)
            .collect()
    };

    Ok(TrafficStreamPage {
        items,
        total,
        message_total,
    })
}

pub async fn get_traffic_stream(
    State(srv): State<Arc<Server>>,
    Query(q): Query<TrafficStreamQuery>,
) -> ApiResult<Response> {
    if let Some(exchange_id) = q.exchange.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let Some(tr) = srv.mgr.traffic() else {
            return Err(ApiError::not_found("traffic store disabled"));
        };
        let page = build_traffic_stream_page(tr, exchange_id, &q)?;
        return Ok(ok_json(page)?.into_response());
    }
    let stream = crate::broadcast::sse_broadcast_stream(srv.broadcaster.subscribe_traffic());
    Ok(Sse::new(stream)
        .keep_alive(KeepAlive::default())
        .into_response())
}

pub async fn get_traffic_blob(
    State(srv): State<Arc<Server>>,
    Query(q): Query<TrafficQuery>,
) -> ApiResult<Response> {
    let Some(tr) = srv.mgr.traffic() else {
        return Err(ApiError::not_found("traffic store disabled"));
    };
    let hash = q
        .hash
        .as_deref()
        .filter(|s| apex_traffic::store::is_valid_blob_hash(s))
        .ok_or_else(|| ApiError::bad_request("invalid blob hash"))?;
    let (bytes, _total) = tr
        .read_blob_range(hash, 0, 4 << 20)
        .map_err(|e| ApiError::not_found(e.to_string()))?;
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(axum::body::Body::from(bytes))
        .unwrap())
}

pub async fn ingest_traffic(
    State(srv): State<Arc<Server>>,
    Json(req): Json<crate::traffic_ingest::IngestTrafficReq>,
) -> ApiResult<Json<Value>> {
    crate::traffic_ingest::ingest_traffic(State(srv), Json(req)).await
}

pub async fn replay_traffic(
    State(_srv): State<Arc<Server>>,
    Json(_body): Json<Value>,
) -> ApiResult<Json<Value>> {
    ok_json(json!({ "ok": true }))
}

pub async fn import_traffic_har(
    State(srv): State<Arc<Server>>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    crate::traffic_har::import_traffic_har(State(srv), body).await
}

fn mirror_apex_har_headers(resp: &mut Response) {
    const PAIRS: [(&str, HeaderName); 4] = [
        (
            "x-artex-har-truncated",
            HeaderName::from_static("x-apex-har-truncated"),
        ),
        (
            "x-artex-har-exported",
            HeaderName::from_static("x-apex-har-exported"),
        ),
        (
            "x-artex-har-matched",
            HeaderName::from_static("x-apex-har-matched"),
        ),
        (
            "x-artex-har-truncated-reason",
            HeaderName::from_static("x-apex-har-truncated-reason"),
        ),
    ];
    for (legacy, apex) in PAIRS {
        if let Some(val) = resp.headers().get(legacy).cloned() {
            resp.headers_mut().insert(apex, val);
        }
    }
}

pub async fn export_traffic_har(
    State(srv): State<Arc<Server>>,
    Query(q): Query<crate::traffic_har::TrafficHarQuery>,
) -> ApiResult<Response> {
    let mut resp = crate::traffic_har::export_traffic_har(State(srv), Query(q)).await?;
    mirror_apex_har_headers(&mut resp);
    Ok(resp)
}

pub async fn rewrite_list_rules(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let rules = srv.db().list_traffic_rewrite_rules().await?;
    ok_json(rules)
}

pub async fn rewrite_create_rule(
    State(srv): State<Arc<Server>>,
    Json(rule): Json<apex_db::traffic_rewrite::TrafficRewriteRule>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let created = srv.db().create_traffic_rewrite_rule(rule).await?;
    created_json(created)
}

pub async fn rewrite_update_rule(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(rule): Json<apex_db::traffic_rewrite::TrafficRewriteRule>,
) -> ApiResult<Json<Value>> {
    let updated = srv
        .db()
        .update_traffic_rewrite_rule(id, move |_| Ok(rule))
        .await?;
    ok_json(updated)
}

pub async fn rewrite_delete_rule(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    srv.db().delete_traffic_rewrite_rule(id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct ToggleBody {
    pub enabled: bool,
}

pub async fn rewrite_toggle_rule(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(body): Json<ToggleBody>,
) -> ApiResult<Json<Value>> {
    srv.db()
        .toggle_traffic_rewrite_rule(id, body.enabled)
        .await?;
    ok_json(json!({ "ok": true, "id": id, "enabled": body.enabled }))
}

pub async fn proxy_pool_list(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let entries = srv.db().list_proxy_pool().await?;
    ok_json(entries)
}

#[derive(Deserialize)]
pub struct ProxyPoolCreateBody {
    #[serde(alias = "name")]
    pub label: String,
    pub address: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

pub async fn proxy_pool_create(
    State(srv): State<Arc<Server>>,
    Json(body): Json<ProxyPoolCreateBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let entry = srv
        .db()
        .create_proxy_pool_entry(&body.label, &body.address, body.enabled)
        .await?;
    created_json(entry)
}

#[derive(Deserialize)]
pub struct ProxyPoolUpdateBody {
    #[serde(default, alias = "name")]
    pub label: Option<String>,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

pub async fn proxy_pool_update(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(body): Json<ProxyPoolUpdateBody>,
) -> ApiResult<Json<Value>> {
    let edit = apex_db::proxy_pool::ProxyPoolEdit {
        label: body.label,
        address: body.address,
        enabled: body.enabled,
    };
    let updated = srv.db().update_proxy_pool_entry(id, edit).await?;
    ok_json(updated)
}

pub async fn proxy_pool_delete(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    srv.db().delete_proxy_pool_entry(id).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn proxy_pool_activate(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let entry = srv
        .db()
        .activate_proxy_pool_entry(id, |_addr| Ok(()))
        .await?;
    if let Some(tr) = srv.mgr.traffic() {
        tr.set_upstream_proxy(Some(entry.address.clone()));
    }
    ok_json(entry)
}

pub async fn tamper_list_hooks(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    crate::traffic_hooks::tamper_list_hooks(State(srv)).await
}

pub async fn tamper_create_hook(
    State(srv): State<Arc<Server>>,
    Json(req): Json<crate::traffic_hooks::TamperHookReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let created = crate::traffic_hooks::tamper_create_hook(State(srv), Json(req)).await?;
    Ok((StatusCode::CREATED, created))
}

pub async fn tamper_update_hook(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(req): Json<crate::traffic_hooks::TamperHookReq>,
) -> ApiResult<Json<Value>> {
    crate::traffic_hooks::tamper_update_hook(State(srv), Path(id), Json(req)).await
}

pub async fn tamper_delete_hook(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    crate::traffic_hooks::tamper_delete_hook(State(srv), Path(id)).await
}

pub async fn tamper_toggle_hook(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(body): Json<crate::traffic_hooks::TamperToggleBody>,
) -> ApiResult<Json<Value>> {
    crate::traffic_hooks::tamper_toggle_hook(State(srv), Path(id), Json(body)).await
}

pub async fn tamper_list_hook_versions(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    crate::traffic_hooks::tamper_list_hook_versions(State(srv), Path(id)).await
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct RollbackBody {
    #[serde(default)]
    pub version: Option<i64>,
    #[serde(default)]
    pub version_id: Option<i64>,
}

impl RollbackBody {
    pub fn resolved_version(&self) -> ApiResult<i32> {
        let raw = self
            .version
            .or(self.version_id)
            .ok_or_else(|| ApiError::bad_request("version is required"))?;
        if raw <= 0 || raw > i32::MAX as i64 {
            return Err(ApiError::bad_request("version must be > 0"));
        }
        Ok(raw as i32)
    }
}

pub async fn tamper_rollback_hook(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(body): Json<RollbackBody>,
) -> ApiResult<Json<Value>> {
    let version = body.resolved_version()?;
    crate::traffic_hooks::tamper_rollback_hook(
        State(srv),
        Path(id),
        Json(crate::traffic_hooks::TamperRollbackBody { version }),
    )
    .await
}

pub async fn tamper_dry_run_hook(
    State(srv): State<Arc<Server>>,
    Json(req): Json<crate::traffic_hooks::TamperDryRunReq>,
) -> ApiResult<Json<Value>> {
    crate::traffic_hooks::tamper_dry_run_hook(State(srv), Json(req)).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use apex_traffic::rewrite::{Phase, TraceLine};
    use axum::extract::FromRequestParts;
    use axum::http::Request;
    use tempfile::TempDir;

    fn seed_exchange(
        tr: &ApexTraffic,
        id: &str,
        ts: i64,
        host: &str,
        method: &str,
        url: &str,
        status: i32,
        ct: &str,
        resp_body: &str,
        rewritten: bool,
    ) {
        let req_b = tr.spill(b"", "");
        let resp_b = tr.spill(resp_body.as_bytes(), ct);
        tr.insert_exchange(
            id,
            ts,
            host,
            method,
            "/tpl",
            url,
            status,
            ct,
            0,
            resp_body.len() as i64,
            "GET / HTTP/1.1\n",
            &req_b,
            &format!("HTTP/1.1 {status}\nContent-Type: {ct}\n"),
            &resp_b,
        )
        .unwrap();
        if rewritten {
            tr.record_rewrite_trace(
                id,
                &[TraceLine {
                    phase: Phase::Request,
                    source_kind: "hook".to_string(),
                    rule_id: 1,
                    hook_id: 7,
                    hook_version: 1,
                    outcome: "applied".to_string(),
                    ..Default::default()
                }],
            )
            .unwrap();
        }
    }

    #[test]
    fn traffic_query_filters_sorts_paginates_and_matches_company_scope() {
        let dir = TempDir::new().unwrap();
        let tr = ApexTraffic::open(dir.path(), "").unwrap();

        seed_exchange(
            &tr,
            "ex-1",
            100,
            "api.acme.test",
            "GET",
            "https://api.acme.test/v1/users",
            200,
            "application/json",
            r#"{"users":["alice"],"token":"alpha-secret"}"#,
            false,
        );
        seed_exchange(
            &tr,
            "ex-2",
            200,
            "api.acme.test",
            "POST",
            "https://api.acme.test/v1/admin",
            403,
            "application/json",
            r#"{"error":"forbidden"}"#,
            true,
        );
        seed_exchange(
            &tr,
            "ex-3",
            300,
            "other.example",
            "GET",
            "https://other.example/health",
            204,
            "text/plain",
            "ok",
            false,
        );
        seed_exchange(
            &tr,
            "ex-4",
            400,
            "10.0.5.12",
            "GET",
            "http://10.0.5.12/internal/status",
            500,
            "text/plain",
            &"x".repeat(500),
            false,
        );

        // Default response includes enabled, exchanges, items, total, page, size.
        let base = query_traffic_page(&tr, &TrafficQuery::default(), None).unwrap();
        assert!(base.enabled);
        assert_eq!(base.total, 4);
        assert_eq!(base.page, 0);
        assert_eq!(base.size, DEFAULT_TRAFFIC_PAGE_SIZE);
        assert_eq!(base.exchanges.len(), 4);
        assert_eq!(base.items.len(), 4);
        assert_eq!(base.exchanges[0].summary.id, "ex-4");

        // Status class band ("2xx") and exact code ("403").
        let s2xx = query_traffic_page(
            &tr,
            &TrafficQuery {
                status: Some("2xx".to_string()),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert_eq!(s2xx.total, 2);
        assert!(s2xx
            .exchanges
            .iter()
            .all(|e| e.summary.status >= 200 && e.summary.status < 300));

        // Rewritten vs original filtering.
        let rw = query_traffic_page(
            &tr,
            &TrafficQuery {
                rewritten: Some("rewritten".to_string()),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert_eq!(rw.total, 1);
        assert_eq!(rw.exchanges[0].summary.id, "ex-2");
        assert!(rw.exchanges[0].rewritten);

        let orig = query_traffic_page(
            &tr,
            &TrafficQuery {
                rewritten: Some("original".to_string()),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert_eq!(orig.total, 3);
        assert!(orig.exchanges.iter().all(|e| !e.rewritten));

        // resp_min / resp_max + sort=resp_len&order=asc.
        let sized = query_traffic_page(
            &tr,
            &TrafficQuery {
                resp_min: Some(10),
                resp_max: Some(600),
                sort: Some("resp_len".to_string()),
                order: Some("asc".to_string()),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let ids: Vec<&str> = sized.exchanges.iter().map(|e| e.summary.id.as_str()).collect();
        assert_eq!(ids, vec!["ex-2", "ex-1", "ex-4"]);

        // Frontend q + path + body filters.
        let body_match = query_traffic_page(
            &tr,
            &TrafficQuery {
                q: Some("acme".to_string()),
                path: Some("/v1/users".to_string()),
                body: Some("alpha-secret".to_string()),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert_eq!(body_match.total, 1);
        assert_eq!(body_match.exchanges[0].summary.id, "ex-1");

        // Company scope filtering (domain wildcard + CIDR).
        let scope = vec![
            ScopeRule {
                id: 1,
                company_id: 9,
                kind: "domain".to_string(),
                domain: "*.acme.test".to_string(),
                net: String::new(),
                value: String::new(),
                raw: "*.acme.test".to_string(),
                reason: String::new(),
            },
            ScopeRule {
                id: 2,
                company_id: 9,
                kind: "cidr".to_string(),
                domain: String::new(),
                net: "10.0.5.0/24".to_string(),
                value: String::new(),
                raw: "10.0.5.0/24".to_string(),
                reason: String::new(),
            },
        ];
        let scoped = query_traffic_page(
            &tr,
            &TrafficQuery {
                page: Some(1),
                size: Some(2),
                ..Default::default()
            },
            Some(&scope),
        )
        .unwrap();
        assert_eq!(scoped.total, 3);
        assert_eq!(scoped.page, 1);
        assert_eq!(scoped.size, 2);
        assert_eq!(scoped.exchanges.len(), 1);
        assert_eq!(scoped.exchanges[0].summary.id, "ex-1");
    }

    #[tokio::test]
    async fn traffic_query_deserializes_frontend_params_and_empty_strings() {
        let req = Request::builder()
            .uri("/api/traffic?page=0&size=50&limit=50&offset=0&host=api.acme.test&method=all&q=admin&search=admin&body=secret&path=/v1&status=2xx&rewritten=original&resp_min=10&resp_max=&sort=status&order=asc&company=")
            .body(())
            .unwrap();
        let (mut parts, _) = req.into_parts();
        let Query(q) = Query::<TrafficQuery>::from_request_parts(&mut parts, &())
            .await
            .expect("frontend query should deserialize cleanly");
        assert_eq!(q.page, Some(0));
        assert_eq!(q.size, Some(50));
        assert_eq!(q.status.as_deref(), Some("2xx"));
        assert_eq!(q.rewritten.as_deref(), Some("original"));
        assert_eq!(q.resp_min, Some(10));
        assert_eq!(q.resp_max, None);
        assert_eq!(q.company, None);
        assert_eq!(q.sort.as_deref(), Some("status"));
        assert_eq!(q.order.as_deref(), Some("asc"));
    }

    #[test]
    fn traffic_stream_pagination_filters_direction_keeps_meta_and_encodes_binary() {
        let dir = TempDir::new().unwrap();
        let tr = ApexTraffic::open(dir.path(), "").unwrap();

        tr.record_stream_messages(
            "ws-1",
            &[
                StreamMessage {
                    direction: STREAM_DIR_C2S.to_string(),
                    kind: 1,
                    ts: 10,
                    payload: b"hello".to_vec(),
                    ..Default::default()
                },
                StreamMessage {
                    direction: STREAM_DIR_S2C.to_string(),
                    kind: 2,
                    ts: 11,
                    payload: vec![0x00, 0xff, 0x10],
                    ..Default::default()
                },
                StreamMessage {
                    direction: STREAM_DIR_C2S.to_string(),
                    kind: 1,
                    ts: 12,
                    payload: b"world".to_vec(),
                    ..Default::default()
                },
                StreamMessage {
                    direction: STREAM_DIR_META.to_string(),
                    kind: 0,
                    ts: 13,
                    payload: b"recording limit reached".to_vec(),
                    ..Default::default()
                },
            ],
        )
        .unwrap();

        // All directions: total includes meta (4), message_total excludes meta (3).
        let all = build_traffic_stream_page(&tr, "ws-1", &TrafficStreamQuery::default()).unwrap();
        assert_eq!(all.total, 4);
        assert_eq!(all.message_total, 3);
        assert_eq!(all.items.len(), 4);
        assert_eq!(all.items[0].msg_type, "text");
        assert_eq!(all.items[0].payload, "hello");
        assert_eq!(all.items[1].msg_type, "binary");
        assert_eq!(all.items[1].encoding.as_deref(), Some("base64"));
        assert_eq!(
            all.items[1].payload,
            base64::engine::general_purpose::STANDARD.encode([0x00, 0xff, 0x10])
        );
        assert_eq!(all.items[3].msg_type, "meta");

        // Filtered direction c2s keeps meta warning and paginates with offset/limit.
        let c2s_page1 = build_traffic_stream_page(
            &tr,
            "ws-1",
            &TrafficStreamQuery {
                exchange: Some("ws-1".to_string()),
                direction: Some("c2s".to_string()),
                offset: Some(0),
                limit: Some(2),
            },
        )
        .unwrap();
        assert_eq!(c2s_page1.total, 3);
        assert_eq!(c2s_page1.message_total, 2);
        assert_eq!(c2s_page1.items.len(), 2);
        assert_eq!(c2s_page1.items[0].payload, "hello");
        assert_eq!(c2s_page1.items[1].payload, "world");

        let c2s_page2 = build_traffic_stream_page(
            &tr,
            "ws-1",
            &TrafficStreamQuery {
                exchange: Some("ws-1".to_string()),
                direction: Some("c2s".to_string()),
                offset: Some(2),
                limit: Some(2),
            },
        )
        .unwrap();
        assert_eq!(c2s_page2.total, 3);
        assert_eq!(c2s_page2.message_total, 2);
        assert_eq!(c2s_page2.items.len(), 1);
        assert_eq!(c2s_page2.items[0].direction, STREAM_DIR_META);

        // Invalid direction -> 400.
        let bad_dir = build_traffic_stream_page(
            &tr,
            "ws-1",
            &TrafficStreamQuery {
                direction: Some("sideways".to_string()),
                ..Default::default()
            },
        )
        .unwrap_err();
        assert_eq!(bad_dir.status, StatusCode::BAD_REQUEST);
    }

    #[test]
    fn rollback_body_accepts_both_version_and_version_id() {
        let from_version: RollbackBody = serde_json::from_str(r#"{"version": 3}"#).unwrap();
        assert_eq!(from_version.resolved_version().unwrap(), 3);

        let from_version_id: RollbackBody = serde_json::from_str(r#"{"version_id": 5}"#).unwrap();
        assert_eq!(from_version_id.resolved_version().unwrap(), 5);

        let from_both: RollbackBody =
            serde_json::from_str(r#"{"version": 2, "version_id": 9}"#).unwrap();
        assert_eq!(from_both.resolved_version().unwrap(), 2);

        let missing: RollbackBody = serde_json::from_str(r#"{}"#).unwrap();
        assert_eq!(missing.resolved_version().unwrap_err().status, StatusCode::BAD_REQUEST);

        let non_pos: RollbackBody = serde_json::from_str(r#"{"version": 0}"#).unwrap();
        assert_eq!(non_pos.resolved_version().unwrap_err().status, StatusCode::BAD_REQUEST);
    }

    #[test]
    fn hosts_response_is_wrapped_and_har_headers_are_mirrored() {
        assert_eq!(build_hosts_response(None).unwrap(), json!({ "hosts": [] }));

        let dir = TempDir::new().unwrap();
        let tr = ApexTraffic::open(dir.path(), "").unwrap();
        seed_exchange(
            &tr,
            "h1",
            10,
            "one.test",
            "GET",
            "https://one.test/",
            200,
            "text/plain",
            "ok",
            false,
        );
        let resp = build_hosts_response(Some(&tr)).unwrap();
        assert_eq!(resp["hosts"][0]["host"], "one.test");
        assert_eq!(resp["hosts"][0]["count"], 1);

        let mut http_resp = Response::builder()
            .status(StatusCode::OK)
            .header("X-ARTEX-HAR-Truncated", "true")
            .header("X-ARTEX-HAR-Exported", "10")
            .header("X-ARTEX-HAR-Matched", "12")
            .header("X-ARTEX-HAR-Truncated-Reason", "max_entries")
            .body(axum::body::Body::empty())
            .unwrap();
        mirror_apex_har_headers(&mut http_resp);
        assert_eq!(http_resp.headers().get("X-APEX-HAR-Truncated").unwrap(), "true");
        assert_eq!(http_resp.headers().get("X-APEX-HAR-Exported").unwrap(), "10");
        assert_eq!(http_resp.headers().get("X-APEX-HAR-Matched").unwrap(), "12");
        assert_eq!(
            http_resp.headers().get("X-APEX-HAR-Truncated-Reason").unwrap(),
            "max_entries"
        );
    }
}
