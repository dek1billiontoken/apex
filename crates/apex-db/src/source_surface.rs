//! White-Box Source Route Provenance persistence and live-traffic correlation.
//!
//! Stores source-code routes extracted from repositories/codebases in
//! `source_routes`, normalizes heterogeneous framework route patterns into
//! canonical `{param}` templates, and correlates them against observed live
//! HTTP traffic (`TrafficSurfaceEndpoint`) to identify:
//! - matched code routes with live hit counts, statuses, and sample exchanges
//! - `code_only` blind spots (routes in code never exercised in live traffic)
//! - `traffic_only` shadow/undocumented endpoints (seen in traffic, absent from source)

use std::collections::{BTreeSet, HashSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{Postgres, Row, Transaction, postgres::PgRow};
use uuid::Uuid;

use crate::db::{DB, utf8_clean};
use crate::error::{DbError, Result};

const SOURCE_ROUTE_SELECT_COLS: &str = "id, task_id, asset_id, repo_name, file_path, line_number,
       http_method, route_pattern, normalized_template,
       handler_symbol, auth_middleware, params_json, linked_exchange_ids,
       created_at, updated_at";

const DEFAULT_LIST_LIMIT: i64 = 500;
const MAX_LIST_LIMIT: i64 = 10_000;

fn default_http_method() -> String {
    "ANY".to_string()
}

fn default_params_json() -> Value {
    Value::Array(Vec::new())
}

/// A route extracted from source code and persisted for white-box provenance.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SourceRoute {
    #[serde(default)]
    pub id: i64,
    pub task_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_id: Option<i64>,
    #[serde(default)]
    pub repo_name: String,
    pub file_path: String,
    #[serde(default)]
    pub line_number: i32,
    #[serde(default = "default_http_method")]
    pub http_method: String,
    pub route_pattern: String,
    #[serde(default)]
    pub normalized_template: String,
    #[serde(default)]
    pub handler_symbol: String,
    #[serde(default)]
    pub auth_middleware: String,
    #[serde(default = "default_params_json")]
    pub params_json: Value,
    #[serde(default)]
    pub linked_exchange_ids: Vec<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<DateTime<Utc>>,
}

impl Default for SourceRoute {
    fn default() -> Self {
        Self {
            id: 0,
            task_id: String::new(),
            asset_id: None,
            repo_name: String::new(),
            file_path: String::new(),
            line_number: 0,
            http_method: default_http_method(),
            route_pattern: String::new(),
            normalized_template: String::new(),
            handler_symbol: String::new(),
            auth_middleware: String::new(),
            params_json: default_params_json(),
            linked_exchange_ids: Vec::new(),
            created_at: None,
            updated_at: None,
        }
    }
}

/// Live HTTP surface summary grouped by `(method, url_template)`.
///
/// Mirrors `apex_traffic::store::TrafficSurfaceEndpoint` so callers can pass
/// live traffic summaries directly into [`correlate_routes_with_traffic`].
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrafficSurfaceEndpoint {
    #[serde(default)]
    pub host: String,
    pub method: String,
    pub url_template: String,
    #[serde(default)]
    pub count: i64,
    #[serde(default)]
    pub statuses: Vec<i32>,
    #[serde(default)]
    pub sample_ids: Vec<String>,
    #[serde(default)]
    pub last_ts: i64,
}

/// A source-code route matched against one or more observed traffic endpoints.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct MatchedSourceRoute {
    pub route: SourceRoute,
    pub normalized_template: String,
    pub matched_endpoints: Vec<TrafficSurfaceEndpoint>,
    pub hit_count: i64,
    pub status_codes: Vec<i32>,
    pub sample_exchange_ids: Vec<String>,
}

/// Correlation result comparing extracted source routes with live traffic.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct SourceSurfaceDiff {
    pub matched: Vec<MatchedSourceRoute>,
    pub code_only: Vec<SourceRoute>,
    pub traffic_only: Vec<TrafficSurfaceEndpoint>,
    pub total_code_routes: usize,
    pub total_traffic_endpoints: usize,
    pub coverage_ratio: f64,
}

/// Normalizes an HTTP method string to uppercase, mapping empty / `*` / `ALL` to `"ANY"`.
pub fn normalize_http_method(raw: &str) -> String {
    let m = raw.trim().to_ascii_uppercase();
    match m.as_str() {
        "" | "*" | "ALL" => "ANY".to_string(),
        _ => m,
    }
}

/// Normalizes a route pattern or URL into a canonical path template where
/// framework parameters, regex groups, numeric IDs, and UUIDs become `{param}`.
///
/// Transformations applied in order:
/// 1. Strips scheme + authority (`https://host:port`) when present.
/// 2. Strips query string (`?...`) and fragment (`#...`) outside nested brackets.
/// 3. Strips leading/trailing regex anchors (`^`, `$`).
/// 4. Collapses duplicate slashes and trims trailing slash (except root `/`).
/// 5. Converts Express `:param`, OpenAPI/Axum `{param}`, Flask/Django
///    `<type:param>` / `<param>`, regex groups, numeric IDs, and UUIDs to `{param}`.
pub fn normalize_route_template(raw: &str) -> String {
    let mut s = raw.trim();
    if s.is_empty() {
        return "/".to_string();
    }

    // 1. Strip scheme + authority (e.g. `https://user:pass@api.example.com:8443`).
    if let Some(scheme_end) = s.find("://") {
        let scheme = &s[..scheme_end];
        let valid_scheme = !scheme.is_empty()
            && scheme.as_bytes()[0].is_ascii_alphabetic()
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
        if valid_scheme {
            let after_scheme = &s[scheme_end + 3..];
            if let Some(path_start) = after_scheme.find(['/', '?', '#']) {
                s = &after_scheme[path_start..];
            } else {
                return "/".to_string();
            }
        }
    }

    // 2. Strip query (`?...`) and fragment (`#...`) only when at bracket depth 0,
    // so regex internals like `(?<id>\d+)` or `(?:a)?` are preserved.
    s = strip_query_and_fragment(s);

    // 3. Strip regex start/end anchors (e.g. Django `^api/users/(?P<id>\d+)$`).
    s = s.strip_prefix('^').unwrap_or(s);
    s = s.strip_suffix('$').unwrap_or(s);
    // Re-strip `/?` if stripping `$` exposed an optional-trailing-slash suffix.
    s = strip_query_and_fragment(s);

    // 4. Split on `/` outside `(...)`, `{...}`, `[...]` and normalize each segment.
    let segments = split_route_segments(s);
    if segments.is_empty() {
        return "/".to_string();
    }

    let mut out = String::new();
    for seg in segments {
        let norm = normalize_segment(seg);
        if norm.is_empty() {
            continue;
        }
        out.push('/');
        out.push_str(&norm);
    }

    if out.is_empty() {
        "/".to_string()
    } else {
        out
    }
}

fn strip_query_and_fragment(s: &str) -> &str {
    let mut paren_depth: usize = 0;
    let mut brace_depth: usize = 0;
    let mut bracket_depth: usize = 0;
    let mut escaped = false;

    for (idx, ch) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        match ch {
            '(' => paren_depth += 1,
            ')' => paren_depth = paren_depth.saturating_sub(1),
            '{' => brace_depth += 1,
            '}' => brace_depth = brace_depth.saturating_sub(1),
            '[' => bracket_depth += 1,
            ']' => bracket_depth = bracket_depth.saturating_sub(1),
            '?' | '#' if paren_depth == 0 && brace_depth == 0 && bracket_depth == 0 => {
                return &s[..idx];
            }
            _ => {}
        }
    }
    s
}

fn split_route_segments(s: &str) -> Vec<&str> {
    let mut segments = Vec::new();
    let mut paren_depth: usize = 0;
    let mut brace_depth: usize = 0;
    let mut bracket_depth: usize = 0;
    let mut escaped = false;
    let mut start = 0usize;

    for (idx, ch) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        match ch {
            '(' => paren_depth += 1,
            ')' => paren_depth = paren_depth.saturating_sub(1),
            '{' => brace_depth += 1,
            '}' => brace_depth = brace_depth.saturating_sub(1),
            '[' => bracket_depth += 1,
            ']' => bracket_depth = bracket_depth.saturating_sub(1),
            '/' if paren_depth == 0 && brace_depth == 0 && bracket_depth == 0 => {
                let seg = s[start..idx].trim();
                if !seg.is_empty() {
                    segments.push(seg);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    let tail = s[start..].trim();
    if !tail.is_empty() {
        segments.push(tail);
    }
    segments
}

fn is_single_balanced_span(seg: &str, open: char, close: char) -> bool {
    if !seg.starts_with(open) || !seg.ends_with(close) || seg.len() < 2 {
        return false;
    }
    let mut depth: usize = 0;
    let mut escaped = false;
    for (idx, ch) in seg.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == open {
            depth += 1;
        } else if ch == close {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return idx + ch.len_utf8() == seg.len();
            }
        }
    }
    false
}

fn normalize_segment(seg: &str) -> String {
    // Express parameter (`:id`, `:user_id`, `:id(\d+)`, `:id?`).
    if seg.starts_with(':') && seg.len() > 1 {
        return "{param}".to_string();
    }

    // OpenAPI / Axum / Gorilla Mux (`{id}`, `{*rest}`, `{id:[0-9]{4}}`).
    if is_single_balanced_span(seg, '{', '}') {
        return "{param}".to_string();
    }

    // Flask / Django path converter (`<id>`, `<int:id>`, `<uuid:pk>`, `<path:rest>`).
    if is_single_balanced_span(seg, '<', '>') {
        return "{param}".to_string();
    }

    // Regex capture / non-capturing group (`(\d+)`, `(?P<id>[0-9]+)`, `(?:a|b)?`).
    let group_core = seg
        .strip_suffix(|c| matches!(c, '?' | '+' | '*'))
        .filter(|prefix| prefix.ends_with(')'))
        .unwrap_or(seg);
    if is_single_balanced_span(group_core, '(', ')') {
        return "{param}".to_string();
    }

    // Bare regex wildcards / character classes (`*`, `.*`, `.+`, `[0-9]+`, `\d+`, `\w+`).
    if matches!(seg, "*" | "**" | ".*" | ".+")
        || (seg.starts_with('[') && seg.contains(']'))
        || seg.contains("\\d")
        || seg.contains("\\w")
        || seg.contains("\\s")
        || seg.contains("\\S")
    {
        return "{param}".to_string();
    }

    // Pure numeric ID (`12345`).
    if !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()) {
        return "{param}".to_string();
    }

    // UUID (`550e8400-e29b-41d4-a716-446655440000`).
    if Uuid::parse_str(seg).is_ok() {
        return "{param}".to_string();
    }

    // Mixed segment containing embedded `{...}` or `<...>` placeholders (e.g. `report-{id}.json`).
    normalize_inline_placeholders(seg)
}

fn normalize_inline_placeholders(seg: &str) -> String {
    if !seg.contains('{') && !seg.contains('<') {
        return seg.to_string();
    }
    let mut out = String::with_capacity(seg.len());
    let mut chars = seg.char_indices().peekable();
    while let Some((idx, ch)) = chars.next() {
        if ch == '{' || ch == '<' {
            let close = if ch == '{' { '}' } else { '>' };
            let mut depth = 1usize;
            let mut escaped = false;
            let mut matched_end = None;
            for (j, c2) in seg[idx + ch.len_utf8()..].char_indices() {
                if escaped {
                    escaped = false;
                    continue;
                }
                if c2 == '\\' {
                    escaped = true;
                    continue;
                }
                if c2 == ch {
                    depth += 1;
                } else if c2 == close {
                    depth -= 1;
                    if depth == 0 {
                        matched_end = Some(idx + ch.len_utf8() + j + c2.len_utf8());
                        break;
                    }
                }
            }
            if let Some(end) = matched_end {
                out.push_str("{param}");
                while let Some(&(next_idx, _)) = chars.peek() {
                    if next_idx < end {
                        chars.next();
                    } else {
                        break;
                    }
                }
                continue;
            }
        }
        out.push(ch);
    }
    out
}

fn methods_match(route_method: &str, traffic_method: &str) -> bool {
    route_method == traffic_method || route_method == "ANY" || traffic_method == "ANY"
}

/// Correlates extracted source routes against observed live HTTP traffic endpoints.
pub fn correlate_routes_with_traffic(
    routes: &[SourceRoute],
    traffic_endpoints: &[TrafficSurfaceEndpoint],
) -> SourceSurfaceDiff {
    let normalized_traffic: Vec<(String, String)> = traffic_endpoints
        .iter()
        .map(|ep| {
            (
                normalize_http_method(&ep.method),
                normalize_route_template(&ep.url_template),
            )
        })
        .collect();

    let mut matched_traffic_indices = HashSet::new();
    let mut matched = Vec::new();
    let mut code_only = Vec::new();

    for route in routes {
        let route_method = normalize_http_method(&route.http_method);
        let route_template = if route.normalized_template.trim().is_empty() {
            normalize_route_template(&route.route_pattern)
        } else {
            normalize_route_template(&route.normalized_template)
        };

        let mut ep_matches = Vec::new();
        let mut hit_count: i64 = 0;
        let mut status_set = BTreeSet::new();
        let mut sample_ids = Vec::new();
        let mut seen_sample_ids = HashSet::new();

        for (idx, ep) in traffic_endpoints.iter().enumerate() {
            let (ep_method, ep_template) = &normalized_traffic[idx];
            if *ep_template == route_template && methods_match(&route_method, ep_method) {
                matched_traffic_indices.insert(idx);
                hit_count = hit_count.saturating_add(ep.count);
                for &st in &ep.statuses {
                    status_set.insert(st);
                }
                for sid in &ep.sample_ids {
                    if seen_sample_ids.insert(sid.clone()) {
                        sample_ids.push(sid.clone());
                    }
                }
                ep_matches.push(ep.clone());
            }
        }

        if ep_matches.is_empty() {
            code_only.push(route.clone());
        } else {
            matched.push(MatchedSourceRoute {
                route: route.clone(),
                normalized_template: route_template,
                matched_endpoints: ep_matches,
                hit_count,
                status_codes: status_set.into_iter().collect(),
                sample_exchange_ids: sample_ids,
            });
        }
    }

    let traffic_only = traffic_endpoints
        .iter()
        .enumerate()
        .filter(|(idx, _)| !matched_traffic_indices.contains(idx))
        .map(|(_, ep)| ep.clone())
        .collect();

    let total_code_routes = routes.len();
    let total_traffic_endpoints = traffic_endpoints.len();
    let coverage_ratio = (matched.len() as f64) / (total_code_routes.max(1) as f64);

    SourceSurfaceDiff {
        matched,
        code_only,
        traffic_only,
        total_code_routes,
        total_traffic_endpoints,
        coverage_ratio,
    }
}

fn dedup_i64(ids: &[i64]) -> Vec<i64> {
    let mut seen = HashSet::with_capacity(ids.len());
    let mut out = Vec::with_capacity(ids.len());
    for &id in ids {
        if seen.insert(id) {
            out.push(id);
        }
    }
    out
}

fn scan_source_route(row: &PgRow) -> Result<SourceRoute> {
    Ok(SourceRoute {
        id: row.try_get("id")?,
        task_id: row.try_get("task_id")?,
        asset_id: row.try_get("asset_id")?,
        repo_name: row.try_get("repo_name")?,
        file_path: row.try_get("file_path")?,
        line_number: row.try_get("line_number")?,
        http_method: row.try_get("http_method")?,
        route_pattern: row.try_get("route_pattern")?,
        normalized_template: row.try_get("normalized_template")?,
        handler_symbol: row.try_get("handler_symbol")?,
        auth_middleware: row.try_get("auth_middleware")?,
        params_json: row.try_get("params_json")?,
        linked_exchange_ids: row.try_get("linked_exchange_ids")?,
        created_at: Some(row.try_get("created_at")?),
        updated_at: Some(row.try_get("updated_at")?),
    })
}

async fn upsert_source_route_tx(
    tx: &mut Transaction<'_, Postgres>,
    route: &SourceRoute,
) -> Result<SourceRoute> {
    let task_id = utf8_clean(route.task_id.trim());
    if task_id.is_empty() {
        return Err(DbError::InvalidArgument("task_id is required".into()));
    }
    let file_path = utf8_clean(route.file_path.trim());
    if file_path.is_empty() {
        return Err(DbError::InvalidArgument("file_path is required".into()));
    }
    let route_pattern = utf8_clean(route.route_pattern.trim());
    if route_pattern.is_empty() {
        return Err(DbError::InvalidArgument("route_pattern is required".into()));
    }

    let repo_name = utf8_clean(route.repo_name.trim());
    let http_method = normalize_http_method(&route.http_method);
    let normalized_template = if route.normalized_template.trim().is_empty() {
        normalize_route_template(&route_pattern)
    } else {
        normalize_route_template(&route.normalized_template)
    };
    let handler_symbol = utf8_clean(route.handler_symbol.trim());
    let auth_middleware = utf8_clean(route.auth_middleware.trim());
    let params_json = if route.params_json.is_null() {
        Value::Array(Vec::new())
    } else {
        route.params_json.clone()
    };
    let linked_exchange_ids = dedup_i64(&route.linked_exchange_ids);

    let sql = format!(
        "INSERT INTO source_routes (
             task_id, asset_id, repo_name, file_path, line_number,
             http_method, route_pattern, normalized_template,
             handler_symbol, auth_middleware, params_json, linked_exchange_ids
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
         ON CONFLICT (task_id, http_method, normalized_template, file_path, line_number)
         DO UPDATE SET
             asset_id            = COALESCE(EXCLUDED.asset_id, source_routes.asset_id),
             repo_name           = CASE WHEN EXCLUDED.repo_name <> '' THEN EXCLUDED.repo_name ELSE source_routes.repo_name END,
             route_pattern       = EXCLUDED.route_pattern,
             handler_symbol      = CASE WHEN EXCLUDED.handler_symbol <> '' THEN EXCLUDED.handler_symbol ELSE source_routes.handler_symbol END,
             auth_middleware     = CASE WHEN EXCLUDED.auth_middleware <> '' THEN EXCLUDED.auth_middleware ELSE source_routes.auth_middleware END,
             params_json         = CASE
                 WHEN jsonb_typeof(EXCLUDED.params_json) = 'array' AND jsonb_array_length(EXCLUDED.params_json) > 0 THEN EXCLUDED.params_json
                 WHEN jsonb_typeof(EXCLUDED.params_json) <> 'array' AND EXCLUDED.params_json <> 'null'::jsonb THEN EXCLUDED.params_json
                 ELSE source_routes.params_json
             END,
             linked_exchange_ids = (
                 SELECT COALESCE(ARRAY(
                     SELECT DISTINCT x
                     FROM unnest(source_routes.linked_exchange_ids || EXCLUDED.linked_exchange_ids) AS x
                     ORDER BY x
                 ), '{{}}'::bigint[])
             ),
             updated_at          = now()
         RETURNING {SOURCE_ROUTE_SELECT_COLS}"
    );

    let row = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
        .bind(&task_id)
        .bind(route.asset_id)
        .bind(&repo_name)
        .bind(&file_path)
        .bind(route.line_number)
        .bind(&http_method)
        .bind(&route_pattern)
        .bind(&normalized_template)
        .bind(&handler_symbol)
        .bind(&auth_middleware)
        .bind(&params_json)
        .bind(&linked_exchange_ids)
        .fetch_one(&mut **tx)
        .await?;

    scan_source_route(&row)
}

impl DB {
    /// Upserts extracted source routes for a task inside a single transaction,
    /// normalizing `http_method` and `normalized_template` before persistence.
    pub async fn upsert_source_routes(&self, routes: &[SourceRoute]) -> Result<Vec<SourceRoute>> {
        if routes.is_empty() {
            return Ok(Vec::new());
        }
        let mut tx = self.pool.begin().await?;
        let mut out = Vec::with_capacity(routes.len());
        for route in routes {
            out.push(upsert_source_route_tx(&mut tx, route).await?);
        }
        tx.commit().await?;
        Ok(out)
    }

    /// Lists stored source routes for `task_id`, ordered by file path and line number.
    pub async fn list_source_routes(&self, task_id: &str, limit: i64) -> Result<Vec<SourceRoute>> {
        let task_id = task_id.trim();
        if task_id.is_empty() {
            return Ok(Vec::new());
        }
        let lim = if limit <= 0 {
            DEFAULT_LIST_LIMIT
        } else {
            limit.min(MAX_LIST_LIMIT)
        };
        let sql = format!(
            "SELECT {SOURCE_ROUTE_SELECT_COLS}
             FROM source_routes
             WHERE task_id = $1
             ORDER BY file_path ASC, line_number ASC, id ASC
             LIMIT $2"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(task_id)
            .bind(lim)
            .fetch_all(&self.pool)
            .await?;

        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            out.push(scan_source_route(row)?);
        }
        Ok(out)
    }

    /// Appends and deduplicates observed exchange IDs onto an existing `source_routes` row.
    pub async fn link_exchange_ids(&self, route_id: i64, exchange_ids: &[i64]) -> Result<SourceRoute> {
        if route_id <= 0 {
            return Err(DbError::InvalidArgument("route_id must be positive".into()));
        }
        let deduped = dedup_i64(exchange_ids);
        let sql = format!(
            "UPDATE source_routes
             SET linked_exchange_ids = (
                     SELECT COALESCE(ARRAY(
                         SELECT DISTINCT x
                         FROM unnest(linked_exchange_ids || $2::bigint[]) AS x
                         ORDER BY x
                     ), '{{}}'::bigint[])
                 ),
                 updated_at = now()
             WHERE id = $1
             RETURNING {SOURCE_ROUTE_SELECT_COLS}"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(route_id)
            .bind(&deduped)
            .fetch_optional(&self.pool)
            .await?
            .ok_or_else(|| DbError::NotFound(format!("source route {route_id} not found")))?;

        scan_source_route(&row)
    }

    /// Deletes all source route provenance records belonging to `task_id`.
    pub async fn delete_task_source_routes(&self, task_id: &str) -> Result<u64> {
        let task_id = task_id.trim();
        if task_id.is_empty() {
            return Err(DbError::InvalidArgument("task_id is required".into()));
        }
        let res = sqlx::query("DELETE FROM source_routes WHERE task_id = $1")
            .bind(task_id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_route_template_handles_frameworks_ids_and_urls() {
        // Express `:param` and `:param(regex)`
        assert_eq!(
            normalize_route_template("/api/v1/users/:id/posts/:postId"),
            "/api/v1/users/{param}/posts/{param}"
        );
        assert_eq!(
            normalize_route_template("/api/orders/:order_id(\\d+)/items/:item?"),
            "/api/orders/{param}/items/{param}"
        );

        // OpenAPI / Axum `{param}` and wildcard `{*rest}` / Gorilla `{id:[0-9]+}`
        assert_eq!(
            normalize_route_template("/api/v1/users/{user_id}/orders/{orderId}"),
            "/api/v1/users/{param}/orders/{param}"
        );
        assert_eq!(
            normalize_route_template("/files/{*path}"),
            "/files/{param}"
        );
        assert_eq!(
            normalize_route_template("/articles/{year:[0-9]{4}}/{slug}"),
            "/articles/{param}/{param}"
        );

        // Flask / Django `<type:param>` and `<param>`
        assert_eq!(
            normalize_route_template("/users/<int:user_id>/profile/<slug>"),
            "/users/{param}/profile/{param}"
        );
        assert_eq!(
            normalize_route_template("tenants/<uuid:tenant_id>/members/<member_id>/"),
            "/tenants/{param}/members/{param}"
        );

        // Regex groups & Django re_path anchors
        assert_eq!(
            normalize_route_template("^api/v2/items/(?P<id>[0-9]+)/reviews/([a-z0-9-]+)/?$"),
            "/api/v2/items/{param}/reviews/{param}"
        );
        assert_eq!(
            normalize_route_template("/reports/(?<report_id>\\d+)?include=all"),
            "/reports/{param}"
        );

        // Numeric IDs & UUIDs
        assert_eq!(
            normalize_route_template("/api/users/12345/invoices/987654"),
            "/api/users/{param}/invoices/{param}"
        );
        assert_eq!(
            normalize_route_template("/api/orgs/550e8400-e29b-41d4-a716-446655440000/keys"),
            "/api/orgs/{param}/keys"
        );

        // Full URL stripping (scheme, userinfo, host, port, query, fragment) + slash collapsing
        assert_eq!(
            normalize_route_template(
                "https://alice:secret@api.example.com:8443///v1//users/42///?expand=roles#top"
            ),
            "/v1/users/{param}"
        );

        // Root & empty inputs
        assert_eq!(normalize_route_template(""), "/");
        assert_eq!(normalize_route_template("/"), "/");
        assert_eq!(normalize_route_template("///"), "/");
        assert_eq!(normalize_route_template("https://example.com"), "/");
        assert_eq!(normalize_route_template("https://example.com/?a=1#b"), "/");

        // Preserves custom action colons not at segment start
        assert_eq!(
            normalize_route_template("/v1/projects/:projectId/items:batchGet"),
            "/v1/projects/{param}/items:batchGet"
        );
    }

    #[test]
    fn normalize_http_method_normalizes_case_and_wildcards() {
        assert_eq!(normalize_http_method("get"), "GET");
        assert_eq!(normalize_http_method("  post "), "POST");
        assert_eq!(normalize_http_method(""), "ANY");
        assert_eq!(normalize_http_method("*"), "ANY");
        assert_eq!(normalize_http_method("all"), "ANY");
    }

    #[test]
    fn correlate_routes_with_traffic_reports_matched_code_only_traffic_only_and_coverage() {
        let routes = vec![
            SourceRoute {
                id: 1,
                task_id: "task-1".into(),
                file_path: "src/users.ts".into(),
                line_number: 12,
                http_method: "get".into(),
                route_pattern: "/api/users/:id".into(),
                handler_symbol: "getUser".into(),
                ..Default::default()
            },
            SourceRoute {
                id: 2,
                task_id: "task-1".into(),
                file_path: "src/admin.ts".into(),
                line_number: 44,
                http_method: "DELETE".into(),
                route_pattern: "/api/admin/users/<int:id>".into(),
                handler_symbol: "deleteUser".into(),
                ..Default::default()
            },
            SourceRoute {
                id: 3,
                task_id: "task-1".into(),
                file_path: "src/items.ts".into(),
                line_number: 5,
                http_method: "ANY".into(),
                route_pattern: "/api/items/{item_id}".into(),
                handler_symbol: "handleItem".into(),
                ..Default::default()
            },
            SourceRoute {
                id: 4,
                task_id: "task-1".into(),
                file_path: "src/billing.ts".into(),
                line_number: 80,
                http_method: "POST".into(),
                route_pattern: "/api/billing/refund".into(),
                handler_symbol: "refund".into(),
                ..Default::default()
            },
        ];

        let traffic = vec![
            TrafficSurfaceEndpoint {
                host: "api.example.com".into(),
                method: "GET".into(),
                url_template: "/api/users/{id}".into(),
                count: 14,
                statuses: vec![200, 404],
                sample_ids: vec!["ex-1".into(), "ex-2".into()],
                last_ts: 1000,
            },
            TrafficSurfaceEndpoint {
                host: "api.example.com".into(),
                method: "GET".into(),
                url_template: "/api/items/42".into(),
                count: 3,
                statuses: vec![200],
                sample_ids: vec!["ex-3".into()],
                last_ts: 1100,
            },
            TrafficSurfaceEndpoint {
                host: "api.example.com".into(),
                method: "PATCH".into(),
                url_template: "/api/items/550e8400-e29b-41d4-a716-446655440000".into(),
                count: 2,
                statuses: vec![200, 503],
                sample_ids: vec!["ex-3".into(), "ex-4".into()],
                last_ts: 1200,
            },
            TrafficSurfaceEndpoint {
                host: "api.example.com".into(),
                method: "POST".into(),
                url_template: "https://api.example.com/api/shadow/debug/42?token=abc".into(),
                count: 7,
                statuses: vec![200],
                sample_ids: vec!["ex-99".into()],
                last_ts: 1300,
            },
            // Same path as route 2, but wrong HTTP method -> must be traffic_only + route 2 code_only
            TrafficSurfaceEndpoint {
                host: "api.example.com".into(),
                method: "GET".into(),
                url_template: "/api/admin/users/99".into(),
                count: 1,
                statuses: vec![405],
                sample_ids: vec!["ex-405".into()],
                last_ts: 1400,
            },
        ];

        let diff = correlate_routes_with_traffic(&routes, &traffic);
        assert_eq!(diff.total_code_routes, 4);
        assert_eq!(diff.total_traffic_endpoints, 5);
        assert_eq!(diff.matched.len(), 2);
        assert_eq!(diff.code_only.len(), 2);
        assert_eq!(diff.traffic_only.len(), 2);
        assert!((diff.coverage_ratio - 0.5).abs() < f64::EPSILON);

        // Route 1 matched GET /api/users/{param}
        assert_eq!(diff.matched[0].route.id, 1);
        assert_eq!(diff.matched[0].normalized_template, "/api/users/{param}");
        assert_eq!(diff.matched[0].hit_count, 14);
        assert_eq!(diff.matched[0].status_codes, vec![200, 404]);
        assert_eq!(diff.matched[0].sample_exchange_ids, vec!["ex-1", "ex-2"]);

        // Route 3 (ANY /api/items/{item_id}) matched both GET /api/items/42 and PATCH /api/items/<uuid>
        assert_eq!(diff.matched[1].route.id, 3);
        assert_eq!(diff.matched[1].normalized_template, "/api/items/{param}");
        assert_eq!(diff.matched[1].hit_count, 5);
        assert_eq!(diff.matched[1].status_codes, vec![200, 503]);
        assert_eq!(diff.matched[1].sample_exchange_ids, vec!["ex-3", "ex-4"]);
        assert_eq!(diff.matched[1].matched_endpoints.len(), 2);

        // Code-only blind spots
        let code_only_ids: Vec<i64> = diff.code_only.iter().map(|r| r.id).collect();
        assert_eq!(code_only_ids, vec![2, 4]);

        // Traffic-only shadow/method-mismatch endpoints
        let traffic_only_urls: Vec<&str> = diff
            .traffic_only
            .iter()
            .map(|e| e.url_template.as_str())
            .collect();
        assert_eq!(
            traffic_only_urls,
            vec![
                "https://api.example.com/api/shadow/debug/42?token=abc",
                "/api/admin/users/99"
            ]
        );
    }

    #[test]
    fn correlate_routes_with_empty_code_routes_avoids_div_by_zero() {
        let traffic = vec![TrafficSurfaceEndpoint {
            host: "example.com".into(),
            method: "GET".into(),
            url_template: "/robots.txt".into(),
            count: 1,
            statuses: vec![200],
            sample_ids: vec!["ex-1".into()],
            last_ts: 1,
        }];
        let diff = correlate_routes_with_traffic(&[], &traffic);
        assert_eq!(diff.total_code_routes, 0);
        assert_eq!(diff.total_traffic_endpoints, 1);
        assert!(diff.matched.is_empty());
        assert!(diff.code_only.is_empty());
        assert_eq!(diff.traffic_only.len(), 1);
        assert_eq!(diff.coverage_ratio, 0.0);
    }

    #[tokio::test]
    async fn pg_source_surface_roundtrip() {
        let t = crate::require_pg!();
        let db = &t.db;

        let routes = vec![
            SourceRoute {
                task_id: "task-alpha".into(),
                repo_name: "acme/api".into(),
                file_path: "src/routes/users.rs".into(),
                line_number: 24,
                http_method: "get".into(),
                route_pattern: "/api/v1/users/:id".into(),
                handler_symbol: "get_user".into(),
                auth_middleware: "require_jwt".into(),
                params_json: serde_json::json!([{"name": "id", "in": "path"}]),
                linked_exchange_ids: vec![101],
                ..Default::default()
            },
            SourceRoute {
                task_id: "task-alpha".into(),
                repo_name: "acme/api".into(),
                file_path: "src/routes/billing.rs".into(),
                line_number: 10,
                http_method: "post".into(),
                route_pattern: "/api/v1/billing/charge".into(),
                ..Default::default()
            },
            SourceRoute {
                task_id: "task-beta".into(),
                file_path: "src/other.rs".into(),
                line_number: 1,
                http_method: "GET".into(),
                route_pattern: "/health".into(),
                ..Default::default()
            },
        ];

        let upserted = db.upsert_source_routes(&routes).await.unwrap();
        assert_eq!(upserted.len(), 3);
        assert_eq!(upserted[0].http_method, "GET");
        assert_eq!(upserted[0].normalized_template, "/api/v1/users/{param}");
        assert_eq!(upserted[0].linked_exchange_ids, vec![101]);

        // Re-upsert same identity merges exchange IDs and preserves id.
        let mut updated_input = upserted[0].clone();
        updated_input.linked_exchange_ids = vec![101, 102];
        updated_input.handler_symbol = "get_user_v2".into();
        let reupserted = db.upsert_source_routes(&[updated_input]).await.unwrap();
        assert_eq!(reupserted[0].id, upserted[0].id);
        assert_eq!(reupserted[0].handler_symbol, "get_user_v2");
        assert_eq!(reupserted[0].linked_exchange_ids, vec![101, 102]);

        // List with limit and task isolation.
        let limited = db.list_source_routes("task-alpha", 1).await.unwrap();
        assert_eq!(limited.len(), 1);
        assert_eq!(limited[0].file_path, "src/routes/billing.rs");

        let alpha_all = db.list_source_routes("task-alpha", 50).await.unwrap();
        assert_eq!(alpha_all.len(), 2);

        // Link additional exchange IDs with deduplication.
        let linked = db
            .link_exchange_ids(upserted[0].id, &[202, 101, 303])
            .await
            .unwrap();
        assert_eq!(linked.linked_exchange_ids, vec![101, 102, 202, 303]);

        // Missing route_id returns NotFound.
        let missing = db.link_exchange_ids(999_999_999, &[1]).await;
        assert!(matches!(missing, Err(DbError::NotFound(_))));

        // Delete task-alpha routes leaves task-beta intact.
        let deleted = db.delete_task_source_routes("task-alpha").await.unwrap();
        assert_eq!(deleted, 2);
        assert!(db.list_source_routes("task-alpha", 50).await.unwrap().is_empty());
        assert_eq!(db.list_source_routes("task-beta", 50).await.unwrap().len(), 1);
    }
}
