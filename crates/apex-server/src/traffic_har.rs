use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::Response;
use axum::Json;
use serde::Deserialize;
use serde_json::Value;
use std::sync::Arc;

use apex_traffic::har::{HAR, HARImportOptions, HARImportResult};
use apex_traffic::{ApexTraffic, FilterOptions};

use crate::buildinfo::build_version;
use crate::error::{ok_json, ApiError, ApiResult};
use crate::Server;

pub const HAR_DECODE_MAX_BYTES: usize = 32 << 20; // 32 MiB

#[derive(Debug, Clone, Default, Deserialize)]
pub struct TrafficHarQuery {
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub method: String,
    #[serde(default, rename = "q")]
    pub query: String,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub rewritten: String,
    #[serde(default)]
    pub page: usize,
    #[serde(default)]
    pub per_page: usize,
}

pub fn parse_traffic_page_query(q: &TrafficHarQuery) -> FilterOptions {
    let url_substr = if !q.path.is_empty() {
        q.path.clone()
    } else {
        q.query.clone()
    };
    FilterOptions {
        host: q.host.clone(),
        method: q.method.clone(),
        status: q.status.clone(),
        url_substr,
        body_contains: q.body.clone(),
        rewritten_only: matches!(q.rewritten.as_str(), "1" | "true" | "TRUE"),
        page: q.page,
        per_page: q.per_page,
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HarExportHeaders {
    pub truncated: bool,
    pub exported: usize,
    pub total_matched: usize,
    pub truncated_reason: String,
}

pub fn import_traffic_har_bytes(
    tr: &ApexTraffic,
    raw: &[u8],
) -> Result<HARImportResult, ApiError> {
    if raw.len() > HAR_DECODE_MAX_BYTES {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "HAR payload exceeds 32 MiB limit",
        ));
    }
    let har: HAR = serde_json::from_slice(raw)
        .map_err(|e| ApiError::bad_request(format!("invalid HAR JSON: {e}")))?;
    if har.log.version.trim().is_empty() && har.log.entries.is_empty() {
        // Still allow valid empty HAR if version is set, otherwise check version
    }
    tr.import_har(&har, HARImportOptions::default())
        .map_err(|e| ApiError::bad_request(e.to_string()))
}

pub fn export_traffic_har_bytes(
    tr: &ApexTraffic,
    opts: &FilterOptions,
    creator_version: &str,
) -> Result<(Vec<u8>, HarExportHeaders), ApiError> {
    let mut doc = tr
        .export_har(opts)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    if !creator_version.is_empty() {
        doc.log.creator.version = creator_version.to_string();
    }
    let meta = HarExportHeaders {
        truncated: doc.log.truncated,
        exported: doc.log.entries.len(),
        total_matched: doc.log.total_matched,
        truncated_reason: doc.log.truncated_reason.clone(),
    };
    let payload =
        serde_json::to_vec(&doc).map_err(|e| ApiError::internal(e.to_string()))?;
    Ok((payload, meta))
}

/// Accepts a raw HAR 1.2 JSON document (capped at 32 MiB) and imports valid
/// entries into the traffic store with deterministic IDs.
pub async fn import_traffic_har(
    State(srv): State<Arc<Server>>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let Some(tr) = srv.mgr.traffic() else {
        return Err(ApiError::service_unavailable("traffic store is not available"));
    };
    let res = import_traffic_har_bytes(tr, &body)?;
    ok_json(res)
}

/// Exports recorded traffic matching the query filters as an `application/json`
/// HAR 1.2 document in stable chronological order with `X-ARTEX-HAR-*` headers.
pub async fn export_traffic_har(
    State(srv): State<Arc<Server>>,
    Query(q): Query<TrafficHarQuery>,
) -> ApiResult<Response> {
    let Some(tr) = srv.mgr.traffic() else {
        return Err(ApiError::service_unavailable("traffic store is not available"));
    };
    let opts = parse_traffic_page_query(&q);
    let (payload, meta) = export_traffic_har_bytes(tr, &opts, &build_version())?;

    let mut resp = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .header(
            header::CONTENT_DISPOSITION,
            r#"attachment; filename="artex-traffic.har""#,
        )
        .header(
            "X-ARTEX-HAR-Truncated",
            if meta.truncated { "true" } else { "false" },
        )
        .header("X-ARTEX-HAR-Exported", meta.exported.to_string())
        .header("X-ARTEX-HAR-Matched", meta.total_matched.to_string())
        .body(axum::body::Body::from(payload))
        .map_err(|e| ApiError::internal(e.to_string()))?;

    if meta.truncated {
        if let Ok(v) = HeaderValue::from_str(&meta.truncated_reason) {
            resp.headers_mut()
                .insert("X-ARTEX-HAR-Truncated-Reason", v);
        }
    }
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use apex_traffic::har::{
        HARContent, HARCreator, HAREntry, HARHeader, HARLog, HARPostData, HARRequest, HARResponse,
    };
    use base64::Engine;
    use tempfile::TempDir;

    #[test]
    fn har_import_export_roundtrip_filter_and_errors() {
        let tmp = TempDir::new().unwrap();
        let tr = ApexTraffic::open(tmp.path(), "").unwrap();

        let bin_payload: &[u8] = &[0x00, 0x01, 0x89, 0x50, 0xfe, 0xff];
        let har_in = HAR {
            log: HARLog {
                version: "1.2".to_string(),
                creator: HARCreator {
                    name: "TestSuite".to_string(),
                    version: "1.0".to_string(),
                },
                entries: vec![
                    HAREntry {
                        started_date_time: "2026-06-01T08:00:00Z".to_string(),
                        request: HARRequest {
                            method: "POST".to_string(),
                            url: "https://har-a.example/api/login".to_string(),
                            headers: vec![HARHeader {
                                name: "Content-Type".to_string(),
                                value: "application/json".to_string(),
                            }],
                            post_data: Some(HARPostData {
                                mime_type: "application/json".to_string(),
                                params: Vec::new(),
                                text: r#"{"user":"alice"}"#.to_string(),
                                encoding: String::new(),
                            }),
                            ..Default::default()
                        },
                        response: HARResponse {
                            status: 200,
                            headers: vec![HARHeader {
                                name: "Content-Type".to_string(),
                                value: "application/json".to_string(),
                            }],
                            content: HARContent {
                                mime_type: "application/json".to_string(),
                                text: r#"{"ok":true}"#.to_string(),
                                ..Default::default()
                            },
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                    HAREntry {
                        started_date_time: "2026-06-01T08:00:10Z".to_string(),
                        request: HARRequest {
                            method: "GET".to_string(),
                            url: "https://har-b.example/blob.bin".to_string(),
                            ..Default::default()
                        },
                        response: HARResponse {
                            status: 200,
                            headers: vec![HARHeader {
                                name: "Content-Type".to_string(),
                                value: "application/octet-stream".to_string(),
                            }],
                            content: HARContent {
                                mime_type: "application/octet-stream".to_string(),
                                text: base64::engine::general_purpose::STANDARD
                                    .encode(bin_payload),
                                encoding: "base64".to_string(),
                                ..Default::default()
                            },
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                ],
                ..Default::default()
            },
        };

        let raw = serde_json::to_vec(&har_in).unwrap();
        let res1 = import_traffic_har_bytes(&tr, &raw).unwrap();
        assert_eq!(res1.imported, 2);
        assert_eq!(res1.skipped, 0);

        // Invalid entry in a HAR batch is skipped while valid ones import.
        let mut har_with_bad = har_in.clone();
        har_with_bad.log.entries.push(HAREntry {
            request: HARRequest {
                method: "GET".to_string(),
                url: "not-a-valid-url".to_string(),
                ..Default::default()
            },
            ..Default::default()
        });
        let raw_bad = serde_json::to_vec(&har_with_bad).unwrap();
        let res2 = import_traffic_har_bytes(&tr, &raw_bad).unwrap();
        assert_eq!(res2.imported, 2);
        assert_eq!(res2.skipped, 1);

        // Filtered export by host returns only har-b.example with binary payload preserved.
        let opts = parse_traffic_page_query(&TrafficHarQuery {
            host: "har-b.example".to_string(),
            ..Default::default()
        });
        let (exported_bytes, meta) = export_traffic_har_bytes(&tr, &opts, "test-v1").unwrap();
        assert!(!meta.truncated);
        assert_eq!(meta.exported, 2);
        assert_eq!(meta.total_matched, 2);

        let exported: HAR = serde_json::from_slice(&exported_bytes).unwrap();
        assert_eq!(exported.log.creator.version, "test-v1");
        assert_eq!(exported.log.entries.len(), 2);
        assert_eq!(exported.log.entries[0].response.content.encoding, "base64");
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(&exported.log.entries[0].response.content.text)
            .unwrap();
        assert_eq!(decoded, bin_payload);

        // Invalid JSON -> 400
        let bad = import_traffic_har_bytes(&tr, b"{not-json").unwrap_err();
        assert_eq!(bad.status, StatusCode::BAD_REQUEST);

        // Oversized payload -> 413
        let big = vec![b' '; HAR_DECODE_MAX_BYTES + 1];
        let too_large = import_traffic_har_bytes(&tr, &big).unwrap_err();
        assert_eq!(too_large.status, StatusCode::PAYLOAD_TOO_LARGE);
    }
}
