use axum::extract::State;
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;

use apex_traffic::external::ExternalExchange;
use apex_traffic::ApexTraffic;

use crate::error::{ok_json, ApiError, ApiResult};
use crate::Server;

pub const MAX_INGEST_BATCH: usize = 50;
pub const MAX_INGEST_BODY_SIZE: usize = 256 << 10; // 256 KiB per body

#[derive(Debug, Clone, Default, Deserialize)]
pub struct IngestTrafficReq {
    #[serde(default)]
    pub exchanges: Vec<ExternalExchange>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct IngestTrafficResp {
    pub ingested: usize,
    pub failed: usize,
}

pub fn truncate_body(s: &str) -> String {
    if s.len() <= MAX_INGEST_BODY_SIZE {
        return s.to_string();
    }
    let mut cut = MAX_INGEST_BODY_SIZE;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1; // never split a multi-byte UTF-8 character
    }
    format!("{}\n... [truncated by ingest]", &s[..cut])
}

pub fn ingest_exchanges(
    tr: &ApexTraffic,
    exchanges: Vec<ExternalExchange>,
) -> Result<IngestTrafficResp, ApiError> {
    if exchanges.is_empty() {
        return Err(ApiError::bad_request("empty exchanges"));
    }
    if exchanges.len() > MAX_INGEST_BATCH {
        return Err(ApiError::bad_request("too many exchanges in one batch"));
    }
    let mut ingested = 0usize;
    let mut failed = 0usize;
    for mut e in exchanges {
        e.request_body = truncate_body(&e.request_body);
        e.response_body = truncate_body(&e.response_body);
        if tr.record_external(e).is_err() {
            failed += 1;
            continue;
        }
        ingested += 1;
    }
    Ok(IngestTrafficResp { ingested, failed })
}

/// Accepts exchanges captured outside the MITM proxy (e.g., browser extension)
/// into the global traffic store.
pub async fn ingest_traffic(
    State(srv): State<Arc<Server>>,
    Json(req): Json<IngestTrafficReq>,
) -> ApiResult<Json<Value>> {
    let Some(tr) = srv.mgr.traffic() else {
        return Err(ApiError::service_unavailable("traffic store is not available"));
    };
    let resp = ingest_exchanges(tr, req.exchanges)?;
    ok_json(resp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use apex_traffic::FilterOptions;
    use tempfile::TempDir;

    fn sample_exchange(url: &str, body: &str) -> ExternalExchange {
        ExternalExchange {
            method: "GET".to_string(),
            url: url.to_string(),
            status: 200,
            response_body: body.to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn truncate_body_preserves_short_and_utf8_boundaries() {
        assert_eq!(truncate_body("hello"), "hello");

        let exact = "a".repeat(MAX_INGEST_BODY_SIZE);
        assert_eq!(truncate_body(&exact), exact);

        // Multi-byte UTF-8 rune straddling MAX_INGEST_BODY_SIZE must not panic or split.
        let mut s = "a".repeat(MAX_INGEST_BODY_SIZE - 1);
        s.push('é'); // 2-byte UTF-8 sequence
        s.push_str("tail");
        let out = truncate_body(&s);
        assert!(out.ends_with("\n... [truncated by ingest]"));
        assert!(out.starts_with(&"a".repeat(MAX_INGEST_BODY_SIZE - 1)));
        assert!(!out.contains('é'));
    }

    #[test]
    fn ingest_exchanges_validates_batch_bounds_and_records_valid_items() {
        let dir = TempDir::new().unwrap();
        let tr = ApexTraffic::open(dir.path(), "").unwrap();

        assert!(ingest_exchanges(&tr, vec![]).is_err());

        let too_many = (0..=MAX_INGEST_BATCH)
            .map(|i| sample_exchange(&format!("http://127.0.0.1:8080/p/{i}"), "ok"))
            .collect();
        assert!(ingest_exchanges(&tr, too_many).is_err());

        let mixed = vec![
            sample_exchange("http://127.0.0.1:8080/secret", "flag=APEX-12345"),
            sample_exchange("not-a-valid-url", "bad"),
        ];
        let resp = ingest_exchanges(&tr, mixed).unwrap();
        assert_eq!(
            resp,
            IngestTrafficResp {
                ingested: 1,
                failed: 1,
            }
        );

        let (items, total) = tr.filter(&FilterOptions::default()).unwrap();
        assert_eq!(total, 1);
        assert_eq!(items[0].host, "127.0.0.1");
    }
}
