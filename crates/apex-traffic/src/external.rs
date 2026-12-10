use std::collections::BTreeMap;
use std::sync::atomic::Ordering;

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::store::{header_lines, template_path, to_header_map, valid_header_name, ApexTraffic};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalExchange {
    pub method: String,
    pub url: String,
    pub status: i32,
    #[serde(default)]
    pub request_headers: BTreeMap<String, String>,
    #[serde(default)]
    pub request_body: String,
    #[serde(default)]
    pub response_headers: BTreeMap<String, String>,
    #[serde(default)]
    pub response_body: String,
}

impl ApexTraffic {
    pub fn record_external(&self, e: ExternalExchange) -> anyhow::Result<String> {
        let u = url::Url::parse(&e.url)?;
        let host = u
            .host_str()
            .filter(|h| !h.is_empty())
            .ok_or_else(|| anyhow::anyhow!("invalid url {:?}", e.url))?
            .to_string();
        let method = e.method.trim().to_ascii_uppercase();
        if method.is_empty() || !valid_header_name(&method) {
            anyhow::bail!("invalid method {:?}", e.method);
        }
        validate_external_headers(&e.request_headers)?;
        validate_external_headers(&e.response_headers)?;
        let status = if e.status == 0 { 200 } else { e.status };

        let mut uri = u.path().to_string();
        if uri.is_empty() {
            uri = "/".to_string();
        }
        if let Some(q) = u.query() {
            uri.push('?');
            uri.push_str(q);
        }
        let req_head = format!(
            "{method} {uri} HTTP/1.1\n{}",
            header_lines(&to_header_map(&e.request_headers))
        );
        let resp_head = format!(
            "HTTP {status}\n{}",
            header_lines(&to_header_map(&e.response_headers))
        );
        let resp_ct = e
            .response_headers
            .get("content-type")
            .cloned()
            .unwrap_or_default();
        let req_ct = e
            .request_headers
            .get("content-type")
            .cloned()
            .unwrap_or_default();

        let _w = self.wmu.lock();
        let req_b = self.spill(e.request_body.as_bytes(), &req_ct);
        let resp_b = self.spill(e.response_body.as_bytes(), &resp_ct);
        let n = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        let now = Utc::now().timestamp();
        let id = format!("{now}-{:04}", n % 10000);
        self.insert_exchange(
            &id,
            now,
            &host,
            &method,
            &template_path(u.path()),
            u.as_str(),
            status,
            &resp_ct,
            e.request_body.len() as i64,
            e.response_body.len() as i64,
            &req_head,
            &req_b,
            &resp_head,
            &resp_b,
        )?;
        Ok(id)
    }
}

fn validate_external_headers(h: &BTreeMap<String, String>) -> anyhow::Result<()> {
    for (k, v) in h {
        if !valid_header_name(k) {
            anyhow::bail!("invalid header name {:?}", k);
        }
        if v.contains('\r') || v.contains('\n') || v.contains('\0') {
            anyhow::bail!("header {k} contains a line break");
        }
    }
    Ok(())
}
