use std::fs;
use std::sync::atomic::Ordering;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::crypto_util::{base64_decode_std, base64_encode_std};
use crate::store::{
    header_lines, is_binary_body, template_path, valid_header_name, ApexTraffic, FilterOptions,
};
use crate::rewrite::HeaderMap;

pub const HAR_VERSION: &str = "1.2";
pub const DEFAULT_HAR_MAX_IMPORT_ENTRIES: usize = 2000;
pub const DEFAULT_HAR_MAX_IMPORT_BYTES: usize = 32 << 20;
pub const DEFAULT_HAR_MAX_EXPORT_ENTRIES: usize = 1000;
pub const DEFAULT_HAR_MAX_EXPORT_BYTES: usize = 20 << 20;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HAR {
    pub log: HARLog,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HARLog {
    pub version: String,
    pub creator: HARCreator,
    pub entries: Vec<HAREntry>,
    #[serde(rename = "_truncated", default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
    #[serde(rename = "_truncatedReason", default, skip_serializing_if = "String::is_empty")]
    pub truncated_reason: String,
    #[serde(rename = "_totalMatched", default, skip_serializing_if = "is_zero_usize")]
    pub total_matched: usize,
}

fn is_zero_usize(n: &usize) -> bool {
    *n == 0
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HARCreator {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HARCache {}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HARTimings {
    pub send: f64,
    pub wait: f64,
    pub receive: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HAREntry {
    pub started_date_time: String,
    pub time: f64,
    pub request: HARRequest,
    pub response: HARResponse,
    #[serde(default)]
    pub cache: HARCache,
    #[serde(default)]
    pub timings: HARTimings,
    #[serde(rename = "_artexExchangeId", default, skip_serializing_if = "String::is_empty")]
    pub artex_exchange_id: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HARRequest {
    pub method: String,
    pub url: String,
    pub http_version: String,
    #[serde(default)]
    pub cookies: Vec<HARCookie>,
    #[serde(default)]
    pub headers: Vec<HARHeader>,
    #[serde(default)]
    pub query_string: Vec<HARParam>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub post_data: Option<HARPostData>,
    pub headers_size: i32,
    pub body_size: i32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HARPostData {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mime_type: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub params: Vec<HARParam>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub text: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub encoding: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HARParam {
    pub name: String,
    pub value: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub file_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub content_type: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HARCookie {
    pub name: String,
    pub value: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub domain: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub expires: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub http_only: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub secure: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HARResponse {
    pub status: i32,
    pub status_text: String,
    pub http_version: String,
    #[serde(default)]
    pub cookies: Vec<HARCookie>,
    #[serde(default)]
    pub headers: Vec<HARHeader>,
    pub content: HARContent,
    #[serde(rename = "redirectURL")]
    pub redirect_url: String,
    pub headers_size: i32,
    pub body_size: i32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HARContent {
    pub size: i32,
    pub mime_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub text: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub encoding: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HARHeader {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Default)]
pub struct HARImportOptions {
    pub max_entries: usize,
    pub max_total_bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HARImportResult {
    pub imported: usize,
    pub skipped: usize,
    pub errors: Vec<String>,
}

impl ApexTraffic {
    pub fn export_har(&self, opts: &FilterOptions) -> anyhow::Result<HAR> {
        let mut fopts = opts.clone();
        if fopts.per_page == 0 || fopts.per_page > DEFAULT_HAR_MAX_EXPORT_ENTRIES {
            fopts.per_page = DEFAULT_HAR_MAX_EXPORT_ENTRIES;
        }
        let (summaries, total) = self.filter(&fopts)?;
        let mut entries = Vec::with_capacity(summaries.len());
        let mut total_bytes = 0usize;
        let mut truncated = false;
        let mut truncated_reason = String::new();

        for s in summaries {
            let Some(detail) = self.detail(&s.id)? else {
                continue;
            };
            let req_body = if !detail.req_blob.is_empty() {
                fs::read(self.blob_path(&detail.req_blob)?).unwrap_or(detail.req_body)
            } else {
                detail.req_body
            };
            let resp_body = if !detail.resp_blob.is_empty() {
                fs::read(self.blob_path(&detail.resp_blob)?).unwrap_or(detail.resp_body)
            } else {
                detail.resp_body
            };
            let add_bytes = detail.req_head.len() + detail.resp_head.len() + req_body.len() + resp_body.len();
            if total_bytes + add_bytes > DEFAULT_HAR_MAX_EXPORT_BYTES && !entries.is_empty() {
                truncated = true;
                truncated_reason = "byte_limit".to_string();
                break;
            }
            total_bytes += add_bytes;

            let started = DateTime::from_timestamp(s.ts, 0)
                .unwrap_or_else(Utc::now)
                .to_rfc3339();
            let req_headers = parse_raw_headers(&detail.req_head);
            let resp_headers = parse_raw_headers(&detail.resp_head);
            let post_data = if req_body.is_empty() {
                None
            } else {
                let (text, encoding) = encode_har_body(&req_body, "");
                Some(HARPostData {
                    mime_type: String::new(),
                    params: Vec::new(),
                    text,
                    encoding,
                })
            };
            let (resp_text, resp_enc) = encode_har_body(&resp_body, &s.content_type);
            entries.push(HAREntry {
                started_date_time: started,
                time: 0.0,
                request: HARRequest {
                    method: s.method,
                    url: s.url,
                    http_version: "HTTP/1.1".to_string(),
                    cookies: Vec::new(),
                    headers: req_headers,
                    query_string: Vec::new(),
                    post_data,
                    headers_size: -1,
                    body_size: req_body.len() as i32,
                },
                response: HARResponse {
                    status: s.status,
                    status_text: String::new(),
                    http_version: "HTTP/1.1".to_string(),
                    cookies: Vec::new(),
                    headers: resp_headers,
                    content: HARContent {
                        size: resp_body.len() as i32,
                        mime_type: s.content_type,
                        text: resp_text,
                        encoding: resp_enc,
                    },
                    redirect_url: String::new(),
                    headers_size: -1,
                    body_size: resp_body.len() as i32,
                },
                cache: HARCache {},
                timings: HARTimings {
                    send: -1.0,
                    wait: -1.0,
                    receive: -1.0,
                },
                artex_exchange_id: s.id,
            });
        }

        if (total as usize) > entries.len() && !truncated {
            truncated = true;
            truncated_reason = "entry_limit".to_string();
        }

        Ok(HAR {
            log: HARLog {
                version: HAR_VERSION.to_string(),
                creator: HARCreator {
                    name: "apex-traffic".to_string(),
                    version: "1.0".to_string(),
                },
                entries,
                truncated,
                truncated_reason,
                total_matched: total as usize,
            },
        })
    }

    pub fn import_har(&self, har: &HAR, opts: HARImportOptions) -> anyhow::Result<HARImportResult> {
        let max_entries = if opts.max_entries == 0 {
            DEFAULT_HAR_MAX_IMPORT_ENTRIES
        } else {
            opts.max_entries
        };
        let max_bytes = if opts.max_total_bytes == 0 {
            DEFAULT_HAR_MAX_IMPORT_BYTES
        } else {
            opts.max_total_bytes
        };
        if har.log.entries.len() > max_entries {
            anyhow::bail!("HAR has {} entries, max {max_entries}", har.log.entries.len());
        }

        let mut res = HARImportResult {
            imported: 0,
            skipped: 0,
            errors: Vec::new(),
        };
        let mut total_bytes = 0usize;
        let _w = self.wmu.lock();

        for (idx, entry) in har.log.entries.iter().enumerate() {
            let Ok(u) = url::Url::parse(&entry.request.url) else {
                res.skipped += 1;
                res.errors.push(format!("entry {idx}: invalid url"));
                continue;
            };
            let Some(host) = u.host_str().filter(|h| !h.is_empty()).map(|s| s.to_string()) else {
                res.skipped += 1;
                res.errors.push(format!("entry {idx}: missing host"));
                continue;
            };
            let method = entry.request.method.trim().to_ascii_uppercase();
            if !valid_header_name(&method) {
                res.skipped += 1;
                res.errors.push(format!("entry {idx}: invalid method"));
                continue;
            }
            let req_body = match entry.request.post_data.as_ref() {
                Some(pd) => decode_har_body(&pd.text, &pd.encoding)?,
                None => Vec::new(),
            };
            let resp_body = decode_har_body(&entry.response.content.text, &entry.response.content.encoding)?;
            total_bytes += req_body.len() + resp_body.len();
            if total_bytes > max_bytes {
                anyhow::bail!("HAR total decoded body bytes exceeds {max_bytes}");
            }

            let mut req_hm = HeaderMap::new();
            for h in &entry.request.headers {
                if valid_header_name(&h.name) {
                    req_hm.entry(h.name.clone()).or_default().push(h.value.clone());
                }
            }
            let mut resp_hm = HeaderMap::new();
            for h in &entry.response.headers {
                if valid_header_name(&h.name) {
                    resp_hm.entry(h.name.clone()).or_default().push(h.value.clone());
                }
            }
            let req_head = format!(
                "{method} {} HTTP/1.1\n{}",
                u.path(),
                header_lines(&req_hm)
            );
            let resp_head = format!(
                "HTTP {}\n{}",
                entry.response.status,
                header_lines(&resp_hm)
            );
            let ts = DateTime::parse_from_rfc3339(&entry.started_date_time)
                .map(|dt| dt.timestamp())
                .unwrap_or_else(|_| Utc::now().timestamp());
            let n = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
            let id = if !entry.artex_exchange_id.is_empty() && entry.artex_exchange_id.len() <= 128 {
                entry.artex_exchange_id.clone()
            } else {
                format!("{ts}-{:04}", n % 10000)
            };

            let req_b = self.spill(&req_body, "");
            let resp_b = self.spill(&resp_body, &entry.response.content.mime_type);
            self.insert_exchange(
                &id,
                ts,
                &host,
                &method,
                &template_path(u.path()),
                u.as_str(),
                entry.response.status,
                &entry.response.content.mime_type,
                req_body.len() as i64,
                resp_body.len() as i64,
                &req_head,
                &req_b,
                &resp_head,
                &resp_b,
            )?;
            res.imported += 1;
        }
        Ok(res)
    }
}

fn parse_raw_headers(head: &str) -> Vec<HARHeader> {
    let mut out = Vec::new();
    for (i, line) in head.lines().enumerate() {
        if i == 0 && (line.starts_with("HTTP") || line.contains(" HTTP/")) {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            out.push(HARHeader {
                name: k.trim().to_string(),
                value: v.trim().to_string(),
            });
        }
    }
    out
}

fn encode_har_body(body: &[u8], ct: &str) -> (String, String) {
    if body.is_empty() {
        return (String::new(), String::new());
    }
    if is_binary_body(ct, body) || std::str::from_utf8(body).is_err() {
        (base64_encode_std(body), "base64".to_string())
    } else {
        (String::from_utf8_lossy(body).to_string(), String::new())
    }
}

fn decode_har_body(text: &str, encoding: &str) -> anyhow::Result<Vec<u8>> {
    if encoding.eq_ignore_ascii_case("base64") {
        base64_decode_std(text).map_err(|e| anyhow::anyhow!("{e}"))
    } else {
        Ok(text.as_bytes().to_vec())
    }
}
