use std::collections::HashMap;
use std::fs;

use serde::{Deserialize, Serialize};

use crate::rewrite::{self, header_del, header_get, header_set, HeaderMap, TraceLine};
use crate::store::ApexTraffic;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReplayOptions {
    pub method: String,
    pub path_query: String,
    pub set_headers: HashMap<String, String>,
    pub delete_headers: Vec<String>,
    pub body: Option<Vec<u8>>,
    pub apply_rewrites: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PreparedReplay {
    pub request: rewrite::Request,
    pub rewrite_applied: bool,
    pub trace_lines: Vec<TraceLine>,
}

impl ApexTraffic {
    pub fn prepare_replay(&self, exchange_id: &str, opts: &ReplayOptions) -> anyhow::Result<PreparedReplay> {
        let Some(detail) = self.detail(exchange_id)? else {
            anyhow::bail!("exchange {:?} not found", exchange_id);
        };
        let orig_body = if !detail.req_blob.is_empty() {
            fs::read(self.blob_path(&detail.req_blob)?).unwrap_or(detail.req_body)
        } else {
            detail.req_body
        };

        let mut hdrs = HeaderMap::new();
        for (i, line) in detail.req_head.lines().enumerate() {
            if i == 0 && line.contains(" HTTP/") {
                continue;
            }
            if let Some((k, v)) = line.split_once(':') {
                hdrs.entry(k.trim().to_string())
                    .or_default()
                    .push(v.trim().to_string());
            }
        }
        for k in &opts.delete_headers {
            header_del(&mut hdrs, k);
        }
        for (k, v) in &opts.set_headers {
            header_set(&mut hdrs, k, v.clone());
        }
        let _ = header_get(&hdrs, "Host");

        let method = if opts.method.is_empty() {
            detail.summary.method
        } else {
            opts.method.to_ascii_uppercase()
        };
        let mut req = rewrite::Request {
            method,
            url: detail.summary.url,
            host: detail.summary.host,
            path_query: String::new(),
            header: hdrs,
            body: opts.body.clone().unwrap_or(orig_body),
        };
        if !opts.path_query.is_empty() {
            req.set_request_uri(&opts.path_query);
        }

        let mut trace_lines = Vec::new();
        let mut changed = false;
        if opts.apply_rewrites {
            let (c, lines, _) = self.apply_request_pipeline(&mut req, false);
            changed = c;
            trace_lines = lines;
        }
        Ok(PreparedReplay {
            request: req,
            rewrite_applied: changed,
            trace_lines,
        })
    }
}
