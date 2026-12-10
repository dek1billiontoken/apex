use std::time::{SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use hmac::{Hmac, Mac};
use serde::Deserialize;
use serde_json::json;
use sha2::Sha256;

use crate::channel::{cfg_string, CallContext, Channel, ConfigMap, NotifyError};
use crate::event::Message;
use crate::http::{do_json, parse_url, redact_request_target, snippet, validate_http_url};
use crate::markdown::{markdown_body, markdown_title};
use crate::KIND_DINGTALK;

#[derive(Debug, Clone, Copy, Default)]
pub struct DingTalkChannel;

impl Channel for DingTalkChannel {
    fn kind(&self) -> &'static str {
        KIND_DINGTALK
    }

    fn default_rate_per_min(&self) -> i32 {
        20
    }

    fn secret_keys(&self) -> Vec<&'static str> {
        vec!["webhook", "secret"]
    }

    fn destination_keys(&self) -> Vec<&'static str> {
        vec!["webhook"]
    }

    fn validate(&self, cfg: &ConfigMap) -> Result<(), String> {
        let hook = cfg_string(cfg, "webhook");
        if hook.is_empty() {
            return Err("missing Webhook address".to_string());
        }
        validate_http_url(&hook).map_err(|e| format!("invalid Webhook address: {}", e))?;
        Ok(())
    }

    fn send(&self, ctx: &CallContext, cfg: &ConfigMap, m: &Message) -> Result<usize, NotifyError> {
        let hook = cfg_string(cfg, "webhook");
        if let Err(e) = self.validate(cfg) {
            return Err(NotifyError::permanent(e));
        }
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64;
        let endpoint = dingtalk_signed_url(&hook, &cfg_string(cfg, "secret"), now_ms)
            .map_err(NotifyError::permanent)?;

        let title = markdown_title(m);
        let (text, kept) = markdown_body(m, 20000);

        let payload = if !m.batch && m.items.len() == 1 && !m.items[0].detail_url.is_empty() {
            json!({
                "msgtype": "actionCard",
                "actionCard": {
                    "title": title,
                    "text": text,
                    "btnOrientation": "0",
                    "singleTitle": "View details",
                    "singleURL": m.items[0].detail_url,
                }
            })
        } else {
            json!({
                "msgtype": "markdown",
                "markdown": {
                    "title": title,
                    "text": text,
                }
            })
        };

        let raw = do_json(ctx, "POST", &endpoint, None, Some(&payload))?;
        #[derive(Deserialize)]
        struct Res {
            #[serde(default)]
            errcode: i32,
            #[serde(default)]
            errmsg: String,
        }
        let res: Res = serde_json::from_slice(&raw).map_err(|e| {
            NotifyError::retryable(format!(
                "failed to parse DingTalk response: {} ({})",
                e,
                snippet(&raw)
            ))
        })?;
        if res.errcode != 0 {
            return Err(NotifyError::permanent(format!(
                "DingTalk returned error {}: {}",
                res.errcode, res.errmsg
            )));
        }
        Ok(kept)
    }
}

pub fn dingtalk_signed_url(hook: &str, secret: &str, now_ms: i64) -> Result<String, String> {
    if secret.is_empty() {
        return Ok(hook.to_string());
    }
    let ts = now_ms.to_string();
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("hmac key");
    mac.update(format!("{}\n{}", ts, secret).as_bytes());
    let sign = STANDARD.encode(mac.finalize().into_bytes());

    let u = parse_url(hook)
        .map_err(|_| format!("failed to parse Webhook address: {}", redact_request_target(hook)))?;
    if u.host.is_empty() {
        return Err(format!(
            "failed to parse Webhook address: {}",
            redact_request_target(hook)
        ));
    }

    let mut params = parse_query_params(&u.raw_query);
    set_query_param(&mut params, "timestamp", &ts);
    set_query_param(&mut params, "sign", &sign);
    params.sort_by(|a, b| a.0.cmp(&b.0));

    let query = params
        .into_iter()
        .map(|(k, v)| format!("{}={}", url_encode_component(&k), url_encode_component(&v)))
        .collect::<Vec<_>>()
        .join("&");

    let mut out = format!("{}://{}{}", u.scheme, u.host, u.path);
    if !query.is_empty() {
        out.push('?');
        out.push_str(&query);
    }
    if !u.fragment.is_empty() {
        out.push('#');
        out.push_str(&u.fragment);
    }
    Ok(out)
}

fn parse_query_params(raw_query: &str) -> Vec<(String, String)> {
    if raw_query.is_empty() {
        return Vec::new();
    }
    raw_query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((k, v)) => (url_decode_component(k), url_decode_component(v)),
            None => (url_decode_component(pair), String::new()),
        })
        .collect()
}

fn set_query_param(params: &mut Vec<(String, String)>, key: &str, val: &str) {
    if let Some(entry) = params.iter_mut().find(|(k, _)| k == key) {
        entry.1 = val.to_string();
    } else {
        params.push((key.to_string(), val.to_string()));
    }
}

fn url_encode_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else if b == b' ' {
            out.push('+');
        } else {
            out.push('%');
            out.push_str(&format!("{:02X}", b));
        }
    }
    out
}

fn url_decode_component(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let Ok(val) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
                out.push(b'%');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}
