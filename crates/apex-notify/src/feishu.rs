use std::time::{SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use hmac::{Hmac, Mac};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use sha2::Sha256;

use crate::channel::{cfg_string, CallContext, Channel, ConfigMap, NotifyError};
use crate::event::{Item, Limits, Message};
use crate::http::{do_json, snippet, validate_http_url};
use crate::markdown::{
    markdown_batch_intro, markdown_text, markdown_title, MARKDOWN_RESERVED_BYTES,
};
use crate::render::{asset_line, truncate_bytes};
use crate::{severity_label, status_label, KIND_FEISHU};

pub const FEISHU_MAX_CARD_BYTES: usize = 16000;
pub const FEISHU_ENVELOPE_BYTES: usize = 113;

#[derive(Debug, Clone, Copy, Default)]
pub struct FeishuChannel;

impl Channel for FeishuChannel {
    fn kind(&self) -> &'static str {
        KIND_FEISHU
    }

    fn default_rate_per_min(&self) -> i32 {
        100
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
            return Err("missing Webhook URL".to_string());
        }
        validate_http_url(&hook).map_err(|e| format!("invalid webhook URL: {}", e))?;
        Ok(())
    }

    fn send(&self, ctx: &CallContext, cfg: &ConfigMap, m: &Message) -> Result<usize, NotifyError> {
        if let Err(e) = self.validate(cfg) {
            return Err(NotifyError::permanent(e));
        }
        let (card, kept) = feishu_card(m);
        let mut payload = Map::new();
        payload.insert("msg_type".to_string(), Value::String("interactive".to_string()));
        payload.insert("card".to_string(), card);
        let secret = cfg_string(cfg, "secret");
        if !secret.is_empty() {
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs()
                .to_string();
            payload.insert("timestamp".to_string(), Value::String(ts.clone()));
            payload.insert("sign".to_string(), Value::String(feishu_sign(&ts, &secret)));
        }

        let raw = do_json(
            ctx,
            "POST",
            &cfg_string(cfg, "webhook"),
            None,
            Some(&Value::Object(payload)),
        )?;
        #[derive(Deserialize)]
        struct Res {
            #[serde(default)]
            code: i32,
            #[serde(default)]
            msg: String,
            #[serde(default, rename = "StatusCode")]
            status_code: i32,
            #[serde(default, rename = "StatusMessage")]
            status_message: String,
        }
        let res: Res = serde_json::from_slice(&raw).map_err(|e| {
            NotifyError::retryable(format!(
                "failed to parse Feishu response: {} ({})",
                e,
                snippet(&raw)
            ))
        })?;
        if res.code != 0 {
            return Err(NotifyError::permanent(format!(
                "Feishu returned error {}: {}",
                res.code, res.msg
            )));
        }
        if res.status_code != 0 {
            return Err(NotifyError::permanent(format!(
                "Feishu returned error {}: {}",
                res.status_code, res.status_message
            )));
        }
        Ok(kept)
    }
}

pub fn feishu_sign(timestamp: &str, secret: &str) -> String {
    let string_to_sign = format!("{}\n{}", timestamp, secret);
    let mac = Hmac::<Sha256>::new_from_slice(string_to_sign.as_bytes()).expect("hmac key");
    STANDARD.encode(mac.finalize().into_bytes())
}

pub fn feishu_severity_template(severity: &str) -> &'static str {
    match severity {
        "critical" => "red",
        "high" => "orange",
        "medium" => "yellow",
        "low" => "blue",
        _ => "grey",
    }
}

pub fn feishu_card(m: &Message) -> (Value, usize) {
    let lim = m.effective_limits();
    let budget = (FEISHU_MAX_CARD_BYTES as isize) - MARKDOWN_RESERVED_BYTES;

    let mut header = Map::new();
    header.insert(
        "title".to_string(),
        json!({ "tag": "plain_text", "content": markdown_title(m) }),
    );
    if !m.items.is_empty() {
        header.insert(
            "template".to_string(),
            Value::String(feishu_severity_template(&m.items[0].severity).to_string()),
        );
    }

    let mut card = Map::new();
    card.insert("config".to_string(), json!({ "wide_screen_mode": true }));
    card.insert("header".to_string(), Value::Object(header));

    let mut elements: Vec<Value> = Vec::new();
    let mut kept = 0usize;

    if m.batch {
        let digest = |n: usize, lines: &[Value]| -> Vec<Value> {
            let mut out = vec![feishu_markdown_div(&markdown_batch_intro(
                m,
                &m.items[..n],
                m.items.len(),
            ))];
            out.extend(lines.iter().cloned());
            if !m.home_url.is_empty() {
                out.push(feishu_button("View all on the platform", &m.home_url));
            }
            out
        };

        let mut lines = Vec::new();
        let mut used = 0usize;
        for (i, it) in m.items.iter().enumerate() {
            let line = feishu_markdown_div(&truncate_bytes(&feishu_batch_line(it, i + 1, lim), budget));
            used += feishu_json_size(&line) + 1;
            card.insert("elements".to_string(), Value::Array(digest(i + 1, &[])));
            let card_size = feishu_json_size(&Value::Object(card.clone()));
            if i > 0 && FEISHU_ENVELOPE_BYTES + card_size + used > FEISHU_MAX_CARD_BYTES {
                break;
            }
            lines.push(line);
        }
        kept = lines.len();
        elements = digest(kept, &lines);
    } else if !m.items.is_empty() {
        kept = 1;
        let it = &m.items[0];
        elements.push(feishu_markdown_div(&truncate_bytes(
            &feishu_item_lines(it, lim),
            budget,
        )));
        if !it.detail_url.is_empty() {
            elements.push(feishu_button("View details", &it.detail_url));
        }
    }

    card.insert("elements".to_string(), Value::Array(elements));
    (Value::Object(card), kept)
}

fn feishu_json_size(v: &Value) -> usize {
    serde_json::to_vec(v).map(|b| b.len()).unwrap_or(0)
}

fn feishu_markdown_div(content: &str) -> Value {
    json!({
        "tag": "div",
        "text": {
            "tag": "lark_md",
            "content": content,
        }
    })
}

fn feishu_button(label: &str, url: &str) -> Value {
    json!({
        "tag": "action",
        "actions": [{
            "tag": "button",
            "text": { "tag": "lark_md", "content": label },
            "url": url,
            "type": "primary",
        }]
    })
}

pub fn feishu_item_lines(it: &Item, lim: Limits) -> String {
    let mut out = format!(
        "**{} · {}**",
        severity_label(&it.severity),
        markdown_text(it.title(), 0)
    );
    if it.is_status_change() {
        out.push_str(&format!(
            "\n**Status change**: {} → {}",
            markdown_text(&status_label(&it.from_status), 0),
            markdown_text(&status_label(&it.to_status), 0)
        ));
    }
    if !it.vulnclass.is_empty() && it.vulnclass != it.title() {
        out.push_str(&format!("\n**Type**: {}", markdown_text(&it.vulnclass, 0)));
    }
    let a = asset_line(&it.assets, lim.assets_shown);
    if !a.is_empty() {
        out.push_str(&format!("\n**Assets**: {}", markdown_text(&a, 0)));
    }
    if !it.summary.is_empty() {
        let s = markdown_text(&it.summary, lim.summary_runes);
        if !s.is_empty() {
            out.push_str(&format!("\n**Summary**: {}", s));
        }
    }
    out
}

pub fn feishu_batch_line(it: &Item, index: usize, lim: Limits) -> String {
    let mut line = format!(
        "**{}. {} · {}**",
        index,
        severity_label(&it.severity),
        markdown_text(it.title(), 0)
    );
    let a = asset_line(&it.assets, lim.assets_shown);
    if !a.is_empty() {
        line.push_str(" — ");
        line.push_str(&markdown_text(&a, 0));
    }
    line
}
