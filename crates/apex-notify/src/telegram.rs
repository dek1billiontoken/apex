use serde::Deserialize;
use serde_json::json;

use crate::channel::{cfg_string, CallContext, Channel, ConfigMap, NotifyError};
use crate::event::{Item, Limits, Message};
use crate::http::{do_json, parse_url, redact_request_target, snippet, validate_http_url};
use crate::markdown::markdown_title;
use crate::render::{asset_line, one_line, pack_item_count, rune_size, truncate_html};
use crate::{severity_label, status_label, KIND_TELEGRAM};

pub const TELEGRAM_TEXT_LIMIT: isize = 4096;
pub const TELEGRAM_RESERVED_RUNES: isize = 160;

#[derive(Debug, Clone, Copy, Default)]
pub struct TelegramChannel;

impl Channel for TelegramChannel {
    fn kind(&self) -> &'static str {
        KIND_TELEGRAM
    }

    fn default_rate_per_min(&self) -> i32 {
        20
    }

    fn secret_keys(&self) -> Vec<&'static str> {
        vec!["bot_token"]
    }

    fn destination_keys(&self) -> Vec<&'static str> {
        vec!["base_url"]
    }

    fn validate(&self, cfg: &ConfigMap) -> Result<(), String> {
        if cfg_string(cfg, "bot_token").is_empty() {
            return Err("missing Bot Token".to_string());
        }
        if cfg_string(cfg, "chat_id").is_empty() {
            return Err("missing Chat ID".to_string());
        }
        let base = cfg_string(cfg, "base_url");
        if !base.is_empty() {
            validate_http_url(&base).map_err(|e| format!("invalid API URL: {}", e))?;
        }
        Ok(())
    }

    fn send(&self, ctx: &CallContext, cfg: &ConfigMap, m: &Message) -> Result<usize, NotifyError> {
        if let Err(e) = self.validate(cfg) {
            return Err(NotifyError::permanent(e));
        }
        let endpoint = telegram_endpoint(cfg).map_err(NotifyError::permanent)?;
        let (text, kept) = telegram_html(m);
        let payload = json!({
            "chat_id": cfg_string(cfg, "chat_id"),
            "text": text,
            "parse_mode": "HTML",
            "disable_web_page_preview": false,
        });
        let raw = do_json(ctx, "POST", &endpoint, None, Some(&payload))?;
        #[derive(Deserialize)]
        struct Res {
            #[serde(default)]
            ok: bool,
            #[serde(default)]
            error_code: i32,
            #[serde(default)]
            description: String,
        }
        let res: Res = serde_json::from_slice(&raw).map_err(|e| {
            NotifyError::retryable(format!(
                "failed to parse Telegram response: {} ({})",
                e,
                snippet(&raw)
            ))
        })?;
        if res.ok {
            return Ok(kept);
        }
        if res.error_code == 429 {
            return Err(NotifyError::retryable(format!(
                "Telegram rate limit: {}",
                res.description
            )));
        }
        Err(NotifyError::permanent(format!(
            "Telegram returned error {}: {}",
            res.error_code, res.description
        )))
    }
}

pub fn telegram_endpoint(cfg: &ConfigMap) -> Result<String, String> {
    let mut base = cfg_string(cfg, "base_url");
    if base.is_empty() {
        base = "https://api.telegram.org".to_string();
    }
    base = base.trim_end_matches('/').to_string();
    let token = cfg_string(cfg, "bot_token");
    let raw = format!("{}/bot{}/sendMessage", base, token);
    if parse_url(&raw).is_err() {
        return Err(format!(
            "failed to build API URL (base URL: {})",
            redact_request_target(&base)
        ));
    }
    Ok(raw)
}

pub fn telegram_html(m: &Message) -> (String, usize) {
    let lim = m.effective_limits();
    let mut b = format!("<b>{}</b>\n", telegram_escape(&markdown_title(m)));
    if m.batch {
        let footer = if !m.home_url.is_empty() {
            format!(
                "\n\n<a href=\"{}\">View all on the platform</a>",
                telegram_escape_attr(&m.home_url)
            )
        } else {
            String::new()
        };
        let kept = pack_item_count(
            &m.items,
            TELEGRAM_TEXT_LIMIT,
            TELEGRAM_RESERVED_RUNES,
            &footer,
            rune_size,
            |it, idx| format!("\n{}", telegram_escape(&telegram_batch_line(it, idx + 1, lim))),
        );
        let items = &m.items[..kept];
        b.clear();
        b.push_str(&format!(
            "<b>{}</b>",
            telegram_escape(&telegram_batch_title(m, items, m.items.len()))
        ));
        for (i, it) in items.iter().enumerate() {
            b.push('\n');
            b.push_str(&telegram_escape(&telegram_batch_line(it, i + 1, lim)));
        }
        b.push_str(&footer);
        return (truncate_html(&b, TELEGRAM_TEXT_LIMIT), kept);
    }
    if m.items.is_empty() {
        return (b, 0);
    }
    let it = &m.items[0];
    if it.is_status_change() {
        b.push_str(&format!(
            "\n<b>Status change</b>: {} → {}",
            telegram_escape(&status_label(&it.from_status)),
            telegram_escape(&status_label(&it.to_status))
        ));
    }
    if !it.vulnclass.is_empty() && it.vulnclass != it.title() {
        b.push_str(&format!(
            "\n<b>Type</b>: {}",
            telegram_escape(&one_line(&it.vulnclass, 0))
        ));
    }
    let a = one_line(&asset_line(&it.assets, lim.assets_shown), 0);
    if !a.is_empty() {
        b.push_str(&format!("\n<b>Assets</b>: {}", telegram_escape(&a)));
    }
    let s = one_line(&it.summary, lim.summary_runes);
    if !s.is_empty() {
        b.push_str(&format!("\n<b>Summary</b>: {}", telegram_escape(&s)));
    }
    if !it.detail_url.is_empty() {
        b.push_str(&format!(
            "\n\n<a href=\"{}\">View details</a>",
            telegram_escape_attr(&it.detail_url)
        ));
    }
    (truncate_html(&b, TELEGRAM_TEXT_LIMIT), 1)
}

pub fn telegram_batch_line(it: &Item, idx: usize, lim: Limits) -> String {
    one_line(&telegram_batch_line_raw(it, idx, lim), 0)
}

fn telegram_batch_line_raw(it: &Item, idx: usize, lim: Limits) -> String {
    let a = asset_line(&it.assets, lim.assets_shown);
    if !a.is_empty() {
        format!("{}. {} · {} — {}", idx, severity_label(&it.severity), it.title(), a)
    } else {
        format!("{}. {} · {}", idx, severity_label(&it.severity), it.title())
    }
}

pub fn telegram_batch_title(m: &Message, items: &[Item], total: usize) -> String {
    let mut title = format!("Vulnerability digest · {} total", total);
    let extra = total.saturating_sub(items.len());
    if extra > 0 {
        title.push_str(&format!(
            " (showing the first {}, {} more in the next message)",
            items.len(),
            extra
        ));
    }
    if m.window_minutes > 0 {
        title = format!("Last {} min · {}", m.window_minutes, title);
    }
    title
}

pub fn telegram_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

pub fn telegram_escape_attr(s: &str) -> String {
    telegram_escape(s).replace('"', "&quot;")
}
