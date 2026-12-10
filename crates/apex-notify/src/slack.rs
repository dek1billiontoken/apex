use std::collections::BTreeSet;
use std::sync::{LazyLock, RwLock};

use regex::Regex;
use serde_json::json;

use crate::channel::{cfg_string, CallContext, Channel, ConfigMap, NotifyError};
use crate::event::{Item, Limits, Message};
use crate::http::{do_json, parse_url, validate_http_url};
use crate::markdown::markdown_title;
use crate::render::{asset_line, one_line, pack_item_count, rune_size, truncate_html};
use crate::{severity_label, status_label, KIND_SLACK};

pub const SLACK_TEXT_LIMIT: isize = 3900;
pub const SLACK_RESERVED_RUNES: isize = 160;

static SLACK_HOSTS: LazyLock<RwLock<BTreeSet<String>>> = LazyLock::new(|| {
    let mut s = BTreeSet::new();
    s.insert("hooks.slack.com".to_string());
    s.insert("hooks.slack-gov.com".to_string());
    RwLock::new(s)
});

static SLACK_INSECURE_HOSTS: LazyLock<RwLock<BTreeSet<String>>> =
    LazyLock::new(|| RwLock::new(BTreeSet::new()));

static SLACK_WEBHOOK_PATH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^/services/[A-Za-z0-9]+/[A-Za-z0-9]+/[A-Za-z0-9]+$").unwrap());

#[cfg(test)]
pub(crate) fn add_test_slack_host(host: &str) {
    SLACK_HOSTS.write().unwrap().insert(host.to_string());
    SLACK_INSECURE_HOSTS
        .write()
        .unwrap()
        .insert(host.to_string());
}

#[cfg(test)]
pub(crate) fn remove_test_slack_host(host: &str) {
    SLACK_HOSTS.write().unwrap().remove(host);
    SLACK_INSECURE_HOSTS.write().unwrap().remove(host);
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SlackChannel;

impl Channel for SlackChannel {
    fn kind(&self) -> &'static str {
        KIND_SLACK
    }

    fn default_rate_per_min(&self) -> i32 {
        60
    }

    fn secret_keys(&self) -> Vec<&'static str> {
        vec!["webhook"]
    }

    fn destination_keys(&self) -> Vec<&'static str> {
        vec!["webhook"]
    }

    fn validate(&self, cfg: &ConfigMap) -> Result<(), String> {
        let hook = cfg_string(cfg, "webhook");
        if hook.is_empty() {
            return Err("missing Webhook address".to_string());
        }
        if hook.chars().any(|c| c.is_whitespace()) {
            return Err(
                "invalid Webhook address: it contains whitespace, paste it again from Slack"
                    .to_string(),
            );
        }
        let Ok(u) = parse_url(&hook) else {
            return Err(
                "invalid Webhook address: it should look like https://hooks.slack.com/services/..."
                    .to_string(),
            );
        };
        if u.host.is_empty() {
            return Err(
                "invalid Webhook address: it should look like https://hooks.slack.com/services/..."
                    .to_string(),
            );
        }
        let host = u.hostname.to_ascii_lowercase();
        if u.user.is_some() {
            return Err("invalid Webhook address: user info is not allowed".to_string());
        }
        let is_insecure = SLACK_INSECURE_HOSTS.read().unwrap().contains(&host);
        if u.scheme != "https" && !(u.scheme == "http" && is_insecure) {
            return Err("invalid Webhook address: https is required".to_string());
        }
        if !SLACK_HOSTS.read().unwrap().contains(&host) {
            return Err(format!(
                "invalid Webhook address: host {:?} is not a Slack webhook host (hooks.slack.com)",
                host
            ));
        }
        if u.port.is_some() && !is_insecure {
            return Err("invalid Webhook address: a port is not allowed".to_string());
        }
        if !u.raw_query.is_empty() || u.force_query || !u.fragment.is_empty() {
            return Err(
                "invalid Webhook address: it should not have a query or fragment".to_string(),
            );
        }
        if !SLACK_WEBHOOK_PATH.is_match(&u.path) {
            return Err(
                "invalid Webhook address: the path should look like /services/T…/B…/…"
                    .to_string(),
            );
        }
        validate_http_url(&hook).map_err(|e| format!("invalid Webhook address: {}", e))?;
        Ok(())
    }

    fn send(&self, ctx: &CallContext, cfg: &ConfigMap, m: &Message) -> Result<usize, NotifyError> {
        if let Err(e) = self.validate(cfg) {
            return Err(NotifyError::permanent(e));
        }
        let (text, kept) = slack_text(m);
        let payload = json!({
            "text": text,
            "unfurl_links": false,
            "unfurl_media": false,
            "link_names": false,
        });
        do_json(ctx, "POST", &cfg_string(cfg, "webhook"), None, Some(&payload))?;
        Ok(kept)
    }
}

pub fn slack_text(m: &Message) -> (String, usize) {
    let lim = m.effective_limits();
    if m.batch {
        let footer = if !m.home_url.is_empty() {
            format!("\n\n{}", slack_link(&m.home_url, "View all on the platform"))
        } else {
            String::new()
        };
        let kept = pack_item_count(
            &m.items,
            SLACK_TEXT_LIMIT,
            SLACK_RESERVED_RUNES,
            &footer,
            rune_size,
            |it, idx| format!("\n{}", slack_escape(&slack_batch_line(it, idx + 1, lim))),
        );
        let items = &m.items[..kept];
        let mut b = String::new();
        b.push('*');
        b.push_str(&slack_escape(&slack_batch_title(m, items, m.items.len())));
        b.push('*');
        for (i, it) in items.iter().enumerate() {
            b.push('\n');
            b.push_str(&slack_escape(&slack_batch_line(it, i + 1, lim)));
        }
        return (slack_fit(&b, &footer), kept);
    }
    let mut b = format!("*{}*", slack_escape(&markdown_title(m)));
    if m.items.is_empty() {
        return (b, 0);
    }
    let it = &m.items[0];
    if it.is_status_change() {
        b.push_str(&format!(
            "\n*Status change*: {} → {}",
            slack_escape(&status_label(&it.from_status)),
            slack_escape(&status_label(&it.to_status))
        ));
    }
    if !it.vulnclass.is_empty() && it.vulnclass != it.title() {
        b.push_str(&format!("\n*Type*: {}", slack_escape(&one_line(&it.vulnclass, 0))));
    }
    let a = one_line(&asset_line(&it.assets, lim.assets_shown), 0);
    if !a.is_empty() {
        b.push_str(&format!("\n*Assets*: {}", slack_escape(&a)));
    }
    let s = one_line(&it.summary, lim.summary_runes);
    if !s.is_empty() {
        b.push_str(&format!("\n*Summary*: {}", slack_escape(&s)));
    }
    let link = if !it.detail_url.is_empty() {
        format!("\n\n{}", slack_link(&it.detail_url, "View details"))
    } else {
        String::new()
    };
    (slack_fit(&b, &link), 1)
}

pub fn slack_fit(body: &str, tail: &str) -> String {
    let budget = SLACK_TEXT_LIMIT - (tail.chars().count() as isize);
    let mut out = truncate_html(body, budget);
    out.push_str(tail);
    out
}

pub fn slack_batch_line(it: &Item, idx: usize, lim: Limits) -> String {
    one_line(&slack_batch_line_raw(it, idx, lim), 0)
}

fn slack_batch_line_raw(it: &Item, idx: usize, lim: Limits) -> String {
    let a = asset_line(&it.assets, lim.assets_shown);
    if !a.is_empty() {
        format!("{}. {} · {} — {}", idx, severity_label(&it.severity), it.title(), a)
    } else {
        format!("{}. {} · {}", idx, severity_label(&it.severity), it.title())
    }
}

pub fn slack_batch_title(m: &Message, items: &[Item], total: usize) -> String {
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

pub fn slack_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

pub fn slack_link(u: &str, text: &str) -> String {
    if u.is_empty() {
        return String::new();
    }
    format!(
        "<{}|{}>",
        slack_escape(&u.replace('|', "%7C")),
        slack_escape(text)
    )
}
