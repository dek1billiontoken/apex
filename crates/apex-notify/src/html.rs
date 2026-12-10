use std::fmt::Write as _;

use crate::event::{Item, Limits, Message};
use crate::markdown::markdown_title;
use crate::render::{asset_line, one_line, truncate_html};
use crate::{severity_label, status_label};

pub fn html_severity_color(severity: &str) -> &'static str {
    match severity {
        "critical" => "#d32029",
        "high" => "#e8830c",
        "medium" => "#d4b106",
        "low" => "#1677ff",
        _ => "#8c8c8c",
    }
}

pub fn html_title(m: &Message) -> String {
    markdown_title(m)
}

pub fn html_body(m: &Message, max_runes: isize) -> String {
    let mut b = String::new();
    b.push_str(r#"<div style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI','PingFang SC','Microsoft YaHei',sans-serif;font-size:14px;color:#262626;line-height:1.6;">"#);
    let lim = m.effective_limits();
    if m.batch {
        b.push_str(&html_batch_intro(m));
        for it in &m.items {
            b.push_str(&html_item(it, false, lim));
        }
    } else if !m.items.is_empty() {
        b.push_str(&html_item(&m.items[0], true, lim));
    }
    if !m.home_url.is_empty() {
        let _ = write!(
            b,
            r#"<p style="margin:16px 0 0;"><a href="{}" style="color:#1677ff;">View all on the platform</a></p>"#,
            html_escape_attr(&m.home_url)
        );
    }
    b.push_str("</div>");
    truncate_html(&b, max_runes)
}

pub fn html_batch_intro(m: &Message) -> String {
    let mut b = String::new();
    if m.window_minutes > 0 {
        let _ = write!(
            b,
            r#"<h2 style="font-size:16px;margin:0 0 4px;">{} new vulnerabilities in the last {} minutes</h2>"#,
            m.items.len(),
            m.window_minutes
        );
    } else {
        let _ = write!(
            b,
            r#"<h2 style="font-size:16px;margin:0 0 4px;">{} new vulnerabilities</h2>"#,
            m.items.len()
        );
    }
    let mut parts = Vec::new();
    for sev in ["critical", "high", "medium", "low"] {
        let n = m.items.iter().filter(|it| it.severity == sev).count();
        if n > 0 {
            parts.push(format!(
                r#"<span style="color:{};font-weight:600;">{} {}</span>"#,
                html_severity_color(sev),
                html_escape(&severity_label(sev)),
                n
            ));
        }
    }
    if !parts.is_empty() {
        let _ = write!(
            b,
            r#"<p style="margin:0 0 12px;">{}</p>"#,
            parts.join(" &middot; ")
        );
    }
    b
}

pub fn html_item(it: &Item, full: bool, lim: Limits) -> String {
    let color = html_severity_color(&it.severity);
    let mut b = String::new();
    if full {
        let _ = write!(
            b,
            r#"<div style="border-left:4px solid {};padding:8px 0 8px 12px;margin-bottom:12px;">"#,
            color
        );
    } else {
        let _ = write!(
            b,
            r#"<div style="border-left:3px solid {};padding:4px 0 4px 10px;margin-bottom:8px;">"#,
            color
        );
    }
    let _ = write!(
        b,
        r#"<div style="font-weight:600;">{} &middot; {}</div>"#,
        html_escape(&severity_label(&it.severity)),
        html_escape(it.title())
    );

    if !full {
        let mut extras = Vec::new();
        let a = asset_line(&it.assets, lim.assets_shown);
        if !a.is_empty() {
            extras.push(html_escape(&a));
        }
        if !it.summary.is_empty() {
            extras.push(html_escape(&one_line(&it.summary, 60)));
        }
        if !extras.is_empty() {
            let _ = write!(
                b,
                r#"<div style="color:#595959;font-size:13px;">{}</div>"#,
                extras.join(" &middot; ")
            );
        }
        b.push_str("</div>");
        return b;
    }

    if it.is_status_change() {
        let _ = write!(
            b,
            "<div><b>Status change</b>: {} → {}</div>",
            html_escape(&status_label(&it.from_status)),
            html_escape(&status_label(&it.to_status))
        );
    }
    if !it.vulnclass.is_empty() && it.vulnclass != it.title() {
        let _ = write!(b, "<div><b>Type</b>: {}</div>", html_escape(&it.vulnclass));
    }
    let a = asset_line(&it.assets, lim.assets_shown);
    if !a.is_empty() {
        let _ = write!(b, "<div><b>Assets</b>: {}</div>", html_escape(&a));
    }
    let s = one_line(&it.summary, lim.summary_runes);
    if !s.is_empty() {
        let _ = write!(b, "<div><b>Summary</b>: {}</div>", html_escape(&s));
    }
    if !it.detail_url.is_empty() {
        let _ = write!(
            b,
            r#"<div style="margin-top:6px;"><a href="{}" style="color:#1677ff;">View details</a></div>"#,
            html_escape_attr(&it.detail_url)
        );
    }
    b.push_str("</div>");
    b
}

pub fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

pub fn html_escape_attr(s: &str) -> String {
    html_escape(s).replace('"', "&quot;")
}
