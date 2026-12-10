use std::fmt::Write as _;

use crate::event::{Item, Limits, Message};
use crate::render::{asset_line, byte_size, one_line, pack_item_count, truncate_bytes};
use crate::{severity_label, status_label};

pub const DEFAULT_MAX_ASSETS_SHOWN: isize = 3;
pub const DEFAULT_MAX_SUMMARY_RUNES: isize = 120;
pub const MARKDOWN_RESERVED_BYTES: isize = 320;

pub fn markdown_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '`' => out.push_str("\\`"),
            '*' => out.push_str("\\*"),
            '_' => out.push_str("\\_"),
            '[' => out.push_str("\\["),
            ']' => out.push_str("\\]"),
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            '!' => out.push_str("\\!"),
            '#' => out.push_str("\\#"),
            '>' => out.push_str("\\>"),
            '|' => out.push_str("\\|"),
            '~' => out.push_str("\\~"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn markdown_text(s: &str, max_runes: isize) -> String {
    markdown_escape(&one_line(s, max_runes))
}

pub fn markdown_title(m: &Message) -> String {
    if m.batch {
        return format!("Vulnerability digest · {} total", m.items.len());
    }
    if m.items.is_empty() {
        return "Vulnerability notification".to_string();
    }
    let it = &m.items[0];
    format!(
        "[{}] {}",
        severity_label(&it.severity),
        one_line(it.title(), 0)
    )
}

pub fn markdown_body(m: &Message, max_bytes: isize) -> (String, usize) {
    if !m.batch {
        if m.items.is_empty() {
            return (String::new(), 0);
        }
        let mut b = String::new();
        write_item(&mut b, &m.items[0], "", true, m.effective_limits());
        return (truncate_bytes(&b, max_bytes), 1);
    }

    let footer = if !m.home_url.is_empty() {
        format!("\n[View all on the platform]({})\n", m.home_url)
    } else {
        String::new()
    };
    let lim = m.effective_limits();
    let kept = pack_item_count(
        &m.items,
        max_bytes,
        MARKDOWN_RESERVED_BYTES,
        &footer,
        byte_size,
        |it, idx| {
            let mut b = String::new();
            write_item(&mut b, it, &format!("{}. ", idx + 1), false, lim);
            b
        },
    );

    let items = &m.items[..kept];
    let mut b = String::new();
    b.push_str(&markdown_batch_intro(m, items, m.items.len()));
    for (i, it) in items.iter().enumerate() {
        write_item(&mut b, it, &format!("{}. ", i + 1), false, lim);
    }
    b.push_str(&footer);
    (truncate_bytes(&b, max_bytes), kept)
}

pub fn markdown_batch_intro(m: &Message, items: &[Item], total: usize) -> String {
    let mut b = String::new();
    if m.window_minutes > 0 {
        let _ = write!(
            b,
            "**{} new vulnerabilities in the last {} minutes**",
            total, m.window_minutes
        );
    } else {
        let _ = write!(b, "**{} new vulnerabilities**", total);
    }
    let extra = total.saturating_sub(items.len());
    if extra > 0 {
        let _ = write!(
            b,
            " (this message shows the first {}, the remaining {} will continue in the next message)",
            items.len(),
            extra
        );
    }
    let mut parts = Vec::new();
    for sev in ["critical", "high", "medium", "low"] {
        let n = items.iter().filter(|it| it.severity == sev).count();
        if n > 0 {
            parts.push(format!("{} {}", severity_label(sev), n));
        }
    }
    if !parts.is_empty() {
        b.push('\n');
        b.push_str(&parts.join(" · "));
    }
    b.push_str("\n\n");
    b
}

pub fn write_item(b: &mut String, it: &Item, prefix: &str, single: bool, lim: Limits) {
    let mut line = format!(
        "{}**{} · {}**",
        prefix,
        severity_label(&it.severity),
        markdown_text(it.title(), 0)
    );
    if !single {
        let mut extras = Vec::new();
        let a = asset_line(&it.assets, lim.assets_shown);
        if !a.is_empty() {
            extras.push(markdown_text(&a, 0));
        }
        if !it.summary.is_empty() {
            extras.push(markdown_text(&it.summary, 60));
        }
        if !extras.is_empty() {
            line.push_str(" — ");
            line.push_str(&extras.join(" · "));
        }
        b.push_str(&line);
        b.push('\n');
        return;
    }
    b.push_str(&line);
    b.push('\n');
    if it.is_status_change() {
        let _ = writeln!(
            b,
            "**Status change**: {} → {}",
            markdown_text(&status_label(&it.from_status), 0),
            markdown_text(&status_label(&it.to_status), 0)
        );
    }
    if !it.vulnclass.is_empty() && it.vulnclass != it.title() {
        let _ = writeln!(b, "**Type**: {}", markdown_text(&it.vulnclass, 0));
    }
    let a = asset_line(&it.assets, lim.assets_shown);
    if !a.is_empty() {
        let _ = writeln!(b, "**Assets**: {}", markdown_text(&a, 0));
    }
    if !it.summary.is_empty() {
        let s = markdown_text(&it.summary, lim.summary_runes);
        if !s.is_empty() {
            let _ = writeln!(b, "**Summary**: {}", s);
        }
    }
    if !it.detail_url.is_empty() {
        let _ = writeln!(b, "[View details]({})", it.detail_url);
    }
}
