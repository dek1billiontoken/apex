use crate::event::Item;

pub const ELLIPSIS: &str = "…";

pub fn truncate_bytes(s: &str, max: isize) -> String {
    if max <= 0 || (s.len() as isize) <= max {
        return s.to_string();
    }
    let max_u = max as usize;
    let mut budget = max_u as isize - ELLIPSIS.len() as isize;
    let suffix = if budget < 0 {
        budget = max;
        ""
    } else {
        ELLIPSIS
    };
    let mut cut = budget as usize;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    let mut out = String::with_capacity(cut + suffix.len());
    out.push_str(&s[..cut]);
    out.push_str(suffix);
    out
}

pub fn one_line(s: &str, max: isize) -> String {
    let collapsed = s.split_whitespace().collect::<Vec<_>>().join(" ");
    truncate_runes(&collapsed, max)
}

pub fn truncate_runes(s: &str, max: isize) -> String {
    if max <= 0 {
        return s.to_string();
    }
    let max_u = max as usize;
    let count = s.chars().count();
    if count <= max_u {
        return s.to_string();
    }
    if max_u <= 1 {
        return s.chars().take(max_u).collect();
    }
    let mut out: String = s.chars().take(max_u - 1).collect();
    out.push_str(ELLIPSIS);
    out
}

pub fn truncate_html(s: &str, max: isize) -> String {
    if max <= 0 || (s.chars().count() as isize) <= max {
        return s.to_string();
    }
    let mut cut = truncate_runes(s, max);
    if let Some(lt) = cut.rfind('<') {
        if !cut[lt..].contains('>') {
            cut.truncate(lt);
        }
    }
    if let Some(amp) = cut.rfind('&') {
        if !cut[amp..].contains(';') {
            cut.truncate(amp);
        }
    }
    cut
}

pub fn pack_item_count<S, R>(
    items: &[Item],
    max_size: isize,
    reserve: isize,
    footer: &str,
    size: S,
    render: R,
) -> usize
where
    S: Fn(&str) -> isize,
    R: Fn(&Item, usize) -> String,
{
    if max_size <= 0 {
        return items.len();
    }
    let budget = (max_size - reserve - size(footer)).max(0);
    let mut used = 0isize;
    for (i, it) in items.iter().enumerate() {
        used += size(&render(it, i));
        if used > budget && i > 0 {
            return i;
        }
    }
    items.len()
}

pub fn byte_size(s: &str) -> isize {
    s.len() as isize
}

pub fn rune_size(s: &str) -> isize {
    s.chars().count() as isize
}

pub fn asset_line(assets: &[String], limit: isize) -> String {
    if assets.is_empty() {
        return String::new();
    }
    if limit <= 0 || (assets.len() as isize) <= limit {
        return assets.join(", ");
    }
    let lim = limit as usize;
    format!(
        "{} and {} more",
        assets[..lim].join(", "),
        itoa((assets.len() - lim) as isize)
    )
}

pub fn itoa(n: isize) -> String {
    n.to_string()
}
