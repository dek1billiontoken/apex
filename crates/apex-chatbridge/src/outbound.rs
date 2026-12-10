use std::sync::OnceLock;

use regex::Regex;

pub const REDACTED: &str = "[redacted]";
pub const CODE_OMITTED: &str = "[code block omitted, open ARTEX to see it]";

const CONTAINER_PREFIX: &str = " \t>-*+.)0123456789";

fn indented_code_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?m)(?:^(?: {4}|\t)[^\n]*(?:\n|$))+").unwrap())
}

fn private_key_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(-----END [A-Z0-9 ]*PRIVATE KEY-----|$)").unwrap()
    })
}

fn url_userinfo_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\b([a-z][a-z0-9+.-]*://)[^\s/?#@]+@").unwrap())
}

fn auth_header_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?im)\b((?:proxy-)?authorization|cookie|set-cookie|x-api-key|x-auth-token)(\s*:\s*)[^\r\n]+").unwrap()
    })
}

fn bearer_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\b(bearer|basic)(\s+)[A-Za-z0-9._~+/=-]{8,}").unwrap())
}

fn curl_user_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)((?:^|\s)(?:-u|--user|--proxy-user)(?:\s+|=))(?:"[^"\n]*"|'[^'\n]*'|\S+)"#).unwrap()
    })
}

fn jwt_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}").unwrap()
    })
}

fn api_key_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b(?:(?:AKIA|ASIA)[0-9A-Z]{16}|(?:sk|pk|rk)-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|xox[abposr]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{30,})").unwrap()
    })
}

fn session_id_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)\b((?:[a-z0-9_-]+\.)?sid|[a-z0-9_]*sess[a-z0-9_]*)(\s*=\s*)[^\s"',;&]+"#).unwrap()
    })
}

fn secret_kv_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        let secret_key = r"[a-z0-9_.-]*(?:password|passwd|passphrase|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|client[_-]?secret|credential|sessid|session[_-]?id|auth)[a-z0-9_.-]*";
        let pat = format!(
            r#"(?i)\b({})(["']?\s*[:=]\s*)("[^"\n]*"|'[^'\n]*'|[^\s"',;&]+)"#,
            secret_key
        );
        Regex::new(&pat).unwrap()
    })
}

fn drop_fenced_code(s: &str) -> String {
    let mut b = String::new();
    let mut i = 0;
    while i < s.len() {
        let Some((p, n)) = next_fence_run(s, i) else {
            b.push_str(&s[i..]);
            break;
        };
        b.push_str(&s[i..p]);
        b.push_str(CODE_OMITTED);
        i = fenced_code_end(s, p, n);
    }
    b
}

fn next_fence_run(s: &str, mut i: usize) -> Option<(usize, usize)> {
    while i < s.len() {
        let rel = s[i..].find(['`', '~'])?;
        let p = i + rel;
        let n = run_len(s, p);
        if n >= 3 {
            return Some((p, n));
        }
        i = p + n;
    }
    None
}

fn fenced_code_end(s: &str, p: usize, n: usize) -> usize {
    let bytes = s.as_bytes();
    let c = bytes[p];
    let ls = s[..p].rfind('\n').map(|idx| idx + 1).unwrap_or(0);
    if let Some(fp) = fence_line(s, ls) {
        if fp == p {
            let mut l = line_end(s, p);
            while l < s.len() {
                if let Some(e) = closing_line(s, l + 1, c, n, " ", 3) {
                    return e;
                }
                l = line_end(s, l + 1);
            }
            return s.len();
        }
    }

    let container = s[ls..p].trim_matches(|ch: char| CONTAINER_PREFIX.contains(ch)).is_empty()
        && (c != b'`' || !s[p + n..line_end(s, p)].contains('`'));

    let mut span: Option<usize> = None;
    let mut k = p + n;
    while k < bytes.len() {
        if bytes[k] == b'\n' {
            if !container {
                if fence_line(s, k + 1).is_some() {
                    return k;
                }
            } else if let Some(e) =
                closing_line(s, k + 1, c, n, CONTAINER_PREFIX, s.len())
            {
                return e;
            }
            k += 1;
        } else if bytes[k] == c {
            let m = run_len(s, k);
            if m == n && span.is_none() {
                span = Some(k + m);
            }
            k += m;
        } else {
            k += 1;
        }
        if !container {
            if let Some(sp) = span {
                return sp;
            }
        }
    }
    s.len()
}

fn fence_line(s: &str, ls: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut p = ls;
    while p < bytes.len() && p - ls < 3 && bytes[p] == b' ' {
        p += 1;
    }
    if p >= bytes.len() || (bytes[p] != b'`' && bytes[p] != b'~') {
        return None;
    }
    let n = run_len(s, p);
    if n < 3 || (bytes[p] == b'`' && s[p + n..line_end(s, p)].contains('`')) {
        return None;
    }
    Some(p)
}

fn closing_line(
    s: &str,
    ls: usize,
    c: u8,
    n: usize,
    prefix: &str,
    max_prefix: usize,
) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut p = ls;
    while p < bytes.len() && p - ls < max_prefix && prefix.as_bytes().contains(&bytes[p]) {
        p += 1;
    }
    if p >= bytes.len() || bytes[p] != c {
        return None;
    }
    let m = run_len(s, p);
    let e = line_end(s, p);
    if m < n || !s[p + m..e].trim_matches(|ch| ch == ' ' || ch == '\t').is_empty() {
        return None;
    }
    Some(e)
}

fn run_len(s: &str, p: usize) -> usize {
    let bytes = s.as_bytes();
    let mut n = 1;
    while p + n < bytes.len() && bytes[p + n] == bytes[p] {
        n += 1;
    }
    n
}

fn line_end(s: &str, p: usize) -> usize {
    match s[p..].find('\n') {
        Some(e) => p + e,
        None => s.len(),
    }
}

pub fn safe_text(text: &str, secrets: &[String], max_runes: usize) -> String {
    let out = text.replace("\r\n", "\n");
    let out = drop_fenced_code(&out);
    let out = indented_code_re()
        .replace_all(&out, format!("{}\n", CODE_OMITTED))
        .into_owned();
    let mut out = private_key_re().replace_all(&out, REDACTED).into_owned();
    for s in secrets {
        let s = s.trim();
        if s.chars().count() >= 4 {
            out = out.replace(s, REDACTED);
        }
    }
    let out = url_userinfo_re()
        .replace_all(&out, format!("${{1}}{}@", REDACTED))
        .into_owned();
    let out = auth_header_re()
        .replace_all(&out, format!("${{1}}${{2}}{}", REDACTED))
        .into_owned();
    let out = bearer_re()
        .replace_all(&out, format!("${{1}}${{2}}{}", REDACTED))
        .into_owned();
    let out = curl_user_re()
        .replace_all(&out, format!("${{1}}{}", REDACTED))
        .into_owned();
    let out = jwt_re().replace_all(&out, REDACTED).into_owned();
    let out = api_key_re().replace_all(&out, REDACTED).into_owned();
    let out = session_id_re()
        .replace_all(&out, format!("${{1}}${{2}}{}", REDACTED))
        .into_owned();
    let out = secret_kv_re()
        .replace_all(&out, format!("${{1}}${{2}}{}", REDACTED))
        .into_owned();

    let trimmed = out.trim();
    if max_runes > 0 && trimmed.chars().count() > max_runes {
        let prefix: String = trimmed.chars().take(max_runes - 1).collect();
        return format!("{}…", prefix.trim());
    }
    trimmed.to_string()
}
