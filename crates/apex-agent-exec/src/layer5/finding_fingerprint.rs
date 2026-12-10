use std::collections::{BTreeSet, HashSet};

use crate::core::{
    extract_url_host, hex_encode, sha256_bytes, ApexExplorationStore, ApexRecordFindingInput,
    KIND_FINDING,
};

/// Deterministic duplicate hit against an already registered finding (#473),
/// complementing the advisory LLM triage pass.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApexFindingFingerprintMatch {
    pub finding_id: i64,
    pub node_id: i64,
    pub fingerprint: String,
}

/// Returns a deterministic SHA-256 fingerprint for a finding from three required axes (#473):
/// 1. normalized vulnerability class / CWE,
/// 2. canonical asset IDs (sorted/deduplicated) or URL host,
/// 3. normalized affected endpoint path and/or parameter name.
///
/// If any of the three axes cannot be extracted unambiguously, returns `""` so callers
/// fall through to LLM triage / normal registration without false collisions.
pub fn apex_finding_fingerprint(input: &ApexRecordFindingInput) -> String {
    let vuln_class = normalize_fingerprint_token(&input.vuln_class);
    if vuln_class.is_empty() {
        return String::new();
    }
    let corpus = format!("{}\n{}\n{}", input.name, input.summary, input.evidence);
    let asset_key = canonical_finding_asset_key(&input.asset_ids, &corpus);
    if asset_key.is_empty() {
        return String::new();
    }
    let endpoint_key = canonical_finding_endpoint_key(&corpus);
    if endpoint_key.is_empty() {
        return String::new();
    }
    let msg = format!("{}\x00{}\x00{}", vuln_class, asset_key, endpoint_key);
    let digest = sha256_bytes(msg.as_bytes());
    format!("fp:{}", hex_encode(&digest[..16]))
}

pub fn normalize_fingerprint_token(s: &str) -> String {
    let lower = s.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(lower.len());
    let mut prev_us = false;
    for c in lower.chars() {
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            out.push(c);
            prev_us = false;
        } else if !prev_us && !out.is_empty() {
            out.push('_');
            prev_us = true;
        }
    }
    out.trim_matches('_').to_string()
}

pub fn extract_urls_from_corpus(corpus: &str, max: usize) -> Vec<String> {
    let mut out = Vec::new();
    let lower = corpus.to_ascii_lowercase();
    let mut idx = 0;
    while out.len() < max && idx < lower.len() {
        let rest = &lower[idx..];
        let pos = rest.find("http://").or_else(|| rest.find("https://"));
        let Some(p) = pos else {
            break;
        };
        let start = idx + p;
        // Require word boundary before http(s)
        if start > 0 {
            let prev = corpus.as_bytes()[start - 1];
            if prev.is_ascii_alphanumeric() || prev == b'_' {
                idx = start + 4;
                continue;
            }
        }
        let tail = &corpus[start..];
        let end_rel = tail
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ']' | ')'))
            .unwrap_or(tail.len());
        let candidate = tail[..end_rel].trim_end_matches(['.', ',', ';', ':', '!', '?', ')']);
        if !candidate.is_empty() {
            out.push(candidate.to_string());
        }
        idx = start + end_rel.max(1);
    }
    out
}

pub fn canonical_finding_asset_key(asset_ids: &[i64], corpus: &str) -> String {
    if !asset_ids.is_empty() {
        let mut ids: Vec<i64> = asset_ids.iter().copied().filter(|&id| id > 0).collect();
        ids.sort_unstable();
        ids.dedup();
        if !ids.is_empty() {
            let parts: Vec<String> = ids.iter().map(|id| id.to_string()).collect();
            return format!("ids:{}", parts.join(","));
        }
    }
    for raw in extract_urls_from_corpus(corpus, 4) {
        if let Some(host) = extract_url_host(&raw) {
            let h = host.trim_end_matches('.').to_ascii_lowercase();
            if !h.is_empty() {
                return format!("host:{}", h);
            }
        }
    }
    String::new()
}

fn extract_url_path_and_query(raw_url: &str) -> (String, String) {
    let s = raw_url.trim();
    let rest = s
        .strip_prefix("http://")
        .or_else(|| s.strip_prefix("https://"))
        .unwrap_or(s);
    let after_auth = match rest.find('/') {
        Some(i) => &rest[i..],
        None => match rest.find('?') {
            Some(q) => &rest[q..],
            None => "",
        },
    };
    let no_frag = after_auth.split('#').next().unwrap_or("");
    let (p, q) = match no_frag.split_once('?') {
        Some((p, q)) => (p, q),
        None => (no_frag, ""),
    };
    (p.to_string(), q.to_string())
}

pub fn canonical_finding_endpoint_key(corpus: &str) -> String {
    let mut path_sig = String::new();
    let mut param_names: Vec<String> = Vec::new();

    for raw in extract_urls_from_corpus(corpus, 4) {
        let (path_part, query_part) = extract_url_path_and_query(&raw);
        let p = normalize_endpoint_path(&path_part);
        if !p.is_empty() {
            path_sig = p;
            param_names.extend(sorted_query_param_names(&query_part));
            break;
        }
    }

    if path_sig.is_empty() {
        if let Some(mp) = extract_method_path(corpus) {
            let (p, q) = split_path_and_query(&mp);
            path_sig = p;
            param_names.extend(q);
        }
    }

    if path_sig.is_empty() {
        for cand in extract_bare_paths(corpus, 8) {
            if cand.len() <= 1 || cand.starts_with("//") {
                continue;
            }
            let (p, q) = split_path_and_query(&cand);
            if !p.is_empty() {
                path_sig = p;
                param_names.extend(q);
                break;
            }
        }
    }

    for name in extract_param_mentions(corpus, 4) {
        if !name.is_empty() {
            param_names.push(name);
        }
    }

    let param_names = dedup_sorted_strings(param_names);
    if path_sig.is_empty() && param_names.is_empty() {
        return String::new();
    }
    if param_names.is_empty() {
        format!("path:{}", path_sig)
    } else {
        format!("path:{}|params:{}", path_sig, param_names.join(","))
    }
}

fn extract_method_path(corpus: &str) -> Option<String> {
    const METHODS: &[&str] = &["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];
    for line in corpus.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        for w in tokens.windows(2) {
            if METHODS.iter().any(|m| m.eq_ignore_ascii_case(w[0])) && w[1].starts_with('/') {
                let cleaned = w[1].trim_end_matches(['"', '\'', '<', '>', ']', ')', '.', ',', ';', ':', '!', '?']);
                if cleaned.len() > 1 {
                    return Some(cleaned.to_string());
                }
            }
        }
    }
    None
}

fn extract_bare_paths(corpus: &str, max: usize) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = corpus.as_bytes();
    let mut i = 0;
    while i < bytes.len() && out.len() < max {
        if bytes[i] == b'/' {
            let boundary = i == 0
                || matches!(
                    bytes[i - 1],
                    b' ' | b'\t' | b'\n' | b'\r' | b'(' | b'[' | b'"' | b'\''
                );
            if boundary {
                let start = i;
                let mut end = i + 1;
                while end < bytes.len() {
                    let b = bytes[end];
                    let ok = b.is_ascii_alphanumeric()
                        || matches!(
                            b,
                            b'.' | b'_' | b'~' | b'/' | b'%' | b'{' | b'}' | b':' | b'-' | b'?' | b'=' | b'&'
                        );
                    if !ok {
                        break;
                    }
                    end += 1;
                }
                if end > start + 1 {
                    let cand = corpus[start..end].trim_end_matches(['.', ',', ';', ':', '!', '?', ')']);
                    if !cand.is_empty() {
                        out.push(cand.to_string());
                    }
                }
                i = end;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn extract_param_mentions(corpus: &str, max: usize) -> Vec<String> {
    let mut out = Vec::new();
    let lower = corpus.to_ascii_lowercase();
    for kw in ["parameter", "param", "field"] {
        let mut idx = 0;
        while out.len() < max && idx < lower.len() {
            let Some(pos) = lower[idx..].find(kw) else {
                break;
            };
            let after = &corpus[idx + pos + kw.len()..];
            let trimmed = after.trim_start_matches([' ', '\t', '=', ':', '"', '\'', '`']);
            let name: String = trimmed
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
                .take(64)
                .collect();
            if name.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_') {
                out.push(name.to_ascii_lowercase());
            }
            idx += pos + kw.len();
        }
    }
    out
}

pub fn split_path_and_query(raw: &str) -> (String, Vec<String>) {
    let raw = raw
        .trim()
        .trim_end_matches(['.', ',', ';', ':', '!', '?', ')']);
    let (path_part, query_part) = match raw.split_once('?') {
        Some((p, q)) => (p, q),
        None => (raw, ""),
    };
    (
        normalize_endpoint_path(path_part),
        sorted_query_param_names(query_part),
    )
}

pub fn normalize_endpoint_path(p: &str) -> String {
    let mut p = p.trim().to_string();
    if p.is_empty() || p == "/" {
        return String::new();
    }
    p.make_ascii_lowercase();
    while p.contains("//") {
        p = p.replace("//", "/");
    }
    p = p.trim_end_matches('/').to_string();
    p
}

pub fn sorted_query_param_names(raw_query: &str) -> Vec<String> {
    if raw_query.trim().is_empty() {
        return Vec::new();
    }
    let mut names = Vec::new();
    for pair in raw_query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let k = pair.split('=').next().unwrap_or("").trim().to_ascii_lowercase();
        if !k.is_empty() {
            names.push(k);
        }
    }
    dedup_sorted_strings(names)
}

pub fn dedup_sorted_strings(input: Vec<String>) -> Vec<String> {
    let set: BTreeSet<String> = input.into_iter().collect();
    set.into_iter().collect()
}

pub fn is_dismissed_finding_status(status: &str) -> bool {
    matches!(
        status.trim().to_ascii_lowercase().as_str(),
        "false_positive" | "ignored" | "duplicate"
    )
}

/// Checks already registered active findings in this task, its directly related
/// tasks, and tasks sharing the same assets for an exact deterministic fingerprint
/// match (#473).
pub fn fingerprint_duplicate(
    ts: &ApexExplorationStore,
    task_id: i64,
    input: &ApexRecordFindingInput,
) -> Option<ApexFindingFingerprintMatch> {
    let cand_fp = apex_finding_fingerprint(input);
    if cand_fp.is_empty() {
        return None;
    }
    let mut nodes = ts.list_by_kind_with_sources(KIND_FINDING, 500).ok()?;
    if !input.asset_ids.is_empty() {
        if let Ok(cross) = ts.findings_sharing_assets(&input.asset_ids, task_id, 100) {
            let seen: HashSet<i64> = nodes.iter().map(|n| n.id).collect();
            for n in cross {
                if !seen.contains(&n.id) {
                    nodes.push(n);
                }
            }
        }
    }
    if nodes.is_empty() {
        return None;
    }
    let _ = ts.populate_finding_traffic_ids(&mut nodes);
    let finding_ids: Vec<i64> = nodes
        .iter()
        .filter(|n| n.finding_id > 0)
        .map(|n| n.finding_id)
        .collect();
    if finding_ids.is_empty() {
        return None;
    }
    let meta = ts.finding_dedup_metadata(&finding_ids).ok()?;
    nodes.sort_by(|a, b| b.id.cmp(&a.id));
    for n in nodes {
        if n.finding_id <= 0 {
            continue;
        }
        if let Some(m) = meta.get(&n.finding_id) {
            if is_dismissed_finding_status(&m.status) {
                continue;
            }
        }
        let status = n
            .payload
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if is_dismissed_finding_status(status) {
            continue;
        }
        let vuln_class = n
            .payload
            .get("vulnclass")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let name = n
            .payload
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let summary = n
            .payload
            .get("summary")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let poc = n
            .payload
            .get("evidence")
            .and_then(|e| e.get("poc"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let asset_ids = meta
            .get(&n.finding_id)
            .map(|m| m.asset_ids.clone())
            .unwrap_or_default();

        let existing_fp = apex_finding_fingerprint(&ApexRecordFindingInput {
            vuln_class,
            name,
            summary,
            evidence: poc,
            asset_ids,
            ..Default::default()
        });
        if !existing_fp.is_empty() && existing_fp == cand_fp {
            return Some(ApexFindingFingerprintMatch {
                finding_id: n.finding_id,
                node_id: n.id,
                fingerprint: cand_fp,
            });
        }
    }
    None
}
