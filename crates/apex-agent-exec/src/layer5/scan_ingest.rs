use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::{BufRead, BufReader, Read};
use std::net::IpAddr;

use serde_json::{Map, Value, json};

use crate::core::{
    extract_url_host, go_quote, ApexAssetInputItem, ApexFactItem, ApexPortService,
    FACT_SOURCE_TOOL_OUTPUT,
};
use crate::layer5::bbot_ingest::{bbot_token, is_valid_bbot_host};

pub const SCAN_NOTABLE_MAX: usize = 20;
pub const SCAN_MAX_ITEMS: usize = 50_000;
const NMAP_MAX_PORT_COUNT: usize = 65_535;
const NMAP_SUMMARY_REASON_MAX: usize = 4;
const NMAP_RAW_REASON_MAX: usize = 16;
const NMAP_RAW_REASON_MAX_LEN: usize = 64;

#[derive(Debug, Default)]
pub struct ApexScanIngest {
    pub events: usize,
    pub ports: usize,
    pub skipped: usize,
    pub oversized: usize,
    pub over_cap: usize,
    pub truncated: bool,
    pub hosts: HashSet<String>,
    pub urls: HashSet<String>,
    pub assets: Vec<ApexAssetInputItem>,
    pub facts: Vec<ApexFactItem>,
    pub notable: BTreeMap<String, Vec<String>>,
}

impl ApexScanIngest {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn note(&mut self, kind: &str, item: String) {
        let entry = self.notable.entry(kind.to_string()).or_default();
        if entry.len() < SCAN_NOTABLE_MAX {
            entry.push(item);
        }
    }

    pub fn full(&mut self) -> bool {
        if self.assets.len() + self.facts.len() < SCAN_MAX_ITEMS {
            return false;
        }
        self.over_cap += 1;
        self.truncated = true;
        true
    }

    pub fn fact(&mut self, summary: String, detail: &Value) {
        let compact = detail.to_string();
        self.facts.push(ApexFactItem {
            summary,
            detail: go_quote(&compact),
            source: FACT_SOURCE_TOOL_OUTPUT.to_string(),
            ..Default::default()
        });
    }
}

pub fn scan_host(h: &str) -> String {
    let trimmed = h.trim().to_ascii_lowercase();
    let clean = trimmed.trim_end_matches('.');
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return ip.to_string();
    }
    if is_valid_bbot_host(clean) {
        return clean.to_string();
    }
    String::new()
}

pub fn scan_url(raw: &str) -> (String, String) {
    let trimmed = raw.trim();
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("http://") {
        ("http://", r)
    } else if let Some(r) = trimmed.strip_prefix("https://") {
        ("https://", r)
    } else {
        return (String::new(), String::new());
    };
    let Some(raw_host) = extract_url_host(trimmed) else {
        return (String::new(), String::new());
    };
    let h = scan_host(&raw_host);
    if h.is_empty() {
        return (String::new(), String::new());
    }
    let (auth, tail) = match rest.find(['/', '?', '#']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let clean_auth = auth.rsplit('@').next().unwrap_or(auth);
    (format!("{}{}{}", scheme, clean_auth, tail), h)
}

pub fn strip_userinfo(raw: &str) -> String {
    let start = if let Some(i) = raw.find("//") {
        if i == 0 || (raw.as_bytes()[i - 1] == b':' && !raw[..i - 1].contains(['/', '?', '#', '@']))
        {
            i + 2
        } else {
            return raw.to_string();
        }
    } else if raw.contains(['/', '?', '#']) {
        return raw.to_string();
    } else {
        0
    };
    let tail = &raw[start..];
    let auth_end = tail.find(['/', '?', '#']).unwrap_or(tail.len());
    let auth = &tail[..auth_end];
    if let Some(at) = auth.rfind('@') {
        format!("{}{}", &raw[..start], &tail[at + 1..])
    } else {
        raw.to_string()
    }
}

pub fn scan_host_of(s: &str) -> String {
    let (_, h) = scan_url(s);
    if !h.is_empty() {
        return h;
    }
    let trimmed = s.trim();
    if trimmed.starts_with('[') {
        if let Some(end) = trimmed.find(']') {
            return scan_host(&trimmed[1..end]);
        }
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':') {
        if port_str.chars().all(|c| c.is_ascii_digit()) && !port_str.is_empty() {
            return scan_host(host);
        }
    }
    scan_host(trimmed)
}

pub fn read_json_lines<R: Read, F: FnMut(&[u8])>(
    reader: R,
    max_line: usize,
    mut func: F,
) -> anyhow::Result<usize> {
    let mut br = BufReader::with_capacity(max_line.max(4096), reader);
    let mut oversized = 0usize;
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let n = br.read_until(b'\n', &mut buf)?;
        if n == 0 {
            break;
        }
        if buf.len() > max_line {
            oversized += 1;
            continue;
        }
        let has_non_ws = buf.iter().any(|b| !b.is_ascii_whitespace());
        if has_non_ws {
            func(&buf);
        }
    }
    Ok(oversized)
}

// ---- nmap -oX ----

#[derive(Debug, Default)]
pub struct NmapAddr {
    pub addr: String,
    pub addr_type: String,
}

#[derive(Debug, Default)]
pub struct NmapHostname {
    pub name: String,
    pub name_type: String,
}

#[derive(Debug, Default)]
pub struct NmapPort {
    pub proto: String,
    pub port_id: String,
    pub state: String,
    pub reason: String,
    pub svc_name: String,
    pub svc_product: String,
    pub svc_version: String,
    pub svc_tunnel: String,
    pub cpes: Vec<String>,
}

#[derive(Debug, Default)]
pub struct NmapExtraReason {
    pub reason: String,
    pub count: usize,
}

#[derive(Debug, Default)]
pub struct NmapExtraPorts {
    pub state: String,
    pub count: usize,
    pub reasons: Vec<NmapExtraReason>,
}

#[derive(Debug, Default)]
pub struct NmapOS {
    pub name: String,
    pub accuracy: String,
}

#[derive(Debug, Default)]
pub struct NmapHost {
    pub status_state: String,
    pub addrs: Vec<NmapAddr>,
    pub names: Vec<NmapHostname>,
    pub ports: Vec<NmapPort>,
    pub extra_ports: Vec<NmapExtraPorts>,
    pub os: Vec<NmapOS>,
}

fn xml_attr(tag: &str, attr: &str) -> String {
    let needle1 = format!("{}=\"", attr);
    if let Some(pos) = tag.find(&needle1) {
        let rest = &tag[pos + needle1.len()..];
        if let Some(end) = rest.find('"') {
            return rest[..end].to_string();
        }
    }
    let needle2 = format!("{}='", attr);
    if let Some(pos) = tag.find(&needle2) {
        let rest = &tag[pos + needle2.len()..];
        if let Some(end) = rest.find('\'') {
            return rest[..end].to_string();
        }
    }
    String::new()
}

pub fn read_nmap_xml<R: Read>(mut reader: R, s: &mut ApexScanIngest) -> anyhow::Result<()> {
    let mut raw = String::new();
    reader.read_to_string(&mut raw)?;
    let has_nmaprun = raw.contains("<nmaprun");
    let mut pos = 0usize;
    while let Some(start_rel) = raw[pos..].find("<host") {
        let start = pos + start_rel;
        let after = raw[start + 5..].as_bytes().first().copied().unwrap_or(b' ');
        if after != b' ' && after != b'>' && after != b'\t' && after != b'\n' {
            pos = start + 5;
            continue;
        }
        let Some(end_rel) = raw[start..].find("</host>") else {
            if s.events == 0 {
                anyhow::bail!("incomplete nmap host element");
            }
            s.truncated = true;
            return Ok(());
        };
        let host_xml = &raw[start..start + end_rel + 7];
        let h = parse_nmap_host_xml(host_xml);
        s.events += 1;
        s.add_nmap_host(&h);
        pos = start + end_rel + 7;
    }
    if !has_nmaprun {
        anyhow::bail!("no nmaprun element");
    }
    Ok(())
}

fn parse_nmap_host_xml(xml: &str) -> NmapHost {
    let mut h = NmapHost::default();
    let mut cur_port: Option<NmapPort> = None;
    let mut cur_extra: Option<NmapExtraPorts> = None;
    let mut in_cpe = false;

    let mut idx = 0;
    while let Some(lt) = xml[idx..].find('<') {
        let abs_lt = idx + lt;
        if in_cpe {
            let text = xml[idx..abs_lt].trim();
            if !text.is_empty() {
                if let Some(p) = cur_port.as_mut() {
                    p.cpes.push(text.to_string());
                }
            }
            in_cpe = false;
        }
        let Some(gt_rel) = xml[abs_lt..].find('>') else {
            break;
        };
        let abs_gt = abs_lt + gt_rel;
        let tag_body = xml[abs_lt + 1..abs_gt].trim();
        idx = abs_gt + 1;

        if tag_body.starts_with('/') {
            let name = tag_body[1..].trim();
            if name == "port" {
                if let Some(p) = cur_port.take() {
                    h.ports.push(p);
                }
            } else if name == "extraports" {
                if let Some(ep) = cur_extra.take() {
                    h.extra_ports.push(ep);
                }
            }
            continue;
        }

        let self_closing = tag_body.ends_with('/');
        let tag_name = tag_body
            .split(|c: char| c.is_whitespace() || c == '/')
            .next()
            .unwrap_or("");
        match tag_name {
            "status" => {
                h.status_state = xml_attr(tag_body, "state");
            }
            "address" => {
                h.addrs.push(NmapAddr {
                    addr: xml_attr(tag_body, "addr"),
                    addr_type: xml_attr(tag_body, "addrtype"),
                });
            }
            "hostname" => {
                h.names.push(NmapHostname {
                    name: xml_attr(tag_body, "name"),
                    name_type: xml_attr(tag_body, "type"),
                });
            }
            "port" => {
                let p = NmapPort {
                    proto: xml_attr(tag_body, "protocol"),
                    port_id: xml_attr(tag_body, "portid"),
                    ..Default::default()
                };
                if self_closing {
                    h.ports.push(p);
                } else {
                    cur_port = Some(p);
                }
            }
            "state" => {
                if let Some(p) = cur_port.as_mut() {
                    p.state = xml_attr(tag_body, "state");
                    p.reason = xml_attr(tag_body, "reason");
                }
            }
            "service" => {
                if let Some(p) = cur_port.as_mut() {
                    p.svc_name = xml_attr(tag_body, "name");
                    p.svc_product = xml_attr(tag_body, "product");
                    p.svc_version = xml_attr(tag_body, "version");
                    p.svc_tunnel = xml_attr(tag_body, "tunnel");
                }
            }
            "cpe" if !self_closing => {
                in_cpe = true;
            }
            "extraports" => {
                let ep = NmapExtraPorts {
                    state: xml_attr(tag_body, "state"),
                    count: xml_attr(tag_body, "count").parse().unwrap_or(0),
                    reasons: Vec::new(),
                };
                if self_closing {
                    h.extra_ports.push(ep);
                } else {
                    cur_extra = Some(ep);
                }
            }
            "extrareasons" => {
                if let Some(ep) = cur_extra.as_mut() {
                    ep.reasons.push(NmapExtraReason {
                        reason: xml_attr(tag_body, "reason"),
                        count: xml_attr(tag_body, "count").parse().unwrap_or(0),
                    });
                }
            }
            "osmatch" => {
                h.os.push(NmapOS {
                    name: xml_attr(tag_body, "name"),
                    accuracy: xml_attr(tag_body, "accuracy"),
                });
            }
            _ => {}
        }
    }
    h
}

pub fn nmap_web_scheme(name: &str, tunnel: &str) -> &'static str {
    match name {
        "http" | "http-alt" | "http-proxy" => {
            if tunnel == "ssl" {
                "https"
            } else {
                "http"
            }
        }
        "https" | "https-alt" => "https",
        _ => "",
    }
}

fn classify_nmap_filtered_reason(raw: &str) -> (&'static str, bool) {
    let key = raw.trim().to_ascii_lowercase();
    match key.as_str() {
        "net-unreach" | "net-unreaches" => ("net-unreach", true),
        "host-unreach" | "host-unreaches" => ("host-unreach", true),
        "proto-unreach" | "proto-unreaches" => ("proto-unreach", true),
        "admin-prohibited" | "admin-prohibiteds" => ("admin-prohibited", true),
        "net-prohibited" | "net-prohibiteds" => ("net-prohibited", true),
        "host-prohibited" | "host-prohibiteds" => ("host-prohibited", true),
        "comm-prohibited" | "comm-prohibiteds" => ("comm-prohibited", true),
        "no-route" | "no-routes" => ("no-route", true),
        "no-response" | "no-responses" => ("no-response", false),
        "ttl-exceeded" | "ttl-exceededs" => ("ttl-exceeded", false),
        _ => ("", false),
    }
}

fn is_filtered_nmap_state(state: &str) -> bool {
    state == "filtered" || state == "open|filtered"
}

fn is_reached_nmap_state(state: &str) -> bool {
    state == "closed" || state == "unfiltered"
}

fn clamp_nmap_add(cur: usize, add: usize) -> usize {
    cur.saturating_add(add.min(NMAP_MAX_PORT_COUNT))
        .min(NMAP_MAX_PORT_COUNT)
}

fn format_nmap_reasons(reasons: &[String]) -> String {
    if reasons.is_empty() {
        return String::new();
    }
    if reasons.len() <= NMAP_SUMMARY_REASON_MAX {
        return format!(": {}", reasons.join(", "));
    }
    format!(
        ": {} and {} more",
        reasons[..NMAP_SUMMARY_REASON_MAX].join(", "),
        reasons.len() - NMAP_SUMMARY_REASON_MAX
    )
}

impl ApexScanIngest {
    pub fn add_nmap_host(&mut self, h: &NmapHost) {
        if h.status_state != "up" || self.full() {
            return;
        }
        let mut ip = String::new();
        for a in &h.addrs {
            if ip.is_empty()
                && (a.addr_type == "ipv4" || a.addr_type == "ipv6")
                && a.addr.parse::<IpAddr>().is_ok()
            {
                ip = scan_host(&a.addr);
            }
        }
        if ip.is_empty() {
            self.skipped += 1;
            return;
        }
        self.hosts.insert(ip.clone());
        let mut bound = Vec::new();
        for n in &h.names {
            let hn = scan_host(&n.name);
            if n.name_type == "user" && !hn.is_empty() && hn.parse::<IpAddr>().is_err() {
                bound.push(hn);
            }
        }

        let mut open = Vec::new();
        let mut list = Vec::new();
        let mut ports_detail = Vec::new();
        let mut seen_ports = HashSet::new();
        let mut filtered_count = 0usize;
        let mut reached_count = 0usize;
        let mut unreach_count = 0usize;
        let mut reason_set = BTreeSet::new();
        let mut raw_reason_set = BTreeSet::new();

        let mut record_filtered = |raw: &str, count: usize| {
            let (canon, unreach) = classify_nmap_filtered_reason(raw);
            if !canon.is_empty() {
                reason_set.insert(canon.to_string());
                if unreach {
                    unreach_count = clamp_nmap_add(unreach_count, count);
                }
                return;
            }
            let trimmed: String = raw.trim().chars().take(NMAP_RAW_REASON_MAX_LEN).collect();
            if !trimmed.is_empty() && raw_reason_set.len() < NMAP_RAW_REASON_MAX {
                raw_reason_set.insert(trimmed);
            }
        };

        for p in &h.ports {
            let Ok(port) = p.port_id.parse::<i32>() else {
                continue;
            };
            if !(1..=65535).contains(&port)
                || !matches!(p.proto.as_str(), "tcp" | "udp" | "sctp")
            {
                continue;
            }
            if !seen_ports.insert((p.proto.clone(), port)) {
                continue;
            }
            if is_reached_nmap_state(&p.state) {
                reached_count = clamp_nmap_add(reached_count, 1);
                continue;
            }
            if is_filtered_nmap_state(&p.state) {
                filtered_count = clamp_nmap_add(filtered_count, 1);
                record_filtered(&p.reason, 1);
                continue;
            }
            if p.state != "open" {
                continue;
            }
            let mut name = bbot_token(&p.svc_name);
            if name.is_empty() {
                name = "unknown".to_string();
            }
            self.ports += 1;
            let pp = format!("{}/{}", port, p.proto);
            list.push(pp.clone());
            open.push(ApexPortService {
                port,
                service: name.clone(),
            });
            ports_detail.push(json!({
                "port": pp,
                "service": p.svc_name,
                "product": p.svc_product,
                "version": p.svc_version,
                "tunnel": p.svc_tunnel,
                "cpe": p.cpes,
            }));
            self.note("ports", format!("{} {} {}", ip, pp, name));
            let scheme = nmap_web_scheme(&name, &p.svc_tunnel);
            if !scheme.is_empty() && p.proto == "tcp" {
                let host_port = if ip.contains(':') {
                    format!("[{}]:{}", ip, port)
                } else {
                    format!("{}:{}", ip, port)
                };
                let u = format!("{}://{}", scheme, host_port);
                self.urls.insert(u.clone());
                self.note("urls", u.clone());
                self.assets.push(ApexAssetInputItem {
                    item_type: "service".to_string(),
                    url: u,
                    ip: ip.clone(),
                    ..Default::default()
                });
            } else {
                self.assets.push(ApexAssetInputItem {
                    item_type: "service".to_string(),
                    ip: ip.clone(),
                    port,
                    service_name: name,
                    ..Default::default()
                });
            }
        }

        for ep in &h.extra_ports {
            if ep.count == 0 {
                continue;
            }
            if is_reached_nmap_state(&ep.state) {
                reached_count = clamp_nmap_add(reached_count, ep.count);
                continue;
            }
            if !is_filtered_nmap_state(&ep.state) {
                continue;
            }
            filtered_count = clamp_nmap_add(filtered_count, ep.count);
            for er in &ep.reasons {
                if er.count > 0 {
                    record_filtered(&er.reason, er.count);
                }
            }
        }

        let reasons: Vec<String> = reason_set.into_iter().collect();
        let raw_reasons: Vec<String> = raw_reason_set.into_iter().collect();

        let hostnames_json: Vec<Value> = h
            .names
            .iter()
            .map(|n| json!({"name": n.name, "type": n.name_type}))
            .collect();
        let os_json: Vec<Value> = h
            .os
            .iter()
            .map(|o| json!({"name": o.name, "accuracy": o.accuracy}))
            .collect();

        let mut detail = Map::new();
        detail.insert("ip".to_string(), json!(ip));
        detail.insert("hostnames".to_string(), json!(hostnames_json));
        detail.insert("os".to_string(), json!(os_json));
        detail.insert("ports".to_string(), json!(ports_detail));
        if filtered_count > 0 {
            detail.insert("filtered_ports".to_string(), json!(filtered_count));
            if !reasons.is_empty() {
                detail.insert("filtered_reasons".to_string(), json!(reasons));
            }
            if !raw_reasons.is_empty() {
                detail.insert("raw_filtered_reasons".to_string(), json!(raw_reasons));
            }
        }

        let inconclusive = list.is_empty() && reached_count == 0 && unreach_count > 0;
        let summary = if inconclusive {
            let suffix = format_nmap_reasons(&reasons);
            self.note(
                "hosts",
                format!(
                    "{} (scan inconclusive: 0 open ports, {} filtered{})",
                    ip, filtered_count, suffix
                ),
            );
            format!(
                "nmap: host {} scan inconclusive (0 open ports; {} filtered{})",
                ip, filtered_count, suffix
            )
        } else {
            self.assets.push(ApexAssetInputItem {
                item_type: "ip".to_string(),
                ip: ip.clone(),
                bound_domains: bound,
                open_ports: open,
                ..Default::default()
            });
            self.note("hosts", format!("{} ({} open ports)", ip, list.len()));
            let shown_len = list.len().min(50);
            let mut s = format!(
                "nmap: host {} has {} open ports: {}",
                ip,
                list.len(),
                list[..shown_len].join(", ")
            );
            if list.len() > shown_len {
                s.push_str(&format!(" and {} more", list.len() - shown_len));
            }
            s
        };
        self.fact(summary, &Value::Object(detail));
    }
}

// ---- nuclei -jsonl ----

impl ApexScanIngest {
    pub fn add_nuclei(&mut self, line: &[u8]) {
        if self.full() {
            return;
        }
        let Ok(v) = serde_json::from_slice::<Value>(line) else {
            self.skipped += 1;
            return;
        };
        let template_id = v.get("template-id").and_then(|x| x.as_str()).unwrap_or("");
        let raw_host = v.get("host").and_then(|x| x.as_str()).unwrap_or("");
        let matched_at = v.get("matched-at").and_then(|x| x.as_str()).unwrap_or("");
        let mut host = scan_host_of(raw_host);
        if host.is_empty() {
            host = scan_host_of(matched_at);
        }
        let tid = bbot_token(template_id);
        if tid.is_empty() || host.is_empty() {
            self.skipped += 1;
            return;
        }
        let raw_sev = v
            .get("info")
            .and_then(|i| i.get("severity"))
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let sev = match raw_sev.as_str() {
            "info" | "low" | "medium" | "high" | "critical" => raw_sev,
            _ => "unknown".to_string(),
        };
        self.events += 1;
        self.hosts.insert(host.clone());
        let (mu, _) = scan_url(matched_at);
        if !mu.is_empty() {
            self.urls.insert(mu);
        }
        let (hu, _) = scan_url(raw_host);
        if !hu.is_empty() {
            self.assets.push(ApexAssetInputItem {
                item_type: "service".to_string(),
                url: hu,
                ..Default::default()
            });
        } else if host.parse::<IpAddr>().is_ok() {
            self.assets.push(ApexAssetInputItem {
                item_type: "ip".to_string(),
                ip: host.clone(),
                ..Default::default()
            });
        } else {
            self.assets.push(ApexAssetInputItem {
                item_type: "subdomain".to_string(),
                domain: host.clone(),
                ..Default::default()
            });
        }
        self.note("results", format!("{} ({}) on {}", tid, sev, host));
        let info_name = v
            .get("info")
            .and_then(|i| i.get("name"))
            .and_then(|x| x.as_str())
            .unwrap_or("");
        let matcher_name = v
            .get("matcher-name")
            .and_then(|x| x.as_str())
            .unwrap_or("");
        let extracted = v
            .get("extracted-results")
            .cloned()
            .unwrap_or(Value::Null);
        self.fact(
            format!(
                "nuclei: template {} (severity {}) matched on {}; unverified scanner result",
                tid, sev, host
            ),
            &json!({
                "name": info_name,
                "host": strip_userinfo(raw_host),
                "matched_at": strip_userinfo(matched_at),
                "matcher_name": matcher_name,
                "extracted_results": extracted,
            }),
        );
    }

    // ---- httpx -json ----

    pub fn add_httpx(&mut self, line: &[u8]) {
        if self.full() {
            return;
        }
        let Ok(v) = serde_json::from_slice::<Value>(line) else {
            self.skipped += 1;
            return;
        };
        let raw_url = v.get("url").and_then(|x| x.as_str()).unwrap_or("");
        let (u, host) = scan_url(raw_url);
        if u.is_empty() {
            self.skipped += 1;
            return;
        }
        self.events += 1;
        self.hosts.insert(host);
        self.urls.insert(u.clone());

        let title = v.get("title").and_then(|x| x.as_str()).unwrap_or("");
        let tech: Vec<String> = v
            .get("tech")
            .and_then(|x| x.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|t| t.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        let status_code = v
            .get("status_code")
            .and_then(|x| x.as_i64())
            .map(|x| x as i32)
            .filter(|&x| x > 0);
        let content_length = v
            .get("content_length")
            .and_then(|x| x.as_i64())
            .filter(|&x| x > 0);
        let raw_ip = v.get("ip").and_then(|x| x.as_str()).unwrap_or("");
        let raw_host = v.get("host").and_then(|x| x.as_str()).unwrap_or("");
        let mut ip = String::new();
        for c in [raw_ip, raw_host] {
            if let Ok(parsed) = c.trim().parse::<IpAddr>() {
                ip = parsed.to_string();
                break;
            }
        }
        self.assets.push(ApexAssetInputItem {
            item_type: "service".to_string(),
            url: u.clone(),
            ip,
            page_title: title.to_string(),
            technologies: tech.clone(),
            status_code,
            content_length,
            ..Default::default()
        });
        let sc = status_code.unwrap_or(0);
        self.note("urls", format!("{} {}", u, sc));
        let webserver = v.get("webserver").and_then(|x| x.as_str()).unwrap_or("");
        let tls = v.get("tls").cloned().unwrap_or(Value::Null);
        self.fact(
            format!("httpx: {} responded with status {}", u, sc),
            &json!({
                "title": title,
                "tech": tech,
                "webserver": webserver,
                "content_length": content_length.unwrap_or(0),
                "host": strip_userinfo(raw_host),
                "ip": raw_ip,
                "tls": tls,
            }),
        );
    }

    // ---- ffuf -of json ----

    pub fn add_ffuf(&mut self, v: &Value) {
        if self.full() {
            return;
        }
        let raw_url = v.get("url").and_then(|x| x.as_str()).unwrap_or("");
        let (u, host) = scan_url(raw_url);
        if u.is_empty() {
            self.skipped += 1;
            return;
        }
        self.events += 1;
        self.hosts.insert(host);
        self.urls.insert(u.clone());
        let status = v
            .get("status")
            .and_then(|x| x.as_i64())
            .map(|x| x as i32)
            .filter(|&x| x > 0);
        let length = v
            .get("length")
            .and_then(|x| x.as_i64())
            .filter(|&x| x > 0);
        let words = v.get("words").and_then(|x| x.as_i64()).unwrap_or(0);
        let lines = v.get("lines").and_then(|x| x.as_i64()).unwrap_or(0);
        let redirect = v
            .get("redirectlocation")
            .and_then(|x| x.as_str())
            .unwrap_or("");
        let input_val = v.get("input").cloned().unwrap_or(Value::Null);

        self.assets.push(ApexAssetInputItem {
            item_type: "service".to_string(),
            url: u.clone(),
            status_code: status,
            content_length: length,
            ..Default::default()
        });
        let st = status.unwrap_or(0);
        let len = length.unwrap_or(0);
        self.note("urls", format!("{} {}", u, st));
        self.fact(
            format!(
                "ffuf: {} returned status {}, {} bytes, {} words, {} lines",
                u, st, len, words, lines
            ),
            &json!({
                "input": input_val,
                "redirectlocation": strip_userinfo(redirect),
            }),
        );
    }
}

pub fn read_ffuf_json<R: Read>(mut reader: R, s: &mut ApexScanIngest) -> anyhow::Result<()> {
    let mut buf = String::new();
    reader.read_to_string(&mut buf)?;
    match serde_json::from_str::<Value>(&buf) {
        Ok(val) => {
            let Some(obj) = val.as_object() else {
                anyhow::bail!("not a JSON object");
            };
            let Some(results) = obj.get("results").and_then(|x| x.as_array()) else {
                anyhow::bail!("results is not an array");
            };
            for item in results {
                s.add_ffuf(item);
            }
            Ok(())
        }
        Err(_) => {
            // Partial / truncated JSON: recover complete result objects inside "results": [...]
            let Some(res_pos) = buf.find("\"results\"") else {
                anyhow::bail!("not a JSON object");
            };
            let Some(arr_start) = buf[res_pos..].find('[') else {
                anyhow::bail!("results is not an array");
            };
            s.truncated = true;
            let rest = &buf[res_pos + arr_start + 1..];
            let mut depth = 0i32;
            let mut in_str = false;
            let mut esc = false;
            let mut obj_start = None;
            for (idx, ch) in rest.char_indices() {
                if in_str {
                    if esc {
                        esc = false;
                    } else if ch == '\\' {
                        esc = true;
                    } else if ch == '"' {
                        in_str = false;
                    }
                    continue;
                }
                match ch {
                    '"' => in_str = true,
                    '{' => {
                        if depth == 0 {
                            obj_start = Some(idx);
                        }
                        depth += 1;
                    }
                    '}' => {
                        depth -= 1;
                        if depth == 0 {
                            if let Some(st) = obj_start.take() {
                                if let Ok(v) = serde_json::from_str::<Value>(&rest[st..=idx]) {
                                    s.add_ffuf(&v);
                                }
                            }
                        }
                    }
                    ']' if depth == 0 => break,
                    _ => {}
                }
            }
            Ok(())
        }
    }
}
