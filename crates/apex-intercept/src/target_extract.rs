use crate::target::{normalize_host, normalize_target, valid_hostname, Target, TARGET_CIDR, TARGET_DOMAIN, TARGET_IP};
use ipnet::IpNet;
use regex::bytes::Regex as BytesRegex;
use serde::Deserialize;
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::LazyLock;

const EXECUTE_EXTRA_TOOL: &str = "ExecuteExtraTool";

static NO_TARGET_TOOLS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    HashSet::from([
        "web_search",
        "network_access",
        "Read",
        "Write",
        "Edit",
        "MultiEdit",
        "LS",
        "Glob",
        "Grep",
        "TodoWrite",
        "sleep",
        "TaskOutput",
        "TaskStop",
        "TaskList",
        "report_planning_wait",
        "list_planning_continuations",
        "get_intent_context",
        "graph_overview",
        "lease_status",
        "wait_for_lease",
        "task_brief",
        "list_findings",
        "list_facts",
        "node_detail",
        "expand_digest",
        "get_worker_output",
        "get_worker_trace",
        "search_all_worker_traces",
        "add_hint",
        "add_intent",
        "upsert_hypothesis",
        "record_capability",
        "steer_work",
        "kill_work",
        "set_goals",
        "set_constraints",
        "list_goals",
        "prove_goal",
        "goal_met",
        "insert_assets",
        "add_company_scope",
        "add_task_scope",
        "list_assets",
        "list_untested_assets",
        "list_companies",
        "report_finding",
        "record_fact",
        "save_task_credential",
        "list_task_credentials",
        "ingest_bbot",
        "ingest_scan_output",
        "record_coverage",
        "knowledge_lookup",
        "list_tasks",
        "list_llm_profiles",
        "spawn_task",
        "pause_task",
        "get_task_graph",
        "list_task_findings",
        "add_task_hint",
        "get_task_worker_trace",
        "list_task_worker_traces",
        "search_task_worker_traces",
        "get_task_node_detail",
        "update_finding_report",
        "get_finding_traffic",
        "bind_finding_traffic",
        "get_finding_retest_context",
        "record_finding_retest_result",
        "delete_assets_by_host",
        "create_skill",
        "update_skill_file",
        "ghidra_status",
        "ghidra_analyze",
        "ghidra_job",
        "ghidra_functions",
        "ghidra_decompile",
        "ghidra_strings",
        "ghidra_attack_surface",
        "ask_operator",
        "traffic_search",
        "traffic_get",
        "traffic_blob",
        "traffic_messages",
    ])
});

pub fn extract_targets(tool_name: &str, input: &[u8]) -> Vec<Target> {
    extract_declared(tool_name, input).targets
}

pub fn unwrap_extra_tool(tool_name: &str, input: &[u8]) -> (String, Vec<u8>, bool) {
    if tool_name != EXECUTE_EXTRA_TOOL {
        return (tool_name.to_string(), input.to_vec(), false);
    }
    #[derive(Deserialize)]
    struct In {
        #[serde(default)]
        tool_name: String,
        #[serde(default)]
        params: Option<serde_json::Value>,
    }
    let Ok(in_val) = serde_json::from_slice::<In>(input) else {
        return (tool_name.to_string(), input.to_vec(), false);
    };
    if in_val.tool_name.is_empty() || in_val.tool_name == EXECUTE_EXTRA_TOOL {
        return (tool_name.to_string(), input.to_vec(), false);
    }
    let params = in_val
        .params
        .and_then(|p| serde_json::to_vec(&p).ok())
        .unwrap_or_default();
    (in_val.tool_name, params, true)
}

#[derive(Debug, Clone, Default)]
pub struct TargetList {
    pub targets: Vec<Target>,
    seen: HashSet<Target>,
    pub urls: Vec<String>,
}

impl TargetList {
    pub fn add(&mut self, t: Target) {
        if self.seen.insert(t.clone()) {
            self.targets.push(t);
        }
    }

    pub fn scan_strings(&mut self, input: &[u8]) {
        if let Ok(val) = serde_json::from_slice::<serde_json::Value>(input) {
            self.walk_json_strings(&val);
        }
    }

    fn walk_json_strings(&mut self, v: &serde_json::Value) {
        match v {
            serde_json::Value::String(s) => self.scan(s),
            serde_json::Value::Array(arr) => {
                for item in arr {
                    self.walk_json_strings(item);
                }
            }
            serde_json::Value::Object(map) => {
                for (k, val) in map {
                    self.scan(k);
                    self.walk_json_strings(val);
                }
            }
            _ => {}
        }
    }

    pub fn scan(&mut self, s: &str) {
        if s.is_empty() {
            return;
        }
        let bytes = s.as_bytes();
        let mut dot_count = 0usize;
        let mut colon_count = 0usize;
        let mut has_lbracket = false;
        let mut has_rbracket = false;
        let mut has_slash = false;
        let mut has_non_ascii = false;
        let mut has_digit = false;

        for &c in bytes {
            if c >= 0x80 {
                has_non_ascii = true;
            }
            if c.is_ascii_digit() {
                has_digit = true;
            }
            match c {
                b'.' => dot_count += 1,
                b':' => colon_count += 1,
                b'[' => has_lbracket = true,
                b']' => has_rbracket = true,
                b'/' => has_slash = true,
                _ => {}
            }
        }

        let can_url = colon_count > 0 && has_slash && s.contains("://");
        let can_bracket = has_lbracket && has_rbracket;
        let can_ipv6 = colon_count >= 2;
        let can_ipv4 = dot_count >= 3;
        let can_host_port =
            colon_count > 0 && (dot_count > 0 || has_non_ascii || contains_ascii_fold(s, "localhost:"));
        let can_dev_tcp = has_slash && contains_ascii_fold(s, "/dev/");
        let can_ipv4_forms = has_digit && (dot_count > 0 || colon_count > 0);

        if !can_url
            && !can_bracket
            && !can_ipv6
            && !can_ipv4
            && !can_host_port
            && !can_dev_tcp
            && !can_ipv4_forms
        {
            return;
        }

        let mut b = bytes.to_vec();
        let orig = if can_bracket { Some(bytes) } else { None };

        if can_url {
            let matches: Vec<(usize, usize, usize, usize, usize, usize)> = RE_URL
                .captures_iter(&b)
                .filter_map(|cap| {
                    let m0 = cap.get(0)?;
                    let m1 = cap.get(1)?;
                    let m2 = cap.get(2)?;
                    Some((m0.start(), m0.end(), m1.start(), m1.end(), m2.start(), m2.end()))
                })
                .collect();
            for (s0, e0, s1, e1, s2, e2) in matches {
                let scheme = String::from_utf8_lossy(&b[s1..e1]).into_owned();
                let auth = String::from_utf8_lossy(&b[s2..e2]).into_owned();
                let mut found = false;
                for host in url_hosts(&auth) {
                    let cand = format!("{}{}", scheme, host);
                    if let Some(t) = normalize_target(&cand) {
                        if t.kind != TARGET_DOMAIN || valid_hostname(&t.host) {
                            self.add(t);
                            found = true;
                        }
                    }
                }
                if found {
                    self.urls.push(s[s0..e0].to_string());
                }
                b[s0..s2].fill(b' ');
                b[e2..e0].fill(b' ');
                if found {
                    b[s0..e0].fill(b' ');
                }
            }
        }

        if can_bracket {
            let orig_bytes = orig.unwrap();
            let matches: Vec<(usize, usize, usize, usize, Option<(usize, usize)>)> = RE_BRACKETED
                .captures_iter(&b)
                .filter_map(|cap| {
                    let m0 = cap.get(0)?;
                    let m1 = cap.get(1)?;
                    let m2 = cap.get(2).map(|m| (m.start(), m.end()));
                    Some((m0.start(), m0.end(), m1.start(), m1.end(), m2))
                })
                .collect();
            for (s0, e0, s1, e1, port_span) in matches {
                if s0 > 0
                    && (is_word(orig_bytes[s0 - 1])
                        || orig_bytes[s0 - 1] == b']'
                        || orig_bytes[s0 - 1] == b')')
                {
                    b[s0..e0].fill(b' ');
                    continue;
                }
                let inner = std::str::from_utf8(&b[s1..e1]).unwrap_or("");
                let stripped = inner.split('%').next().unwrap_or(inner);
                let Ok(addr) = stripped.parse::<IpAddr>() else {
                    continue;
                };
                let unmapped = match addr {
                    IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
                    v4 => v4,
                };
                let mut port = 0;
                if let Some((ps, pe)) = port_span {
                    port = valid_port(std::str::from_utf8(&b[ps..pe]).unwrap_or(""));
                }
                self.add(Target {
                    kind: TARGET_IP.to_string(),
                    host: unmapped.to_string(),
                    port,
                });
                b[s0..e0].fill(b' ');
            }
        }

        if can_dev_tcp {
            let matches: Vec<(usize, usize, usize, usize, usize, usize)> = RE_DEV_TCP
                .captures_iter(&b)
                .filter_map(|cap| {
                    let m0 = cap.get(0)?;
                    let m1 = cap.get(1)?;
                    let m2 = cap.get(2)?;
                    Some((m0.start(), m0.end(), m1.start(), m1.end(), m2.start(), m2.end()))
                })
                .collect();
            for (s0, e0, s1, e1, s2, e2) in matches {
                let port = valid_port(std::str::from_utf8(&b[s2..e2]).unwrap_or(""));
                if port == 0 {
                    continue;
                }
                let host_raw = std::str::from_utf8(&b[s1..e1]).unwrap_or("");
                let Some((kind, host)) = normalize_host(host_raw, true) else {
                    continue;
                };
                if kind == TARGET_IP && host.starts_with("0.") {
                    continue;
                }
                self.add(Target { kind, host, port });
                b[s0..e0].fill(b' ');
            }
        }

        if can_ipv6 {
            let matches: Vec<(usize, usize)> = RE_IPV6
                .find_iter(&b)
                .map(|m| (m.start(), m.end()))
                .collect();
            for (start, end) in matches {
                if (start > 0 && is_word(b[start - 1]))
                    || (end < b.len() && (is_word(b[end]) || b[end] == b':'))
                {
                    continue;
                }
                let raw = std::str::from_utf8(&b[start..end]).unwrap_or("");
                let Some((kind, host)) = normalize_host(raw, false) else {
                    continue;
                };
                if kind == TARGET_DOMAIN || host == "::" {
                    continue;
                }
                self.add(Target {
                    kind,
                    host,
                    port: 0,
                });
                b[start..end].fill(b' ');
            }
        }

        if can_ipv4 {
            let matches: Vec<(usize, usize)> = RE_IPV4
                .find_iter(&b)
                .map(|m| (m.start(), m.end()))
                .collect();
            for (start, mut end) in matches {
                if start > 0 && (is_word(b[start - 1]) || b[start - 1] == b'.') {
                    continue;
                }
                let slice = &b[start..end];
                let sep_rel = slice.iter().position(|&c| c == b'/' || c == b':');
                if sep_rel.is_none() && has_version_prefix(&b, start) {
                    continue;
                }
                let addr_end = match sep_rel {
                    Some(rel) => start + rel,
                    None => end,
                };
                if !ends_token(&b, end) {
                    end = addr_end;
                    if !ends_token(&b, end) {
                        continue;
                    }
                }
                let addr_str = std::str::from_utf8(&b[start..addr_end]).unwrap_or("");
                let Ok(addr) = addr_str.parse::<IpAddr>() else {
                    continue;
                };
                let mut target = Target {
                    kind: TARGET_IP.to_string(),
                    host: addr.to_string(),
                    port: 0,
                };
                if end > addr_end {
                    let suffix = std::str::from_utf8(&b[addr_end + 1..end]).unwrap_or("");
                    match b[addr_end] {
                        b'/' => {
                            let cidr_str = std::str::from_utf8(&b[start..end]).unwrap_or("");
                            if let Ok(net) = cidr_str.parse::<IpNet>() {
                                target = Target {
                                    kind: TARGET_CIDR.to_string(),
                                    host: net.trunc().to_string(),
                                    port: 0,
                                };
                            }
                        }
                        b':' => {
                            target.port = valid_port(suffix);
                        }
                        _ => {}
                    }
                }
                self.add(target);
                b[start..end].fill(b' ');
            }
        }

        if can_ipv4_forms {
            let matches: Vec<(usize, usize)> = RE_IPV4_FORMS
                .find_iter(&b)
                .map(|m| (m.start(), m.end()))
                .collect();
            for (start, end) in matches {
                if start > 0 {
                    let prev = b[start - 1];
                    if is_word(prev) || prev == b'.' || prev == b':' || prev == b'\\' {
                        continue;
                    }
                    if prev == b'-' && has_version_prefix(&b, start) {
                        continue;
                    }
                    if prev == b'/' && (start < 2 || b[start - 2] != b'/') {
                        continue;
                    }
                }
                if !ends_token(&b, end) || (end < b.len() && b[end] == b':') {
                    continue;
                }
                let full = std::str::from_utf8(&b[start..end]).unwrap_or("");
                let (host, port, has_port) = match full.split_once(':') {
                    Some((h, p)) => (h, p, true),
                    None => (full, "", false),
                };
                if !has_port && host.matches('.').count() != 3 {
                    continue;
                }
                let Some((kind, addr)) = normalize_host(host, true) else {
                    continue;
                };
                if kind != TARGET_IP || addr.starts_with("0.") {
                    continue;
                }
                let mut t = Target {
                    kind: TARGET_IP.to_string(),
                    host: addr,
                    port: 0,
                };
                if has_port {
                    let vp = valid_port(port);
                    if vp == 0 {
                        continue;
                    }
                    t.port = vp;
                }
                self.add(t);
                b[start..end].fill(b' ');
            }
        }

        if can_host_port {
            let matches: Vec<(usize, usize)> = RE_HOST_PORT
                .find_iter(&b)
                .map(|m| (m.start(), m.end()))
                .collect();
            for (start, end) in matches {
                if start > 0
                    && (is_word(b[start - 1])
                        || matches!(b[start - 1], b'.' | b'-' | b'/' | b'\\'))
                {
                    continue;
                }
                if !ends_token(&b, end) {
                    continue;
                }
                let full = std::str::from_utf8(&b[start..end]).unwrap_or("");
                let Some((host_raw, port_raw)) = full.split_once(':') else {
                    continue;
                };
                let port = valid_port(port_raw);
                let Some((_, host)) = normalize_host(host_raw, false) else {
                    continue;
                };
                if port == 0 {
                    continue;
                }
                self.add(Target {
                    kind: TARGET_DOMAIN.to_string(),
                    host,
                    port,
                });
                b[start..end].fill(b' ');
            }
        }
    }
}

pub(crate) fn extract_declared(tool_name: &str, input: &[u8]) -> TargetList {
    let (tool_name, input_owned, unwrapped) = unwrap_extra_tool(tool_name, input);
    let input_ref = if unwrapped { input_owned.as_slice() } else { input };
    if NO_TARGET_TOOLS.contains(tool_name.as_str()) {
        return TargetList::default();
    }
    let mut out = TargetList::default();
    let fields = declared_fields(input_ref);
    match tool_name.as_str() {
        "WebFetch" => {
            if let Some(t) = normalize_target(&fields.url) {
                out.add(t);
                out.urls.push(fields.url.trim().to_string());
            }
        }
        "Bash" | "shell_open" | "Monitor" => {
            out.scan(&fields.command);
        }
        "shell_send" => {
            out.scan(&fields.text);
        }
        _ => {
            out.scan_strings(input_ref);
        }
    }
    out
}

#[derive(Deserialize, Default)]
struct DeclaredInput {
    #[serde(default)]
    url: String,
    #[serde(default)]
    command: String,
    #[serde(default)]
    text: String,
}

fn declared_fields(input: &[u8]) -> DeclaredInput {
    serde_json::from_slice(input).unwrap_or_default()
}

const SHELL_META: &[char] = &['|', ';', '&', '(', ')', '{', '}', ',', '\\'];

fn url_hosts(authority: &str) -> Vec<String> {
    let host = |s: &str| -> String {
        let s = match s.rfind('@') {
            Some(idx) => &s[idx + 1..],
            None => s,
        };
        match s.find(SHELL_META) {
            Some(idx) => s[..idx].to_string(),
            None => s.to_string(),
        }
    };
    let mut out = vec![host(authority)];
    if let Some(idx) = authority.find(SHELL_META) {
        out.push(host(&authority[..idx]));
        out.push(host(&authority.replace('\\', "")));
    }
    out
}

static RE_URL: LazyLock<BytesRegex> = LazyLock::new(|| {
    BytesRegex::new(r#"(?i)\b([a-z][a-z0-9+.\-]*://)([^\s/?#"'<>`]*)[^\s"'<>`]*"#).unwrap()
});
static RE_BRACKETED: LazyLock<BytesRegex> = LazyLock::new(|| {
    BytesRegex::new(r"\[([0-9A-Fa-f:.]+(?:%[\w.\-]+)?)\](?::(\d{1,5}))?").unwrap()
});
static RE_DEV_TCP: LazyLock<BytesRegex> =
    LazyLock::new(|| BytesRegex::new(r"(?i)/dev/(?:tcp|udp)/([\w.\-]+)/(\d{1,5})").unwrap());
static RE_IPV4_FORMS: LazyLock<BytesRegex> = LazyLock::new(|| {
    BytesRegex::new(r"(?i)(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}(?::\d{1,5})?").unwrap()
});
static RE_IPV4: LazyLock<BytesRegex> =
    LazyLock::new(|| BytesRegex::new(r"\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2}|:\d{1,5})?").unwrap());
static RE_IPV6: LazyLock<BytesRegex> = LazyLock::new(|| {
    BytesRegex::new(r"[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*(?:%[\w.\-]+)?(?:/\d{1,3})?")
        .unwrap()
});
static RE_HOST_PORT: LazyLock<BytesRegex> = LazyLock::new(|| {
    BytesRegex::new(r"(?i)(?:localhost|[a-z0-9_](?:[a-z0-9_\-]*[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_\-]*[a-z0-9_])?)*\.[a-z][a-z0-9\-]*[a-z0-9]):\d{1,5}").unwrap()
});

fn contains_ascii_fold(s: &str, needle: &str) -> bool {
    if needle.is_empty() || s.len() < needle.len() {
        return false;
    }
    let sb = s.as_bytes();
    let nb = needle.as_bytes();
    let first = nb[0];
    for i in 0..=(sb.len() - nb.len()) {
        if sb[i].to_ascii_lowercase() != first {
            continue;
        }
        if sb[i + 1..i + nb.len()]
            .iter()
            .zip(&nb[1..])
            .all(|(a, b)| a.to_ascii_lowercase() == *b)
        {
            return true;
        }
    }
    false
}

fn ends_token(b: &[u8], i: usize) -> bool {
    if i >= b.len() {
        return true;
    }
    if is_word(b[i]) {
        return false;
    }
    b[i] != b'.' || i + 1 >= b.len() || !is_word(b[i + 1])
}

fn is_word(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

fn has_version_prefix(b: &[u8], start: usize) -> bool {
    if start < 2 {
        return false;
    }
    let sep = b[start - 1];
    if sep != b'/' && sep != b'-' {
        return false;
    }
    let mut i = start as isize - 2;
    let mut has_letter = false;
    while i >= 0 && (is_word(b[i as usize]) || b[i as usize] == b'-' || b[i as usize] == b'.') {
        if b[i as usize].is_ascii_alphabetic() {
            has_letter = true;
        }
        i -= 1;
    }
    if !has_letter {
        return false;
    }
    version_boundary_ok(b, i)
}

fn version_boundary_ok(b: &[u8], mut i: isize) -> bool {
    while i >= 0 && (b[i as usize] == b'\'' || b[i as usize] == b'"') {
        i -= 1;
    }
    if i < 0 {
        return true;
    }
    matches!(
        b[i as usize],
        b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c | b'=' | b',' | b';'
    )
}

fn valid_port(s: &str) -> i32 {
    match s.parse::<i32>() {
        Ok(n) if (1..=65535).contains(&n) => n,
        _ => 0,
    }
}
