//! Command `apex-nmap` is installed as /usr/local/bin/nmap in the task worker
//! image, ahead of the stock /usr/bin/nmap on the worker PATH. The worker has no
//! default route: its only way out is the task egress proxy, which applies the
//! task scope, the never-list and the audit log.
//!
//! This command runs the TCP connect scan itself, one SOCKS5 CONNECT through the
//! task proxy named by ALL_PROXY per target and port, so the proxy still decides
//! every connection.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::env;
use std::fs;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use url::Url;

const MAX_PROBES: usize = 1024;
const DEFAULT_IN_FLIGHT: usize = 16;
const DEFAULT_TOP_PORTS: usize = 1000;
const LIST_THRESHOLD: usize = 25;
const STATE_OPEN: &str = "open";
const STATE_UNKNOWN: &str = "inconclusive";

const SUPPORTED_HELP: &str = "Supported: -sT -Pn -n -6 -p <ports> -oN <file> -oX <file> --open --reason -v -d -T<0-5> --max-rate <n> --max-retries <n> --unprivileged, and IP address or host name targets.";
const BYPASS_NOTE: &str = "Do not run /usr/bin/nmap instead: the worker has no direct route, so its filtered or net-unreach results are inconclusive, not evidence.";
const INCONCLUSIVE_NOTE: &str = "INCONCLUSIVE: these ports got no connection through the task proxy. The proxy refuses an out-of-scope or denylisted address, a closed port, a filtered port and an unreachable host alike, so they are unknown, not closed or filtered.";

#[derive(Debug, Clone)]
struct Config {
    probe_timeout: Duration,
    scan_budget: Duration,
    services_path: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            probe_timeout: Duration::from_secs(10),
            scan_budget: Duration::from_secs(300),
            services_path: "/usr/share/nmap/nmap-services".to_string(),
        }
    }
}

fn raw_mode_reason(opt: &str) -> Option<&'static str> {
    match opt {
        "-sS" => Some("raw TCP SYN scan"),
        "-sU" => Some("UDP scan"),
        "-sA" => Some("TCP ACK scan"),
        "-sW" => Some("TCP window scan"),
        "-sM" => Some("TCP Maimon scan"),
        "-sN" => Some("TCP null scan"),
        "-sF" => Some("TCP FIN scan"),
        "-sX" => Some("TCP Xmas scan"),
        "-sY" => Some("SCTP INIT scan"),
        "-sZ" => Some("SCTP COOKIE-ECHO scan"),
        "-sO" => Some("IP protocol scan"),
        "-sI" => Some("idle scan"),
        "-sn" | "-sP" => Some("ping scan (ICMP/ARP)"),
        "-PE" => Some("ICMP echo ping"),
        "-PP" => Some("ICMP timestamp ping"),
        "-PM" => Some("ICMP netmask ping"),
        "-PO" => Some("IP protocol ping"),
        "-PU" => Some("UDP ping"),
        "-PY" => Some("SCTP ping"),
        "-PS" => Some("TCP SYN ping"),
        "-PA" => Some("TCP ACK ping"),
        "-PR" => Some("ARP ping"),
        "-O" => Some("OS detection"),
        "-A" => Some("aggressive scan (OS detection, traceroute)"),
        "--traceroute" => Some("traceroute"),
        "--privileged" => Some("raw-socket mode"),
        "--send-eth" => Some("raw ethernet frames"),
        "--send-ip" => Some("raw IP packets"),
        _ => None,
    }
}

#[derive(Debug, Clone)]
struct Options {
    args: Vec<String>,
    ports: Vec<u16>,
    targets: Vec<String>,
    xml_path: String,
    normal_path: String,
    open_only: bool,
    in_flight: usize,
    max_rate: f64,
}

#[derive(Debug, Clone)]
struct ScanResult {
    target: String,
    port: u16,
    state: &'static str,
    reason: &'static str,
    proxy: bool,
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    let code = run(
        &args,
        &|k| env::var(k).ok(),
        &mut stdout,
        &mut stderr,
        &Config::default(),
    )
    .await;
    std::process::exit(code);
}

async fn run(
    args: &[String],
    getenv: &dyn Fn(&str) -> Option<String>,
    stdout: &mut dyn io::Write,
    stderr: &mut dyn io::Write,
    cfg: &Config,
) -> i32 {
    if args.is_empty()
        || matches!(
            args[0].as_str(),
            "-h" | "--help" | "-V" | "--version"
        )
    {
        let _ = writeln!(
            stdout,
            "nmap (APEX task-proxy TCP connect scan)\nRuns TCP connect scans through the task egress proxy (ALL_PROXY).\n{SUPPORTED_HELP}\n{BYPASS_NOTE}"
        );
        return 0;
    }

    let (services, top) = load_services(&cfg.services_path);
    let opts = match parse_args(args, &top) {
        Ok(o) => o,
        Err(err) => {
            let _ = writeln!(
                stderr,
                "nmap (APEX task-proxy scan): {err}\nNothing was scanned."
            );
            return 1;
        }
    };

    let proxy = match proxy_addr(getenv) {
        Ok(p) => p,
        Err(err) => {
            let msg = format!(
                "no task proxy path: {err}. No target was reached, so this scan is INCONCLUSIVE: it is not evidence that any port is closed or filtered or that no port is open. {BYPASS_NOTE}"
            );
            let _ = writeln!(stdout, "nmap (APEX task-proxy scan): {msg}");
            return 1;
        }
    };

    let start = Instant::now();
    let results = scan(&proxy, &opts, cfg).await;
    let reached_proxy = results.iter().any(|r| r.proxy);
    let normal = render_normal(
        &proxy,
        &opts,
        &results,
        &services,
        start.elapsed(),
        reached_proxy,
    );

    if opts.xml_path != "-" {
        let _ = stdout.write_all(normal.as_bytes());
    }
    if !opts.normal_path.is_empty()
        && opts.normal_path != "-"
        && let Err(err) = fs::write(&opts.normal_path, normal.as_bytes())
    {
        let _ = writeln!(
            stderr,
            "nmap (APEX task-proxy scan): write {}: {err}",
            opts.normal_path
        );
    }
    if !opts.xml_path.is_empty() {
        let raw = render_xml(&opts, &results, &services);
        if opts.xml_path == "-" {
            let _ = stdout.write_all(&raw);
        } else if let Err(err) = fs::write(&opts.xml_path, &raw) {
            let _ = writeln!(
                stderr,
                "nmap (APEX task-proxy scan): write {}: {err}",
                opts.xml_path
            );
        }
    }

    if !reached_proxy {
        if opts.xml_path == "-" {
            let _ = writeln!(
                stderr,
                "nmap (APEX task-proxy scan): the task proxy {proxy} was not reached; the result is INCONCLUSIVE."
            );
        }
        return 1;
    }
    0
}

fn unsupported(opt: &str) -> String {
    let mut what = raw_mode_reason(opt);
    if what.is_none()
        && opt.len() > 3
        && (opt.starts_with("-P") || opt.starts_with("-s"))
    {
        what = raw_mode_reason(&opt[..3]);
    }
    if let Some(w) = what {
        return format!(
            "{opt} ({w}) is unsupported in the task worker: it needs raw packets or ICMP, and the worker has no raw-socket capability and no direct route. Raw SYN, UDP, ICMP and other raw-packet scans are unsupported; a TCP connect scan (-sT) runs through the task proxy. {BYPASS_NOTE}"
        );
    }
    format!("option {opt} is not supported by the task-proxy scan. {SUPPORTED_HELP} {BYPASS_NOTE}")
}

fn take_opt_val(
    args: &[String],
    i: &mut usize,
    opt: &str,
    attached: &str,
) -> Result<String, String> {
    if !attached.is_empty() {
        return Ok(attached.to_string());
    }
    if *i + 1 >= args.len() {
        return Err(format!("option {opt} needs a value"));
    }
    *i += 1;
    Ok(args[*i].clone())
}

fn parse_args(args: &[String], top: &[u16]) -> Result<Options, String> {
    let mut o = Options {
        args: args.to_vec(),
        ports: Vec::new(),
        targets: Vec::new(),
        xml_path: String::new(),
        normal_path: String::new(),
        open_only: false,
        in_flight: DEFAULT_IN_FLIGHT,
        max_rate: 0.0,
    };
    let mut ports_set = false;
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if !a.starts_with('-') || a == "-" {
            check_target(a)?;
            o.targets.push(a.clone());
            i += 1;
            continue;
        }
        let (name, attached) = if a.starts_with("--") {
            match a.split_once('=') {
                Some((n, att)) => (n, att),
                None => (a.as_str(), ""),
            }
        } else {
            (a.as_str(), "")
        };

        if matches!(
            name,
            "-sT" | "-Pn" | "-n" | "--open" | "--reason" | "--unprivileged" | "-6"
        ) || (name.len() > 1
            && (name.chars().all(|c| c == '-' || c == 'v')
                || name.chars().all(|c| c == '-' || c == 'd')))
        {
            if name == "--open" {
                o.open_only = true;
            }
        } else if name == "--max-retries" {
            let v = take_opt_val(args, &mut i, name, attached)?;
            match v.parse::<i64>() {
                Ok(n) if n >= 0 => {}
                _ => return Err(format!("invalid --max-retries {v:?}")),
            }
        } else if name == "--max-rate" {
            let v = take_opt_val(args, &mut i, name, attached)?;
            let r: f64 = v
                .parse()
                .map_err(|_| format!("invalid --max-rate {v:?}"))?;
            if r <= 0.0 || r > 1e6 || r.is_nan() {
                return Err(format!("invalid --max-rate {v:?}"));
            }
            o.max_rate = r;
        } else if let Some(rest) = name.strip_prefix("-T") {
            let v = take_opt_val(args, &mut i, "-T", rest)?;
            let n = match v.to_ascii_lowercase().as_str() {
                "0" | "paranoid" => 0,
                "1" | "sneaky" => 1,
                "2" | "polite" => 2,
                "3" | "normal" => 3,
                "4" | "aggressive" => 4,
                "5" | "insane" => 5,
                _ => return Err(format!("invalid timing template -T{v}")),
            };
            o.in_flight = if n <= 2 { 1 } else { DEFAULT_IN_FLIGHT };
        } else if let Some(rest) = name.strip_prefix("-p") {
            let v = take_opt_val(args, &mut i, "-p", rest)?;
            o.ports = parse_ports(&v)?;
            ports_set = true;
        } else if name.starts_with("-oX") || name.starts_with("-oN") {
            let opt = &name[..3];
            let att = &name[3..];
            let v = take_opt_val(args, &mut i, opt, att)?;
            if opt == "-oX" {
                o.xml_path = v;
            } else {
                o.normal_path = v;
            }
        } else {
            return Err(unsupported(name));
        }
        i += 1;
    }

    if o.targets.is_empty() {
        return Err("no target given".to_string());
    }
    if !ports_set {
        if top.is_empty() {
            return Err(format!(
                "no port list: give the ports with -p (at most {MAX_PROBES} connections per run)"
            ));
        }
        o.ports = top.to_vec();
        o.ports.sort_unstable();
    }
    o.targets = dedupe(o.targets);
    let total = o.targets.len() * o.ports.len();
    if total > MAX_PROBES {
        return Err(format!(
            "the scan would open {total} connections through the task proxy; the limit is {MAX_PROBES} per run: scan fewer ports or targets per run"
        ));
    }
    Ok(o)
}

fn dedupe(input: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(input.len());
    for s in input {
        if seen.insert(s.clone()) {
            out.push(s);
        }
    }
    out
}

fn check_target(t: &str) -> Result<(), String> {
    if !t.contains('%') && t.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    let mut letter = false;
    for c in t.chars() {
        match c {
            'a'..='z' | 'A'..='Z' => letter = true,
            '0'..='9' | '.' | '-' | '_' => {}
            _ => {
                return Err(format!(
                    "target {t:?} is not supported by the task-proxy scan: give single IP addresses or host names, not ranges, CIDR blocks or wildcards"
                ));
            }
        }
    }
    if !letter || t.len() > 253 || t.starts_with('-') {
        return Err(format!(
            "target {t:?} is not supported by the task-proxy scan: give single IP addresses or host names, not ranges, CIDR blocks or wildcards"
        ));
    }
    Ok(())
}

fn parse_ports(spec: &str) -> Result<Vec<u16>, String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for raw_part in spec.split(',') {
        let mut part = raw_part.trim();
        if let Some(p) = part.strip_prefix("T:") {
            part = p;
        } else if part.len() > 1 && part.as_bytes()[1] == b':' {
            return Err(format!(
                "port spec {part:?} is unsupported in the task worker: only TCP ports scan through the task proxy (UDP and SCTP need raw packets)"
            ));
        }
        let (mut lo, mut hi, is_range) = match part.split_once('-') {
            Some((a, b)) => (a, b, true),
            None => (part, part, false),
        };
        if is_range && lo.is_empty() {
            lo = "1";
        }
        if is_range && hi.is_empty() {
            hi = "65535";
        }
        let a: i32 = lo.parse().map_err(|_| {
            format!("invalid port spec {part:?}: use numbers and ranges such as 22,80,8000-8100")
        })?;
        let b: i32 = hi.parse().map_err(|_| {
            format!("invalid port spec {part:?}: use numbers and ranges such as 22,80,8000-8100")
        })?;
        if a < 1 || b > 65535 || a > b {
            return Err(format!(
                "invalid port spec {part:?}: use numbers and ranges such as 22,80,8000-8100"
            ));
        }
        if (b - a) as usize >= MAX_PROBES {
            return Err(format!(
                "port range {part:?} is more than {MAX_PROBES} ports; the limit is {MAX_PROBES} connections per run"
            ));
        }
        for p in a..=b {
            let p = p as u16;
            if seen.insert(p) {
                out.push(p);
            }
        }
    }
    out.sort_unstable();
    Ok(out)
}

fn load_services(path: &str) -> (HashMap<u16, String>, Vec<u16>) {
    let Ok(raw) = fs::read_to_string(path) else {
        return (HashMap::new(), Vec::new());
    };
    let mut names: HashMap<u16, String> = HashMap::new();
    let mut all: Vec<(u16, f64)> = Vec::new();
    for line in raw.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 3 || fields[0].starts_with('#') {
            continue;
        }
        let Some(ps) = fields[1].strip_suffix("/tcp") else {
            continue;
        };
        let Ok(port) = ps.parse::<u16>() else {
            continue;
        };
        if port == 0 {
            continue;
        }
        let freq: f64 = fields[2].parse().unwrap_or(0.0);
        if !names.contains_key(&port) {
            names.insert(port, fields[0].to_string());
            all.push((port, freq));
        }
    }
    all.sort_by(|a, b| b.1.total_cmp(&a.1));
    let top = all
        .into_iter()
        .take(DEFAULT_TOP_PORTS)
        .map(|(p, _)| p)
        .collect();
    (names, top)
}

fn proxy_addr(getenv: &dyn Fn(&str) -> Option<String>) -> Result<String, String> {
    let raw = getenv("ALL_PROXY")
        .or_else(|| getenv("all_proxy"))
        .unwrap_or_default();
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("ALL_PROXY is not set".to_string());
    }
    let u = Url::parse(raw).map_err(|_| "ALL_PROXY is not a socks5h://host:port address".to_string())?;
    let Some(host) = u.host_str() else {
        return Err("ALL_PROXY is not a socks5h://host:port address".to_string());
    };
    if host.is_empty() {
        return Err("ALL_PROXY is not a socks5h://host:port address".to_string());
    }
    let scheme = u.scheme().to_ascii_lowercase();
    if scheme != "socks5h" && scheme != "socks5" {
        return Err(format!("ALL_PROXY scheme {:?} is not socks5h", u.scheme()));
    }
    let port = u.port().unwrap_or(1080);
    if host.contains(':') && !host.starts_with('[') {
        Ok(format!("[{host}]:{port}"))
    } else {
        Ok(format!("{host}:{port}"))
    }
}

async fn scan(proxy: &str, o: &Options, cfg: &Config) -> Vec<ScanResult> {
    let mut jobs = Vec::with_capacity(o.targets.len() * o.ports.len());
    for t in &o.targets {
        for &p in &o.ports {
            jobs.push(ScanResult {
                target: t.clone(),
                port: p,
                state: STATE_UNKNOWN,
                reason: "not-scanned",
                proxy: false,
            });
        }
    }

    let deadline = tokio::time::Instant::now() + cfg.scan_budget;
    let interval = if o.max_rate > 0.0 {
        Some(Duration::from_secs_f64(1.0 / o.max_rate))
    } else {
        None
    };

    let sem = Arc::new(Semaphore::new(o.in_flight));
    let mut handles = Vec::with_capacity(jobs.len());
    let mut next = tokio::time::Instant::now();

    for (idx, job) in jobs.iter().enumerate() {
        if let Some(iv) = interval {
            let now = tokio::time::Instant::now();
            if next > now {
                let wait_until = next.min(deadline);
                tokio::time::sleep_until(wait_until).await;
            }
            next = tokio::time::Instant::now() + iv;
        }

        let permit = match tokio::time::timeout_at(deadline, sem.clone().acquire_owned()).await {
            Ok(Ok(p)) => p,
            _ => break,
        };
        if tokio::time::Instant::now() >= deadline {
            drop(permit);
            break;
        }

        let proxy_s = proxy.to_string();
        let target_s = job.target.clone();
        let port = job.port;
        let probe_timeout = cfg.probe_timeout;

        handles.push(tokio::spawn(async move {
            let _permit = permit;
            let (state, reason, reached) =
                probe(deadline, probe_timeout, &proxy_s, &target_s, port).await;
            (idx, state, reason, reached)
        }));
    }

    for h in handles {
        if let Ok((idx, state, reason, reached)) = h.await {
            jobs[idx].state = state;
            jobs[idx].reason = reason;
            jobs[idx].proxy = reached;
        }
    }

    jobs
}

async fn probe(
    scan_deadline: tokio::time::Instant,
    probe_timeout: Duration,
    proxy: &str,
    target: &str,
    port: u16,
) -> (&'static str, &'static str, bool) {
    let p_deadline = (tokio::time::Instant::now() + probe_timeout).min(scan_deadline);
    let mut stream = match tokio::time::timeout_at(p_deadline, TcpStream::connect(proxy)).await {
        Ok(Ok(s)) => s,
        Ok(Err(_)) => return (STATE_UNKNOWN, "proxy-unreachable", false),
        Err(_) => {
            if tokio::time::Instant::now() >= scan_deadline {
                return (STATE_UNKNOWN, "time-limit", false);
            }
            return (STATE_UNKNOWN, "proxy-timeout", false);
        }
    };

    let io_res = tokio::time::timeout_at(p_deadline, async {
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
        let mut greeting = [0u8; 2];
        stream.read_exact(&mut greeting).await?;
        if greeting[0] != 0x05 || greeting[1] != 0x00 {
            return Ok::<_, io::Error>((STATE_UNKNOWN, "proxy-error"));
        }

        let mut req = Vec::with_capacity(32);
        req.extend_from_slice(&[0x05, 0x01, 0x00]);
        match target.parse::<IpAddr>() {
            Ok(IpAddr::V4(v4)) => {
                req.push(0x01);
                req.extend_from_slice(&v4.octets());
            }
            Ok(IpAddr::V6(v6)) => {
                req.push(0x04);
                req.extend_from_slice(&v6.octets());
            }
            Err(_) => {
                req.push(0x03);
                req.push(target.len() as u8);
                req.extend_from_slice(target.as_bytes());
            }
        }
        req.extend_from_slice(&port.to_be_bytes());

        stream.write_all(&req).await?;
        let mut reply = [0u8; 4];
        stream.read_exact(&mut reply).await?;
        if reply[0] != 0x05 {
            return Ok((STATE_UNKNOWN, "proxy-error"));
        }
        if reply[1] != 0x00 {
            return Ok((STATE_UNKNOWN, "proxy-refused"));
        }
        let _ = stream.shutdown().await;
        Ok((STATE_OPEN, "proxy-connect"))
    })
    .await;

    match io_res {
        Ok(Ok((state, reason))) => (state, reason, true),
        Ok(Err(_)) => (STATE_UNKNOWN, "proxy-error", true),
        Err(_) => {
            if tokio::time::Instant::now() >= scan_deadline {
                (STATE_UNKNOWN, "time-limit", true)
            } else {
                (STATE_UNKNOWN, "proxy-timeout", true)
            }
        }
    }
}

fn service_name(services: &HashMap<u16, String>, port: u16) -> &str {
    services
        .get(&port)
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown")
}

fn render_normal(
    proxy: &str,
    o: &Options,
    results: &[ScanResult],
    services: &HashMap<u16, String>,
    took: Duration,
    reached_proxy: bool,
) -> String {
    use std::fmt::Write as _;
    let mut b = String::new();
    let _ = writeln!(
        b,
        "Starting nmap (APEX task-proxy TCP connect scan) through the task proxy {proxy}"
    );
    let mut hosts_open = 0usize;
    for t in &o.targets {
        let mut open: Vec<&ScanResult> = Vec::new();
        let mut unknown: Vec<&ScanResult> = Vec::new();
        for r in results {
            if &r.target != t {
                continue;
            }
            if r.state == STATE_OPEN {
                open.push(r);
            } else {
                unknown.push(r);
            }
        }
        let _ = writeln!(b, "Nmap scan report for {t}");
        let listed: Vec<&ScanResult> = if !o.open_only && unknown.len() <= LIST_THRESHOLD {
            results.iter().filter(|r| &r.target == t).collect()
        } else {
            open.clone()
        };
        if listed.len() < open.len() + unknown.len() && !unknown.is_empty() {
            let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
            for r in &unknown {
                *counts.entry(r.reason).or_insert(0) += 1;
            }
            let mut parts: Vec<String> = counts
                .into_iter()
                .map(|(reason, n)| format!("{n} {reason}"))
                .collect();
            parts.sort();
            let _ = writeln!(
                b,
                "Not shown: {} inconclusive tcp ports ({})",
                unknown.len(),
                parts.join(", ")
            );
        }
        if !listed.is_empty() {
            let _ = writeln!(
                b,
                "{:<9} {:<12} {:<15} {}",
                "PORT", "STATE", "SERVICE", "REASON"
            );
            for r in &listed {
                let port_col = format!("{}/tcp", r.port);
                let _ = writeln!(
                    b,
                    "{:<9} {:<12} {:<15} {}",
                    port_col,
                    r.state,
                    service_name(services, r.port),
                    r.reason
                );
            }
        }
        if !unknown.is_empty() {
            let _ = writeln!(b, "{} port(s) {INCONCLUSIVE_NOTE}", unknown.len());
        }
        if open.is_empty() {
            let _ = writeln!(
                b,
                "No port of {t} was reached as open through the task proxy. This scan is INCONCLUSIVE for {t}: it is not evidence that the host is down or that its ports are closed or filtered."
            );
        } else {
            hosts_open += 1;
        }
        b.push('\n');
    }
    if !reached_proxy {
        let _ = writeln!(
            b,
            "The task proxy {proxy} was not reached: no target was reached and the whole scan is INCONCLUSIVE. {BYPASS_NOTE}"
        );
    }
    let _ = writeln!(
        b,
        "Scan done: {} address(es), {} with an open port, {} port(s) each, in {:.2} seconds",
        o.targets.len(),
        hosts_open,
        o.ports.len(),
        took.as_secs_f64()
    );
    b
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

fn render_xml(o: &Options, results: &[ScanResult], services: &HashMap<u16, String>) -> Vec<u8> {
    use std::fmt::Write as _;
    let mut b = String::new();
    b.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    let mut full_args = Vec::with_capacity(o.args.len() + 1);
    full_args.push("nmap");
    for a in &o.args {
        full_args.push(a);
    }
    let _ = writeln!(
        b,
        "<nmaprun scanner=\"apex-nmap\" args=\"{}\" version=\"task-proxy-connect\">",
        xml_escape(&full_args.join(" "))
    );
    b.push_str(" <scaninfo type=\"connect\" protocol=\"tcp\"></scaninfo>\n");

    for t in &o.targets {
        let target_results: Vec<&ScanResult> =
            results.iter().filter(|r| &r.target == t).collect();
        let any_open = target_results.iter().any(|r| r.state == STATE_OPEN);
        let (st_state, st_reason) = if any_open {
            ("up", "proxy-connect")
        } else {
            ("unknown", "no-port-reached")
        };
        b.push_str(" <host>\n");
        let _ = writeln!(
            b,
            "  <status state=\"{st_state}\" reason=\"{st_reason}\"></status>"
        );
        if let Ok(ip) = t.parse::<IpAddr>() {
            let typ = if ip.is_ipv6() { "ipv6" } else { "ipv4" };
            let _ = writeln!(
                b,
                "  <address addr=\"{}\" addrtype=\"{typ}\"></address>",
                xml_escape(&ip.to_string())
            );
            b.push_str("  <hostnames></hostnames>\n");
        } else {
            b.push_str("  <hostnames>\n");
            let _ = writeln!(
                b,
                "   <hostname name=\"{}\" type=\"user\"></hostname>",
                xml_escape(t)
            );
            b.push_str("  </hostnames>\n");
        }
        b.push_str("  <ports>\n");
        for r in target_results {
            let _ = writeln!(b, "   <port protocol=\"tcp\" portid=\"{}\">", r.port);
            let _ = writeln!(
                b,
                "    <state state=\"{}\" reason=\"{}\"></state>",
                r.state, r.reason
            );
            let _ = writeln!(
                b,
                "    <service name=\"{}\" method=\"table\"></service>",
                xml_escape(service_name(services, r.port))
            );
            b.push_str("   </port>\n");
        }
        b.push_str("  </ports>\n");
        b.push_str(" </host>\n");
    }
    b.push_str("</nmaprun>\n");
    b.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use apex_sandbox::{EgressLogEntry, EgressLogger, EgressPolicy, EgressProxy};
    use ipnet::IpNet;
    use regex::Regex;
    use std::net::SocketAddr;
    use std::sync::Mutex;
    use tokio::net::TcpListener;

    struct TaskProxy {
        env: Box<dyn Fn(&str) -> Option<String> + Send + Sync>,
        audit: Arc<Mutex<Vec<u8>>>,
        dialed: Arc<Mutex<Vec<String>>>,
        _handle: tokio::task::JoinHandle<()>,
    }

    struct SharedWriter(Arc<Mutex<Vec<u8>>>);
    impl io::Write for SharedWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    async fn new_task_proxy(
        cidrs: &[&str],
        never: &[&str],
        routes: HashMap<String, String>,
    ) -> TaskProxy {
        let audit = Arc::new(Mutex::new(Vec::new()));
        let dialed = Arc::new(Mutex::new(Vec::new()));
        let cidrs_s: Vec<String> = cidrs.iter().map(|s| s.to_string()).collect();
        let logger = EgressLogger::new(
            "t1060",
            "",
            Some(Box::new(SharedWriter(Arc::clone(&audit)))),
        );
        let mut pol = EgressPolicy::new("t1060", &[], &cidrs_s, Some(logger)).unwrap();
        for n in never {
            pol.never.push(n.parse::<IpNet>().unwrap().trunc());
        }
        let dialed_c = Arc::clone(&dialed);
        pol.dialer = Some(Arc::new(move |addr: SocketAddr| {
            let dialed_c = Arc::clone(&dialed_c);
            let routes = routes.clone();
            Box::pin(async move {
                let key = addr.to_string();
                dialed_c.lock().unwrap().push(key.clone());
                if let Some(to) = routes.get(&key) {
                    TcpStream::connect(to).await.map_err(|e| e.to_string())
                } else {
                    Err("connection refused".to_string())
                }
            })
        }));

        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = ln.local_addr().unwrap();
        let proxy = EgressProxy::new(Arc::new(pol));
        let handle = tokio::spawn(async move {
            proxy.serve_socks5(ln).await;
        });

        let proxy_url = format!("socks5h://{listen_addr}");
        TaskProxy {
            env: Box::new(move |k| {
                if k == "ALL_PROXY" {
                    Some(proxy_url.clone())
                } else {
                    None
                }
            }),
            audit,
            dialed,
            _handle: handle,
        }
    }

    impl TaskProxy {
        fn audit_str(&self) -> String {
            String::from_utf8_lossy(&self.audit.lock().unwrap()).to_string()
        }

        fn dials(&self) -> Vec<String> {
            self.dialed.lock().unwrap().clone()
        }

        async fn wait_decision(&self, host: &str, port: u16, decision: &str) {
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                let raw = self.audit_str();
                for line in raw.lines() {
                    if let Ok(e) = serde_json::from_str::<EgressLogEntry>(line)
                        && e.host == host
                        && e.port == port
                        && e.decision == decision
                        && e.protocol == "socks5"
                    {
                        return;
                    }
                }
                assert!(
                    Instant::now() < deadline,
                    "proxy audit has no {decision} for {host}:{port}:\n{raw}"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }

    async fn listen_target() -> (String, tokio::task::JoinHandle<()>) {
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap().to_string();
        let h = tokio::spawn(async move {
            while let Ok((s, _)) = ln.accept().await {
                drop(s);
            }
        });
        (addr, h)
    }

    fn use_services() -> (tempfile::TempDir, Config) {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("nmap-services");
        fs::write(
            &p,
            "# fixture\nhttp\t80/tcp\t0.484143\nhosts2-ns\t81/tcp\t0.012\nhttps\t443/tcp\t0.208669\ndomain\t53/udp\t0.2\n",
        )
        .unwrap();
        let cfg = Config {
            services_path: p.to_string_lossy().to_string(),
            ..Config::default()
        };
        (dir, cfg)
    }

    fn port_states(out: &str) -> HashMap<String, String> {
        let re = Regex::new(r"(?m)^(\d+)/tcp\s+(\S+)\s+\S+\s+(\S+)$").unwrap();
        let mut m = HashMap::new();
        for caps in re.captures_iter(out) {
            m.insert(caps[1].to_string(), format!("{} {}", &caps[2], &caps[3]));
        }
        m
    }

    fn no_closed_or_filtered(out: &str) {
        for (p, s) in port_states(out) {
            let st = s.split_whitespace().next().unwrap_or("");
            assert!(
                st == STATE_OPEN || st == STATE_UNKNOWN,
                "port {p} reported {s:?}; only open or inconclusive may be reported:\n{out}"
            );
        }
        assert!(
            !out.contains("0 open ports") && !out.to_ascii_lowercase().contains("no open ports"),
            "output claims no open ports:\n{out}"
        );
    }

    async fn scan_with(
        env: &(dyn Fn(&str) -> Option<String> + Send + Sync),
        cfg: &Config,
        args: &[&str],
    ) -> (i32, String, String) {
        let args_s: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let mut o = Vec::new();
        let mut e = Vec::new();
        let code = run(&args_s, env, &mut o, &mut e, cfg).await;
        (
            code,
            String::from_utf8_lossy(&o).to_string(),
            String::from_utf8_lossy(&e).to_string(),
        )
    }

    #[tokio::test]
    async fn test_task_proxy_scan_approved_target_open() {
        let (_dir, cfg) = use_services();
        let (target_addr, _th) = listen_target().await;
        let mut routes = HashMap::new();
        routes.insert("203.0.113.10:80".to_string(), target_addr);
        let tp = new_task_proxy(&["203.0.113.10/32"], &[], routes).await;

        let xml_dir = tempfile::tempdir().unwrap();
        let xml_path = xml_dir.path().join("scan.xml");
        let xml_str = xml_path.to_string_lossy().to_string();

        let (code, out, err_out) = scan_with(
            &*tp.env,
            &cfg,
            &[
                "-Pn",
                "-sT",
                "-n",
                "-p",
                "80,81",
                "203.0.113.10",
                "198.51.100.20",
                "-oX",
                &xml_str,
            ],
        )
        .await;
        assert_eq!(code, 0, "exit {code}\nstdout:\n{out}\nstderr:\n{err_out}");

        let (_, after_first) = out
            .split_once("Nmap scan report for 203.0.113.10\n")
            .unwrap();
        let (approved, refused) = after_first
            .split_once("Nmap scan report for 198.51.100.20\n")
            .unwrap();

        let states = port_states(approved);
        assert_eq!(states.get("80").map(String::as_str), Some("open proxy-connect"));
        assert_eq!(
            states.get("81").map(String::as_str),
            Some("inconclusive proxy-refused")
        );
        assert!(approved.contains("INCONCLUSIVE"));

        let ref_states = port_states(refused);
        assert_eq!(
            ref_states.get("80").map(String::as_str),
            Some("inconclusive proxy-refused")
        );
        assert_eq!(
            ref_states.get("81").map(String::as_str),
            Some("inconclusive proxy-refused")
        );
        no_closed_or_filtered(&out);

        tp.wait_decision("203.0.113.10", 80, "allow").await;
        tp.wait_decision("198.51.100.20", 80, "deny").await;

        let raw = fs::read_to_string(&xml_path).unwrap();
        let got = raw.replace(&xml_str, "scan.xml");
        assert!(got.contains("scanner=\"apex-nmap\""));
        assert!(got.contains("<status state=\"up\" reason=\"proxy-connect\"></status>"));
        assert!(got.contains("<status state=\"unknown\" reason=\"no-port-reached\"></status>"));
    }

    #[tokio::test]
    async fn test_task_proxy_scan_out_of_scope_and_denylisted_refused() {
        let (_dir, cfg) = use_services();
        for target in ["198.51.100.20", "169.254.169.254", "out-of-scope.example"] {
            let (t1, _h1) = listen_target().await;
            let (t2, _h2) = listen_target().await;
            let mut routes = HashMap::new();
            routes.insert("198.51.100.20:80".to_string(), t1);
            routes.insert("169.254.169.254:80".to_string(), t2);
            let tp = new_task_proxy(
                &["203.0.113.10/32", "169.254.169.254/32"],
                &["169.254.0.0/16"],
                routes,
            )
            .await;

            let (code, out, err_out) =
                scan_with(&*tp.env, &cfg, &["-Pn", "-sT", "-n", "-p", "80", target]).await;
            assert_eq!(code, 0, "{target}: {out}\n{err_out}");
            assert_eq!(
                port_states(&out).get("80").map(String::as_str),
                Some("inconclusive proxy-refused")
            );
            no_closed_or_filtered(&out);
            tp.wait_decision(target, 80, "deny").await;
            assert!(tp.dials().is_empty(), "proxy dialled for refused target");
        }
    }

    #[tokio::test]
    async fn test_task_proxy_scan_no_route_inconclusive() {
        let (_dir, mut cfg) = use_services();
        cfg.probe_timeout = Duration::from_millis(300);

        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed.local_addr().unwrap().to_string();
        drop(closed);

        let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = silent.local_addr().unwrap().to_string();
        let _silent_task = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((s, _)) = silent.accept().await {
                held.push(s);
            }
        });

        let cases = [
            ("no ALL_PROXY", "".to_string(), "", 1),
            ("http proxy only", "http://127.0.0.1:3128".to_string(), "", 1),
            (
                "proxy unreachable",
                format!("socks5h://{closed_addr}"),
                "proxy-unreachable",
                1,
            ),
            (
                "proxy never answers",
                format!("socks5h://{silent_addr}"),
                "proxy-timeout",
                0,
            ),
        ];

        for (name, proxy, reason, want_code) in cases {
            let start = Instant::now();
            let env = move |k: &str| {
                if k == "ALL_PROXY" && !proxy.is_empty() {
                    Some(proxy.clone())
                } else {
                    None
                }
            };
            let (code, out, err_out) =
                scan_with(&env, &cfg, &["-Pn", "-sT", "-n", "-p", "80", "203.0.113.10"]).await;
            assert_eq!(code, want_code, "{name}: {out}\n{err_out}");
            assert!(out.contains("INCONCLUSIVE"), "{name}: {out}");
            no_closed_or_filtered(&(out.clone() + &err_out));
            let s = port_states(&out).get("80").cloned().unwrap_or_default();
            if reason.is_empty() {
                assert!(s.is_empty(), "{name}: got {s:?}");
            } else {
                assert_eq!(s, format!("inconclusive {reason}"), "{name}");
            }
            assert!(start.elapsed() < Duration::from_secs(5), "{name} too slow");
        }
    }

    #[tokio::test]
    async fn test_task_proxy_scan_raw_and_unsupported_refused() {
        let (_dir, cfg) = use_services();
        let (t, _h) = listen_target().await;
        let mut routes = HashMap::new();
        routes.insert("203.0.113.10:80".to_string(), t);
        let tp = new_task_proxy(&["203.0.113.10/32"], &[], routes).await;

        for flag in ["-sS", "-sU", "-PE"] {
            let (code, out, err_out) = scan_with(
                &*tp.env,
                &cfg,
                &[flag, "-Pn", "-n", "-p", "80", "203.0.113.10"],
            )
            .await;
            assert_eq!(code, 1);
            assert!(out.is_empty());
            assert!(err_out.contains(flag) && err_out.contains("unsupported"));
        }

        for (flag, want) in [
            (
                "-sV",
                "option -sV is not supported by the task-proxy scan. Supported: -sT",
            ),
            (
                "-sC",
                "option -sC is not supported by the task-proxy scan. Supported: -sT",
            ),
            (
                "--script=default",
                "option --script is not supported by the task-proxy scan. Supported: -sT",
            ),
            (
                "-sTV",
                "option -sTV is not supported by the task-proxy scan. Supported: -sT",
            ),
            (
                "-A",
                "-A (aggressive scan (OS detection, traceroute)) is unsupported",
            ),
        ] {
            let (code, out, err_out) = scan_with(
                &*tp.env,
                &cfg,
                &[flag, "-Pn", "-n", "-p", "80", "203.0.113.10"],
            )
            .await;
            assert_eq!(code, 1);
            assert!(out.is_empty());
            assert!(err_out.contains(want), "{flag}: {err_out}");
            if flag == "-sV" {
                assert!(err_out.contains(" -d ") && err_out.contains(" --unprivileged"));
            }
        }
        assert!(tp.dials().is_empty());
        assert!(tp.audit_str().is_empty());
    }

    #[tokio::test]
    async fn test_task_proxy_scan_bounded() {
        let (_dir, cfg) = use_services();
        let tp = new_task_proxy(&["203.0.113.10/32", "203.0.113.11/32"], &[], HashMap::new()).await;

        for args in [
            vec!["-sT", "-Pn", "-p-", "203.0.113.10"],
            vec!["-sT", "-Pn", "-p", "1-600", "203.0.113.10", "203.0.113.11"],
        ] {
            let (code, out, err_out) = scan_with(&*tp.env, &cfg, &args).await;
            assert_eq!(code, 1);
            assert!(out.is_empty());
            assert!(err_out.contains("1024"));
        }
        assert!(tp.dials().is_empty());

        let (code, out, err_out) = scan_with(
            &*tp.env,
            &cfg,
            &["-sT", "-Pn", "-n", "-p", "1000-1299", "203.0.113.10"],
        )
        .await;
        assert_eq!(code, 0, "{err_out}");
        assert!(out.contains("Not shown: 300 inconclusive tcp ports (300 proxy-refused)"));
        assert!(out.len() <= 4096 && port_states(&out).is_empty());

        let (code, out, err_out) =
            scan_with(&*tp.env, &cfg, &["-sT", "-Pn", "-n", "203.0.113.11"]).await;
        assert_eq!(code, 0, "{err_out}");
        let st = port_states(&out);
        assert_eq!(st.len(), 3);
        assert!(st.contains_key("443"));

        let start = Instant::now();
        let (code, _out, err_out) = scan_with(
            &*tp.env,
            &cfg,
            &[
                "-sT",
                "-Pn",
                "-n",
                "--max-rate",
                "20",
                "-p",
                "1-5",
                "203.0.113.10",
            ],
        )
        .await;
        assert_eq!(code, 0, "{err_out}");
        assert!(start.elapsed() >= Duration::from_millis(190));
    }
}
