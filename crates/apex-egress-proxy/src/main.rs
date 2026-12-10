use apex_sandbox::{
    DEFAULT_PROXY_PORT, DEFAULT_SOCKS_PORT, EgressLogger, EgressPolicy, EgressProxy, parse_csv,
};
use ipnet::IpNet;
use std::env;
use std::sync::Arc;

fn env_port(name: &str, def: u16) -> u16 {
    if let Ok(v) = env::var(name) {
        let trimmed = v.trim();
        if !trimmed.is_empty()
            && let Ok(n) = trimmed.parse::<u16>()
            && n > 0
        {
            return n;
        }
    }
    def
}

#[tokio::main]
async fn main() {
    let task_id = env::var("APEX_TASK_ID").unwrap_or_default().trim().to_string();
    let domains = parse_csv(&env::var("APEX_SCOPE_DOMAINS").unwrap_or_default());
    let cidrs = parse_csv(&env::var("APEX_SCOPE_CIDRS").unwrap_or_default());
    let http_port = env_port("APEX_PROXY_PORT", DEFAULT_PROXY_PORT);
    let socks_port = env_port("APEX_SOCKS_PORT", DEFAULT_SOCKS_PORT);
    let mut log_path = env::var("APEX_EGRESS_LOG_PATH")
        .unwrap_or_default()
        .trim()
        .to_string();
    if log_path.is_empty() && !task_id.is_empty() {
        log_path = format!("/app/data/tasks/{task_id}/egress.jsonl");
    }

    let logger = EgressLogger::new(&task_id, &log_path, Some(Box::new(std::io::stdout())));
    let mut policy = match EgressPolicy::new(&task_id, &domains, &cidrs, Some(Arc::clone(&logger))) {
        Ok(p) => p,
        Err(err) => {
            logger.close();
            eprintln!("[egress-proxy] invalid scope policy: {err}");
            std::process::exit(1);
        }
    };

    // Ranges no scope may open, set by both backends (loopback, link-local,
    // metadata; cluster ranges, or the Docker networks and bridge gateways).
    for c in parse_csv(&env::var("APEX_NEVER_CIDRS").unwrap_or_default()) {
        match c.parse::<IpNet>() {
            Ok(pfx) => policy.never.push(pfx.trunc()),
            Err(err) => {
                logger.close();
                eprintln!("[egress-proxy] invalid APEX_NEVER_CIDRS entry {c:?}: {err}");
                std::process::exit(1);
            }
        }
    }

    let never_count = policy.never.len();
    let proxy = EgressProxy::new(Arc::new(policy));

    let http_addr = format!("0.0.0.0:{http_port}");
    let socks_addr = format!("0.0.0.0:{socks_port}");
    eprintln!(
        "[egress-proxy] task={task_id} http={http_addr} socks5={socks_addr} domains={} cidrs={} never={never_count}",
        domains.len(),
        cidrs.len()
    );

    let proxy_clone = Arc::clone(&proxy);
    let ctrl_c = async {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let mut sigterm = signal(SignalKind::terminate()).expect("sigterm handler");
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {},
                _ = sigterm.recv() => {},
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        proxy_clone.close().await;
    };

    tokio::select! {
        res = proxy.listen_and_serve(&http_addr, Some(&socks_addr)) => {
            logger.close();
            if let Err(err) = res {
                eprintln!("[egress-proxy] failed: {err}");
                std::process::exit(1);
            }
        }
        _ = ctrl_c => {
            logger.close();
        }
    }
}
