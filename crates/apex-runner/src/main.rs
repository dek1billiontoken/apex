use anyhow::{Result, bail};
use apex_sandbox::{
    BACKEND_BWRAP, BACKEND_DOCKER, BACKEND_KUBERNETES, Backend, ENV_BWRAP_BIN,
    bwrap::{BwrapBackend, BwrapConfig}, DEFAULT_AUDIT_ROOT, DEFAULT_EGRESS_NET,
    DEFAULT_PROXY_IMAGE, DEFAULT_RUNNER_ADDR, DEFAULT_TASK_NET_PREFIX, DEFAULT_WORKER_IMAGE,
    DEFAULT_WORKSPACE_ROOT, DockerBackend, DockerConfig, ENV_AUDIT_ROOT, ENV_EGRESS_NET,
    ENV_PROXY_IMAGE, ENV_RUNNER_BACKEND, ENV_RUNNER_TOKEN, ENV_TASK_NET_PREFIX, ENV_WORKER_IMAGE,
    ENV_WORKSPACE_ROOT, KubernetesBackend, RunnerServer, kube::kube_config_from_env,
    load_mcp_profiles,
};
use std::env;
use std::net::IpAddr;
use std::sync::Arc;
use tokio::net::TcpListener;

const VERSION: &str = match option_env!("APEX_VERSION") {
    Some(v) => v,
    None => "dev",
};

fn env_or(k: &str, def: &str) -> String {
    if let Ok(v) = env::var(k) {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    def.to_string()
}

/// Splits APEX_TASK_DNS (comma, space, tab or newline separated IPv4/IPv6 addresses)
/// into the DockerConfig.task_dns Vec. Invalid entries are dropped with a warning
/// rather than failing the runner: DNS placement is a performance tuning knob, not a
/// security control.
fn parse_dns_list(v: &str) -> Vec<String> {
    let mut out = Vec::new();
    for f in v.split(|c: char| c == ',' || c.is_whitespace()) {
        let f = f.trim();
        if f.is_empty() {
            continue;
        }
        if f.parse::<IpAddr>().is_err() {
            eprintln!("[runner] APEX_TASK_DNS: ignoring invalid address {f:?}");
            continue;
        }
        out.push(f.to_string());
    }
    out
}

async fn build_backend() -> Result<Arc<dyn Backend>> {
    let ws_root = env_or(ENV_WORKSPACE_ROOT, DEFAULT_WORKSPACE_ROOT);
    let audit_root = env_or(ENV_AUDIT_ROOT, DEFAULT_AUDIT_ROOT);
    let worker_image = env_or(ENV_WORKER_IMAGE, DEFAULT_WORKER_IMAGE);
    let proxy_image = env_or(ENV_PROXY_IMAGE, DEFAULT_PROXY_IMAGE);

    let kind = env_or(ENV_RUNNER_BACKEND, BACKEND_DOCKER).to_ascii_lowercase();
    match kind.as_str() {
        BACKEND_DOCKER => {
            let profiles_path = env::var("APEX_MCP_PROFILES_FILE").unwrap_or_default();
            let profiles = load_mcp_profiles(&profiles_path)
                .map_err(|e| anyhow::anyhow!("load MCP profiles: {e}"))?;
            let mut sock = env_or("DOCKER_SOCK", "/var/run/docker.sock");
            if let Ok(dh) = env::var("DOCKER_HOST") {
                let trimmed = dh.trim();
                if let Some(stripped) = trimmed.strip_prefix("unix://") {
                    sock = stripped.to_string();
                }
            }
            eprintln!("[runner] backend=docker socket={sock}");
            Ok(DockerBackend::new(DockerConfig {
                socket_path: sock,
                mcp_profiles: profiles,
                worker_image,
                proxy_image,
                host_workspace_root: env_or("APEX_HOST_WORKSPACE_ROOT", &ws_root),
                workspace_root: ws_root,
                host_audit_root: env_or("APEX_HOST_AUDIT_ROOT", &audit_root),
                audit_root,
                task_net_prefix: env_or(ENV_TASK_NET_PREFIX, DEFAULT_TASK_NET_PREFIX),
                egress_net: env_or(ENV_EGRESS_NET, DEFAULT_EGRESS_NET),
                task_dns: parse_dns_list(&env::var("APEX_TASK_DNS").unwrap_or_default()),
                worker_memory_mib: env::var("APEX_WORKER_MEMORY_MIB")
                    .ok()
                    .and_then(|v| v.trim().parse::<i64>().ok())
                    .filter(|&m| m > 0)
                    .unwrap_or(2048),
            }))
        }
        BACKEND_KUBERNETES => {
            let mut cfg = kube_config_from_env()?;
            cfg.worker_image = worker_image;
            cfg.proxy_image = proxy_image;
            cfg.workspace_root = ws_root;
            cfg.audit_root = audit_root;
            let data_claim = cfg.data_claim.clone();
            let b = KubernetesBackend::new(cfg)?;
            eprintln!(
                "[runner] backend=kubernetes namespace={} claim={}",
                b.namespace(),
                data_claim
            );
            Ok(b)
        }
        BACKEND_BWRAP => {
            let bwrap_bin = env_or(ENV_BWRAP_BIN, "bwrap");
            eprintln!("[runner] backend=bwrap bin={bwrap_bin} workspace_root={ws_root}");
            Ok(Arc::new(BwrapBackend::new(BwrapConfig {
                bwrap_bin: std::path::PathBuf::from(bwrap_bin),
                workspace_root: std::path::PathBuf::from(ws_root),
                audit_root: std::path::PathBuf::from(audit_root),
                ..Default::default()
            })))
        }
        _ => bail!(
            "invalid {ENV_RUNNER_BACKEND}={kind:?} (want {BACKEND_DOCKER:?}, {BACKEND_KUBERNETES:?}, or {BACKEND_BWRAP:?})"
        ),
    }
}

#[tokio::main]
async fn main() {
    let token = env::var(ENV_RUNNER_TOKEN).unwrap_or_default().trim().to_string();
    if token.is_empty() {
        eprintln!("[runner] {ENV_RUNNER_TOKEN} is required (refusing to start unauthenticated)");
        std::process::exit(1);
    }
    let addr = env_or("APEX_RUNNER_ADDR", DEFAULT_RUNNER_ADDR);
    let bind_addr = if addr.starts_with(':') {
        format!("0.0.0.0{addr}")
    } else {
        addr.clone()
    };

    let backend = match build_backend().await {
        Ok(b) => b,
        Err(err) => {
            eprintln!("[runner] {err}");
            std::process::exit(1);
        }
    };

    match backend.recover().await {
        Ok(n) => eprintln!("[runner] recovered {n} managed task container(s) by label"),
        Err(err) => eprintln!("[runner] startup container recovery warning: {err}"),
    }

    let rs = match RunnerServer::new(&token, VERSION, backend) {
        Ok(rs) => rs,
        Err(err) => {
            eprintln!("[runner] init failed: {err}");
            std::process::exit(1);
        }
    };

    let listener = match TcpListener::bind(&bind_addr).await {
        Ok(l) => l,
        Err(err) => {
            eprintln!("[runner] bind {bind_addr} failed: {err}");
            std::process::exit(1);
        }
    };

    eprintln!("[runner] listening on {addr} (version={VERSION})");

    let shutdown = async {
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
        eprintln!("[runner] shutting down");
    };

    if let Err(err) = axum::serve(listener, rs.router()).with_graceful_shutdown(shutdown).await {
        eprintln!("[runner] serve failed: {err}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_dns_list() {
        let cases: Vec<(&str, &str, Vec<&str>)> = vec![
            (
                "comma separated",
                "10.21.232.232,10.22.232.232,1.1.1.1",
                vec!["10.21.232.232", "10.22.232.232", "1.1.1.1"],
            ),
            (
                "space separated",
                "10.21.232.232 10.22.232.232",
                vec!["10.21.232.232", "10.22.232.232"],
            ),
            (
                "mixed separators with surrounding whitespace",
                "  10.21.232.232 ,  10.22.232.232\t1.1.1.1 ",
                vec!["10.21.232.232", "10.22.232.232", "1.1.1.1"],
            ),
            (
                "newline separated",
                "10.21.232.232\n10.22.232.232\n",
                vec!["10.21.232.232", "10.22.232.232"],
            ),
            (
                "ipv6 addresses",
                "2001:db8::1,fd00::53",
                vec!["2001:db8::1", "fd00::53"],
            ),
            ("empty input", "", vec![]),
            ("only separators and whitespace", " ,  \t\n ,, ", vec![]),
            (
                "invalid entries dropped with valid kept",
                "10.21.232.232,not-an-ip,10.22.232.232",
                vec!["10.21.232.232", "10.22.232.232"],
            ),
            (
                "hostnames are not addresses and are dropped",
                "dns.corp.example,10.21.232.232",
                vec!["10.21.232.232"],
            ),
            ("all invalid", "nope,,still-nope", vec![]),
        ];

        for (name, input, want) in cases {
            let got = parse_dns_list(input);
            let want_vec: Vec<String> = want.into_iter().map(String::from).collect();
            assert_eq!(got, want_vec, "{name}");
            for e in &got {
                assert!(
                    e.parse::<IpAddr>().is_ok(),
                    "{name}: parse_dns_list({input:?}) returned non-IP entry {e:?}"
                );
            }
        }
    }
}
