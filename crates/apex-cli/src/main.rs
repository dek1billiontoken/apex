use serde::Serialize;
use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use tracing::{error, info, warn};

use apex_server::auth::parse_trusted_proxies;
use apex_server::buildinfo::set_build_info;
use apex_server::egress_guard_export::export_egress_guard_scope;
use apex_server::execpriv::{
    allow_unisolated_from_env, enforce_isolation, install_bash_shim, isolation_self_test,
    lock_down_ca_key, lock_down_key_dir, lock_down_private_data_dirs, log_sandbox_off_banner,
    log_security_startup_warnings, prepare_exec_privilege, resolve_exec_privilege,
    run_exec_shim_if_requested, seal_process_env, IsolationTargets, SecurityPostureCheck,
    DEFAULT_EXEC_GID, DEFAULT_EXEC_UID, DEFAULT_SHARED_BROWSER_LOCK_TIMEOUT, DEV_NO_ISOLATION_FLAG,
};
use apex_server::logsink::start_log_capture;
use apex_server::manager::Manager;
use apex_server::{Server, ServerOptions};

const VERSION: &str = env!("CARGO_PKG_VERSION");

const BANNER: &str = r#"
    _    ____  _______  __
   / \  |  _ \| ____\ \/ /
  / _ \ | |_) |  _|  \  /
 / ___ \|  __/| |___ /  \
/_/   \_\_|   |_____/_/\_\
"#;

#[derive(Serialize)]
struct ConfigSnapshot {
    version: String,
    config_file: String,
    config_file_found: bool,
    pg_dsn: String,
    pg_dsn_source: String,
    data_dir: String,
    skill_dir: String,
    key_dir: String,
    addr: String,
    proxy: String,
    noise_profile: String,
    untrusted_boundary: bool,
    trusted_proxies: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct CliArgs {
    pub addr: String,
    pub data_dir: PathBuf,
    pub proxy: String,
    pub exec_uid: i32,
    pub exec_gid: i32,
    pub exec_priv_explicit: bool,
    pub shared_browser: bool,
    pub shared_browser_lock_timeout: Duration,
    pub dev_no_isolation: bool,
    pub rotate_secrets: bool,
    pub rotate_old_secret_file: String,
    pub rotate_new_secret_file: String,
    pub export_egress_guard_scope: bool,
    pub export_egress_guard_tasks: String,
}

impl Default for CliArgs {
    fn default() -> Self {
        Self {
            addr: "127.0.0.1:8787".to_string(),
            data_dir: apex_config::base_dir().join("data"),
            proxy: "127.0.0.1:8788".to_string(),
            exec_uid: DEFAULT_EXEC_UID,
            exec_gid: DEFAULT_EXEC_GID,
            exec_priv_explicit: false,
            shared_browser: env_bool("ARTEX_SHARED_BROWSER", false),
            shared_browser_lock_timeout: env_duration(
                "ARTEX_SHARED_BROWSER_LOCK_TIMEOUT",
                DEFAULT_SHARED_BROWSER_LOCK_TIMEOUT,
            ),
            dev_no_isolation: false,
            rotate_secrets: false,
            rotate_old_secret_file: String::new(),
            rotate_new_secret_file: String::new(),
            export_egress_guard_scope: false,
            export_egress_guard_tasks: String::new(),
        }
    }
}

pub fn parse_args(args: &[String]) -> Result<CliArgs, String> {
    let mut cfg = CliArgs::default();
    let mut i = 1;
    while i < args.len() {
        let arg = args[i].as_str();
        let next = |idx: &mut usize, flag: &str| -> Result<String, String> {
            *idx += 1;
            args.get(*idx)
                .cloned()
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) => (f, Some(v.to_string())),
            None => (arg, None),
        };
        let take_val = |idx: &mut usize, flag: &str, inline: Option<String>| -> Result<String, String> {
            if let Some(v) = inline {
                Ok(v)
            } else {
                next(idx, flag)
            }
        };

        match flag {
            "-addr" | "--addr" => cfg.addr = take_val(&mut i, flag, inline)?,
            "-data" | "--data" => cfg.data_dir = PathBuf::from(take_val(&mut i, flag, inline)?),
            "-proxy" | "--proxy" => cfg.proxy = take_val(&mut i, flag, inline)?,
            "-exec-uid" | "--exec-uid" => {
                let v = take_val(&mut i, flag, inline)?;
                cfg.exec_uid = v.parse().map_err(|_| format!("invalid exec-uid {v:?}"))?;
                cfg.exec_priv_explicit = true;
            }
            "-exec-gid" | "--exec-gid" => {
                let v = take_val(&mut i, flag, inline)?;
                cfg.exec_gid = v.parse().map_err(|_| format!("invalid exec-gid {v:?}"))?;
                cfg.exec_priv_explicit = true;
            }
            "-shared-browser" | "--shared-browser" => cfg.shared_browser = true,
            "-shared-browser-lock-timeout" | "--shared-browser-lock-timeout" => {
                let v = take_val(&mut i, flag, inline)?;
                cfg.shared_browser_lock_timeout = parse_duration_str(&v)
                    .ok_or_else(|| format!("invalid shared-browser-lock-timeout {v:?}"))?;
            }
            f if f == format!("-{DEV_NO_ISOLATION_FLAG}") || f == format!("--{DEV_NO_ISOLATION_FLAG}") => {
                cfg.dev_no_isolation = true;
            }
            "-rotate-secrets" | "--rotate-secrets" => cfg.rotate_secrets = true,
            "-rotate-old-secret-file" | "--rotate-old-secret-file" => {
                cfg.rotate_old_secret_file = take_val(&mut i, flag, inline)?;
            }
            "-rotate-new-secret-file" | "--rotate-new-secret-file" => {
                cfg.rotate_new_secret_file = take_val(&mut i, flag, inline)?;
            }
            "-export-egress-guard-scope" | "--export-egress-guard-scope" => {
                cfg.export_egress_guard_scope = true;
            }
            "-export-egress-guard-tasks" | "--export-egress-guard-tasks" => {
                cfg.export_egress_guard_tasks = take_val(&mut i, flag, inline)?;
            }
            "-h" | "--help" => {
                println!(
                    "Usage: apex [--addr 127.0.0.1:8787] [--data DIR] [--proxy 127.0.0.1:8788] [--exec-uid UID] [--exec-gid GID] [--shared-browser] [--dev-insecure-no-isolation] [--rotate-secrets] [--export-egress-guard-scope]"
                );
                std::process::exit(0);
            }
            other => return Err(format!("unknown flag {other:?}")),
        }
        i += 1;
    }
    Ok(cfg)
}

pub fn env_bool(name: &str, def: bool) -> bool {
    match env::var(name) {
        Ok(v) => match v.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "t" | "yes" => true,
            "0" | "false" | "f" | "no" => false,
            _ => def,
        },
        Err(_) => def,
    }
}

pub fn parse_duration_str(raw: &str) -> Option<Duration> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(secs) = s.parse::<u64>() {
        return (secs > 0).then(|| Duration::from_secs(secs));
    }
    if let Some(num) = s.strip_suffix('s') {
        if let Ok(secs) = num.parse::<u64>() {
            return (secs > 0).then(|| Duration::from_secs(secs));
        }
    }
    if let Some(num) = s.strip_suffix('m') {
        if let Ok(mins) = num.parse::<u64>() {
            return (mins > 0).then(|| Duration::from_secs(mins * 60));
        }
    }
    if let Some(num) = s.strip_suffix('h') {
        if let Ok(hrs) = num.parse::<u64>() {
            return (hrs > 0).then(|| Duration::from_secs(hrs * 3600));
        }
    }
    None
}

pub fn env_duration(name: &str, def: Duration) -> Duration {
    env::var(name)
        .ok()
        .and_then(|s| parse_duration_str(&s))
        .unwrap_or(def)
}

fn print_banner(addr: &str) {
    print!("{BANNER}");
    println!("  AI autonomous penetration testing system");
    println!(
        "  version {VERSION}  ·  {}/{}  ·  listening on {addr}\n",
        env::consts::OS,
        env::consts::ARCH
    );
}

#[tokio::main]
async fn main() -> ExitCode {
    let raw_args: Vec<String> = env::args().collect();
    run_exec_shim_if_requested(&raw_args);
    seal_process_env();

    let cfg = match parse_args(&raw_args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };

    if cfg.rotate_secrets {
        return run_rotate_secrets(&cfg.rotate_old_secret_file, &cfg.rotate_new_secret_file).await;
    }
    if cfg.export_egress_guard_scope {
        return run_export_egress_guard_scope(&cfg.export_egress_guard_tasks, io::stdout()).await;
    }

    set_build_info(VERSION, option_env!("APEX_BUILD_COMMIT").unwrap_or(""));
    print_banner(&cfg.addr);
    start_log_capture();

    let cfg_path = apex_config::path();
    let cfg_found = cfg_path.exists();
    let skill_dir = match apex_config::skill_dir() {
        Ok(p) => p,
        Err(e) => {
            error!(err = %e, "[config] skill directory unavailable");
            return ExitCode::from(1);
        }
    };
    let key_dir = apex_config::key_dir();
    let trusted = match parse_trusted_proxies(&env::var("ARTEX_TRUSTED_PROXIES").unwrap_or_default())
    {
        Ok(t) => t,
        Err(e) => {
            error!(err = %e, "[config] invalid ARTEX_TRUSTED_PROXIES");
            return ExitCode::from(1);
        }
    };
    let trusted_addrs: Vec<String> = trusted.iter().map(|p| p.to_string()).collect();

    let (dsn, dsn_source) = match apex_config::postgres_dsn() {
        Ok((d, s)) => (d, s),
        Err(_) => (String::new(), "unavailable".to_string()),
    };

    let snapshot = ConfigSnapshot {
        version: VERSION.to_string(),
        config_file: cfg_path.display().to_string(),
        config_file_found: cfg_found,
        pg_dsn: apex_config::redact(&dsn),
        pg_dsn_source: dsn_source,
        data_dir: cfg.data_dir.display().to_string(),
        skill_dir: skill_dir.display().to_string(),
        key_dir: key_dir.display().to_string(),
        addr: cfg.addr.clone(),
        proxy: cfg.proxy.clone(),
        noise_profile: apex_egress::profile_from_env().name.to_string(),
        untrusted_boundary: apex_agent::untrusted_boundary::untrusted_boundary_enabled(),
        trusted_proxies: trusted_addrs,
    };
    if let Ok(json_str) = serde_json::to_string(&snapshot) {
        info!("[config] snapshot {json_str}");
    }

    let mut priv_cfg = match resolve_exec_privilege(cfg.exec_uid, cfg.exec_gid, cfg.exec_priv_explicit)
    {
        Ok(p) => p,
        Err(e) => {
            error!(err = %e, "[config] resolve exec privilege failed");
            return ExitCode::from(1);
        }
    };
    if let Err(e) = prepare_exec_privilege(&mut priv_cfg, &cfg.data_dir, &key_dir, &cfg_path) {
        error!(err = %e, "[config] prepare exec privilege failed");
        return ExitCode::from(1);
    }
    if let Err(e) = install_bash_shim(&priv_cfg) {
        error!(err = %e, "[config] install bash shim failed");
        return ExitCode::from(1);
    }

    let lock_err = lock_down_key_dir(&key_dir)
        .and_then(|()| lock_down_ca_key(&cfg.data_dir))
        .and_then(|()| lock_down_private_data_dirs(&cfg.data_dir));
    let self_test = lock_err.and_then(|()| {
        isolation_self_test(
            &priv_cfg,
            &IsolationTargets {
                data_dir: cfg.data_dir.clone(),
                key_dir: key_dir.clone(),
                config_path: cfg_path.clone(),
                skill_dir: skill_dir.clone(),
                dsn: dsn.clone(),
            },
        )
    });
    let allow_unisolated = allow_unisolated_from_env() || cfg.dev_no_isolation;
    let isolation = match enforce_isolation(env::consts::OS, &priv_cfg, self_test, allow_unisolated)
    {
        Ok(st) => st,
        Err(e) => {
            error!(err = %e, "[config] enforce isolation failed");
            return ExitCode::from(1);
        }
    };

    let mgr = match Manager::new(&cfg.data_dir, &cfg.proxy).await {
        Ok(m) => m,
        Err(e) => {
            error!(err = %e, "open stores failed");
            return ExitCode::from(1);
        }
    };

    let mut posture_check = SecurityPostureCheck {
        egress_mode: env::var("EGRESS_MODE").unwrap_or_default(),
        ..Default::default()
    };
    match mgr.pg().get_target_gate_posture().await {
        Ok(posture) => {
            posture_check.ungated_active_tasks = posture.ungated_unfinished_tasks;
            posture_check.target_gate_opted_out = posture.explicit_opt_out_tasks > 0;
        }
        Err(_) => {
            posture_check.target_gate_posture_unavailable = true;
        }
    }
    log_security_startup_warnings(&posture_check);

    let sandbox_cfg = match apex_sandbox::panel_config_from_env() {
        Ok(c) => c,
        Err(e) => {
            error!(err = %e, "[sandbox] invalid configuration");
            return ExitCode::from(1);
        }
    };
    let sandbox_client = if sandbox_cfg.mode == apex_sandbox::MODE_REQUIRED {
        let client = Arc::new(apex_sandbox::Client::new(
            &sandbox_cfg.runner_url,
            &sandbox_cfg.runner_token,
        ));
        match client.health().await {
            Ok(h) if h.ok && h.docker => {
                info!(
                    runner_url = %sandbox_cfg.runner_url,
                    workers = h.workers,
                    version = %h.version,
                    "[sandbox] ARTEX_SANDBOX=required: connected to runner"
                );
            }
            Ok(_) | Err(_) => {
                warn!(
                    runner_url = %sandbox_cfg.runner_url,
                    "[sandbox] ARTEX_SANDBOX=required: runner is currently unavailable"
                );
            }
        }
        Some(client)
    } else {
        log_sandbox_off_banner();
        None
    };

    let srv = match Server::new(
        mgr.clone(),
        &skill_dir,
        &cfg.data_dir,
        &key_dir,
        ServerOptions {
            trusted_proxies: trusted,
            exec_priv: priv_cfg,
            isolation,
            shared_browser: cfg.shared_browser,
            shared_browser_lock_timeout: cfg.shared_browser_lock_timeout,
            sandbox_client,
            sandbox_mode: sandbox_cfg.mode,
        },
    )
    .await
    {
        Ok(s) => s,
        Err(e) => {
            error!(err = %e, "server init failed");
            return ExitCode::from(1);
        }
    };

    let listener = match tokio::net::TcpListener::bind(&cfg.addr).await {
        Ok(l) => l,
        Err(e) => {
            error!(addr = %cfg.addr, err = %e, "bind HTTP listener failed");
            return ExitCode::from(1);
        }
    };

    info!(
        version = VERSION,
        addr = %cfg.addr,
        data = %cfg.data_dir.display(),
        workers = mgr.workers(),
        "APEX backend listening"
    );

    let app = srv.handler();
    let serve_res = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await;

    info!("shutting down");
    let _ = srv.wait(Duration::from_secs(15)).await;
    srv.flush_llm_health().await;
    mgr.close().await;

    if let Err(e) = serve_res {
        error!(err = %e, "http serve failed");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

async fn run_export_egress_guard_scope<W: Write>(tasks_csv: &str, out: W) -> ExitCode {
    let mut task_ids = Vec::new();
    for part in tasks_csv.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        match part.parse::<i64>() {
            Ok(id) if id > 0 => task_ids.push(id),
            _ => {
                error!(value = %part, "[egress-guard-export] invalid task id");
                return ExitCode::from(2);
            }
        }
    }
    if !tasks_csv.trim().is_empty() && task_ids.is_empty() {
        error!("[egress-guard-export] -export-egress-guard-tasks names no task");
        return ExitCode::from(2);
    }
    let (dsn, _) = match apex_config::postgres_dsn() {
        Ok(v) => v,
        Err(e) => {
            error!(err = %e, "[egress-guard-export] database DSN unavailable");
            return ExitCode::from(1);
        }
    };
    let db = match apex_db::DB::open(&dsn).await {
        Ok(d) => d,
        Err(e) => {
            error!(err = %e, "[egress-guard-export] open database failed");
            return ExitCode::from(1);
        }
    };
    let res = match export_egress_guard_scope(&db, &task_ids).await {
        Ok(scope) => {
            if let Err(e) = scope.render(out) {
                error!(err = %e, "[egress-guard-export] write failed");
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(e) => {
            error!(err = %e, "[egress-guard-export] export failed");
            ExitCode::from(1)
        }
    };
    db.close().await;
    res
}

async fn run_rotate_secrets(old_path: &str, new_path: &str) -> ExitCode {
    if old_path.trim().is_empty() || new_path.trim().is_empty() {
        error!("[rotate-secrets] both -rotate-old-secret-file and -rotate-new-secret-file are required");
        return ExitCode::from(2);
    }
    let old_raw = match fs::read_to_string(old_path) {
        Ok(s) => s,
        Err(e) => {
            error!(path = %old_path, err = %e, "[rotate-secrets] read old secret key failed");
            return ExitCode::from(1);
        }
    };
    let new_raw = match fs::read_to_string(new_path) {
        Ok(s) => s,
        Err(e) => {
            error!(path = %new_path, err = %e, "[rotate-secrets] read new secret key failed");
            return ExitCode::from(1);
        }
    };
    let old_key = match apex_db::secrets::parse_secret_key(&old_raw) {
        Ok(k) => k,
        Err(e) => {
            error!(err = %e, "[rotate-secrets] invalid old secret key");
            return ExitCode::from(1);
        }
    };
    let new_key = match apex_db::secrets::parse_secret_key(&new_raw) {
        Ok(k) => k,
        Err(e) => {
            error!(err = %e, "[rotate-secrets] invalid new secret key");
            return ExitCode::from(1);
        }
    };
    let (dsn, _) = match apex_config::postgres_dsn() {
        Ok(v) => v,
        Err(e) => {
            error!(err = %e, "[rotate-secrets] database DSN unavailable");
            return ExitCode::from(1);
        }
    };
    let db = match apex_db::DB::open(&dsn).await {
        Ok(d) => d,
        Err(e) => {
            error!(err = %e, "[rotate-secrets] open database failed");
            return ExitCode::from(1);
        }
    };
    let code = match db.rotate_secret_key(&old_key, &new_key, true).await {
        Ok((rotated, pwd_ver)) => {
            info!(
                rotated_values = rotated,
                auth_password_version = pwd_ver,
                "[rotate-secrets] completed"
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            error!(err = %e, "[rotate-secrets] database secret rotation failed");
            ExitCode::from(1)
        }
    };
    db.close().await;
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| (*x).to_string()).collect()
    }

    #[test]
    fn parse_args_defaults_and_flags() {
        let cfg = parse_args(&s(&["apex"])).expect("default args");
        assert_eq!(cfg.addr, "127.0.0.1:8787");
        assert_eq!(cfg.proxy, "127.0.0.1:8788");
        assert!(!cfg.exec_priv_explicit);
        assert!(!cfg.dev_no_isolation);

        let cfg = parse_args(&s(&[
            "apex",
            "--addr",
            "0.0.0.0:9000",
            "-data=/tmp/apex-data",
            "--proxy=127.0.0.1:9001",
            "--exec-uid",
            "1000",
            "--exec-gid=1001",
            "--shared-browser",
            "--shared-browser-lock-timeout=5m",
            "--dev-insecure-no-isolation",
            "--rotate-secrets",
            "--rotate-old-secret-file",
            "/tmp/old",
            "--rotate-new-secret-file=/tmp/new",
            "--export-egress-guard-scope",
            "--export-egress-guard-tasks",
            "1,2,3",
        ]))
        .expect("full args");
        assert_eq!(cfg.addr, "0.0.0.0:9000");
        assert_eq!(cfg.data_dir, PathBuf::from("/tmp/apex-data"));
        assert_eq!(cfg.proxy, "127.0.0.1:9001");
        assert_eq!(cfg.exec_uid, 1000);
        assert_eq!(cfg.exec_gid, 1001);
        assert!(cfg.exec_priv_explicit);
        assert!(cfg.shared_browser);
        assert_eq!(cfg.shared_browser_lock_timeout, Duration::from_secs(300));
        assert!(cfg.dev_no_isolation);
        assert!(cfg.rotate_secrets);
        assert_eq!(cfg.rotate_old_secret_file, "/tmp/old");
        assert_eq!(cfg.rotate_new_secret_file, "/tmp/new");
        assert!(cfg.export_egress_guard_scope);
        assert_eq!(cfg.export_egress_guard_tasks, "1,2,3");
    }

    #[test]
    fn parse_args_rejects_invalid_inputs() {
        assert!(parse_args(&s(&["apex", "--unknown-flag"])).is_err());
        assert!(parse_args(&s(&["apex", "--addr"])).is_err());
        assert!(parse_args(&s(&["apex", "--exec-uid", "notanint"])).is_err());
        assert!(parse_args(&s(&["apex", "--exec-gid", "abc"])).is_err());
        assert!(parse_args(&s(&["apex", "--shared-browser-lock-timeout", "0s"])).is_err());
    }

    #[test]
    fn parse_duration_str_variants() {
        assert_eq!(parse_duration_str("30"), Some(Duration::from_secs(30)));
        assert_eq!(parse_duration_str("45s"), Some(Duration::from_secs(45)));
        assert_eq!(parse_duration_str("2m"), Some(Duration::from_secs(120)));
        assert_eq!(parse_duration_str("1h"), Some(Duration::from_secs(3600)));
        assert_eq!(parse_duration_str("0"), None);
        assert_eq!(parse_duration_str("0s"), None);
        assert_eq!(parse_duration_str(""), None);
        assert_eq!(parse_duration_str("abc"), None);
    }
}
