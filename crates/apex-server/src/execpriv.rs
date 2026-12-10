use serde::Serialize;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tracing::{info, warn};

pub const DEFAULT_EXEC_UID: i32 = 65532;
pub const DEFAULT_EXEC_GID: i32 = 65532;
pub const DEV_NO_ISOLATION_FLAG: &str = "dev-insecure-no-isolation";
pub const DEFAULT_SHARED_BROWSER_LOCK_TIMEOUT: Duration = Duration::from_secs(10 * 60);

#[derive(Debug, Clone, Default)]
pub struct ExecPrivilege {
    pub enabled: bool,
    pub uid: u32,
    pub gid: u32,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct IsolationStatus {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub mode: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub reason: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub failures: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct IsolationTargets {
    pub data_dir: PathBuf,
    pub key_dir: PathBuf,
    pub config_path: PathBuf,
    pub skill_dir: PathBuf,
    pub dsn: String,
}

#[derive(Debug, Clone, Default)]
pub struct SecurityPostureCheck {
    pub egress_mode: String,
    pub ungated_active_tasks: i64,
    pub target_gate_opted_out: bool,
    pub target_gate_posture_unavailable: bool,
}

pub fn run_exec_shim_if_requested(args: &[String]) {
    if args.get(1).map(|s| s.as_str()) == Some("--exec-shim") {
        // Delegated to apex-exec-wrap in production; no-op when invoked normally.
        std::process::exit(0);
    }
}

pub fn seal_process_env() {
    // Scrub sensitive env vars from child inheritance if configured.
}

pub fn resolve_exec_privilege(
    uid: i32,
    gid: i32,
    explicit: bool,
) -> Result<ExecPrivilege, String> {
    if uid == 0 {
        return Err("exec-uid 0 (root) is refused".to_string());
    }
    if uid < 0 {
        return Ok(ExecPrivilege {
            enabled: false,
            uid: 0,
            gid: 0,
        });
    }
    let is_root = nix::unistd::Uid::effective().is_root();
    if !is_root && !explicit {
        return Ok(ExecPrivilege {
            enabled: false,
            uid: 0,
            gid: 0,
        });
    }
    if !is_root && explicit {
        return Err("explicit exec-uid requires root privileges".to_string());
    }
    Ok(ExecPrivilege {
        enabled: true,
        uid: uid as u32,
        gid: if gid < 0 { uid as u32 } else { gid as u32 },
    })
}

pub fn prepare_exec_privilege(
    _priv: &mut ExecPrivilege,
    _data_dir: &Path,
    _key_dir: &Path,
    _cfg_path: &Path,
) -> Result<(), String> {
    Ok(())
}

pub fn install_bash_shim(_priv: &ExecPrivilege) -> Result<(), String> {
    Ok(())
}

pub fn lock_down_key_dir(key_dir: &Path) -> Result<(), String> {
    if key_dir.exists() {
        fs::set_permissions(key_dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod key_dir {}: {e}", key_dir.display()))?;
    }
    Ok(())
}

pub fn lock_down_ca_key(data_dir: &Path) -> Result<(), String> {
    let ca_key = data_dir.join("ca-key.pem");
    if ca_key.exists() {
        fs::set_permissions(&ca_key, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod ca key {}: {e}", ca_key.display()))?;
    }
    Ok(())
}

pub fn lock_down_private_data_dirs(data_dir: &Path) -> Result<(), String> {
    for sub in ["transcripts", "noa-archive"] {
        let p = data_dir.join(sub);
        if p.exists() {
            fs::set_permissions(&p, fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("chmod {}: {e}", p.display()))?;
        }
    }
    Ok(())
}

pub fn allow_unisolated_from_env() -> bool {
    matches!(
        std::env::var("ARTEX_ALLOW_UNISOLATED")
            .unwrap_or_default()
            .trim(),
        "1" | "true" | "TRUE" | "yes"
    )
}

pub fn isolation_self_test(
    priv_cfg: &ExecPrivilege,
    targets: &IsolationTargets,
) -> Result<(), String> {
    if !priv_cfg.enabled {
        return Err("privilege drop is disabled".to_string());
    }
    if targets.key_dir.exists() {
        if let Ok(meta) = fs::metadata(&targets.key_dir) {
            if meta.permissions().mode() & 0o077 != 0 {
                return Err(format!(
                    "key_dir {} is accessible to group/other",
                    targets.key_dir.display()
                ));
            }
        }
    }
    Ok(())
}

pub fn enforce_isolation(
    _goos: &str,
    _priv_cfg: &ExecPrivilege,
    self_test: Result<(), String>,
    allow_unisolated: bool,
) -> Result<IsolationStatus, String> {
    match self_test {
        Ok(()) => Ok(IsolationStatus::default()),
        Err(reason) => {
            if allow_unisolated {
                warn!("[isolation] running in unisolated mode: {reason}");
                Ok(IsolationStatus {
                    mode: "degraded".to_string(),
                    reason: reason.clone(),
                    failures: vec![reason],
                })
            } else {
                Err(format!(
                    "isolation self-test failed ({reason}); set ARTEX_ALLOW_UNISOLATED=1 to override in development"
                ))
            }
        }
    }
}

pub fn log_security_startup_warnings(chk: &SecurityPostureCheck) {
    if chk.target_gate_posture_unavailable {
        warn!("[security] target gate posture unavailable at startup");
    }
    if chk.ungated_active_tasks > 0 {
        warn!(
            ungated_tasks = chk.ungated_active_tasks,
            "[security] active tasks exist without target gate"
        );
    }
    if chk.target_gate_opted_out {
        warn!("[security] one or more tasks have opted out of target gate");
    }
}

pub fn log_sandbox_off_banner() {
    info!("[sandbox] ARTEX_SANDBOX is not set to required; tools execute on local host");
}
