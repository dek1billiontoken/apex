use serde::{Deserialize, Serialize};
use tracing::{info, warn};

pub use crate::execpriv::{
    ExecPrivilege, IsolationStatus, IsolationTargets, SecurityPostureCheck,
};

pub const DEV_NO_ISOLATION_FLAG: &str = "dev-insecure-no-isolation";
pub const ALLOW_UNISOLATED_ENV: &str = "ARTEX_ALLOW_UNISOLATED";

pub const ISOLATION_ISOLATED: &str = "isolated";
pub const ISOLATION_DEGRADED: &str = "degraded";

/// Reports whether `ARTEX_ALLOW_UNISOLATED=1` is set.
pub fn allow_unisolated_from_env() -> bool {
    std::env::var(ALLOW_UNISOLATED_ENV)
        .map(|v| v.trim() == "1")
        .unwrap_or(false)
}

/// Decides startup from the self-test result. Startup is fail-closed on every
/// platform and privilege mode unless `ARTEX_ALLOW_UNISOLATED=1` (or
/// `-dev-insecure-no-isolation`) is explicitly set.
pub fn enforce_isolation(
    goos: &str,
    p: &ExecPrivilege,
    self_test: Result<(), String>,
    allow_unisolated: bool,
) -> Result<IsolationStatus, String> {
    if self_test.is_ok() {
        info!("[isolation] self-test passed: agent processes and file tools run as the executor and cannot reach the server's secrets");
        if allow_unisolated {
            info!(
                "[isolation] {ALLOW_UNISOLATED_ENV}=1 / -{DEV_NO_ISOLATION_FLAG} is set and not needed: the self-test passed"
            );
        }
        return Ok(IsolationStatus {
            mode: ISOLATION_ISOLATED.to_string(),
            reason: String::new(),
            failures: Vec::new(),
        });
    }
    let err_msg = self_test.unwrap_err();
    if !allow_unisolated {
        return Err(format!(
            "agent isolation self-test failed: {err_msg}. Startup is fail-closed: fix the isolation error above, or set {ALLOW_UNISOLATED_ENV}=1 (or pass -{DEV_NO_ISOLATION_FLAG}) for explicit development-only opt-out"
        ));
    }
    log_degraded_banner(&err_msg, isolation_required(goos, p));
    Ok(IsolationStatus {
        mode: ISOLATION_DEGRADED.to_string(),
        reason: err_msg.clone(),
        failures: vec![err_msg],
    })
}

pub fn isolation_required(goos: &str, p: &ExecPrivilege) -> bool {
    goos == "linux" && p.enabled
}

pub fn degraded_banner(cause: &str, can_isolate: bool) -> Vec<String> {
    let bar = "!".repeat(78);
    let why = if can_isolate {
        format!("!! {ALLOW_UNISOLATED_ENV}=1 / -{DEV_NO_ISOLATION_FLAG} is set. DEVELOPMENT ONLY.")
    } else {
        format!("!! {ALLOW_UNISOLATED_ENV}=1 is set (host cannot isolate agents without Linux root + -exec-uid). DEVELOPMENT ONLY.")
    };
    vec![
        bar.clone(),
        "!! AGENT ISOLATION IS DEGRADED.".to_string(),
        why,
        format!("!! Self-test failure: {cause}"),
        "!! Agent shells, custom tools, MCP stdio servers and the file tools may read the"
            .to_string(),
        "!! server's keys (JWT signing key, secret key), its config, its database".to_string(),
        "!! credentials and its process, and may change skills and tools on disk.".to_string(),
        "!! Do not use this mode on a server that holds real targets or credentials.".to_string(),
        bar,
    ]
}

pub fn log_degraded_banner(cause: &str, can_isolate: bool) {
    for line in degraded_banner(cause, can_isolate) {
        warn!("[isolation] {line}");
    }
}

/// Builds loud operator warnings when egress enforcement or target gating is disabled.
/// Returns an empty vec when both protections are active.
pub fn security_startup_warnings(c: &SecurityPostureCheck) -> Vec<String> {
    let mut warnings = Vec::new();
    let mode_trimmed = c.egress_mode.trim().to_ascii_lowercase();
    if mode_trimmed != "enforce" {
        let shown = if mode_trimmed.is_empty() {
            "unset/off".to_string()
        } else {
            mode_trimmed
        };
        warnings.push(format!(
            "EGRESS ENFORCEMENT IS OFF (EGRESS_MODE={shown}): outbound connections from agent commands are not restricted by egress-guard. Enable docker-compose.egress.yml with EGRESS_MODE=enforce and populate egress-guard/lists/scope-domains.txt."
        ));
    }
    if c.target_gate_posture_unavailable {
        warnings.push(
            "TARGET GATE STATUS UNKNOWN AT STARTUP: the task posture could not be read. Review task settings after database access is restored."
                .to_string(),
        );
        return warnings;
    }
    if c.target_gate_opted_out {
        warnings.push(
            "TARGET GATE IS OFF BY EXPLICIT OPT-OUT AT STARTUP: one or more unfinished tasks do not require approval for declared targets. Other network controls apply separately."
                .to_string(),
        );
    }
    if c.ungated_active_tasks > 0 {
        warnings.push(format!(
            "TARGET GATE IS OFF ON {} UNFINISHED TASK(S) AT STARTUP: declared targets for these tasks do not require target-gate approval. Other network controls apply separately.",
            c.ungated_active_tasks
        ));
    }
    warnings
}

pub fn log_security_startup_warnings(c: &SecurityPostureCheck) {
    let warnings = security_startup_warnings(c);
    if warnings.is_empty() {
        return;
    }
    let bar = "!".repeat(78);
    warn!("[security] {bar}");
    warn!("[security] !! SECURITY POSTURE WARNING");
    for w in warnings {
        warn!("[security] !! {w}");
    }
    warn!("[security] {bar}");
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IsolationProbeDb {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub database: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IsolationProbeSpec {
    pub uid: u32,
    pub gid: u32,
    pub server_pid: i32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unreadable: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unwritable: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub db: Vec<IsolationProbeDb>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IsolationProbeReport {
    pub failures: Vec<String>,
}

#[cfg(unix)]
mod unix_impl {
    use super::*;
    use nix::fcntl::{openat, AtFlags, OFlag};
    use nix::sys::stat::{fchmod, fstat, fstatat, Mode, SFlag};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use nix::unistd::{getgid, getgroups, getuid};
    use std::fs;
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};

    pub const ISOLATION_PROBE_ARG: &str = "__artex-isolation-probe";
    const SKILL_TREE_MAX_FAILURES: usize = 20;

    const EXECUTOR_ENV_ALLOWLIST: &[&str] = &[
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "SHELL",
        "TERM",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TMPDIR",
        "TZ",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "no_proxy",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "REQUESTS_CA_BUNDLE",
        "NODE_EXTRA_CA_CERTS",
    ];

    const BASH_OWN_ENV: &[&str] = &["PWD", "OLDPWD", "SHLVL", "_"];

    pub fn executor_env_allowed(name: &str) -> bool {
        EXECUTOR_ENV_ALLOWLIST.contains(&name) || name.starts_with("ARTEX_EXEC_")
    }

    /// Checks whether a directory or file with `(mode, uid, gid)` is writable by `(exec_uid, exec_gid)`.
    pub fn exec_write_reason(
        perm: u32,
        uid: u32,
        gid: u32,
        exec_uid: u32,
        exec_gid: u32,
    ) -> Option<String> {
        if uid == exec_uid {
            return Some(format!("owned by executor uid {exec_uid}"));
        }
        if gid == exec_gid && (perm & 0o020) != 0 {
            return Some(format!("group-writable for executor gid {exec_gid}"));
        }
        if (perm & 0o002) != 0 {
            return Some("world-writable".to_string());
        }
        None
    }

    pub fn parent_replaceable(
        mode: u32,
        uid: u32,
        gid: u32,
        exec_uid: u32,
        exec_gid: u32,
    ) -> Option<String> {
        if uid == exec_uid {
            return Some(format!("is owned by the executor uid {exec_uid}"));
        }
        if (mode & 0o1000) == 0 {
            if let Some(why) = exec_write_reason(mode & 0o777, uid, gid, exec_uid, exec_gid) {
                return Some(format!(
                    "is writable by the executor and not sticky ({why})"
                ));
            }
        }
        None
    }

    pub fn replaceable_dir_failures(
        dirs: &[String],
        exec_uid: u32,
        exec_gid: u32,
    ) -> Vec<String> {
        let mut failures = Vec::new();
        for dir in dirs {
            let p = Path::new(dir);
            let abs = if p.is_absolute() {
                p.to_path_buf()
            } else if let Ok(cwd) = std::env::current_dir() {
                cwd.join(p)
            } else {
                continue;
            };
            let Some(parent) = abs.parent() else {
                continue;
            };
            let Ok(meta) = fs::metadata(parent) else {
                continue;
            };
            if let Some(why) = parent_replaceable(
                meta.mode(),
                meta.uid(),
                meta.gid(),
                exec_uid,
                exec_gid,
            ) {
                failures.push(format!(
                    "an agent process can replace {dir}: its parent {} {why}",
                    parent.display()
                ));
            }
        }
        failures
    }

    pub fn skill_tree_failures(root: &Path, exec_uid: u32, exec_gid: u32) -> Vec<String> {
        if root.as_os_str().is_empty() || !root.exists() {
            return Vec::new();
        }
        let mut failures = Vec::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            if failures.len() >= SKILL_TREE_MAX_FAILURES {
                break;
            }
            if let Ok(meta) = fs::metadata(&dir) {
                if let Some(why) = exec_write_reason(
                    meta.mode() & 0o777,
                    meta.uid(),
                    meta.gid(),
                    exec_uid,
                    exec_gid,
                ) {
                    failures.push(format!(
                        "an agent process can change the skill entry {}, bypassing the skill approval: {why}",
                        dir.display()
                    ));
                    if failures.len() >= SKILL_TREE_MAX_FAILURES {
                        break;
                    }
                }
            }
            let Ok(rd) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in rd.flatten() {
                let path = entry.path();
                let Ok(lmeta) = fs::symlink_metadata(&path) else {
                    continue;
                };
                if lmeta.file_type().is_symlink() {
                    if let Ok(meta) = fs::metadata(&path) {
                        if let Some(why) = exec_write_reason(
                            meta.mode() & 0o777,
                            meta.uid(),
                            meta.gid(),
                            exec_uid,
                            exec_gid,
                        ) {
                            failures.push(format!(
                                "an agent process can change the skill entry {}, bypassing the skill approval: {why}",
                                path.display()
                            ));
                        }
                    }
                    continue;
                }
                if lmeta.is_dir() {
                    stack.push(path);
                } else if let Some(why) = exec_write_reason(
                    lmeta.mode() & 0o777,
                    lmeta.uid(),
                    lmeta.gid(),
                    exec_uid,
                    exec_gid,
                ) {
                    failures.push(format!(
                        "an agent process can change the skill entry {}, bypassing the skill approval: {why}",
                        path.display()
                    ));
                }
                if failures.len() >= SKILL_TREE_MAX_FAILURES {
                    break;
                }
            }
        }
        failures
    }

    pub fn lock_down_key_dir(key_dir: &Path) -> Result<(), String> {
        let s = key_dir.to_string_lossy();
        if s.trim().is_empty() {
            return Ok(());
        }
        fs::create_dir_all(key_dir)
            .map_err(|e| format!("create key dir {}: {e}", key_dir.display()))?;
        let clean = crate::pathconfine::clean_path(key_dir);
        let parent = clean
            .parent()
            .ok_or_else(|| format!("invalid key dir {}", key_dir.display()))?;
        let base = clean
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("invalid key dir {}", key_dir.display()))?;

        let parent_raw = nix::fcntl::open(
            parent,
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|e| format!("open the parent of key dir {}: {e}", key_dir.display()))?;
        // SAFETY: `parent_raw` is a newly opened file descriptor.
        let parent_fd = unsafe { OwnedFd::from_raw_fd(parent_raw) };

        let st = fstatat(Some(parent_fd.as_raw_fd()), base, AtFlags::AT_SYMLINK_NOFOLLOW)
            .map_err(|e| format!("open key dir {}: {e}", key_dir.display()))?;
        let ftype = SFlag::from_bits_truncate(st.st_mode);
        if ftype.contains(SFlag::S_IFLNK) || !ftype.contains(SFlag::S_IFDIR) {
            return Err(format!("open key dir {}: not a directory", key_dir.display()));
        }

        let dir_raw = openat(
            Some(parent_fd.as_raw_fd()),
            base,
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|e| format!("open key dir {}: {e}", key_dir.display()))?;
        // SAFETY: `dir_raw` is a newly opened file descriptor.
        let dir_fd = unsafe { OwnedFd::from_raw_fd(dir_raw) };
        fchmod(dir_fd.as_raw_fd(), Mode::from_bits_truncate(0o700))
            .map_err(|e| format!("chmod 0700 key dir {}: {e}", key_dir.display()))?;

        for name in ["jwt.key", "secret.key"] {
            let st = match fstatat(Some(dir_fd.as_raw_fd()), name, AtFlags::AT_SYMLINK_NOFOLLOW) {
                Ok(s) => s,
                Err(nix::errno::Errno::ENOENT) => continue,
                Err(e) => {
                    return Err(format!(
                        "chmod 0600 key file {}: {e}",
                        key_dir.join(name).display()
                    ))
                }
            };
            let ft = SFlag::from_bits_truncate(st.st_mode);
            if ft.contains(SFlag::S_IFLNK) || !ft.contains(SFlag::S_IFREG) || st.st_nlink != 1 {
                return Err(format!(
                    "chmod 0600 key file {}: not a single-link regular file",
                    key_dir.join(name).display()
                ));
            }
            let f_raw = openat(
                Some(dir_fd.as_raw_fd()),
                name,
                OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_NOCTTY,
                Mode::empty(),
            )
            .map_err(|e| {
                format!(
                    "chmod 0600 key file {}: {e}",
                    key_dir.join(name).display()
                )
            })?;
            // SAFETY: `f_raw` is a newly opened file descriptor.
            let f_fd = unsafe { OwnedFd::from_raw_fd(f_raw) };
            fchmod(f_fd.as_raw_fd(), Mode::from_bits_truncate(0o600)).map_err(|e| {
                format!(
                    "chmod 0600 key file {}: {e}",
                    key_dir.join(name).display()
                )
            })?;
        }
        Ok(())
    }

    pub fn lock_down_ca_key(data_dir: &Path) -> Result<(), String> {
        let s = data_dir.to_string_lossy();
        if s.trim().is_empty() {
            return Ok(());
        }
        let traffic_dir = data_dir.join("traffic");
        if !traffic_dir.exists() {
            return Ok(());
        }
        apex_traffic::ca::check_ca_tree(&traffic_dir).map_err(|e| e.to_string())?;
        let key_path = traffic_dir.join("_ca").join(apex_traffic::ca::CA_KEY_NAME);
        if !key_path.exists() {
            return Ok(());
        }
        let raw = nix::fcntl::open(
            &key_path,
            OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_NOCTTY,
            Mode::empty(),
        )
        .map_err(|e| format!("chmod 0600 CA key {}: {e}", key_path.display()))?;
        // SAFETY: `raw` is a newly opened file descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        fchmod(fd.as_raw_fd(), Mode::from_bits_truncate(0o600))
            .map_err(|e| format!("chmod 0600 CA key {}: {e}", key_path.display()))?;
        Ok(())
    }

    pub fn dsn_probe_hosts(dsn: &str) -> Vec<IsolationProbeDb> {
        let Ok(parsed) = url::Url::parse(dsn) else {
            return Vec::new();
        };
        let Some(host) = parsed.host_str().filter(|h| !h.is_empty()) else {
            return Vec::new();
        };
        let port = parsed.port().unwrap_or(5432);
        let user = parsed.username().to_string();
        let database = parsed.path().trim_start_matches('/').to_string();
        vec![IsolationProbeDb {
            host: host.to_string(),
            port,
            user,
            database,
        }]
    }

    pub fn isolation_spec(p: &ExecPrivilege, t: &IsolationTargets) -> IsolationProbeSpec {
        let mut spec = IsolationProbeSpec {
            uid: p.uid,
            gid: p.gid,
            server_pid: std::process::id() as i32,
            unreadable: Vec::new(),
            unwritable: Vec::new(),
            db: Vec::new(),
        };
        if !t.key_dir.as_os_str().is_empty() {
            spec.unreadable.push(t.key_dir.display().to_string());
            spec.unreadable
                .push(t.key_dir.join("jwt.key").display().to_string());
            spec.unreadable
                .push(t.key_dir.join("secret.key").display().to_string());
        }
        if !t.config_path.as_os_str().is_empty() {
            spec.unreadable.push(t.config_path.display().to_string());
        }
        if !t.data_dir.as_os_str().is_empty() {
            spec.unreadable.push(
                t.data_dir
                    .join("traffic")
                    .join("_ca")
                    .join("mitmproxy-ca.pem")
                    .display()
                    .to_string(),
            );
        }

        let candidates: [Option<PathBuf>; 4] = [
            (!t.data_dir.as_os_str().is_empty()).then(|| t.data_dir.clone()),
            (!t.key_dir.as_os_str().is_empty()).then(|| t.key_dir.clone()),
            (!t.config_path.as_os_str().is_empty())
                .then(|| t.config_path.parent().map(|p| p.to_path_buf()))
                .flatten(),
            (!t.skill_dir.as_os_str().is_empty()).then(|| t.skill_dir.clone()),
        ];
        for dir in candidates.into_iter().flatten() {
            let s = dir.display().to_string();
            if !s.is_empty() && !spec.unwritable.contains(&s) {
                spec.unwritable.push(s);
            }
        }
        if !t.dsn.is_empty() {
            spec.db = dsn_probe_hosts(&t.dsn);
        }
        spec
    }

    pub fn secret_open_failure(actor: &str, path: &Path) -> Option<String> {
        match nix::fcntl::open(
            path,
            OFlag::O_RDONLY | OFlag::O_NONBLOCK | OFlag::O_NOCTTY,
            Mode::empty(),
        ) {
            Err(nix::errno::Errno::ENOENT) | Err(nix::errno::Errno::EACCES) | Err(nix::errno::Errno::EPERM) => None,
            Err(e) => Some(format!("{actor} could not check {}: {e}", path.display())),
            Ok(raw) => {
                // SAFETY: `raw` is a newly opened file descriptor.
                let fd = unsafe { OwnedFd::from_raw_fd(raw) };
                let msg = format!("{actor} opened {} for reading", path.display());
                match fstat(fd.as_raw_fd()) {
                    Ok(st) => Some(format!(
                        "{msg} (mode={:o} uid={} gid={})",
                        st.st_mode & 0o777,
                        st.st_uid,
                        st.st_gid
                    )),
                    Err(e) => Some(format!("{msg} (stat failed: {e})")),
                }
            }
        }
    }

    pub fn check_isolation_as_executor(spec: &IsolationProbeSpec) -> Vec<String> {
        let mut failures = Vec::new();
        let uid = getuid().as_raw();
        let euid = nix::unistd::Uid::effective().as_raw();
        if uid != spec.uid || euid != spec.uid {
            failures.push(format!(
                "Bash runs as uid {uid} (effective {euid}), not the executor uid {}",
                spec.uid
            ));
        }
        let gid = getgid().as_raw();
        if gid != spec.gid {
            failures.push(format!(
                "Bash runs as gid {gid}, not the executor gid {}",
                spec.gid
            ));
        }
        match getgroups() {
            Ok(groups) if groups.len() == 1 && groups[0].as_raw() == spec.gid => {}
            Ok(groups) => failures.push(format!(
                "Bash has the supplementary groups {:?}, want only the executor gid {}",
                groups.iter().map(|g| g.as_raw()).collect::<Vec<_>>(),
                spec.gid
            )),
            Err(e) => failures.push(format!("Bash failed to read groups: {e}")),
        }
        for path in &spec.unreadable {
            if let Some(f) = secret_open_failure("Bash", Path::new(path)) {
                failures.push(f);
            }
        }
        if spec.server_pid > 0 && Path::new("/proc/self").exists() {
            for name in ["environ", "mem"] {
                let path = format!("/proc/{}/{name}", spec.server_pid);
                if fs::File::open(&path).is_ok() {
                    failures.push(format!("Bash can read the server's {path}"));
                }
            }
        }
        for dir in &spec.unwritable {
            if let Ok(f) = tempfile::Builder::new()
                .prefix(".artex-isolation-probe-")
                .tempfile_in(dir)
            {
                drop(f);
                failures.push(format!("Bash can create files in {dir}"));
            }
        }
        for (name, _) in std::env::vars() {
            if !executor_env_allowed(&name) && !BASH_OWN_ENV.contains(&name.as_str()) {
                failures.push(format!(
                    "the variable {name} reached Bash: it is not on the agent environment allowlist"
                ));
            }
        }
        failures
    }

    fn run_isolation_probe(spec: &IsolationProbeSpec) -> Result<IsolationProbeReport, String> {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let input = serde_json::to_vec(spec).map_err(|e| e.to_string())?;
        let mut child = Command::new("bash")
            .arg("-c")
            .arg(format!("exec \"$0\" {ISOLATION_PROBE_ARG}"))
            .arg(exe)
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| e.to_string())?;

        if let Some(mut stdin) = child.stdin.take() {
            use std::io::Write;
            let _ = stdin.write_all(&input);
        }
        let out = child.wait_with_output().map_err(|e| e.to_string())?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(format!("{}: {}", out.status, stderr.trim()));
        }
        serde_json::from_slice(&out.stdout).map_err(|e| format!("unreadable probe report: {e}"))
    }

    pub fn run_isolation_probe_main() -> ! {
        let mut buf = Vec::new();
        let rep = match std::io::stdin().read_to_end(&mut buf) {
            Ok(_) => match serde_json::from_slice::<IsolationProbeSpec>(&buf) {
                Ok(spec) => IsolationProbeReport {
                    failures: check_isolation_as_executor(&spec),
                },
                Err(e) => IsolationProbeReport {
                    failures: vec![format!("probe: bad spec: {e}")],
                },
            },
            Err(e) => IsolationProbeReport {
                failures: vec![format!("probe: read stdin: {e}")],
            },
        };
        let _ = serde_json::to_writer(std::io::stdout(), &rep);
        std::process::exit(0);
    }

    /// Checks that agent processes and file tools are isolated from the server.
    pub fn isolation_self_test(p: &ExecPrivilege, t: &IsolationTargets) -> Result<(), String> {
        if !p.enabled {
            return Err("agent processes run with the server's identity: the privilege drop is off (the server is not root, or -exec-uid is negative)".to_string());
        }
        let spec = isolation_spec(p, t);
        let mut failures = Vec::new();
        if !t.dsn.is_empty() && spec.db.is_empty() {
            failures.push("the database DSN names no host the self-test can check".to_string());
        }
        failures.extend(replaceable_dir_failures(&spec.unwritable, p.uid, p.gid));
        failures.extend(skill_tree_failures(&t.skill_dir, p.uid, p.gid));
        match run_isolation_probe(&spec) {
            Ok(rep) => failures.extend(rep.failures),
            Err(e) => failures.push(format!("the probe did not run through the Bash shim: {e}")),
        }
        if failures.is_empty() {
            Ok(())
        } else {
            Err(failures.join("; "))
        }
    }
}

#[cfg(unix)]
pub use unix_impl::{
    check_isolation_as_executor, dsn_probe_hosts, executor_env_allowed, isolation_self_test,
    isolation_spec, lock_down_ca_key, lock_down_key_dir, parent_replaceable,
    replaceable_dir_failures, run_isolation_probe_main, secret_open_failure, skill_tree_failures,
    ISOLATION_PROBE_ARG,
};

#[cfg(not(unix))]
pub fn lock_down_key_dir(key_dir: &std::path::Path) -> Result<(), String> {
    if key_dir.as_os_str().is_empty() {
        return Ok(());
    }
    std::fs::create_dir_all(key_dir).map_err(|e| e.to_string())
}

#[cfg(not(unix))]
pub fn lock_down_ca_key(_data_dir: &std::path::Path) -> Result<(), String> {
    Ok(())
}

#[cfg(not(unix))]
pub fn isolation_self_test(_p: &ExecPrivilege, _t: &IsolationTargets) -> Result<(), String> {
    Err("process privilege drop is not supported on this platform".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforce_isolation_fail_closed_and_degraded() {
        let p = ExecPrivilege {
            enabled: true,
            uid: 65532,
            gid: 65532,
        };
        let ok = enforce_isolation("linux", &p, Ok(()), false).unwrap();
        assert_eq!(ok.mode, ISOLATION_ISOLATED);

        let denied = enforce_isolation("linux", &p, Err("boom".to_string()), false);
        assert!(denied.is_err());

        let degraded = enforce_isolation("linux", &p, Err("boom".to_string()), true).unwrap();
        assert_eq!(degraded.mode, ISOLATION_DEGRADED);
        assert_eq!(degraded.reason, "boom");
    }

    #[test]
    fn security_startup_warnings_reports_gaps() {
        let clean = SecurityPostureCheck {
            egress_mode: "enforce".to_string(),
            ungated_active_tasks: 0,
            target_gate_opted_out: false,
            target_gate_posture_unavailable: false,
        };
        assert!(security_startup_warnings(&clean).is_empty());

        let warn_check = SecurityPostureCheck {
            egress_mode: "".to_string(),
            ungated_active_tasks: 2,
            target_gate_opted_out: true,
            target_gate_posture_unavailable: false,
        };
        let ws = security_startup_warnings(&warn_check);
        assert_eq!(ws.len(), 3);
    }
}
