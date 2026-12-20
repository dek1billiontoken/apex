//! Rootless Linux Bubblewrap (`bwrap`) sandbox backend for APEX Lite Mode.
//!
//! Isolates per-task worker commands inside Linux user/pid/ipc/uts/net
//! namespaces with read-only host system mounts, a private writable `/workspace`,
//! cleared environment variables, and bounded stdout/stderr + timeout enforcement.

use async_trait::async_trait;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::sync::Mutex;

use crate::runner::Backend;
use crate::types::{ExecRequest, ExecResponse, SandboxError, DEFAULT_TIMEOUT_MS, MAX_OUTPUT_BYTES};
use crate::validate::{validate_exec_request, validate_task_id};

#[derive(Debug, Clone)]
pub struct BwrapConfig {
    pub bwrap_bin: PathBuf,
    pub workspace_root: PathBuf,
    pub audit_root: PathBuf,
    pub ro_binds: Vec<PathBuf>,
}

impl Default for BwrapConfig {
    fn default() -> Self {
        Self {
            bwrap_bin: PathBuf::from(
                std::env::var(crate::types::ENV_BWRAP_BIN).unwrap_or_else(|_| "bwrap".to_string()),
            ),
            workspace_root: PathBuf::from(crate::types::DEFAULT_WORKSPACE_ROOT),
            audit_root: PathBuf::from(crate::types::DEFAULT_AUDIT_ROOT),
            ro_binds: vec![
                PathBuf::from("/usr"),
                PathBuf::from("/bin"),
                PathBuf::from("/lib"),
                PathBuf::from("/lib64"),
                PathBuf::from("/etc/ssl"),
            ],
        }
    }
}

#[derive(Default)]
struct TaskState {
    active_pids: Vec<u32>,
}

pub struct BwrapBackend {
    cfg: BwrapConfig,
    tasks: Mutex<HashMap<String, Arc<Mutex<TaskState>>>>,
}

impl BwrapBackend {
    pub fn new(cfg: BwrapConfig) -> Self {
        Self {
            cfg,
            tasks: Mutex::new(HashMap::new()),
        }
    }

    pub fn config(&self) -> &BwrapConfig {
        &self.cfg
    }

    fn task_workspace(&self, task_id: &str) -> PathBuf {
        self.cfg.workspace_root.join(task_id)
    }

    /// Builds the exact `bwrap` argv for a validated `ExecRequest`.
    pub fn build_bwrap_args(&self, task_ws: &Path, req: &ExecRequest) -> Vec<String> {
        let mut args: Vec<String> = vec![
            "--die-with-parent".into(),
            "--new-session".into(),
            "--unshare-user".into(),
            "--unshare-pid".into(),
            "--unshare-ipc".into(),
            "--unshare-uts".into(),
            "--unshare-net".into(),
            "--unshare-cgroup-try".into(),
        ];

        for path in &self.cfg.ro_binds {
            if path.exists() {
                let s = path.to_string_lossy().into_owned();
                args.push("--ro-bind".into());
                args.push(s.clone());
                args.push(s);
            }
        }

        let ws_str = task_ws.to_string_lossy().into_owned();
        args.push("--bind".into());
        args.push(ws_str);
        args.push("/workspace".into());

        args.push("--tmpfs".into());
        args.push("/tmp".into());
        args.push("--proc".into());
        args.push("/proc".into());
        args.push("--dev".into());
        args.push("/dev".into());

        let chdir = if req.workdir.trim().is_empty() {
            "/workspace".to_string()
        } else {
            req.workdir.clone()
        };
        args.push("--chdir".into());
        args.push(chdir);

        args.push("--clearenv".into());
        args.push("--setenv".into());
        args.push("PATH".into());
        args.push("/usr/local/bin:/usr/bin:/bin".into());
        args.push("--setenv".into());
        args.push("HOME".into());
        args.push("/workspace".into());

        let mut env_keys: Vec<&String> = req.env.keys().collect();
        env_keys.sort();
        for k in env_keys {
            args.push("--setenv".into());
            args.push(k.clone());
            args.push(req.env[k].clone());
        }

        args.push("--".into());
        args.extend(req.argv.iter().cloned());
        args
    }
}

async fn read_capped<R: tokio::io::AsyncRead + Unpin>(
    mut reader: R,
    cap: usize,
) -> (String, bool) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut truncated = false;
    loop {
        match reader.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => {
                if buf.len() < cap {
                    let take = n.min(cap - buf.len());
                    buf.extend_from_slice(&chunk[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(_) => break,
        }
    }
    (String::from_utf8_lossy(&buf).into_owned(), truncated)
}

#[async_trait]
impl Backend for BwrapBackend {
    async fn ping(&self) -> Result<(), SandboxError> {
        let mut cmd = Command::new(&self.cfg.bwrap_bin);
        cmd.args([
            "--unshare-user",
            "--unshare-pid",
            "--unshare-net",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
        ]);
        for path in &self.cfg.ro_binds {
            if path.exists() {
                let s = path.to_string_lossy().into_owned();
                cmd.args(["--ro-bind", &s, &s]);
            }
        }
        cmd.args(["--", "/bin/true"]);
        let out = cmd.output().await.map_err(|e| {
            SandboxError::RunnerUnavailable(format!("bwrap exec failed: {e}"))
        })?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(SandboxError::RunnerUnavailable(format!(
                "bwrap namespace probe failed ({}): {}",
                out.status,
                stderr.trim()
            )));
        }
        Ok(())
    }

    async fn recover(&self) -> Result<usize, SandboxError> {
        // Ephemeral per-exec processes; no long-lived containers to reattach.
        Ok(0)
    }

    fn worker_count(&self) -> usize {
        self.tasks.try_lock().map(|m| m.len()).unwrap_or(0)
    }

    async fn exec(&self, task_id: &str, mut req: ExecRequest) -> Result<ExecResponse, SandboxError> {
        validate_task_id(task_id)?;
        validate_exec_request(&mut req)?;

        let task_ws = self.task_workspace(task_id);
        tokio::fs::create_dir_all(&task_ws).await.map_err(|e| {
            SandboxError::Other(format!("create workspace {}: {e}", task_ws.display()))
        })?;

        let bwrap_args = self.build_bwrap_args(&task_ws, &req);
        let timeout_ms = if req.timeout_ms > 0 {
            req.timeout_ms
        } else {
            DEFAULT_TIMEOUT_MS
        };

        let task_state = {
            let mut guard = self.tasks.lock().await;
            guard
                .entry(task_id.to_string())
                .or_insert_with(|| Arc::new(Mutex::new(TaskState::default())))
                .clone()
        };

        let started = Instant::now();
        let mut child = Command::new(&self.cfg.bwrap_bin)
            .args(&bwrap_args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| SandboxError::RunnerUnavailable(format!("spawn bwrap: {e}")))?;

        let pid = child.id();
        if let Some(p) = pid {
            task_state.lock().await.active_pids.push(p);
        }

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();

        let out_handle = tokio::spawn(async move {
            match stdout_pipe {
                Some(r) => read_capped(r, MAX_OUTPUT_BYTES).await,
                None => (String::new(), false),
            }
        });
        let err_handle = tokio::spawn(async move {
            match stderr_pipe {
                Some(r) => read_capped(r, MAX_OUTPUT_BYTES).await,
                None => (String::new(), false),
            }
        });

        let mut timed_out = false;
        let exit_code = match tokio::time::timeout(
            Duration::from_millis(timeout_ms as u64),
            child.wait(),
        )
        .await
        {
            Ok(Ok(status)) => status.code().unwrap_or(-1),
            Ok(Err(e)) => {
                return Err(SandboxError::Other(format!("wait bwrap: {e}")));
            }
            Err(_) => {
                timed_out = true;
                let _ = child.kill().await;
                let _ = child.wait().await;
                124
            }
        };

        if let Some(p) = pid {
            task_state.lock().await.active_pids.retain(|&x| x != p);
        }

        let (stdout, out_trunc) = out_handle.await.unwrap_or_default();
        let (stderr, err_trunc) = err_handle.await.unwrap_or_default();

        Ok(ExecResponse {
            exit_code,
            stdout,
            stderr,
            truncated: out_trunc || err_trunc,
            timed_out,
            duration_ms: started.elapsed().as_millis() as i64,
        })
    }

    async fn kill(&self, task_id: &str) -> Result<(), SandboxError> {
        validate_task_id(task_id)?;
        let maybe_state = self.tasks.lock().await.get(task_id).cloned();
        if let Some(state) = maybe_state {
            let pids: Vec<u32> = std::mem::take(&mut state.lock().await.active_pids);
            #[cfg(unix)]
            for pid in pids {
                let _ = Command::new("kill")
                    .args(["-9", &pid.to_string()])
                    .status()
                    .await;
            }
            #[cfg(not(unix))]
            let _ = pids;
        }
        Ok(())
    }

    async fn delete(&self, task_id: &str) -> Result<(), SandboxError> {
        validate_task_id(task_id)?;
        self.kill(task_id).await?;
        self.tasks.lock().await.remove(task_id);
        let task_ws = self.task_workspace(task_id);
        if task_ws.exists() {
            tokio::fs::remove_dir_all(&task_ws).await.map_err(|e| {
                SandboxError::Other(format!("remove workspace {}: {e}", task_ws.display()))
            })?;
        }
        Ok(())
    }
}
