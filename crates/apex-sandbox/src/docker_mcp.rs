use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, Semaphore};

use crate::docker::{DockerBackend, TaskContainers, sha256_hex};
use crate::mcp::{
    COMPONENT_MCP, LABEL_MCP_CONFIG, LABEL_MCP_NAME, MCPBridge, MCPMaxBytes, MCPProfile,
    MCPRequest, MCPResponse, MCPRunner,
};
use crate::types::{
    ExecRequest, LABEL_COMPONENT, LABEL_MANAGED_BY, LABEL_TASK, MANAGED_BY_RUNNER, SandboxError,
    WORKER_GID, WORKER_PYCACHE_PREFIX, WORKER_UID,
};

pub struct MCPContainer {
    pub inner: Mutex<MCPContainerState>,
    pub gate: Semaphore,
}

pub struct MCPContainerState {
    pub id: String,
    pub fingerprint: String,
}

impl Default for MCPContainer {
    fn default() -> Self {
        Self::new()
    }
}

impl MCPContainer {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(MCPContainerState {
                id: String::new(),
                fingerprint: String::new(),
            }),
            gate: Semaphore::new(1),
        }
    }

    pub fn with_id(id: String, fingerprint: String) -> Self {
        Self {
            inner: Mutex::new(MCPContainerState { id, fingerprint }),
            gate: Semaphore::new(1),
        }
    }
}

pub fn mcp_payload_args(raw: &[u8]) -> Vec<String> {
    let encoded = URL_SAFE_NO_PAD.encode(raw);
    let mut args = Vec::new();
    let mut s = encoded.as_str();
    while !s.is_empty() {
        let n = s.len().min(48 << 10);
        args.push(s[..n].to_string());
        s = &s[n..];
    }
    args
}

pub fn mcp_container_name(task_id: &str, name: &str) -> String {
    let raw = serde_json::to_vec(&[task_id, name]).unwrap_or_default();
    let sum = Sha256::digest(&raw);
    format!("apex-mcp-{}", hex::encode(&sum[..16]))
}

impl DockerBackend {
    pub(crate) async fn remove_mcps(&self, tc: &mut TaskContainers) -> Result<(), SandboxError> {
        let mut errs = Vec::new();
        let keys: Vec<String> = tc.mcps.keys().cloned().collect();
        for name in keys {
            if let Some(m) = tc.mcps.get(&name).cloned() {
                let id = m.inner.lock().await.id.clone();
                if let Err(e) = self.remove_container(&id).await {
                    errs.push(e.to_string());
                } else {
                    tc.mcps.remove(&name);
                }
            }
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(SandboxError::Other(errs.join("; ")))
        }
    }

    async fn ensure_mcp(
        &self,
        tc_arc: &Arc<Mutex<TaskContainers>>,
        name: &str,
        m: &Arc<MCPContainer>,
        profile: &MCPProfile,
        epoch: u64,
    ) -> Result<String, SandboxError> {
        let tc = tc_arc.lock().await;
        {
            let tasks = self.tasks.lock().await;
            let current = tasks.get(&tc.task_id).is_some_and(|p| Arc::ptr_eq(p, tc_arc))
                && tc.mcp_epoch == epoch;
            if !current || !tc.mcps.get(name).is_some_and(|p| Arc::ptr_eq(p, m)) {
                return Err(SandboxError::NotFound(
                    "MCP task was stopped or deleted".to_string(),
                ));
            }
        }
        let config = serde_json::to_vec(profile).unwrap_or_default();
        let fingerprint = sha256_hex(&config);

        {
            let mut st = m.inner.lock().await;
            if !st.id.is_empty() {
                if st.fingerprint == fingerprint && self.start_container(&st.id).await.is_ok() {
                    return Ok(st.id.clone());
                }
                self.remove_container(&st.id).await?;
                st.id.clear();
            }
        }

        let proxy = format!("apex-egress-{}", tc.task_id);
        let env = vec![
            "HOME=/home/exec".to_string(),
            "LANG=C.UTF-8".to_string(),
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
            format!("PYTHONPYCACHEPREFIX={WORKER_PYCACHE_PREFIX}"),
            "PYTHONDONTWRITEBYTECODE=1".to_string(),
            "PYTHONNOUSERSITE=1".to_string(),
            format!("HTTP_PROXY=http://{proxy}:3128"),
            format!("HTTPS_PROXY=http://{proxy}:3128"),
            format!("http_proxy=http://{proxy}:3128"),
            format!("https_proxy=http://{proxy}:3128"),
            format!("ALL_PROXY=socks5h://{proxy}:1080"),
            format!("all_proxy=socks5h://{proxy}:1080"),
            "NO_PROXY=localhost,127.0.0.1".to_string(),
            "no_proxy=localhost,127.0.0.1".to_string(),
        ];
        let container_name = mcp_container_name(&tc.task_id, name);
        let host_ws = self.host_task_dir(&tc.task_id).await;
        let mut cmd = vec!["--serve".to_string(), name.to_string()];
        cmd.extend(mcp_payload_args(&config));

        let spec = json!({
            "Image": profile.image,
            "User": format!("{WORKER_UID}:{WORKER_GID}"),
            "WorkingDir": "/workspace",
            "Env": env,
            "Entrypoint": [MCPBridge],
            "Cmd": cmd,
            "Labels": {
                LABEL_MANAGED_BY: MANAGED_BY_RUNNER,
                LABEL_TASK: tc.task_id,
                LABEL_COMPONENT: COMPONENT_MCP,
                LABEL_MCP_NAME: name,
                LABEL_MCP_CONFIG: fingerprint,
            },
            "HostConfig": {
                "Init": true,
                "ReadonlyRootfs": true,
                "CapDrop": ["ALL"],
                "SecurityOpt": ["no-new-privileges:true"],
                "PidsLimit": 256i64,
                "Memory": profile.memory_mib << 20,
                "MemorySwap": profile.memory_mib << 20,
                "NanoCpus": 2_000_000_000i64,
                "NetworkMode": tc.net_name,
                "Binds": [format!("{host_ws}:/workspace:rw")],
                "Tmpfs": {
                    "/tmp": "rw,noexec,nosuid,size=128m",
                    "/home/exec": "rw,noexec,nosuid,size=128m,uid=10001,gid=10001,mode=0700",
                }
            }
        });

        let id = self.create_container(&container_name, &spec).await?;
        {
            let mut st = m.inner.lock().await;
            st.id = id.clone();
            st.fingerprint = fingerprint;
        }
        if let Err(e) = self.start_container(&id).await {
            let _ = self.remove_container(&id).await;
            let mut st = m.inner.lock().await;
            if st.id == id {
                st.id.clear();
            }
            return Err(e);
        }
        Ok(id)
    }
}

#[async_trait]
impl MCPRunner for DockerBackend {
    async fn mcp(&self, task_id: &str, req: MCPRequest) -> Result<MCPResponse, SandboxError> {
        let profile = {
            let cfg = self.cfg.lock().await;
            cfg.mcp_profiles.get(&req.server).cloned()
        }
        .ok_or_else(|| {
            SandboxError::BadRequest(format!(
                "stdio MCP {:?} has no administrator runtime profile",
                req.server
            ))
        })?;

        let timeout = Duration::from_millis(req.timeout_ms as u64);
        tokio::time::timeout(timeout, async {
            let prefix = self.cfg.lock().await.task_net_prefix.clone();
            let tc_arc = {
                let mut tasks = self.tasks.lock().await;
                tasks
                    .entry(task_id.to_string())
                    .or_insert_with(|| {
                        Arc::new(Mutex::new(TaskContainers::new(
                            task_id,
                            &format!("{prefix}{task_id}"),
                        )))
                    })
                    .clone()
            };
            let epoch = tc_arc.lock().await.mcp_epoch;
            self.ensure_task_state(&tc_arc, &req.scope_domains, &req.scope_cidrs, Some(epoch))
                .await?;

            let m = {
                let mut tc = tc_arc.lock().await;
                tc.mcps
                    .entry(req.server.clone())
                    .or_insert_with(|| Arc::new(MCPContainer::new()))
                    .clone()
            };

            let _permit = m
                .gate
                .acquire()
                .await
                .map_err(|e| SandboxError::Other(e.to_string()))?;

            let id = self
                .ensure_mcp(&tc_arc, &req.server, &m, &profile, epoch)
                .await?;

            let raw = serde_json::to_vec(&req).unwrap_or_default();
            let mut argv = vec![MCPBridge.to_string(), "--call".to_string()];
            argv.extend(mcp_payload_args(&raw));
            let exec_req = ExecRequest {
                argv,
                workdir: "/workspace".to_string(),
                timeout_ms: req.timeout_ms + 10_000,
                ..Default::default()
            };
            let res = match self.exec_container(&id, exec_req).await {
                Ok(r) => r,
                Err(e) => {
                    let _ = self.remove_container(&id).await;
                    let mut st = m.inner.lock().await;
                    if st.id == id {
                        st.id.clear();
                    }
                    return Err(e);
                }
            };

            let mut out = if res.exit_code != 0
                || res.timed_out
                || res.truncated
                || res.stdout.len() > MCPMaxBytes
            {
                MCPResponse {
                    error: format!(
                        "MCP session failed (exit={}, timeout={}, truncated={}); session was reset",
                        res.exit_code, res.timed_out, res.truncated
                    ),
                    reset: true,
                    ..Default::default()
                }
            } else {
                match serde_json::from_str::<MCPResponse>(&res.stdout) {
                    Ok(parsed) => parsed,
                    Err(_) => MCPResponse {
                        error: format!(
                            "MCP session failed (exit={}, timeout={}, truncated={}); session was reset",
                            res.exit_code, res.timed_out, res.truncated
                        ),
                        reset: true,
                        ..Default::default()
                    },
                }
            };
            if out.reset {
                let _ = self.remove_container(&id).await;
                let mut st = m.inner.lock().await;
                if st.id == id {
                    st.id.clear();
                }
                out.reset = true;
            }
            Ok(out)
        })
        .await
        .map_err(|_| SandboxError::Canceled("MCP request canceled or timed out".to_string()))?
    }
}
