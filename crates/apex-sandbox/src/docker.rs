use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use ipnet::IpNet;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::net::UnixStream;
use tokio::sync::Mutex;

use crate::docker_mcp::MCPContainer;
use crate::mcp::{COMPONENT_MCP, LABEL_MCP_CONFIG, LABEL_MCP_NAME, MCP_NAME_RE, MCPProfile};
use crate::never::{
    NEVER_CIDRS, join_prefixes, must_parse_prefixes, prefix_contains_prefix, unmap_ip,
    with_nat64_never,
};
use crate::runner::Backend;
use crate::types::{
    COMPONENT_PROXY, COMPONENT_WORKER, DEFAULT_AUDIT_ROOT, DEFAULT_EGRESS_NET,
    DEFAULT_PROXY_IMAGE, DEFAULT_PROXY_PORT, DEFAULT_SOCKS_PORT, DEFAULT_TASK_NET_PREFIX,
    DEFAULT_WORKER_IMAGE, DEFAULT_WORKSPACE_ROOT, ExecRequest, ExecResponse, LABEL_COMPONENT,
    LABEL_MANAGED_BY, LABEL_TASK, MANAGED_BY_RUNNER, MAX_OUTPUT_BYTES, SandboxError, WORKER_GID,
    WORKER_PYCACHE_PREFIX, WORKER_UID,
};
use crate::validate::validate_task_id;

#[derive(Debug, Clone, Default)]
pub struct DockerConfig {
    pub mcp_profiles: HashMap<String, MCPProfile>,
    pub socket_path: String,
    pub worker_image: String,
    pub proxy_image: String,
    pub workspace_root: String,
    pub host_workspace_root: String,
    pub audit_root: String,
    pub host_audit_root: String,
    pub task_net_prefix: String,
    pub egress_net: String,
    pub task_dns: Vec<String>,
    pub worker_memory_mib: i64,
}

pub(crate) struct TaskContainers {
    pub mcps: HashMap<String, Arc<MCPContainer>>,
    pub mcp_epoch: u64,
    pub task_id: String,
    pub worker_id: String,
    pub proxy_id: String,
    pub net_name: String,
    pub scope_hash: String,
    #[allow(dead_code)]
    pub cleanup_mu: Mutex<()>,
}

impl TaskContainers {
    pub fn new(task_id: &str, net_name: &str) -> Self {
        Self {
            mcps: HashMap::new(),
            mcp_epoch: 0,
            task_id: task_id.to_string(),
            worker_id: String::new(),
            proxy_id: String::new(),
            net_name: net_name.to_string(),
            scope_hash: String::new(),
            cleanup_mu: Mutex::new(()),
        }
    }
}

pub const CLEANUP_TIMEOUT: Duration = Duration::from_secs(30);

pub struct DockerBackend {
    pub(crate) cfg: Mutex<DockerConfig>,
    pub(crate) socket_path: String,
    pub(crate) tasks: Mutex<HashMap<String, Arc<Mutex<TaskContainers>>>>,
}

impl DockerBackend {
    pub fn new(mut cfg: DockerConfig) -> Arc<Self> {
        if cfg.socket_path.is_empty() {
            cfg.socket_path = "/var/run/docker.sock".to_string();
        }
        if cfg.worker_image.is_empty() {
            cfg.worker_image = DEFAULT_WORKER_IMAGE.to_string();
        }
        if cfg.proxy_image.is_empty() {
            cfg.proxy_image = DEFAULT_PROXY_IMAGE.to_string();
        }
        if cfg.workspace_root.is_empty() {
            cfg.workspace_root = DEFAULT_WORKSPACE_ROOT.to_string();
        }
        if cfg.host_workspace_root.is_empty() {
            cfg.host_workspace_root = cfg.workspace_root.clone();
        }
        if cfg.audit_root.is_empty() {
            cfg.audit_root = DEFAULT_AUDIT_ROOT.to_string();
        }
        if cfg.host_audit_root.is_empty() {
            cfg.host_audit_root = cfg.audit_root.clone();
        }
        if cfg.task_net_prefix.is_empty() {
            cfg.task_net_prefix = DEFAULT_TASK_NET_PREFIX.to_string();
        }
        if cfg.egress_net.is_empty() {
            cfg.egress_net = DEFAULT_EGRESS_NET.to_string();
        }
        if cfg.worker_memory_mib <= 0 {
            cfg.worker_memory_mib = 2048;
        }
        let socket_path = cfg.socket_path.clone();
        Arc::new(Self {
            cfg: Mutex::new(cfg),
            socket_path,
            tasks: Mutex::new(HashMap::new()),
        })
    }

    pub(crate) async fn docker_do(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
        timeout: Option<Duration>,
    ) -> Result<(StatusCode, Bytes), SandboxError> {
        let fut = async {
            let stream = UnixStream::connect(&self.socket_path)
                .await
                .map_err(|e| SandboxError::DockerUnavailable(e.to_string()))?;
            let io = TokioIo::new(stream);
            let (mut sender, conn) = http1::handshake(io)
                .await
                .map_err(|e| SandboxError::DockerUnavailable(e.to_string()))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });

            let bytes_body = match body {
                Some(v) => Bytes::from(
                    serde_json::to_vec(v)
                        .map_err(|e| SandboxError::Other(e.to_string()))?,
                ),
                None => Bytes::new(),
            };

            let mut builder = Request::builder()
                .method(method)
                .uri(path)
                .header("Host", "docker");
            if body.is_some() {
                builder = builder.header("Content-Type", "application/json");
            }
            let req = builder
                .body(Full::new(bytes_body))
                .map_err(|e| SandboxError::Other(e.to_string()))?;

            let resp = sender
                .send_request(req)
                .await
                .map_err(|e| SandboxError::DockerUnavailable(e.to_string()))?;
            let status = resp.status();
            let collected = resp
                .into_body()
                .collect()
                .await
                .map_err(|e| SandboxError::DockerUnavailable(e.to_string()))?;
            Ok((status, collected.to_bytes()))
        };

        if let Some(t) = timeout {
            tokio::time::timeout(t, fut)
                .await
                .map_err(|_| SandboxError::Canceled("docker request timed out".to_string()))?
        } else {
            fut.await
        }
    }

    pub(crate) async fn ensure_network(
        &self,
        name: &str,
        internal: bool,
        task_id: &str,
    ) -> Result<(), SandboxError> {
        let enc = url_escape(name);
        let (status, body) = self
            .docker_do(Method::GET, &format!("/networks/{enc}"), None, None)
            .await?;
        if status == StatusCode::OK {
            #[derive(serde::Deserialize)]
            struct NetInfo {
                #[serde(rename = "Internal", default, deserialize_with = "null_as_default")]
                internal: bool,
                #[serde(rename = "Labels", default, deserialize_with = "null_as_default")]
                labels: HashMap<String, String>,
            }
            let existing: NetInfo = serde_json::from_slice(&body)
                .map_err(|e| SandboxError::Other(format!("inspect existing network {name}: {e}")))?;
            if internal && !existing.internal {
                return Err(SandboxError::Other(format!(
                    "existing network {name} is not internal=true (refusing to attach worker)"
                )));
            }
            if !task_id.is_empty()
                && (existing.labels.get(LABEL_MANAGED_BY).map(String::as_str)
                    != Some(MANAGED_BY_RUNNER)
                    || existing.labels.get(LABEL_TASK).map(String::as_str) != Some(task_id))
            {
                return Err(SandboxError::Other(format!(
                    "existing task network {name} has untrusted labels (refusing to attach worker)"
                )));
            }
            return Ok(());
        }

        let mut labels = HashMap::new();
        labels.insert(LABEL_MANAGED_BY.to_string(), MANAGED_BY_RUNNER.to_string());
        if !task_id.is_empty() {
            labels.insert(LABEL_TASK.to_string(), task_id.to_string());
        }
        let payload = json!({
            "Name": name,
            "CheckDuplicate": true,
            "Driver": "bridge",
            "Internal": internal,
            "Labels": labels,
        });
        let (cstatus, cbody) = self
            .docker_do(Method::POST, "/networks/create", Some(&payload), None)
            .await?;
        if cstatus.as_u16() >= 300 && cstatus != StatusCode::CONFLICT {
            let msg = String::from_utf8_lossy(&cbody[..cbody.len().min(4096)]);
            return Err(SandboxError::Other(format!(
                "create network {name}: HTTP {}: {msg}",
                cstatus.as_u16()
            )));
        }
        Ok(())
    }

    pub(crate) async fn proxy_never_list(&self, task_net: &str) -> Result<String, SandboxError> {
        let egress_net = self.cfg.lock().await.egress_net.clone();
        let (status, body) = self
            .docker_do(Method::GET, "/networks", None, None)
            .await?;
        if status != StatusCode::OK {
            let msg = String::from_utf8_lossy(&body[..body.len().min(4096)]);
            return Err(SandboxError::Other(format!(
                "list networks: HTTP {}: {}",
                status.as_u16(),
                msg.trim()
            )));
        }
        compute_proxy_never_list(&body, &egress_net, task_net)
    }

    pub(crate) async fn connect_network(
        &self,
        net_name: &str,
        container_id: &str,
    ) -> Result<(), SandboxError> {
        let enc = url_escape(net_name);
        let payload = json!({ "Container": container_id });
        let (status, body) = self
            .docker_do(
                Method::POST,
                &format!("/networks/{enc}/connect"),
                Some(&payload),
                None,
            )
            .await?;
        if status.as_u16() >= 300 {
            let msg = String::from_utf8_lossy(&body[..body.len().min(4096)]);
            if msg.contains("already exists") {
                return Ok(());
            }
            return Err(SandboxError::Other(format!(
                "connect {container_id} to {net_name}: HTTP {}: {msg}",
                status.as_u16()
            )));
        }
        Ok(())
    }

    pub(crate) async fn remove_network(&self, name: &str) -> Result<(), SandboxError> {
        if name.is_empty() {
            return Ok(());
        }
        let enc = url_escape(name);
        let (status, body) = self
            .docker_do(Method::DELETE, &format!("/networks/{enc}"), None, Some(CLEANUP_TIMEOUT))
            .await
            .map_err(|e| SandboxError::Other(format!("remove network {name}: {e}")))?;
        if status == StatusCode::NOT_FOUND {
            return Ok(());
        }
        if status.as_u16() >= 300 {
            let msg = String::from_utf8_lossy(&body[..body.len().min(4096)]);
            return Err(SandboxError::Other(format!(
                "remove network {name}: HTTP {}: {}",
                status.as_u16(),
                msg.trim()
            )));
        }
        Ok(())
    }

    pub(crate) async fn remove_container(&self, id_or_name: &str) -> Result<(), SandboxError> {
        if id_or_name.is_empty() {
            return Ok(());
        }
        let enc = url_escape(id_or_name);
        let (status, body) = self
            .docker_do(
                Method::DELETE,
                &format!("/containers/{enc}?force=true&v=true"),
                None,
                Some(CLEANUP_TIMEOUT),
            )
            .await
            .map_err(|e| SandboxError::Other(format!("remove container {id_or_name}: {e}")))?;
        if status == StatusCode::NOT_FOUND {
            return Ok(());
        }
        if status == StatusCode::CONFLICT && is_removal_in_progress(&body) {
            return self.wait_container_gone(&enc, id_or_name).await;
        }
        if status.as_u16() >= 300 {
            let msg = String::from_utf8_lossy(&body[..body.len().min(4096)]);
            return Err(SandboxError::Other(format!(
                "remove container {id_or_name}: HTTP {}: {}",
                status.as_u16(),
                msg.trim()
            )));
        }
        Ok(())
    }

    async fn wait_container_gone(&self, enc: &str, name: &str) -> Result<(), SandboxError> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let (status, _) = self
                .docker_do(Method::GET, &format!("/containers/{enc}/json"), None, None)
                .await
                .map_err(|e| SandboxError::Other(format!("wait container {name} removal: {e}")))?;
            if status == StatusCode::NOT_FOUND {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(SandboxError::Other(format!(
                    "container {name}: removal still in progress after 5s"
                )));
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    pub(crate) async fn start_container(&self, id: &str) -> Result<(), SandboxError> {
        let enc = url_escape(id);
        let (status, body) = self
            .docker_do(Method::POST, &format!("/containers/{enc}/start"), None, None)
            .await?;
        if status.as_u16() >= 300 && status != StatusCode::NOT_MODIFIED {
            let msg = String::from_utf8_lossy(&body[..body.len().min(4096)]);
            return Err(SandboxError::Other(format!(
                "start container {id}: HTTP {}: {msg}",
                status.as_u16()
            )));
        }
        Ok(())
    }

    pub(crate) async fn create_container(
        &self,
        name: &str,
        spec: &Value,
    ) -> Result<String, SandboxError> {
        let enc = url_escape(name);
        let (status, body) = self
            .docker_do(
                Method::POST,
                &format!("/containers/create?name={enc}"),
                Some(spec),
                None,
            )
            .await?;
        if status == StatusCode::CONFLICT {
            if is_removal_in_progress(&body) {
                self.wait_container_gone(&enc, name).await?;
            } else {
                let reclaim_id = self.reclaim_name_holder(name, spec).await?;
                if !reclaim_id.is_empty() {
                    self.remove_container(&reclaim_id).await.map_err(|e| {
                        SandboxError::Other(format!("create container {name}: reclaim after HTTP 409: {e}"))
                    })?;
                }
            }
            let (rstatus, rbody) = self
                .docker_do(
                    Method::POST,
                    &format!("/containers/create?name={enc}"),
                    Some(spec),
                    None,
                )
                .await?;
            if rstatus.as_u16() >= 300 {
                let msg = String::from_utf8_lossy(&rbody[..rbody.len().min(4096)]);
                return Err(SandboxError::Other(format!(
                    "create container {name}: HTTP {} after reclaim: {}",
                    rstatus.as_u16(),
                    msg.trim()
                )));
            }
            #[derive(serde::Deserialize)]
            struct Out {
                #[serde(rename = "Id")]
                id: String,
            }
            let out: Out = serde_json::from_slice(&rbody)
                .map_err(|e| SandboxError::Other(e.to_string()))?;
            return Ok(out.id);
        }
        if status.as_u16() >= 300 {
            let msg = String::from_utf8_lossy(&body[..body.len().min(4096)]);
            return Err(SandboxError::Other(format!(
                "create container {name}: HTTP {}: {msg}",
                status.as_u16()
            )));
        }
        #[derive(serde::Deserialize)]
        struct Out {
            #[serde(rename = "Id")]
            id: String,
        }
        let out: Out = serde_json::from_slice(&body)
            .map_err(|e| SandboxError::Other(e.to_string()))?;
        Ok(out.id)
    }

    async fn reclaim_name_holder(&self, name: &str, spec: &Value) -> Result<String, SandboxError> {
        let enc = url_escape(name);
        let (status, body) = self
            .docker_do(Method::GET, &format!("/containers/{enc}/json"), None, None)
            .await?;
        if status == StatusCode::NOT_FOUND {
            return Ok(String::new());
        }
        if status.as_u16() >= 300 {
            let msg = String::from_utf8_lossy(&body[..body.len().min(4096)]);
            return Err(SandboxError::Other(format!(
                "inspect conflicting container {name}: HTTP {}: {msg}",
                status.as_u16()
            )));
        }
        #[derive(serde::Deserialize)]
        struct InfoCfg {
            #[serde(rename = "Labels", default, deserialize_with = "null_as_default")]
            labels: HashMap<String, String>,
        }
        #[derive(serde::Deserialize)]
        struct Info {
            #[serde(rename = "Id")]
            id: String,
            #[serde(rename = "Config")]
            config: InfoCfg,
        }
        let info: Info = serde_json::from_slice(&body)
            .map_err(|e| SandboxError::Other(format!("decode conflicting container {name}: {e}")))?;
        if info.config.labels.get(LABEL_MANAGED_BY).map(String::as_str) != Some(MANAGED_BY_RUNNER) {
            return Err(SandboxError::Other(format!(
                "create container {name}: HTTP 409: container name held by a container not managed by this runner"
            )));
        }
        let Some(spec_labels) = spec.get("Labels").and_then(|v| v.as_object()) else {
            return Err(SandboxError::Other(format!(
                "create container {name}: HTTP 409: spec labels missing or invalid"
            )));
        };
        for (k, v) in spec_labels {
            let expected = v.as_str().unwrap_or("");
            if info.config.labels.get(k).map(String::as_str) != Some(expected) {
                return Err(SandboxError::Other(format!(
                    "create container {name}: HTTP 409: container name held by a different task or component"
                )));
            }
        }
        Ok(info.id)
    }

    pub(crate) async fn host_task_dir(&self, task_id: &str) -> String {
        let root = self.cfg.lock().await.host_workspace_root.clone();
        Path::new(&root).join(task_id).to_string_lossy().into_owned()
    }

    pub(crate) async fn local_task_dir(&self, task_id: &str) -> String {
        let root = self.cfg.lock().await.workspace_root.clone();
        Path::new(&root).join(task_id).to_string_lossy().into_owned()
    }

    pub(crate) async fn host_audit_dir(&self, task_id: &str) -> String {
        let root = self.cfg.lock().await.host_audit_root.clone();
        Path::new(&root).join(task_id).to_string_lossy().into_owned()
    }

    pub(crate) async fn local_audit_dir(&self, task_id: &str) -> String {
        let root = self.cfg.lock().await.audit_root.clone();
        Path::new(&root).join(task_id).to_string_lossy().into_owned()
    }

    pub(crate) async fn ensure_task(
        &self,
        task_id: &str,
        scope_domains: &[String],
        scope_cidrs: &[String],
        block_domains: &[String],
        block_cidrs: &[String],
    ) -> Result<Arc<Mutex<TaskContainers>>, SandboxError> {
        let prefix = self.cfg.lock().await.task_net_prefix.clone();
        let tc = {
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
        self.ensure_task_state(
            &tc,
            scope_domains,
            scope_cidrs,
            block_domains,
            block_cidrs,
            None,
        )
        .await?;
        Ok(tc)
    }

    pub(crate) async fn ensure_task_state(
        &self,
        tc_arc: &Arc<Mutex<TaskContainers>>,
        scope_domains: &[String],
        scope_cidrs: &[String],
        block_domains: &[String],
        block_cidrs: &[String],
        epoch: Option<u64>,
    ) -> Result<(), SandboxError> {
        let mut tc = tc_arc.lock().await;
        {
            let tasks = self.tasks.lock().await;
            let current = tasks.get(&tc.task_id).is_some_and(|p| Arc::ptr_eq(p, tc_arc))
                && epoch.is_none_or(|e| tc.mcp_epoch == e);
            if !current {
                return Err(SandboxError::NotFound(format!(
                    "task {} was stopped or deleted",
                    tc.task_id
                )));
            }
        }

        let cfg = self.cfg.lock().await.clone();
        let task_id = tc.task_id.clone();
        let net_name = format!("{}{}", cfg.task_net_prefix, task_id);
        tc.net_name = net_name.clone();
        let proxy_name = format!("apex-egress-{task_id}");
        let worker_name = format!("apex-worker-{task_id}");
        let sh = scope_fingerprint_full(scope_domains, scope_cidrs, block_domains, block_cidrs);

        if tc.scope_hash == sh {
            let proxy_ok = !tc.proxy_id.is_empty() && self.start_container(&tc.proxy_id).await.is_ok();
            if !proxy_ok && !tc.proxy_id.is_empty() {
                let _ = self.remove_container(&tc.proxy_id).await;
                tc.proxy_id.clear();
            }
            if proxy_ok {
                self.ensure_worker_started(&mut tc).await?;
                if !tc.worker_id.is_empty() {
                    return Ok(());
                }
            }
        }

        let local_dir = self.local_task_dir(&task_id).await;
        let _ = std::fs::create_dir_all(&local_dir);
        let local_audit = self.local_audit_dir(&task_id).await;
        let _ = std::fs::create_dir_all(&local_audit);

        self.ensure_network(&net_name, true, &task_id).await?;
        self.ensure_network(&cfg.egress_net, false, "").await?;

        if tc.proxy_id.is_empty() || tc.scope_hash != sh {
            let _ = self.remove_container(&proxy_name).await;
            tc.proxy_id.clear();
            let never = self.proxy_never_list(&net_name).await?;
            let host_audit = self.host_audit_dir(&task_id).await;
            let mut host_config = json!({
                "ReadonlyRootfs": true,
                "CapDrop": ["ALL"],
                "SecurityOpt": ["no-new-privileges:true"],
                "PidsLimit": 128i64,
                "Memory": 256i64 << 20,
                "NanoCpus": 500_000_000i64,
                "NetworkMode": net_name,
                "Binds": [format!("{host_audit}:/audit:rw")],
            });
            if !cfg.task_dns.is_empty() {
                host_config["Dns"] = json!(cfg.task_dns);
            }
            let proxy_spec = json!({
                "Image": cfg.proxy_image,
                "User": format!("{WORKER_UID}:{WORKER_GID}"),
                "Env": [
                    format!("APEX_TASK_ID={task_id}"),
                    format!("APEX_SCOPE_DOMAINS={}", scope_domains.join(",")),
                    format!("APEX_SCOPE_CIDRS={}", scope_cidrs.join(",")),
                    format!("APEX_BLOCK_DOMAINS={}", block_domains.join(",")),
                    format!("APEX_BLOCK_CIDRS={}", block_cidrs.join(",")),
                    format!("APEX_PROXY_PORT={DEFAULT_PROXY_PORT}"),
                    format!("APEX_SOCKS_PORT={DEFAULT_SOCKS_PORT}"),
                    "APEX_EGRESS_LOG_PATH=/audit/egress.jsonl",
                    format!("APEX_NEVER_CIDRS={never}"),
                ],
                "Labels": {
                    LABEL_TASK: task_id,
                    LABEL_COMPONENT: COMPONENT_PROXY,
                    LABEL_MANAGED_BY: MANAGED_BY_RUNNER,
                },
                "HostConfig": host_config,
            });
            let pid = self.create_container(&proxy_name, &proxy_spec).await?;
            if let Err(e) = self.connect_network(&cfg.egress_net, &pid).await {
                let _ = self.remove_container(&pid).await;
                return Err(e);
            }
            if let Err(e) = self.start_container(&pid).await {
                let _ = self.remove_container(&pid).await;
                return Err(e);
            }
            tc.proxy_id = pid;
            tc.scope_hash = sh;
        }

        self.ensure_worker_started(&mut tc).await?;

        if tc.worker_id.is_empty() {
            let _ = self.remove_container(&worker_name).await;
            let proxy_url = format!("http://{proxy_name}:{DEFAULT_PROXY_PORT}");
            let socks_url = format!("socks5h://{proxy_name}:{DEFAULT_SOCKS_PORT}");
            let host_ws = self.host_task_dir(&task_id).await;
            let worker_spec = json!({
                "Image": cfg.worker_image,
                "Cmd": ["/usr/local/bin/apex-exec-wrap", "--init"],
                "User": format!("{WORKER_UID}:{WORKER_GID}"),
                "WorkingDir": "/workspace",
                "Env": [
                    "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                    "HOME=/home/exec",
                    "LANG=C.UTF-8",
                    "TERM=xterm",
                    format!("PYTHONPYCACHEPREFIX={WORKER_PYCACHE_PREFIX}"),
                    "PYTHONDONTWRITEBYTECODE=1",
                    "PYTHONNOUSERSITE=1",
                    format!("HTTP_PROXY={proxy_url}"),
                    format!("HTTPS_PROXY={proxy_url}"),
                    format!("ALL_PROXY={socks_url}"),
                    "NO_PROXY=localhost,127.0.0.1",
                    format!("http_proxy={proxy_url}"),
                    format!("https_proxy={proxy_url}"),
                    format!("all_proxy={socks_url}"),
                    "no_proxy=localhost,127.0.0.1",
                ],
                "Labels": {
                    LABEL_TASK: task_id,
                    LABEL_COMPONENT: COMPONENT_WORKER,
                    LABEL_MANAGED_BY: MANAGED_BY_RUNNER,
                },
                "HostConfig": {
                    "ReadonlyRootfs": true,
                    "CapDrop": ["ALL"],
                    "SecurityOpt": ["no-new-privileges:true"],
                    "PidsLimit": 512i64,
                    "Memory": (cfg.worker_memory_mib.max(64)) << 20,
                    "NanoCpus": 2_000_000_000i64,
                    "Tmpfs": {
                        "/tmp": "rw,noexec,nosuid,size=512m",
                        "/home/exec": format!("rw,nosuid,size=128m,uid={WORKER_UID},gid={WORKER_GID},mode=0700"),
                        format!("{WORKER_PYCACHE_PREFIX}/workspace"): format!("rw,noexec,nosuid,size=64m,uid={WORKER_UID},gid={WORKER_GID},mode=0700"),
                        format!("{WORKER_PYCACHE_PREFIX}/tmp"): format!("rw,noexec,nosuid,size=64m,uid={WORKER_UID},gid={WORKER_GID},mode=0700"),
                        format!("{WORKER_PYCACHE_PREFIX}/home/exec"): format!("rw,noexec,nosuid,size=64m,uid={WORKER_UID},gid={WORKER_GID},mode=0700"),
                    },
                    "Binds": [format!("{host_ws}:/workspace:rw")],
                    "NetworkMode": net_name,
                },
            });
            let wid = self.create_container(&worker_name, &worker_spec).await?;
            if let Err(e) = self.start_container(&wid).await {
                let _ = self.remove_container(&wid).await;
                return Err(e);
            }
            tc.worker_id = wid;
        }

        Ok(())
    }

    async fn ensure_worker_started(&self, tc: &mut TaskContainers) -> Result<(), SandboxError> {
        if tc.worker_id.is_empty() {
            return Ok(());
        }
        if let Err(start_err) = self.start_container(&tc.worker_id).await {
            if let Err(rm_err) = self.remove_container(&tc.worker_id).await {
                return Err(SandboxError::Other(format!("{start_err}; {rm_err}")));
            }
            tc.worker_id.clear();
        }
        Ok(())
    }

    pub(crate) async fn exec_container(
        &self,
        worker_id: &str,
        req: ExecRequest,
    ) -> Result<ExecResponse, SandboxError> {
        let start = Instant::now();
        let mut wrapped_argv = Vec::with_capacity(req.argv.len() + 3);
        wrapped_argv.push("/usr/local/bin/apex-exec-wrap".to_string());
        wrapped_argv.push(req.timeout_ms.to_string());
        wrapped_argv.push("--".to_string());
        wrapped_argv.extend(req.argv);

        let mut env_list: Vec<String> = req.env.iter().map(|(k, v)| format!("{k}={v}")).collect();
        env_list.sort();

        let enc = url_escape(worker_id);
        let create_payload = json!({
            "AttachStdout": true,
            "AttachStderr": true,
            "Tty": false,
            "User": format!("{WORKER_UID}:{WORKER_GID}"),
            "WorkingDir": req.workdir,
            "Env": env_list,
            "Cmd": wrapped_argv,
        });
        let (cstatus, cbody) = self
            .docker_do(
                Method::POST,
                &format!("/containers/{enc}/exec"),
                Some(&create_payload),
                None,
            )
            .await?;
        if cstatus.as_u16() >= 300 {
            let msg = String::from_utf8_lossy(&cbody[..cbody.len().min(4096)]);
            return Err(SandboxError::Other(format!(
                "create exec: HTTP {}: {msg}",
                cstatus.as_u16()
            )));
        }
        #[derive(serde::Deserialize)]
        struct Created {
            #[serde(rename = "Id")]
            id: String,
        }
        let created: Created = serde_json::from_slice(&cbody)
            .map_err(|e| SandboxError::Other(e.to_string()))?;

        let exec_timeout = Duration::from_millis(req.timeout_ms as u64) + Duration::from_secs(12);
        let exec_start = Instant::now();
        let enc_exec = url_escape(&created.id);
        let start_payload = json!({ "Detach": false, "Tty": false });
        let (sstatus, sbody) = self
            .docker_do(
                Method::POST,
                &format!("/exec/{enc_exec}/start"),
                Some(&start_payload),
                Some(exec_timeout),
            )
            .await?;
        if sstatus.as_u16() >= 300 {
            return Err(SandboxError::Other(format!(
                "start exec: HTTP {}",
                sstatus.as_u16()
            )));
        }
        let (stdout, stderr, truncated) = demux_docker_stream(&sbody, MAX_OUTPUT_BYTES)?;

        let (istatus, ibody) = self
            .docker_do(
                Method::GET,
                &format!("/exec/{enc_exec}/json"),
                None,
                Some(CLEANUP_TIMEOUT),
            )
            .await?;
        #[derive(serde::Deserialize)]
        struct Ins {
            #[serde(rename = "ExitCode")]
            exit_code: Option<i32>,
            #[serde(rename = "Running")]
            running: Option<bool>,
        }
        let ins: Ins = serde_json::from_slice(&ibody)
            .map_err(|e| SandboxError::Other(format!("cannot prove exec completed: {e}")))?;
        if istatus != StatusCode::OK || ins.exit_code.is_none() || ins.running != Some(false) {
            return Err(SandboxError::Other(format!(
                "cannot prove exec completed (HTTP {})",
                istatus.as_u16()
            )));
        }
        let exit_code = ins.exit_code.unwrap();
        let timed_out =
            exit_code == 124 && exec_start.elapsed() >= Duration::from_millis(req.timeout_ms as u64);

        Ok(ExecResponse {
            exit_code,
            stdout,
            stderr,
            truncated,
            timed_out,
            duration_ms: start.elapsed().as_millis() as i64,
        })
    }

    async fn kill_worker_by_proc_scan(&self, worker_id: &str) -> Result<(), SandboxError> {
        let enc = url_escape(worker_id);
        let payload = json!({
            "AttachStdout": true,
            "AttachStderr": true,
            "Tty": false,
            "User": format!("{WORKER_UID}:{WORKER_GID}"),
            "Cmd": ["/usr/local/bin/apex-exec-wrap", "--kill-uid", WORKER_UID.to_string()],
        });
        let (status, body) = self
            .docker_do(
                Method::POST,
                &format!("/containers/{enc}/exec"),
                Some(&payload),
                None,
            )
            .await?;
        if status == StatusCode::NOT_FOUND {
            return Err(SandboxError::NotFound(format!("worker {worker_id} gone")));
        }
        if status.as_u16() >= 300 {
            let msg = String::from_utf8_lossy(&body[..body.len().min(4096)]);
            return Err(SandboxError::Other(format!(
                "kill exec create: HTTP {}: {msg}",
                status.as_u16()
            )));
        }
        #[derive(serde::Deserialize)]
        struct Created {
            #[serde(rename = "Id")]
            id: String,
        }
        let created: Created = serde_json::from_slice(&body)
            .map_err(|e| SandboxError::Other(e.to_string()))?;
        let enc_exec = url_escape(&created.id);
        let _ = self
            .docker_do(
                Method::POST,
                &format!("/exec/{enc_exec}/start"),
                Some(&json!({"Detach": false, "Tty": false})),
                Some(Duration::from_secs(5)),
            )
            .await?;
        let (_, ibody) = self
            .docker_do(Method::GET, &format!("/exec/{enc_exec}/json"), None, None)
            .await?;
        #[derive(serde::Deserialize)]
        struct Ins {
            #[serde(rename = "ExitCode", default)]
            exit_code: i32,
        }
        let ins: Ins = serde_json::from_slice(&ibody)
            .map_err(|e| SandboxError::Other(e.to_string()))?;
        if ins.exit_code != 0 {
            return Err(SandboxError::Other(format!(
                "kill-uid exited {}",
                ins.exit_code
            )));
        }
        Ok(())
    }
}

#[async_trait]
impl Backend for DockerBackend {
    async fn ping(&self) -> Result<(), SandboxError> {
        let (status, _) = self.docker_do(Method::GET, "/_ping", None, None).await?;
        if status.as_u16() >= 300 {
            return Err(SandboxError::DockerUnavailable(format!(
                "ping HTTP {}",
                status.as_u16()
            )));
        }
        Ok(())
    }

    fn worker_count(&self) -> usize {
        self.tasks.try_lock().map(|g| g.len()).unwrap_or(0)
    }

    async fn recover(&self) -> Result<usize, SandboxError> {
        let filters = json!({ "label": [format!("{LABEL_MANAGED_BY}={MANAGED_BY_RUNNER}")] });
        let f_str = url_escape(&filters.to_string());
        let (status, body) = self
            .docker_do(
                Method::GET,
                &format!("/containers/json?all=true&filters={f_str}"),
                None,
                None,
            )
            .await?;
        if status.as_u16() >= 300 {
            let msg = String::from_utf8_lossy(&body[..body.len().min(4096)]);
            return Err(SandboxError::DockerUnavailable(format!(
                "list containers HTTP {}: {msg}",
                status.as_u16()
            )));
        }
        #[derive(serde::Deserialize)]
        struct CItem {
            #[serde(rename = "Id")]
            id: String,
            #[serde(rename = "Labels", default, deserialize_with = "null_as_default")]
            labels: HashMap<String, String>,
        }
        let list: Vec<CItem> = serde_json::from_slice(&body)
            .map_err(|e| SandboxError::Other(e.to_string()))?;

        let prefix = self.cfg.lock().await.task_net_prefix.clone();
        let mut proxies = Vec::new();
        let count = {
            let mut tasks = self.tasks.lock().await;
            for c in list {
                if c.labels.get(LABEL_MANAGED_BY).map(String::as_str) != Some(MANAGED_BY_RUNNER) {
                    continue;
                }
                let tid = c.labels.get(LABEL_TASK).cloned().unwrap_or_default();
                if validate_task_id(&tid).is_err() {
                    continue;
                }
                let tc_arc = tasks
                    .entry(tid.clone())
                    .or_insert_with(|| {
                        Arc::new(Mutex::new(TaskContainers::new(
                            &tid,
                            &format!("{prefix}{tid}"),
                        )))
                    })
                    .clone();
                let mut tc = tc_arc.lock().await;
                match c.labels.get(LABEL_COMPONENT).map(String::as_str) {
                    Some(COMPONENT_WORKER) => tc.worker_id = c.id,
                    Some(COMPONENT_PROXY) => {
                        tc.proxy_id = c.id.clone();
                        proxies.push(c.id);
                    }
                    Some(COMPONENT_MCP) => {
                        if let Some(name) = c.labels.get(LABEL_MCP_NAME) {
                            if MCP_NAME_RE.is_match(name) {
                                let fp = c.labels.get(LABEL_MCP_CONFIG).cloned().unwrap_or_default();
                                tc.mcps
                                    .insert(name.clone(), Arc::new(MCPContainer::with_id(c.id, fp)));
                            }
                        }
                    }
                    _ => {}
                }
            }
            tasks.len()
        };

        for id in proxies {
            let _ = self.remove_container(&id).await;
        }
        Ok(count)
    }

    async fn exec(&self, task_id: &str, req: ExecRequest) -> Result<ExecResponse, SandboxError> {
        let tc_arc = self
            .ensure_task(
                task_id,
                &req.scope_domains,
                &req.scope_cidrs,
                &req.block_domains,
                &req.block_cidrs,
            )
            .await?;
        let worker_id = tc_arc.lock().await.worker_id.clone();
        if worker_id.is_empty() {
            return Err(SandboxError::NotFound(format!(
                "task {task_id} worker was removed"
            )));
        }
        let res = self.exec_container(&worker_id, req).await;
        match res {
            Ok(r) => {
                if r.timed_out {
                    let _ = self.remove_container(&worker_id).await;
                    let mut tc = tc_arc.lock().await;
                    if tc.worker_id == worker_id {
                        tc.worker_id.clear();
                    }
                }
                Ok(r)
            }
            Err(e) => {
                let _ = self.remove_container(&worker_id).await;
                let mut tc = tc_arc.lock().await;
                if tc.worker_id == worker_id {
                    tc.worker_id.clear();
                }
                Err(e)
            }
        }
    }

    async fn kill(&self, task_id: &str) -> Result<(), SandboxError> {
        let tc_arc = self
            .tasks
            .lock()
            .await
            .get(task_id)
            .cloned()
            .ok_or_else(|| SandboxError::NotFound(format!("task {task_id}")))?;
        let mut tc = tc_arc.lock().await;
        tc.mcp_epoch += 1;
        let mcp_res = self.remove_mcps(&mut tc).await;
        let worker_id = tc.worker_id.clone();
        let kill_res = if worker_id.is_empty() {
            Ok(())
        } else {
            match self.kill_worker_by_proc_scan(&worker_id).await {
                Ok(()) => Ok(()),
                Err(SandboxError::NotFound(_)) => {
                    tc.worker_id.clear();
                    Ok(())
                }
                Err(_) => {
                    self.remove_container(&worker_id).await?;
                    tc.worker_id.clear();
                    Ok(())
                }
            }
        };
        mcp_res.and(kill_res)
    }

    async fn delete(&self, task_id: &str) -> Result<(), SandboxError> {
        let tc_arc = self
            .tasks
            .lock()
            .await
            .get(task_id)
            .cloned()
            .ok_or_else(|| SandboxError::NotFound(format!("task {task_id}")))?;
        let mut tc = tc_arc.lock().await;
        tc.mcp_epoch += 1;
        self.remove_mcps(&mut tc).await?;
        let wid = tc.worker_id.clone();
        self.remove_container(&wid).await?;
        tc.worker_id.clear();
        let pid = tc.proxy_id.clone();
        self.remove_container(&pid).await?;
        tc.proxy_id.clear();
        let net = tc.net_name.clone();
        self.remove_network(&net).await?;
        tc.net_name.clear();
        drop(tc);

        let mut tasks = self.tasks.lock().await;
        if tasks.get(task_id).is_some_and(|p| Arc::ptr_eq(p, &tc_arc)) {
            tasks.remove(task_id);
        }
        Ok(())
    }

    fn as_mcp_runner(&self) -> Option<&dyn crate::mcp::MCPRunner> {
        Some(self)
    }
}

pub fn scope_fingerprint(domains: &[String], cidrs: &[String]) -> String {
    scope_fingerprint_full(domains, cidrs, &[], &[])
}

pub fn scope_fingerprint_full(
    domains: &[String],
    cidrs: &[String],
    block_domains: &[String],
    block_cidrs: &[String],
) -> String {
    let mut d = domains.to_vec();
    let mut c = cidrs.to_vec();
    d.sort();
    c.sort();
    if block_domains.is_empty() && block_cidrs.is_empty() {
        return format!("{}|{}", d.join(","), c.join(","));
    }
    let mut bd = block_domains.to_vec();
    let mut bc = block_cidrs.to_vec();
    bd.sort();
    bc.sort();
    format!("{}|{}|!{}|!{}", d.join(","), c.join(","), bd.join(","), bc.join(","))
}

fn is_removal_in_progress(body: &[u8]) -> bool {
    let msg = String::from_utf8_lossy(&body[..body.len().min(1024)]).to_ascii_lowercase();
    msg.contains("removal") && msg.contains("in progress")
}

pub fn sha256_hex(raw: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(raw);
    hex::encode(h.finalize())
}

pub(crate) fn url_escape(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

/// Parses Docker's 8-byte multiplexed stdout/stderr framing
/// (`[stream_type, 0, 0, 0, size_be32]`) and caps each stream at `max_bytes`.
pub fn demux_docker_stream(
    mut raw: &[u8],
    max_bytes: usize,
) -> Result<(String, String, bool), SandboxError> {
    let mut out_buf = Vec::new();
    let mut err_buf = Vec::new();
    let mut truncated = false;

    while !raw.is_empty() {
        if raw.len() < 8 {
            return Err(SandboxError::Other("unexpected EOF in docker stream".to_string()));
        }
        let stream_type = raw[0];
        let frame_len = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]) as usize;
        raw = &raw[8..];
        if raw.len() < frame_len {
            return Err(SandboxError::Other("truncated frame in docker stream".to_string()));
        }
        let payload = &raw[..frame_len];
        raw = &raw[frame_len..];
        if frame_len == 0 {
            continue;
        }
        let dst = if stream_type == 2 {
            &mut err_buf
        } else {
            &mut out_buf
        };
        let rem = max_bytes.saturating_sub(dst.len());
        if rem > 0 {
            let take = frame_len.min(rem);
            if take < frame_len {
                truncated = true;
            }
            dst.extend_from_slice(&payload[..take]);
        } else {
            truncated = true;
        }
    }

    Ok((
        String::from_utf8_lossy(&out_buf).into_owned(),
        String::from_utf8_lossy(&err_buf).into_owned(),
        truncated,
    ))
}

/// Deserializes an explicit JSON `null` (or missing field with `#[serde(default)]`) as `T::default()`.
/// Docker Engine API returns `null` instead of `[]` or `{}` for empty IPAM configs and labels.
fn null_as_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + serde::Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Ok(<Option<T> as serde::Deserialize>::deserialize(deserializer)?.unwrap_or_default())
}

/// Computes the worker proxy `never` CIDR list from a Docker `/networks` JSON payload.
pub(crate) fn compute_proxy_never_list(
    nets_json: &[u8],
    egress_net: &str,
    task_net: &str,
) -> Result<String, SandboxError> {
    #[derive(serde::Deserialize)]
    struct NetCfg {
        #[serde(rename = "Subnet", default, deserialize_with = "null_as_default")]
        subnet: String,
        #[serde(rename = "Gateway", default, deserialize_with = "null_as_default")]
        gateway: String,
    }
    #[derive(serde::Deserialize)]
    struct NetIPAM {
        #[serde(rename = "Config", default, deserialize_with = "null_as_default")]
        config: Vec<NetCfg>,
    }
    #[derive(serde::Deserialize)]
    struct NetItem {
        #[serde(rename = "Name", default, deserialize_with = "null_as_default")]
        name: String,
        #[serde(rename = "Driver", default, deserialize_with = "null_as_default")]
        driver: String,
        #[serde(rename = "IPAM", default)]
        ipam: Option<NetIPAM>,
    }
    let nets: Vec<NetItem> = serde_json::from_slice(nets_json)
        .map_err(|e| SandboxError::Other(format!("list networks: {e}")))?;

    let mut never = must_parse_prefixes(NEVER_CIDRS);
    let mut add = |p: IpNet| {
        if !never.iter().any(|&q| prefix_contains_prefix(q, p)) {
            never.push(p);
        }
    };
    let mut egress = false;
    for n in nets {
        let configs = n.ipam.map(|i| i.config).unwrap_or_default();
        for c in configs {
            if (n.name == egress_net || n.name == task_net) && !c.subnet.is_empty() {
                let p: IpNet = c.subnet.parse().map_err(|e| {
                    SandboxError::Other(format!("network {}: subnet {:?}: {e}", n.name, c.subnet))
                })?;
                add(p.trunc());
                if n.name == egress_net {
                    egress = true;
                }
            }
            if n.driver == "bridge" && !c.gateway.is_empty() {
                let a: std::net::IpAddr = c.gateway.parse().map_err(|e| {
                    SandboxError::Other(format!("network {}: gateway {:?}: {e}", n.name, c.gateway))
                })?;
                let a = unmap_ip(a);
                let len = if a.is_ipv4() { 32 } else { 128 };
                add(IpNet::new(a, len).unwrap());
            }
        }
    }
    if !egress {
        return Err(SandboxError::Other(format!(
            "network {egress_net}: no subnet found"
        )));
    }
    let (never, _) = with_nat64_never(never, &[]);
    Ok(join_prefixes(&never))
}

#[cfg(test)]
mod tests {
    use super::compute_proxy_never_list;

    #[test]
    fn proxy_never_list_tolerates_null_ipam_config() {
        let payload = br#"[
            {"Name":"none","Driver":"null","IPAM":{"Driver":"default","Options":null,"Config":null}},
            {"Name":"host","Driver":"host","IPAM":{"Driver":"default","Config":null}},
            {"Name":"apex-egress","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.28.0.0/16","Gateway":"172.28.0.1"}]}},
            {"Name":"apex-task-1","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.29.0.0/16","Gateway":"172.29.0.1"}]}}
        ]"#;
        let out = compute_proxy_never_list(payload, "apex-egress", "apex-task-1")
            .expect("should accept null IPAM Config from Docker");
        assert!(out.contains("172.28.0.0/16"), "missing egress subnet in {out}");
        assert!(out.contains("172.29.0.0/16"), "missing task subnet in {out}");
    }
}
