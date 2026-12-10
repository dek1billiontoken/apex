use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use http::Method;
use ipnet::IpNet;
use rand::RngCore;
use regex::Regex;
use serde::Deserialize;
use serde_json::{Value, json};
use url::Url;

use crate::docker::{scope_fingerprint, sha256_hex, url_escape};
use crate::kube_client::{
    KUBE_PROXY_NAME, KUBE_WORKER_NAME, KubeClient, KubeObjectMeta, KubePod, KubeReqErr,
};
use crate::never::{
    NEVER_CIDRS, is_v4_in_v6, join_prefixes, must_parse_prefixes, unmap_ip, with_nat64_never,
};
use crate::policy::{DEFAULT_DENIED_PREFIXES, parse_csv};
use crate::runner::Backend;
use crate::types::{
    COMPONENT_PROXY, COMPONENT_WORKER, DEFAULT_AUDIT_ROOT, DEFAULT_PROXY_IMAGE, DEFAULT_PROXY_PORT,
    DEFAULT_SOCKS_PORT, DEFAULT_WORKER_IMAGE, DEFAULT_WORKSPACE_ROOT, ExecRequest, ExecResponse,
    LABEL_COMPONENT, LABEL_MANAGED_BY, MANAGED_BY_RUNNER, MAX_OUTPUT_BYTES, SandboxError,
    WORKER_GID, WORKER_PYCACHE_PREFIX, WORKER_UID,
};
use crate::validate::validate_exec_request;

pub const LABEL_TASK_HASH: &str = "apex.task_hash";
pub const ANNOTATION_TASK_ID: &str = "apex.task";
pub const ANNOTATION_SCOPE: &str = "apex.scope_hash";
const KUBE_SA_TOKEN_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount/token";
const KUBE_SA_CA_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt";
const KUBE_SA_NS_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount/namespace";
const KUBE_DEFAULT_TIMEOUT: Duration = Duration::from_secs(120);

pub const DEFAULT_PROXY_DENIED_CIDRS: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "100.100.100.200/32",
    "127.0.0.0/8",
    "168.63.129.16/32",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
];

pub use DEFAULT_PROXY_DENIED_CIDRS as DefaultProxyDeniedCIDRs;

const KUBE_PROBE_PUBLIC_ADDR: &str = "1.1.1.1/443";
const KUBE_PROBE_BLOCKED: &str = "apex-probe:blocked";

static KUBE_POD_NAME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^apex-([wp])-([0-9a-f]{32})-[0-9a-f]{6}$").unwrap());

#[derive(Debug, Clone, Default)]
pub struct KubeConfig {
    pub api_server: String,
    pub token_path: String,
    pub ca_path: String,
    pub namespace: String,

    pub worker_image: String,
    pub proxy_image: String,
    pub image_pull_policy: String,
    pub runtime_class_name: String,
    pub service_account: String,

    pub data_claim: String,
    pub tasks_sub_path: String,
    pub audit_sub_path: String,

    pub workspace_root: String,
    pub audit_root: String,

    pub proxy_denied_cidrs: Vec<String>,
    pub dns_namespace: String,
    pub dns_pod_labels: HashMap<String, String>,
    pub cluster_cidrs: Vec<String>,

    pub pod_ready_timeout: Duration,
    pub pin_node: String,

    pub worker_cpu_limit: String,
    pub worker_memory_limit: String,

    pub allow_plain_http: bool,
}

#[derive(Debug, Clone, Default)]
pub struct KubeTask {
    task_id: String,
    hash: String,
    scope_hash: String,
    worker_pod: String,
    worker_uid: String,
    proxy_pod: String,
    proxy_uid: String,
    proxy_ip: String,
    verified: bool,
}

#[derive(Default)]
struct KubeTaskLockEntry {
    mutex: Arc<tokio::sync::Mutex<()>>,
    refs: usize,
    deletes: u64,
}

pub struct KubernetesBackend {
    client: KubeClient,
    cfg: KubeConfig,
    state: Mutex<KubeState>,
    never: Vec<IpNet>,
}

struct KubeState {
    tasks: HashMap<String, KubeTask>,
    locks: HashMap<String, KubeTaskLockEntry>,
}

fn parse_go_duration(raw: &str) -> Option<Duration> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(secs) = s.parse::<u64>() {
        return Some(Duration::from_secs(secs));
    }
    let mut total_ms: u64 = 0;
    let mut num = String::new();
    let mut unit = String::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c.is_ascii_digit() {
            if !unit.is_empty() {
                return None;
            }
            num.push(c);
        } else {
            unit.push(c);
            let next_is_digit = chars.peek().map(|x| x.is_ascii_digit()).unwrap_or(true);
            if next_is_digit {
                let n: u64 = num.parse().ok()?;
                let mult = match unit.as_str() {
                    "ms" => 1,
                    "s" => 1000,
                    "m" => 60_000,
                    "h" => 3_600_000,
                    _ => return None,
                };
                total_ms = total_ms.checked_add(n.checked_mul(mult)?)?;
                num.clear();
                unit.clear();
            }
        }
    }
    if !num.is_empty() || !unit.is_empty() {
        return None;
    }
    Some(Duration::from_millis(total_ms))
}

pub fn kube_config_from_env() -> Result<KubeConfig, SandboxError> {
    let get = |k: &str| {
        std::env::var(k)
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    let mut cfg = KubeConfig {
        namespace: get("APEX_KUBE_NAMESPACE"),
        data_claim: get("APEX_KUBE_DATA_CLAIM"),
        tasks_sub_path: get("APEX_KUBE_TASKS_SUBPATH"),
        audit_sub_path: get("APEX_KUBE_AUDIT_SUBPATH"),
        image_pull_policy: get("APEX_KUBE_IMAGE_PULL_POLICY"),
        runtime_class_name: get("APEX_KUBE_RUNTIME_CLASS"),
        service_account: get("APEX_KUBE_SERVICE_ACCOUNT"),
        dns_namespace: get("APEX_KUBE_DNS_NAMESPACE"),
        pin_node: get("APEX_KUBE_PIN_NODE"),
        cluster_cidrs: parse_csv(&get("APEX_KUBE_CLUSTER_CIDRS")),
        worker_cpu_limit: get("APEX_KUBE_WORKER_CPU_LIMIT"),
        worker_memory_limit: get("APEX_KUBE_WORKER_MEMORY_LIMIT"),
        ..Default::default()
    };

    let denied_raw = get("APEX_KUBE_PROXY_DENIED_CIDRS");
    if !denied_raw.is_empty() {
        for c in parse_csv(&denied_raw) {
            let p: IpNet = c.parse().map_err(|_| {
                SandboxError::BadRequest(format!(
                    "APEX_KUBE_PROXY_DENIED_CIDRS: {c:?} is not an IPv4 CIDR"
                ))
            })?;
            if !matches!(p, IpNet::V4(_)) {
                return Err(SandboxError::BadRequest(format!(
                    "APEX_KUBE_PROXY_DENIED_CIDRS: {c:?} is not an IPv4 CIDR"
                )));
            }
            cfg.proxy_denied_cidrs.push(p.trunc().to_string());
        }
    }

    let dns_labels_raw = get("APEX_KUBE_DNS_LABELS");
    if !dns_labels_raw.is_empty() {
        for kv in parse_csv(&dns_labels_raw) {
            let Some((k, val)) = kv.split_once('=') else {
                return Err(SandboxError::BadRequest(format!(
                    "APEX_KUBE_DNS_LABELS: {kv:?} is not key=value"
                )));
            };
            if k.is_empty() {
                return Err(SandboxError::BadRequest(format!(
                    "APEX_KUBE_DNS_LABELS: {kv:?} is not key=value"
                )));
            }
            cfg.dns_pod_labels.insert(k.to_string(), val.to_string());
        }
    }

    let timeout_raw = get("APEX_KUBE_POD_READY_TIMEOUT");
    if !timeout_raw.is_empty() {
        let d = parse_go_duration(&timeout_raw).filter(|d| !d.is_zero()).ok_or_else(|| {
            SandboxError::BadRequest(format!(
                "APEX_KUBE_POD_READY_TIMEOUT: {timeout_raw:?} is not a positive duration"
            ))
        })?;
        cfg.pod_ready_timeout = d;
    }

    match cfg.image_pull_policy.as_str() {
        "" | "Always" | "IfNotPresent" | "Never" => {}
        other => {
            return Err(SandboxError::BadRequest(format!(
                "APEX_KUBE_IMAGE_PULL_POLICY: {other:?} (want Always, IfNotPresent or Never)"
            )));
        }
    }

    Ok(cfg)
}

pub fn kube_task_hash(task_id: &str) -> String {
    sha256_hex(task_id.as_bytes())[..32].to_string()
}

pub fn kube_task_id(id: &str) -> Result<(), SandboxError> {
    if id != id.trim() {
        return Err(SandboxError::BadRequest(
            "task id has surrounding whitespace".to_string(),
        ));
    }
    crate::validate::validate_task_id(id)
}

fn kube_pod_name(prefix: &str, hash: &str, old: &str) -> String {
    let mut rng = rand::thread_rng();
    loop {
        let mut r = [0u8; 3];
        rng.fill_bytes(&mut r);
        let n = format!("{prefix}{hash}-{}", hex::encode(r));
        if n != old {
            return n;
        }
    }
}

fn task_selector(hash: &str) -> String {
    format!(
        "?labelSelector={}",
        url_escape(&format!(
            "{LABEL_MANAGED_BY}={MANAGED_BY_RUNNER},{LABEL_TASK_HASH}={hash}"
        ))
    )
}

fn owned(m: &KubeObjectMeta, hash: &str) -> bool {
    m.labels.get(LABEL_MANAGED_BY).map(|s| s.as_str()) == Some(MANAGED_BY_RUNNER)
        && m.labels.get(LABEL_TASK_HASH).map(|s| s.as_str()) == Some(hash)
}

fn clean_rel_subpath(raw: &str) -> Result<String, SandboxError> {
    let mut parts = Vec::new();
    if raw.starts_with('/') {
        return Err(SandboxError::BadRequest(format!(
            "kubernetes backend: sub path {raw:?} must be a relative directory without .."
        )));
    }
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if parts.pop().is_none() {
                return Err(SandboxError::BadRequest(format!(
                    "kubernetes backend: sub path {raw:?} must be a relative directory without .."
                )));
            }
        } else {
            parts.push(seg);
        }
    }
    if parts.is_empty() {
        return Err(SandboxError::BadRequest(format!(
            "kubernetes backend: sub path {raw:?} must be a relative directory without .."
        )));
    }
    Ok(parts.join("/"))
}

fn config_prefix(c: &str) -> Result<IpNet, SandboxError> {
    let p: IpNet = c
        .trim()
        .parse()
        .map_err(|e| SandboxError::BadRequest(format!("invalid CIDR {c:?}: {e}")))?;
    if p.prefix_len() == 0 || is_v4_in_v6(p.addr()) {
        return Err(SandboxError::BadRequest(
            "must not be /0 or IPv4-mapped".to_string(),
        ));
    }
    Ok(p.trunc())
}

pub fn scope_prefixes(cidrs: &[String]) -> Vec<IpNet> {
    let mut out = Vec::new();
    for c in cidrs {
        if let Ok(p) = c.parse::<IpNet>() {
            let p = match p {
                IpNet::V6(v6) if is_v4_in_v6(IpAddr::V6(v6.addr())) && v6.prefix_len() >= 96 => {
                    let IpAddr::V4(v4) = unmap_ip(IpAddr::V6(v6.addr())) else {
                        unreachable!()
                    };
                    IpNet::V4(ipnet::Ipv4Net::new(v4, v6.prefix_len() - 96).unwrap())
                }
                other => other,
            };
            out.push(p.trunc());
        } else if let Ok(a) = c.parse::<IpAddr>() {
            let a = unmap_ip(a);
            let bits = match a {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            out.push(IpNet::new(a, bits).unwrap());
        }
    }
    out
}

pub fn worker_base_env(proxy_ip: &str) -> Vec<(&'static str, String)> {
    let proxy_url = format!("http://{proxy_ip}:{DEFAULT_PROXY_PORT}");
    let socks_url = format!("socks5h://{proxy_ip}:{DEFAULT_SOCKS_PORT}");
    vec![
        (
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
        ),
        ("HOME", "/home/exec".to_string()),
        ("LANG", "C.UTF-8".to_string()),
        ("TERM", "xterm".to_string()),
        ("PYTHONPYCACHEPREFIX", WORKER_PYCACHE_PREFIX.to_string()),
        ("PYTHONDONTWRITEBYTECODE", "1".to_string()),
        ("PYTHONNOUSERSITE", "1".to_string()),
        ("HTTP_PROXY", proxy_url.clone()),
        ("HTTPS_PROXY", proxy_url.clone()),
        ("ALL_PROXY", socks_url.clone()),
        ("NO_PROXY", "localhost,127.0.0.1".to_string()),
        ("http_proxy", proxy_url),
        ("https_proxy", proxy_url_clone_fallback(&format!("http://{proxy_ip}:{DEFAULT_PROXY_PORT}"))),
        ("all_proxy", socks_url),
        ("no_proxy", "localhost,127.0.0.1".to_string()),
    ]
}

fn proxy_url_clone_fallback(s: &str) -> String {
    s.to_string()
}

pub fn kube_exec_argv(req: &ExecRequest, proxy_ip: &str) -> Vec<String> {
    let mut env_list: Vec<String> = req.env.iter().map(|(k, v)| format!("{k}={v}")).collect();
    env_list.sort();
    let workdir = if req.workdir.is_empty() {
        "/workspace"
    } else {
        req.workdir.as_str()
    };
    let mut out = vec![
        "/usr/bin/env".to_string(),
        "-i".to_string(),
        "-C".to_string(),
        workdir.to_string(),
    ];
    out.extend(env_list);
    for (k, v) in worker_base_env(proxy_ip) {
        out.push(format!("{k}={v}"));
    }
    out.push("/usr/local/bin/apex-exec-wrap".to_string());
    out.push(req.timeout_ms.to_string());
    out.push("--".to_string());
    out.extend(req.argv.iter().cloned());
    out
}

impl KubernetesBackend {
    pub fn new(mut cfg: KubeConfig) -> Result<Arc<Self>, SandboxError> {
        if cfg.api_server.is_empty() {
            let host = std::env::var("KUBERNETES_SERVICE_HOST").unwrap_or_default();
            let port = std::env::var("KUBERNETES_SERVICE_PORT").unwrap_or_default();
            if host.is_empty() || port.is_empty() {
                return Err(SandboxError::BadRequest(
                    "kubernetes backend: KUBERNETES_SERVICE_HOST/PORT unset and no API server configured".to_string(),
                ));
            }
            let formatted_host = if host.contains(':') && !host.starts_with('[') {
                format!("[{host}]")
            } else {
                host
            };
            cfg.api_server = format!("https://{formatted_host}:{port}");
        }
        cfg.api_server = cfg.api_server.trim_end_matches('/').to_string();

        if cfg.token_path.is_empty() {
            cfg.token_path = KUBE_SA_TOKEN_PATH.to_string();
        }
        if cfg.ca_path.is_empty() {
            cfg.ca_path = KUBE_SA_CA_PATH.to_string();
        }
        if cfg.namespace.is_empty() {
            let raw = std::fs::read_to_string(KUBE_SA_NS_PATH).map_err(|e| {
                SandboxError::Other(format!(
                    "kubernetes backend: namespace not set and {KUBE_SA_NS_PATH} unreadable: {e}"
                ))
            })?;
            cfg.namespace = raw.trim().to_string();
        }
        if cfg.worker_image.is_empty() {
            cfg.worker_image = DEFAULT_WORKER_IMAGE.to_string();
        }
        if cfg.proxy_image.is_empty() {
            cfg.proxy_image = DEFAULT_PROXY_IMAGE.to_string();
        }
        if cfg.image_pull_policy.is_empty() {
            cfg.image_pull_policy = "IfNotPresent".to_string();
        }
        if cfg.data_claim.is_empty() {
            return Err(SandboxError::BadRequest(
                "kubernetes backend: data PersistentVolumeClaim name is required".to_string(),
            ));
        }
        if cfg.tasks_sub_path.is_empty() {
            cfg.tasks_sub_path = "tasks".to_string();
        }
        if cfg.audit_sub_path.is_empty() {
            cfg.audit_sub_path = "egress-audit".to_string();
        }

        let clean_tasks = clean_rel_subpath(&cfg.tasks_sub_path)?;
        let clean_audit = clean_rel_subpath(&cfg.audit_sub_path)?;
        if format!("{clean_tasks}/").starts_with(&format!("{clean_audit}/"))
            || format!("{clean_audit}/").starts_with(&format!("{clean_tasks}/"))
        {
            return Err(SandboxError::BadRequest(format!(
                "kubernetes backend: tasks sub path {clean_tasks:?} and audit sub path {clean_audit:?} overlap"
            )));
        }
        cfg.tasks_sub_path = clean_tasks;
        cfg.audit_sub_path = clean_audit;

        if cfg.workspace_root.is_empty() {
            cfg.workspace_root = DEFAULT_WORKSPACE_ROOT.to_string();
        }
        if cfg.audit_root.is_empty() {
            cfg.audit_root = DEFAULT_AUDIT_ROOT.to_string();
        }

        let mut never = must_parse_prefixes(NEVER_CIDRS);
        for c in &cfg.cluster_cidrs {
            let p = config_prefix(c).map_err(|e| {
                SandboxError::BadRequest(format!("kubernetes backend: cluster CIDR {c:?}: {e}"))
            })?;
            never.push(p);
        }

        let api_url = Url::parse(&cfg.api_server).map_err(|e| {
            SandboxError::BadRequest(format!(
                "kubernetes backend: API server {:?}: {e}",
                cfg.api_server
            ))
        })?;
        let env_host = std::env::var("KUBERNETES_SERVICE_HOST").unwrap_or_default();
        let api_host = api_url.host_str().unwrap_or("").to_string();
        for h in [env_host, api_host] {
            if let Ok(a) = h.parse::<IpAddr>() {
                let a = unmap_ip(a);
                if !never.iter().any(|p| p.contains(&a)) {
                    let bits = match a {
                        IpAddr::V4(_) => 32,
                        IpAddr::V6(_) => 128,
                    };
                    never.push(IpNet::new(a, bits).unwrap());
                }
            }
        }

        let mut extra = Vec::new();
        for c in &cfg.proxy_denied_cidrs {
            let p = config_prefix(c)?;
            if !matches!(p, IpNet::V4(_)) {
                return Err(SandboxError::BadRequest(format!(
                    "kubernetes backend: denied CIDR {c:?} is not an IPv4 CIDR"
                )));
            }
            extra.push(p);
        }
        let (never, denied) = with_nat64_never(never, &extra);
        cfg.proxy_denied_cidrs = denied.into_iter().map(|p| p.to_string()).collect();

        if cfg.dns_namespace.is_empty() {
            cfg.dns_namespace = "kube-system".to_string();
        }
        if cfg.dns_pod_labels.is_empty() {
            cfg.dns_pod_labels
                .insert("k8s-app".to_string(), "kube-dns".to_string());
        }
        if cfg.worker_cpu_limit.is_empty() {
            cfg.worker_cpu_limit = "2".to_string();
        }
        if cfg.worker_memory_limit.is_empty() {
            cfg.worker_memory_limit = "2Gi".to_string();
        }
        if cfg.pod_ready_timeout.is_zero() {
            cfg.pod_ready_timeout = KUBE_DEFAULT_TIMEOUT;
        }

        let client = KubeClient::new(
            &cfg.api_server,
            &cfg.token_path,
            &cfg.ca_path,
            &cfg.namespace,
            cfg.allow_plain_http,
        )?;

        Ok(Arc::new(Self {
            client,
            cfg,
            state: Mutex::new(KubeState {
                tasks: HashMap::new(),
                locks: HashMap::new(),
            }),
            never,
        }))
    }

    pub fn namespace(&self) -> &str {
        &self.cfg.namespace
    }

    pub fn worker_count(&self) -> usize {
        self.state.lock().unwrap().tasks.len()
    }

    fn task_labels(&self, kt: &KubeTask, component: &str) -> HashMap<String, String> {
        let mut m = HashMap::new();
        m.insert(LABEL_MANAGED_BY.to_string(), MANAGED_BY_RUNNER.to_string());
        m.insert(LABEL_TASK_HASH.to_string(), kt.hash.clone());
        m.insert(LABEL_COMPONENT.to_string(), component.to_string());
        m
    }

    fn meta(
        &self,
        name: &str,
        kt: &KubeTask,
        component: &str,
        extra: Option<HashMap<String, String>>,
    ) -> Value {
        let mut ann = HashMap::new();
        ann.insert(ANNOTATION_TASK_ID.to_string(), kt.task_id.clone());
        if let Some(ex) = extra {
            for (k, v) in ex {
                ann.insert(k, v);
            }
        }
        let mut labels = HashMap::new();
        labels.insert(LABEL_MANAGED_BY.to_string(), MANAGED_BY_RUNNER.to_string());
        labels.insert(LABEL_TASK_HASH.to_string(), kt.hash.clone());
        if !component.is_empty() {
            labels.insert(LABEL_COMPONENT.to_string(), component.to_string());
        }
        json!({
            "name": name,
            "annotations": ann,
            "labels": labels,
        })
    }

    fn prepare_dirs(&self, task_id: &str) {
        for dir in [
            Path::new(&self.cfg.workspace_root).join(task_id),
            Path::new(&self.cfg.audit_root).join(task_id),
        ] {
            if let Err(e) = std::fs::create_dir_all(&dir) {
                eprintln!("[runner] mkdir {}: {e}", dir.display());
            }
        }
    }

    fn pod_security(&self) -> (Value, Value) {
        let pod = json!({
            "runAsUser": WORKER_UID,
            "runAsGroup": WORKER_GID,
            "runAsNonRoot": true,
            "seccompProfile": {
                "type": "RuntimeDefault",
            },
        });
        let ctr = json!({
            "allowPrivilegeEscalation": false,
            "readOnlyRootFilesystem": true,
            "privileged": false,
            "capabilities": { "drop": ["ALL"] },
        });
        (pod, ctr)
    }

    fn base_pod_spec(&self) -> Value {
        let (pod_sec, _) = self.pod_security();
        let mut spec = json!({
            "restartPolicy": "Always",
            "automountServiceAccountToken": false,
            "enableServiceLinks": false,
            "hostNetwork": false,
            "hostPID": false,
            "hostIPC": false,
            "shareProcessNamespace": false,
            "terminationGracePeriodSeconds": 5,
            "securityContext": pod_sec,
        });
        if !self.cfg.service_account.is_empty() {
            spec["serviceAccountName"] = json!(self.cfg.service_account);
        }
        if !self.cfg.runtime_class_name.is_empty() {
            spec["runtimeClassName"] = json!(self.cfg.runtime_class_name);
        }
        if !self.cfg.pin_node.is_empty() {
            spec["affinity"] = json!({
                "nodeAffinity": {
                    "requiredDuringSchedulingIgnoredDuringExecution": {
                        "nodeSelectorTerms": [{
                            "matchFields": [{
                                "key": "metadata.name",
                                "operator": "In",
                                "values": [self.cfg.pin_node],
                            }]
                        }]
                    }
                }
            });
        }
        spec
    }

    fn never_list(&self) -> String {
        join_prefixes(&self.never)
    }

    pub fn proxy_pod_obj(
        &self,
        name: &str,
        kt: &KubeTask,
        scope_domains: &[String],
        scope_cidrs: &[String],
    ) -> Value {
        let (_, ctr_sec) = self.pod_security();
        let mut spec = self.base_pod_spec();
        spec["dnsConfig"] = json!({"options": [{"name": "ndots", "value": "1"}]});
        spec["containers"] = json!([{
            "name": KUBE_PROXY_NAME,
            "image": self.cfg.proxy_image,
            "imagePullPolicy": self.cfg.image_pull_policy,
            "env": [
                {"name": "APEX_TASK_ID", "value": kt.task_id},
                {"name": "APEX_SCOPE_DOMAINS", "value": scope_domains.join(",")},
                {"name": "APEX_SCOPE_CIDRS", "value": scope_cidrs.join(",")},
                {"name": "APEX_PROXY_PORT", "value": DEFAULT_PROXY_PORT.to_string()},
                {"name": "APEX_SOCKS_PORT", "value": DEFAULT_SOCKS_PORT.to_string()},
                {"name": "APEX_EGRESS_LOG_PATH", "value": "/audit/egress.jsonl"},
                {"name": "APEX_NEVER_CIDRS", "value": self.never_list()},
            ],
            "ports": [
                {"name": "http-proxy", "containerPort": DEFAULT_PROXY_PORT, "protocol": "TCP"},
                {"name": "socks", "containerPort": DEFAULT_SOCKS_PORT, "protocol": "TCP"},
            ],
            "readinessProbe": {
                "tcpSocket": {"port": DEFAULT_PROXY_PORT},
                "periodSeconds": 2,
            },
            "securityContext": ctr_sec,
            "resources": {
                "requests": {"cpu": "50m", "memory": "32Mi"},
                "limits": {"cpu": "500m", "memory": "256Mi"},
            },
            "volumeMounts": [{
                "name": "data",
                "mountPath": "/audit",
                "subPath": format!("{}/{}", self.cfg.audit_sub_path, kt.task_id),
            }],
        }]);
        spec["volumes"] = json!([{
            "name": "data",
            "persistentVolumeClaim": {"claimName": self.cfg.data_claim},
        }]);
        let mut extra = HashMap::new();
        extra.insert(ANNOTATION_SCOPE.to_string(), kt.scope_hash.clone());
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": self.meta(name, kt, COMPONENT_PROXY, Some(extra)),
            "spec": spec,
        })
    }

    pub fn worker_pod_obj(&self, name: &str, kt: &KubeTask) -> Value {
        let (_, ctr_sec) = self.pod_security();
        let env: Vec<Value> = worker_base_env(&kt.proxy_ip)
            .into_iter()
            .map(|(k, v)| json!({"name": k, "value": v}))
            .collect();
        let mut spec = self.base_pod_spec();
        spec["dnsPolicy"] = json!("None");
        spec["dnsConfig"] = json!({"nameservers": ["127.0.0.1"]});
        spec["containers"] = json!([{
            "name": KUBE_WORKER_NAME,
            "image": self.cfg.worker_image,
            "imagePullPolicy": self.cfg.image_pull_policy,
            "command": ["/usr/local/bin/apex-exec-wrap", "--init"],
            "workingDir": "/workspace",
            "env": env,
            "securityContext": ctr_sec,
            "resources": {
                "requests": {"cpu": "100m", "memory": "128Mi"},
                "limits": {
                    "cpu": self.cfg.worker_cpu_limit,
                    "memory": self.cfg.worker_memory_limit,
                    "ephemeral-storage": "1Gi",
                },
            },
            "volumeMounts": [
                {"name": "data", "mountPath": "/workspace", "subPath": format!("{}/{}", self.cfg.tasks_sub_path, kt.task_id)},
                {"name": "tmp", "mountPath": "/tmp"},
                {"name": "home", "mountPath": "/home/exec"},
                {"name": "pycache-workspace", "mountPath": format!("{WORKER_PYCACHE_PREFIX}/workspace")},
                {"name": "pycache-tmp", "mountPath": format!("{WORKER_PYCACHE_PREFIX}/tmp")},
                {"name": "pycache-home", "mountPath": format!("{WORKER_PYCACHE_PREFIX}/home/exec")},
            ],
        }]);
        spec["volumes"] = json!([
            {"name": "data", "persistentVolumeClaim": {"claimName": self.cfg.data_claim}},
            {"name": "tmp", "emptyDir": {"medium": "Memory", "sizeLimit": "512Mi"}},
            {"name": "home", "emptyDir": {"medium": "Memory", "sizeLimit": "128Mi"}},
            {"name": "pycache-workspace", "emptyDir": {"medium": "Memory", "sizeLimit": "64Mi"}},
            {"name": "pycache-tmp", "emptyDir": {"medium": "Memory", "sizeLimit": "64Mi"}},
            {"name": "pycache-home", "emptyDir": {"medium": "Memory", "sizeLimit": "64Mi"}},
        ]);
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": self.meta(name, kt, COMPONENT_WORKER, None),
            "spec": spec,
        })
    }

    pub fn proxy_service_obj(&self, name: &str, kt: &KubeTask) -> Value {
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": self.meta(name, kt, COMPONENT_PROXY, None),
            "spec": {
                "type": "ClusterIP",
                "selector": self.task_labels(kt, COMPONENT_PROXY),
                "ports": [
                    {"name": "http-proxy", "port": DEFAULT_PROXY_PORT, "targetPort": DEFAULT_PROXY_PORT, "protocol": "TCP"},
                    {"name": "socks", "port": DEFAULT_SOCKS_PORT, "targetPort": DEFAULT_SOCKS_PORT, "protocol": "TCP"},
                ],
            },
        })
    }

    fn proxy_ports() -> Value {
        json!([
            {"protocol": "TCP", "port": DEFAULT_PROXY_PORT},
            {"protocol": "TCP", "port": DEFAULT_SOCKS_PORT},
        ])
    }

    pub fn worker_policy_obj(&self, name: &str, kt: &KubeTask) -> Value {
        json!({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": self.meta(name, kt, COMPONENT_WORKER, None),
            "spec": {
                "podSelector": {"matchLabels": self.task_labels(kt, COMPONENT_WORKER)},
                "policyTypes": ["Ingress", "Egress"],
                "ingress": [],
                "egress": [{
                    "to": [{"podSelector": {"matchLabels": self.task_labels(kt, COMPONENT_PROXY)}}],
                    "ports": Self::proxy_ports(),
                }],
            },
        })
    }

    pub fn proxy_policy_obj(&self, name: &str, kt: &KubeTask, scope_cidrs: &[String]) -> Value {
        let mut egress = vec![
            json!({
                "to": [{
                    "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": self.cfg.dns_namespace}},
                    "podSelector": {"matchLabels": self.cfg.dns_pod_labels},
                }],
                "ports": [
                    {"protocol": "UDP", "port": 53},
                    {"protocol": "TCP", "port": 53},
                ],
            }),
            json!({
                "to": [{"ipBlock": {"cidr": "0.0.0.0/0", "except": self.cfg.proxy_denied_cidrs}}],
            }),
        ];

        let mut scope_blocks = Vec::new();
        'scope: for sp in scope_prefixes(scope_cidrs) {
            let mut blk = json!({"cidr": sp.to_string()});
            let mut except = Vec::new();
            for &n in &self.never {
                if n.prefix_len() <= sp.prefix_len() && n.contains(&sp.addr()) {
                    continue 'scope;
                }
                if sp.prefix_len() < n.prefix_len()
                    && sp.contains(&n.addr())
                    && !is_v4_in_v6(n.addr())
                {
                    except.push(n.to_string());
                }
            }
            if !except.is_empty() {
                blk["except"] = json!(except);
            }
            scope_blocks.push(json!({"ipBlock": blk}));
        }
        if !scope_blocks.is_empty() {
            egress.push(json!({"to": scope_blocks}));
        }

        json!({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": self.meta(name, kt, COMPONENT_PROXY, None),
            "spec": {
                "podSelector": {"matchLabels": self.task_labels(kt, COMPONENT_PROXY)},
                "policyTypes": ["Ingress", "Egress"],
                "ingress": [{
                    "from": [{"podSelector": {"matchLabels": self.task_labels(kt, COMPONENT_WORKER)}}],
                    "ports": Self::proxy_ports(),
                }],
                "egress": egress,
            },
        })
    }

    pub fn scope_for_cluster(&self, cidrs: &[String]) -> Vec<String> {
        if !self.cfg.cluster_cidrs.is_empty() {
            return cidrs.to_vec();
        }
        let mut out = Vec::new();
        for c in cidrs {
            let ps = scope_prefixes(std::slice::from_ref(c));
            if ps.len() == 1
                && !DEFAULT_DENIED_PREFIXES
                    .iter()
                    .any(|dp| prefix_overlaps(*dp, ps[0]))
            {
                out.push(c.clone());
            }
        }
        let dropped = cidrs.len() - out.len();
        if dropped > 0 {
            eprintln!(
                "[runner] dropped {dropped} scope CIDRs overlapping private ranges (set APEX_KUBE_CLUSTER_CIDRS to allow them)"
            );
        }
        out
    }

    async fn apply_policy(&self, mut obj: Value) -> Result<(), SandboxError> {
        let name = obj["metadata"]["name"]
            .as_str()
            .unwrap_or("")
            .to_string();
        let hash = obj["metadata"]["labels"][LABEL_TASK_HASH]
            .as_str()
            .unwrap_or("")
            .to_string();
        match self.client.create_empty("networkpolicies", &obj).await {
            Ok(()) => return Ok(()),
            Err(e) if e.is_status(409) => {}
            Err(e) => return Err(e.into_sandbox()),
        }
        let p = format!("{}/{}", self.client.ns_path("networkpolicies"), url_escape(&name));
        #[derive(Deserialize)]
        struct CurMeta {
            metadata: KubeObjectMeta,
        }
        let cur: CurMeta = self
            .client
            .do_json(Method::GET, &p, None)
            .await
            .map_err(KubeReqErr::into_sandbox)?;
        if !owned(&cur.metadata, &hash) {
            return Err(SandboxError::Other(format!(
                "existing network policy {name} is not managed by the runner for this task (refusing to replace it)"
            )));
        }
        obj["metadata"]["resourceVersion"] = json!(cur.metadata.resource_version);
        self.client
            .do_empty(Method::PUT, &p, Some(&obj))
            .await
            .map_err(KubeReqErr::into_sandbox)
    }

    async fn wait_pod_ready(&self, name: &str) -> Result<(), SandboxError> {
        let deadline = Instant::now() + self.cfg.pod_ready_timeout;
        loop {
            let pod_res = self.client.get_pod(name).await;
            let p = match pod_res {
                Ok(p) => Some(p),
                Err(e) if e.is_status(404) => None,
                Err(e) => return Err(e.into_sandbox()),
            };
            if let Some(p) = p {
                if p.status.phase == "Failed" || p.status.phase == "Succeeded" {
                    return Err(SandboxError::Other(format!(
                        "pod {name} ended in phase {}",
                        p.status.phase
                    )));
                }
                let mut ready =
                    p.status.phase == "Running" && !p.status.container_statuses.is_empty();
                for cs in &p.status.container_statuses {
                    if let Some(w) = &cs.state.waiting {
                        match w.reason.as_str() {
                            "ErrImagePull"
                            | "ImagePullBackOff"
                            | "InvalidImageName"
                            | "CreateContainerConfigError"
                            | "CreateContainerError"
                            | "CrashLoopBackOff" => {
                                let msg: String = w.message.chars().take(512).collect();
                                eprintln!("[runner] pod {name}: {}: {msg}", w.reason);
                                return Err(SandboxError::Other(format!(
                                    "pod {name}: {}",
                                    w.reason
                                )));
                            }
                            _ => {}
                        }
                    }
                    if let Some(t) = &cs.state.terminated {
                        let reason: String = t.reason.chars().take(64).collect();
                        return Err(SandboxError::Other(format!(
                            "pod {name}: container exited ({reason})"
                        )));
                    }
                    if !cs.ready {
                        ready = false;
                    }
                }
                if ready {
                    return Ok(());
                }
            }
            if Instant::now() >= deadline {
                return Err(SandboxError::Other(format!(
                    "pod {name} not ready after {:?}",
                    self.cfg.pod_ready_timeout
                )));
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    async fn pod_alive(&self, name: &str, uid: &str) -> Result<bool, SandboxError> {
        if name.is_empty() {
            return Ok(false);
        }
        let p = match self.client.get_pod(name).await {
            Ok(p) => p,
            Err(e) if e.is_status(404) => return Ok(false),
            Err(e) => return Err(e.into_sandbox()),
        };
        if p.metadata.deletion.is_some()
            || (!uid.is_empty() && p.metadata.uid != uid)
            || p.status.phase != "Running"
        {
            return Ok(false);
        }
        for cs in &p.status.container_statuses {
            if !cs.ready {
                return Ok(false);
            }
        }
        Ok(true)
    }

    async fn delete_pod_and_wait(&self, name: &str, uid: &str) -> Result<bool, SandboxError> {
        let found = self
            .client
            .delete_obj("pods", name, uid)
            .await
            .map_err(KubeReqErr::into_sandbox)?;
        if !found {
            return Ok(false);
        }
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            match self.client.get_pod(name).await {
                Err(e) if e.is_status(404) => return Ok(true),
                Ok(p) if !uid.is_empty() && p.metadata.uid != uid => return Ok(true),
                _ => {}
            }
            if Instant::now() >= deadline {
                return Err(SandboxError::Other(format!(
                    "pod {name} still present after delete"
                )));
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    }

    async fn lock_task(&self, task_id: &str) -> (tokio::sync::OwnedMutexGuard<()>, bool) {
        let (mtx, prev_gen) = {
            let mut st = self.state.lock().unwrap();
            let entry = st.locks.entry(task_id.to_string()).or_default();
            entry.refs += 1;
            (Arc::clone(&entry.mutex), entry.deletes)
        };
        let guard = mtx.lock_owned().await;
        let deleted = {
            let st = self.state.lock().unwrap();
            st.locks
                .get(task_id)
                .map(|e| e.deletes != prev_gen)
                .unwrap_or(false)
        };
        (guard, deleted)
    }

    fn unlock_task(&self, task_id: &str, guard: tokio::sync::OwnedMutexGuard<()>) {
        drop(guard);
        let mut st = self.state.lock().unwrap();
        if let Some(entry) = st.locks.get_mut(task_id) {
            entry.refs = entry.refs.saturating_sub(1);
            if entry.refs == 0 {
                st.locks.remove(task_id);
            }
        }
    }

    fn get_task(&self, task_id: &str) -> Option<KubeTask> {
        self.state.lock().unwrap().tasks.get(task_id).cloned()
    }

    fn set_task(&self, task_id: &str, kt: Option<KubeTask>) {
        let mut st = self.state.lock().unwrap();
        match kt {
            None => {
                st.tasks.remove(task_id);
            }
            Some(t) => {
                st.tasks.insert(task_id.to_string(), t);
            }
        }
    }

    async fn cleanup_task(&self, hash: &str) -> Result<bool, SandboxError> {
        #[derive(Deserialize)]
        struct Item {
            metadata: KubeObjectMeta,
        }
        #[derive(Deserialize)]
        struct List {
            #[serde(default)]
            items: Vec<Item>,
        }
        let mut found = false;
        for kind in ["pods", "services", "networkpolicies"] {
            let list: List = self
                .client
                .do_json(
                    Method::GET,
                    &format!("{}{}", self.client.ns_path(kind), task_selector(hash)),
                    None,
                )
                .await
                .map_err(KubeReqErr::into_sandbox)?;
            let mut errs = Vec::new();
            for it in list.items {
                let res = if kind == "pods" {
                    self.delete_pod_and_wait(&it.metadata.name, &it.metadata.uid)
                        .await
                } else {
                    self.client
                        .delete_obj(kind, &it.metadata.name, &it.metadata.uid)
                        .await
                        .map_err(KubeReqErr::into_sandbox)
                };
                match res {
                    Ok(ok) => found = found || ok,
                    Err(e) => errs.push(e.to_string()),
                }
            }
            if !errs.is_empty() {
                return Err(SandboxError::Other(format!(
                    "delete task {kind}: {}",
                    errs.join("; ")
                )));
            }
        }
        Ok(found)
    }

    async fn ensure_task(
        &self,
        task_id: &str,
        scope_domains: &[String],
        scope_cidrs: &[String],
    ) -> Result<KubeTask, SandboxError> {
        let (guard, deleted) = self.lock_task(task_id).await;
        let res = self
            .ensure_task_locked(task_id, deleted, scope_domains, scope_cidrs)
            .await;
        self.unlock_task(task_id, guard);
        res
    }

    async fn ensure_task_locked(
        &self,
        task_id: &str,
        deleted: bool,
        scope_domains: &[String],
        scope_cidrs: &[String],
    ) -> Result<KubeTask, SandboxError> {
        if deleted {
            return Err(SandboxError::NotFound(format!("task {task_id} was deleted")));
        }

        let mut kt = self.get_task(task_id).unwrap_or_else(|| KubeTask {
            task_id: task_id.to_string(),
            hash: kube_task_hash(task_id),
            ..Default::default()
        });
        let sh = sha256_hex(scope_fingerprint(scope_domains, scope_cidrs).as_bytes());
        let proxy_ok = self.pod_alive(&kt.proxy_pod, &kt.proxy_uid).await?;
        let worker_ok = self.pod_alive(&kt.worker_pod, &kt.worker_uid).await?;

        if kt.verified && kt.scope_hash == sh && !kt.proxy_ip.is_empty() && proxy_ok && worker_ok {
            return Ok(kt);
        }
        kt.verified = false;
        let keep = kt.scope_hash == sh;
        if let Err(e) = self
            .setup_task(
                &mut kt,
                &sh,
                keep && proxy_ok,
                keep && worker_ok,
                scope_domains,
                scope_cidrs,
            )
            .await
        {
            if let Err(cerr) = self.cleanup_task(&kt.hash).await {
                eprintln!("[runner] cleanup after failed setup of task {task_id}: {cerr}");
                self.set_task(task_id, None);
                return Err(SandboxError::Other(format!("{e}; {cerr}")));
            }
            self.set_task(task_id, None);
            return Err(e);
        }
        kt.verified = true;
        self.set_task(task_id, Some(kt.clone()));
        Ok(kt)
    }

    async fn setup_task(
        &self,
        kt: &mut KubeTask,
        sh: &str,
        keep_proxy: bool,
        keep_worker: bool,
        scope_domains: &[String],
        scope_cidrs: &[String],
    ) -> Result<(), SandboxError> {
        self.prepare_dirs(&kt.task_id);
        let w_name = format!("apex-w-{}", kt.hash);
        let p_name = format!("apex-p-{}", kt.hash);

        self.apply_policy(self.worker_policy_obj(&w_name, kt))
            .await
            .map_err(|e| SandboxError::Other(format!("worker network policy: {e}")))?;
        self.apply_policy(self.proxy_policy_obj(&p_name, kt, scope_cidrs))
            .await
            .map_err(|e| SandboxError::Other(format!("proxy network policy: {e}")))?;

        if kt.proxy_ip.is_empty() {
            let svc_name = format!("apex-p-{}", kt.hash);
            match self
                .client
                .create_empty("services", &self.proxy_service_obj(&svc_name, kt))
                .await
            {
                Ok(()) => {}
                Err(e) if e.is_status(409) => {}
                Err(e) => {
                    return Err(SandboxError::Other(format!(
                        "proxy service: {}",
                        e.into_sandbox()
                    )));
                }
            }
            #[derive(Deserialize)]
            struct SvcSpec {
                #[serde(default, rename = "clusterIP")]
                cluster_ip: String,
            }
            #[derive(Deserialize)]
            struct Svc {
                metadata: KubeObjectMeta,
                spec: SvcSpec,
            }
            let svc: Svc = self
                .client
                .do_json(
                    Method::GET,
                    &format!("{}/{}", self.client.ns_path("services"), url_escape(&svc_name)),
                    None,
                )
                .await
                .map_err(|e| SandboxError::Other(format!("proxy service: {}", e.into_sandbox())))?;
            if !owned(&svc.metadata, &kt.hash) {
                return Err(SandboxError::Other(format!(
                    "existing service {svc_name} has untrusted labels (refusing to route worker through it)"
                )));
            }
            if svc.spec.cluster_ip.parse::<IpAddr>().is_err() {
                return Err(SandboxError::Other(format!(
                    "proxy service {svc_name} has no ClusterIP"
                )));
            }
            kt.proxy_ip = svc.spec.cluster_ip;
        }

        #[derive(Deserialize)]
        struct PodList {
            #[serde(default)]
            items: Vec<KubePod>,
        }
        let pods: PodList = self
            .client
            .do_json(
                Method::GET,
                &format!("{}{}", self.client.ns_path("pods"), task_selector(&kt.hash)),
                None,
            )
            .await
            .map_err(KubeReqErr::into_sandbox)?;

        for p in pods.items {
            let m = p.metadata;
            if !(keep_proxy && m.name == kt.proxy_pod) && !(keep_worker && m.name == kt.worker_pod) {
                self.delete_pod_and_wait(&m.name, &m.uid).await?;
            }
        }

        if !keep_proxy {
            kt.scope_hash = sh.to_string();
            let n = kube_pod_name("apex-p-", &kt.hash, &kt.proxy_pod);
            let created: KubePod = self
                .client
                .create_obj(
                    "pods",
                    &self.proxy_pod_obj(&n, kt, scope_domains, scope_cidrs),
                )
                .await
                .map_err(|e| {
                    SandboxError::Other(format!("create proxy pod: {}", e.into_sandbox()))
                })?;
            kt.proxy_pod = n;
            kt.proxy_uid = created.metadata.uid;
        }
        if !keep_worker {
            let n = kube_pod_name("apex-w-", &kt.hash, &kt.worker_pod);
            let created: KubePod = self
                .client
                .create_obj("pods", &self.worker_pod_obj(&n, kt))
                .await
                .map_err(|e| {
                    SandboxError::Other(format!("create worker pod: {}", e.into_sandbox()))
                })?;
            kt.worker_pod = n;
            kt.worker_uid = created.metadata.uid;
        }

        self.wait_pod_ready(&kt.proxy_pod).await?;
        self.wait_pod_ready(&kt.worker_pod).await?;
        self.wait_network_ready(kt).await
    }

    async fn wait_network_ready(&self, kt: &KubeTask) -> Result<(), SandboxError> {
        let deadline = Instant::now() + self.cfg.pod_ready_timeout;
        let mut wrap_worker = vec![
            "/usr/local/bin/apex-exec-wrap".to_string(),
            "8000".to_string(),
            "--".to_string(),
            "bash".to_string(),
            "-c".to_string(),
            format!("exec 3<>/dev/tcp/{}/{DEFAULT_PROXY_PORT}", kt.proxy_ip),
        ];
        let _ = &mut wrap_worker;

        let deny = |targets: &str| {
            format!(
                "[ -n \"$KUBERNETES_SERVICE_HOST\" ] || {{ echo apex-probe:noenv; exit; }}\n\
for t in \"$KUBERNETES_SERVICE_HOST/$KUBERNETES_SERVICE_PORT\" {targets}; do e=$(timeout 2 bash -c \"exec 3<>/dev/tcp/$t\" 2>&1); case $?:$e in\n\
124:*|1:*\"Connection refused\"*|1:*\"No route to host\"*|1:*\"Network is unreachable\"*) ;; 0:*) echo apex-probe:open; exit;; *) echo apex-probe:error; exit;;\n\
esac; done; echo {KUBE_PROBE_BLOCKED}"
            )
        };

        let probes = [
            (
                kt.worker_pod.as_str(),
                KUBE_WORKER_NAME,
                wrap_worker,
                "worker to proxy",
                false,
            ),
            (
                kt.proxy_pod.as_str(),
                KUBE_PROXY_NAME,
                vec![
                    "getent".to_string(),
                    "hosts".to_string(),
                    "kubernetes.default.svc".to_string(),
                ],
                "proxy to cluster DNS",
                false,
            ),
            (
                kt.worker_pod.as_str(),
                KUBE_WORKER_NAME,
                vec![
                    "/usr/local/bin/apex-exec-wrap".to_string(),
                    "8000".to_string(),
                    "--".to_string(),
                    "bash".to_string(),
                    "-c".to_string(),
                    deny(KUBE_PROBE_PUBLIC_ADDR),
                ],
                "worker egress deny",
                true,
            ),
            (
                kt.proxy_pod.as_str(),
                KUBE_PROXY_NAME,
                vec!["bash".to_string(), "-c".to_string(), deny("")],
                "proxy deny of the API server",
                true,
            ),
        ];

        for (pod, container, argv, what, is_deny) in probes {
            loop {
                let res = tokio::time::timeout(
                    Duration::from_secs(10),
                    self.client.container_exec(pod, container, &argv, 4096),
                )
                .await;
                let (out, serr, code, err_str) = match res {
                    Ok(Ok((o, s, _, c))) => (o.trim().to_string(), s, c, None),
                    Ok(Err(e)) => (String::new(), String::new(), -1, Some(e.to_string())),
                    Err(_) => (String::new(), String::new(), -1, Some("timeout".to_string())),
                };

                if err_str.is_none() && code == 0 && (!is_deny || out == KUBE_PROBE_BLOCKED) {
                    break;
                }
                let out_s: String = out.chars().take(64).collect();
                let err_s: String = serr.chars().take(256).collect();
                let last = format!(
                    "task {} probe {what}: exit {code} err {:?} out {out_s:?} stderr {err_s:?}",
                    kt.task_id, err_str
                );
                if is_deny && err_str.is_none() && out != "apex-probe:open" {
                    eprintln!("[runner] {last}");
                    return Err(SandboxError::Other(format!(
                        "network probe {what} failed (see runner log)"
                    )));
                }
                if Instant::now() >= deadline {
                    eprintln!("[runner] {last}");
                    return Err(SandboxError::Other(format!(
                        "network path {what} not in effect after {:?} (network policy not applied?)",
                        self.cfg.pod_ready_timeout
                    )));
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
        Ok(())
    }

    async fn kill_worker(&self, task_id: &str, uid: &str) -> Result<(), SandboxError> {
        let (guard, _) = self.lock_task(task_id).await;
        let res = self.kill_worker_locked(task_id, uid).await;
        self.unlock_task(task_id, guard);
        res
    }

    async fn kill_worker_locked(&self, task_id: &str, uid: &str) -> Result<(), SandboxError> {
        let kt = match self.get_task(task_id) {
            Some(k) if !k.worker_pod.is_empty() => k,
            _ => {
                if !uid.is_empty() {
                    return Ok(());
                }
                return Err(SandboxError::NotFound(format!("task {task_id}")));
            }
        };
        if !uid.is_empty() && kt.worker_uid != uid {
            return Ok(());
        }
        let argv = vec![
            "/usr/local/bin/apex-exec-wrap".to_string(),
            "--kill-uid".to_string(),
            WORKER_UID.to_string(),
        ];
        let res = tokio::time::timeout(
            Duration::from_secs(10),
            self.client.pod_exec(&kt.worker_pod, &argv, 4096),
        )
        .await;
        if let Ok(Ok((_, _, _, 0))) = res {
            return Ok(());
        }
        eprintln!(
            "[runner] kill-uid for task {task_id} failed; deleting worker pod"
        );
        match self.delete_pod_and_wait(&kt.worker_pod, &kt.worker_uid).await {
            Ok(_) => {}
            Err(e) if e.to_string().contains("409") => {}
            Err(e) => return Err(e),
        }
        let mut cp = kt;
        cp.worker_pod.clear();
        cp.worker_uid.clear();
        self.set_task(task_id, Some(cp));
        Ok(())
    }
}

fn prefix_overlaps(a: IpNet, b: IpNet) -> bool {
    match (a, b) {
        (IpNet::V4(a4), IpNet::V4(b4)) => a4.contains(&b4.addr()) || b4.contains(&a4.addr()),
        (IpNet::V6(a6), IpNet::V6(b6)) => a6.contains(&b6.addr()) || b6.contains(&a6.addr()),
        _ => false,
    }
}

#[async_trait]
impl Backend for KubernetesBackend {
    async fn ping(&self) -> Result<(), SandboxError> {
        let path = format!(
            "{}?limit=1&labelSelector={}",
            self.client.ns_path("pods"),
            url_escape(&format!("{LABEL_MANAGED_BY}={MANAGED_BY_RUNNER}"))
        );
        self.client
            .do_empty(Method::GET, &path, None)
            .await
            .map_err(|e| {
                let se = e.into_sandbox();
                if matches!(se, SandboxError::DockerUnavailable(_)) {
                    se
                } else {
                    SandboxError::DockerUnavailable(se.to_string())
                }
            })
    }

    async fn recover(&self) -> Result<usize, SandboxError> {
        #[derive(Deserialize)]
        struct PodList {
            #[serde(default)]
            items: Vec<KubePod>,
        }
        #[derive(Deserialize)]
        struct SvcSpec {
            #[serde(default, rename = "clusterIP")]
            cluster_ip: String,
        }
        #[derive(Deserialize)]
        struct SvcItem {
            metadata: KubeObjectMeta,
            spec: SvcSpec,
        }
        #[derive(Deserialize)]
        struct SvcList {
            #[serde(default)]
            items: Vec<SvcItem>,
        }

        let sel = url_escape(&format!("{LABEL_MANAGED_BY}={MANAGED_BY_RUNNER}"));
        let list: PodList = self
            .client
            .do_json(
                Method::GET,
                &format!("{}?labelSelector={sel}", self.client.ns_path("pods")),
                None,
            )
            .await
            .map_err(KubeReqErr::into_sandbox)?;

        let svcs: SvcList = self
            .client
            .do_json(
                Method::GET,
                &format!("{}?labelSelector={sel}", self.client.ns_path("services")),
                None,
            )
            .await
            .map_err(KubeReqErr::into_sandbox)?;

        let mut svc_ip = HashMap::new();
        for s in svcs.items {
            if let Some(h) = s.metadata.labels.get(LABEL_TASK_HASH) {
                if s.metadata.name == format!("apex-p-{h}")
                    && s.spec.cluster_ip.parse::<IpAddr>().is_ok()
                {
                    svc_ip.insert(h.clone(), s.spec.cluster_ip);
                }
            }
        }

        let mut st = self.state.lock().unwrap();
        for p in list.items {
            if p.metadata.deletion.is_some()
                || p.metadata.labels.get(LABEL_MANAGED_BY).map(|s| s.as_str())
                    != Some(MANAGED_BY_RUNNER)
            {
                continue;
            }
            let tid = p
                .metadata
                .annotations
                .get(ANNOTATION_TASK_ID)
                .cloned()
                .unwrap_or_default();
            if kube_task_id(&tid).is_err() {
                continue;
            }
            let h = kube_task_hash(&tid);
            if p.metadata.labels.get(LABEL_TASK_HASH).map(|s| s.as_str()) != Some(h.as_str()) {
                continue;
            }
            let Some(caps) = KUBE_POD_NAME_RE.captures(&p.metadata.name) else {
                continue;
            };
            if caps.get(2).map(|m| m.as_str()) != Some(h.as_str()) {
                continue;
            }
            let expected_comp = match caps.get(1).map(|m| m.as_str()) {
                Some("w") => COMPONENT_WORKER,
                Some("p") => COMPONENT_PROXY,
                _ => continue,
            };
            let comp = p
                .metadata
                .labels
                .get(LABEL_COMPONENT)
                .map(|s| s.as_str())
                .unwrap_or("");
            if comp != expected_comp {
                continue;
            }

            let mut kt = st.tasks.get(&tid).cloned().unwrap_or_else(|| KubeTask {
                task_id: tid.clone(),
                hash: h.clone(),
                proxy_ip: svc_ip.get(&h).cloned().unwrap_or_default(),
                ..Default::default()
            });
            match comp {
                COMPONENT_WORKER => {
                    kt.worker_pod = p.metadata.name;
                    kt.worker_uid = p.metadata.uid;
                }
                COMPONENT_PROXY => {
                    kt.proxy_pod = p.metadata.name;
                    kt.proxy_uid = p.metadata.uid;
                    kt.scope_hash = p
                        .metadata
                        .annotations
                        .get(ANNOTATION_SCOPE)
                        .cloned()
                        .unwrap_or_default();
                }
                _ => {}
            }
            st.tasks.insert(tid, kt);
        }
        Ok(st.tasks.len())
    }

    fn worker_count(&self) -> usize {
        self.worker_count()
    }

    async fn exec(&self, task_id: &str, mut req: ExecRequest) -> Result<ExecResponse, SandboxError> {
        kube_task_id(task_id)?;
        validate_exec_request(&mut req)?;
        req.scope_cidrs = self.scope_for_cluster(&req.scope_cidrs);
        let start = Instant::now();
        let kt = self
            .ensure_task(task_id, &req.scope_domains, &req.scope_cidrs)
            .await?;
        let timeout = Duration::from_millis(req.timeout_ms as u64);
        let exec_start = Instant::now();
        let argv = kube_exec_argv(&req, &kt.proxy_ip);
        let exec_res = tokio::time::timeout(
            timeout + Duration::from_secs(12),
            self.client.pod_exec(&kt.worker_pod, &argv, MAX_OUTPUT_BYTES),
        )
        .await;

        let (stdout, stderr, truncated, code) = match exec_res {
            Ok(Ok(tuple)) => tuple,
            Ok(Err(e)) => {
                let _ = self.kill_worker(task_id, &kt.worker_uid).await;
                return Err(e);
            }
            Err(_) => {
                let _ = self.kill_worker(task_id, &kt.worker_uid).await;
                return Err(SandboxError::Canceled("exec timed out".to_string()));
            }
        };

        let timed_out = code == 124 && exec_start.elapsed() >= timeout;
        if timed_out {
            self.kill_worker(task_id, &kt.worker_uid).await?;
        }
        Ok(ExecResponse {
            exit_code: code,
            stdout,
            stderr,
            truncated,
            timed_out,
            duration_ms: start.elapsed().as_millis() as i64,
        })
    }

    async fn kill(&self, task_id: &str) -> Result<(), SandboxError> {
        kube_task_id(task_id)?;
        self.kill_worker(task_id, "").await
    }

    async fn delete(&self, task_id: &str) -> Result<(), SandboxError> {
        kube_task_id(task_id)?;
        let (guard, _) = self.lock_task(task_id).await;
        let tracked = self.get_task(task_id).is_some();
        let res = self.cleanup_task(&kube_task_hash(task_id)).await;
        match res {
            Ok(found) => {
                self.set_task(task_id, None);
                {
                    let mut st = self.state.lock().unwrap();
                    if let Some(entry) = st.locks.get_mut(task_id) {
                        entry.deletes += 1;
                    }
                }
                self.unlock_task(task_id, guard);
                if !found && !tracked {
                    return Err(SandboxError::NotFound(format!("task {task_id}")));
                }
                Ok(())
            }
            Err(e) => {
                self.unlock_task(task_id, guard);
                Err(e)
            }
        }
    }
}
