use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use http::{HeaderValue, Method, Request};
use regex::Regex;
use reqwest::redirect::Policy;
use rustls::pki_types::CertificateDer;
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::LazyLock;
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::{WebSocketStream, client_async_with_config};

use crate::docker::url_escape;
use crate::types::SandboxError;

pub const KUBE_WORKER_NAME: &str = "worker";
pub const KUBE_PROXY_NAME: &str = "egress-proxy";

/// `KUBE_EXEC_READ_LIMIT` caps one exec WebSocket message (4 MiB).
pub const KUBE_EXEC_READ_LIMIT: usize = 4 << 20;

static KUBE_REASON_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z]{1,64}$").unwrap());

#[derive(Debug, Clone)]
pub struct KubeApiError {
    pub code: u16,
    pub reason: String,
}

impl std::fmt::Display for KubeApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "kubernetes API HTTP {} {}", self.code, self.reason)
    }
}

impl std::error::Error for KubeApiError {}

impl From<KubeApiError> for SandboxError {
    fn from(e: KubeApiError) -> Self {
        if e.code == 404 {
            SandboxError::NotFound(e.to_string())
        } else {
            SandboxError::Other(e.to_string())
        }
    }
}

pub fn new_kube_api_error(code: u16, body: &[u8]) -> (KubeApiError, String) {
    let slice = if body.len() > 4096 {
        &body[..4096]
    } else {
        body
    };
    #[derive(Deserialize)]
    struct StatusReason {
        #[serde(default)]
        reason: String,
    }
    let mut reason = serde_json::from_slice::<StatusReason>(slice)
        .map(|s| s.reason)
        .unwrap_or_default();
    if !KUBE_REASON_RE.is_match(&reason) {
        reason.clear();
    }
    (
        KubeApiError { code, reason },
        String::from_utf8_lossy(slice).into_owned(),
    )
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KubeObjectMeta {
    #[serde(default)]
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub uid: String,
    #[serde(
        default,
        rename = "resourceVersion",
        skip_serializing_if = "String::is_empty"
    )]
    pub resource_version: String,
    #[serde(default)]
    pub labels: std::collections::HashMap<String, String>,
    #[serde(default)]
    pub annotations: std::collections::HashMap<String, String>,
    #[serde(
        default,
        rename = "deletionTimestamp",
        skip_serializing_if = "Option::is_none"
    )]
    pub deletion: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KubeWaitingState {
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KubeTerminatedState {
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KubeContainerState {
    #[serde(default)]
    pub waiting: Option<KubeWaitingState>,
    #[serde(default)]
    pub terminated: Option<KubeTerminatedState>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KubeContainerStatus {
    #[serde(default)]
    pub ready: bool,
    #[serde(default)]
    pub state: KubeContainerState,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KubePodStatus {
    #[serde(default)]
    pub phase: String,
    #[serde(default, rename = "containerStatuses")]
    pub container_statuses: Vec<KubeContainerStatus>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KubePod {
    #[serde(default)]
    pub metadata: KubeObjectMeta,
    #[serde(default)]
    pub status: KubePodStatus,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct KubeExecStatusCause {
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub message: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct KubeExecStatusDetails {
    #[serde(default)]
    pub causes: Vec<KubeExecStatusCause>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct KubeExecStatus {
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub details: KubeExecStatusDetails,
}

pub struct CappedBuffer {
    pub buf: Vec<u8>,
    pub max: usize,
    pub truncated: bool,
}

impl CappedBuffer {
    pub fn new(max: usize) -> Self {
        Self {
            buf: Vec::new(),
            max,
            truncated: false,
        }
    }

    pub fn write(&mut self, p: &[u8]) {
        let rem = self.max.saturating_sub(self.buf.len());
        if rem == 0 {
            if !p.is_empty() {
                self.truncated = true;
            }
            return;
        }
        if p.len() > rem {
            self.buf.extend_from_slice(&p[..rem]);
            self.truncated = true;
        } else {
            self.buf.extend_from_slice(p);
        }
    }

    pub fn into_string(self) -> String {
        String::from_utf8_lossy(&self.buf).into_owned()
    }
}

fn parse_pem_certs(pem: &[u8]) -> Vec<CertificateDer<'static>> {
    let text = String::from_utf8_lossy(pem);
    let mut certs = Vec::new();
    let mut in_cert = false;
    let mut b64 = String::new();
    for line in text.lines() {
        let line = line.trim();
        if line == "-----BEGIN CERTIFICATE-----" {
            in_cert = true;
            b64.clear();
        } else if line == "-----END CERTIFICATE-----" {
            if in_cert {
                if let Ok(der) = base64::engine::general_purpose::STANDARD.decode(&b64) {
                    certs.push(CertificateDer::from(der));
                }
                in_cert = false;
                b64.clear();
            }
        } else if in_cert {
            b64.push_str(line);
        }
    }
    certs
}

pub struct KubeClient {
    pub api_server: String,
    pub token_path: String,
    pub namespace: String,
    pub plain_http: bool,
    pub http: reqwest::Client,
    pub tls_config: Option<Arc<ClientConfig>>,
}

#[derive(Debug)]
pub enum KubeReqErr {
    Api(KubeApiError),
    Sandbox(SandboxError),
}

impl KubeReqErr {
    pub fn is_status(&self, code: u16) -> bool {
        matches!(self, KubeReqErr::Api(e) if e.code == code)
    }

    pub fn into_sandbox(self) -> SandboxError {
        match self {
            KubeReqErr::Api(e) => e.into(),
            KubeReqErr::Sandbox(e) => e,
        }
    }
}

impl std::fmt::Display for KubeReqErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KubeReqErr::Api(e) => write!(f, "{e}"),
            KubeReqErr::Sandbox(e) => write!(f, "{e}"),
        }
    }
}

impl KubeClient {
    pub fn new(
        api_server: &str,
        token_path: &str,
        ca_path: &str,
        namespace: &str,
        allow_plain_http: bool,
    ) -> Result<Self, SandboxError> {
        let api_server = api_server.trim_end_matches('/').to_string();
        if !api_server.starts_with("https://") && !allow_plain_http {
            return Err(SandboxError::BadRequest(format!(
                "kubernetes backend: API server {api_server:?} must use https:// (the service-account token would be sent in clear)"
            )));
        }

        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(30))
            .redirect(Policy::none());

        let mut tls_config = None;
        if api_server.starts_with("https://") {
            let ca = std::fs::read(ca_path).map_err(|e| {
                SandboxError::Other(format!("kubernetes backend: read CA {ca_path}: {e}"))
            })?;
            let certs = parse_pem_certs(&ca);
            if certs.is_empty() {
                return Err(SandboxError::Other(format!(
                    "kubernetes backend: no certificates in {ca_path}"
                )));
            }
            let req_cert = reqwest::Certificate::from_pem(&ca).map_err(|e| {
                SandboxError::Other(format!("kubernetes backend: parse CA {ca_path}: {e}"))
            })?;
            builder = builder
                .tls_built_in_root_certs(false)
                .add_root_certificate(req_cert);

            let mut root_store = RootCertStore::empty();
            for cert in certs {
                root_store.add(cert).map_err(|e| {
                    SandboxError::Other(format!("kubernetes backend: add CA cert: {e}"))
                })?;
            }
            let cfg = ClientConfig::builder()
                .with_root_certificates(root_store)
                .with_no_client_auth();
            tls_config = Some(Arc::new(cfg));
        }

        let http = builder.build().map_err(|e| {
            SandboxError::Other(format!("kubernetes backend: build http client: {e}"))
        })?;

        Ok(Self {
            plain_http: allow_plain_http && api_server.starts_with("http://"),
            api_server,
            token_path: token_path.to_string(),
            namespace: namespace.to_string(),
            http,
            tls_config,
        })
    }

    pub fn token(&self) -> Result<String, SandboxError> {
        let raw = std::fs::read_to_string(&self.token_path).map_err(|e| {
            SandboxError::DockerUnavailable(format!("read service account token: {e}"))
        })?;
        Ok(raw.trim().to_string())
    }

    pub fn ns_path(&self, kind: &str) -> String {
        match kind {
            "networkpolicies" => format!(
                "/apis/networking.k8s.io/v1/namespaces/{}/networkpolicies",
                url_escape(&self.namespace)
            ),
            _ => format!(
                "/api/v1/namespaces/{}/{}",
                url_escape(&self.namespace),
                kind
            ),
        }
    }

    pub async fn do_json<T: serde::de::DeserializeOwned>(
        &self,
        method: Method,
        api_path: &str,
        body: Option<&Value>,
    ) -> Result<T, KubeReqErr> {
        let bytes = self.do_raw(method, api_path, body, true).await?;
        serde_json::from_slice(&bytes)
            .map_err(|e| KubeReqErr::Sandbox(SandboxError::Other(format!("decode k8s JSON: {e}"))))
    }

    pub async fn do_empty(
        &self,
        method: Method,
        api_path: &str,
        body: Option<&Value>,
    ) -> Result<(), KubeReqErr> {
        let _ = self.do_raw(method, api_path, body, false).await?;
        Ok(())
    }

    async fn do_raw(
        &self,
        method: Method,
        api_path: &str,
        body: Option<&Value>,
        need_body: bool,
    ) -> Result<Vec<u8>, KubeReqErr> {
        let tok = self.token().map_err(KubeReqErr::Sandbox)?;
        let req_method = reqwest::Method::from_bytes(method.as_str().as_bytes())
            .map_err(|e| KubeReqErr::Sandbox(SandboxError::Other(e.to_string())))?;
        let url = format!("{}{}", self.api_server, api_path);
        let mut rb = self
            .http
            .request(req_method, &url)
            .header("Authorization", format!("Bearer {tok}"))
            .header("Accept", "application/json");
        if let Some(b) = body {
            rb = rb.header("Content-Type", "application/json").json(b);
        }
        let resp = rb.send().await.map_err(|e| {
            eprintln!("[runner] kubernetes API {method} {api_path}: {e}");
            KubeReqErr::Sandbox(SandboxError::DockerUnavailable(
                "kubernetes API request failed".to_string(),
            ))
        })?;
        let status = resp.status().as_u16();
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| KubeReqErr::Sandbox(SandboxError::Other(e.to_string())))?;
        if status >= 300 {
            let (ae, raw) = new_kube_api_error(status, &bytes);
            if ae.code != 404 && ae.code != 409 {
                let trunc: String = raw.chars().take(512).collect();
                eprintln!("[runner] kubernetes API {method} {api_path}: HTTP {}: {trunc}", ae.code);
            }
            return Err(KubeReqErr::Api(ae));
        }
        if need_body {
            Ok(bytes.to_vec())
        } else {
            Ok(Vec::new())
        }
    }

    pub async fn create_obj<T: serde::de::DeserializeOwned>(
        &self,
        kind: &str,
        obj: &Value,
    ) -> Result<T, KubeReqErr> {
        self.do_json(Method::POST, &self.ns_path(kind), Some(obj))
            .await
    }

    pub async fn create_empty(&self, kind: &str, obj: &Value) -> Result<(), KubeReqErr> {
        self.do_empty(Method::POST, &self.ns_path(kind), Some(obj))
            .await
    }

    pub async fn delete_obj(
        &self,
        kind: &str,
        name: &str,
        uid: &str,
    ) -> Result<bool, KubeReqErr> {
        let mut body = json!({
            "propagationPolicy": "Background",
        });
        if kind == "pods" {
            body["gracePeriodSeconds"] = json!(1);
        }
        if !uid.is_empty() {
            body["preconditions"] = json!({"uid": uid});
        }
        let path = format!("{}/{}", self.ns_path(kind), url_escape(name));
        match self.do_empty(Method::DELETE, &path, Some(&body)).await {
            Ok(()) => Ok(true),
            Err(e) if e.is_status(404) => Ok(false),
            Err(e) => Err(e),
        }
    }

    pub async fn get_pod(&self, name: &str) -> Result<KubePod, KubeReqErr> {
        let path = format!("{}/{}", self.ns_path("pods"), url_escape(name));
        self.do_json(Method::GET, &path, None).await
    }

    pub async fn pod_exec(
        &self,
        pod: &str,
        argv: &[String],
        max_bytes: usize,
    ) -> Result<(String, String, bool, i32), SandboxError> {
        self.container_exec(pod, KUBE_WORKER_NAME, argv, max_bytes)
            .await
    }

    pub async fn container_exec(
        &self,
        pod: &str,
        container: &str,
        argv: &[String],
        max_bytes: usize,
    ) -> Result<(String, String, bool, i32), SandboxError> {

        let mut query = vec![
            format!("container={}", url_escape(container)),
            "stdout=true".to_string(),
            "stderr=true".to_string(),
        ];
        for a in argv {
            query.push(format!("command={}", url_escape(a)));
        }
        let scheme_ws = if self.plain_http && self.api_server.starts_with("http://") {
            format!("ws{}", self.api_server.strip_prefix("http").unwrap_or(&self.api_server))
        } else {
            format!("wss{}", self.api_server.strip_prefix("https").unwrap_or(&self.api_server))
        };
        let ws_url = format!(
            "{}{}/{}/exec?{}",
            scheme_ws,
            self.ns_path("pods"),
            url_escape(pod),
            query.join("&")
        );

        let tok = self.token()?;
        let parsed = url::Url::parse(&ws_url)
            .map_err(|e| SandboxError::Other(format!("invalid exec ws url: {e}")))?;
        let host = parsed.host_str().unwrap_or("localhost");
        let port = parsed.port_or_known_default().unwrap_or(443);
        let host_hdr = if (parsed.scheme() == "wss" && port == 443)
            || (parsed.scheme() == "ws" && port == 80)
        {
            host.to_string()
        } else {
            format!("{host}:{port}")
        };

        let key = tokio_tungstenite::tungstenite::handshake::client::generate_key();
        let req = Request::builder()
            .method("GET")
            .uri(ws_url)
            .header("Host", host_hdr)
            .header("Connection", "Upgrade")
            .header("Upgrade", "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", key)
            .header(
                "Sec-WebSocket-Protocol",
                "v5.channel.k8s.io, v4.channel.k8s.io",
            )
            .header(
                "Authorization",
                HeaderValue::from_str(&format!("Bearer {tok}"))
                    .map_err(|e| SandboxError::Other(e.to_string()))?,
            )
            .body(())
            .map_err(|e| SandboxError::Other(e.to_string()))?;

        let mut ws_cfg = WebSocketConfig::default();
        ws_cfg.max_message_size = Some(KUBE_EXEC_READ_LIMIT);
        ws_cfg.max_frame_size = Some(KUBE_EXEC_READ_LIMIT);

        let tcp = match tokio::time::timeout(
            Duration::from_secs(30),
            TcpStream::connect((host, port)),
        )
        .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(_)) => {
                return Err(SandboxError::DockerUnavailable(format!(
                    "exec dial to pod {pod} failed"
                )));
            }
            Err(_) => {
                return Err(SandboxError::DockerUnavailable(format!(
                    "exec dial to pod {pod} timed out"
                )));
            }
        };

        match &self.tls_config {
            Some(cfg) => {
                let sni = rustls::pki_types::ServerName::try_from(host.to_string()).map_err(|e| {
                    SandboxError::Other(format!("invalid k8s host {host:?}: {e}"))
                })?;
                let tls = tokio::time::timeout(
                    Duration::from_secs(30),
                    TlsConnector::from(Arc::clone(cfg)).connect(sni, tcp),
                )
                .await
                .map_err(|_| SandboxError::DockerUnavailable(format!("exec dial to pod {pod} timed out")))?
                .map_err(|_| SandboxError::DockerUnavailable(format!("exec dial to pod {pod} failed")))?;
                let (ws_stream, resp) = match tokio::time::timeout(
                    Duration::from_secs(30),
                    client_async_with_config(req, tls, Some(ws_cfg)),
                )
                .await
                {
                    Ok(Ok(pair)) => pair,
                    Ok(Err(tokio_tungstenite::tungstenite::Error::Http(resp))) => {
                        let code = resp.status().as_u16();
                        let body = resp.body().as_deref().unwrap_or(&[]);
                        let (ae, _) = new_kube_api_error(code, body);
                        if ae.code == 404 {
                            return Err(SandboxError::NotFound(format!("pod {pod}")));
                        }
                        return Err(ae.into());
                    }
                    Ok(Err(_)) => {
                        return Err(SandboxError::DockerUnavailable(format!(
                            "exec dial to pod {pod} failed"
                        )));
                    }
                    Err(_) => {
                        return Err(SandboxError::DockerUnavailable(format!(
                            "exec dial to pod {pod} timed out"
                        )));
                    }
                };
                read_exec_ws(ws_stream, resp, max_bytes).await
            }
            None => {
                let (ws_stream, resp) = match tokio::time::timeout(
                    Duration::from_secs(30),
                    client_async_with_config(req, tcp, Some(ws_cfg)),
                )
                .await
                {
                    Ok(Ok(pair)) => pair,
                    Ok(Err(tokio_tungstenite::tungstenite::Error::Http(resp))) => {
                        let code = resp.status().as_u16();
                        let body = resp.body().as_deref().unwrap_or(&[]);
                        let (ae, _) = new_kube_api_error(code, body);
                        if ae.code == 404 {
                            return Err(SandboxError::NotFound(format!("pod {pod}")));
                        }
                        return Err(ae.into());
                    }
                    Ok(Err(_)) => {
                        return Err(SandboxError::DockerUnavailable(format!(
                            "exec dial to pod {pod} failed"
                        )));
                    }
                    Err(_) => {
                        return Err(SandboxError::DockerUnavailable(format!(
                            "exec dial to pod {pod} timed out"
                        )));
                    }
                };
                read_exec_ws(ws_stream, resp, max_bytes).await
            }
        }
    }
}

async fn read_exec_ws<S>(
    ws_stream: WebSocketStream<S>,
    resp: tokio_tungstenite::tungstenite::handshake::client::Response,
    max_bytes: usize,
) -> Result<(String, String, bool, i32), SandboxError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use futures::StreamExt;
    let proto = resp
        .headers()
        .get("sec-websocket-protocol")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    if proto != "v5.channel.k8s.io" && proto != "v4.channel.k8s.io" {
        return Err(SandboxError::Other(format!(
            "exec: API server negotiated unsupported subprotocol {proto:?}"
        )));
    }

    let mut out = CappedBuffer::new(max_bytes);
    let mut errb = CappedBuffer::new(max_bytes);
    let mut closed: HashSet<u8> = HashSet::new();
    let mut status: Option<KubeExecStatus> = None;

    let (_, mut read) = ws_stream.split();
    while let Some(item) = read.next().await {
        match item {
            Ok(Message::Binary(msg)) => {
                if msg.is_empty() || closed.contains(&msg[0]) {
                    continue;
                }
                match msg[0] {
                    1 => out.write(&msg[1..]),
                    2 => errb.write(&msg[1..]),
                    3 => {
                        if let Ok(st) = serde_json::from_slice::<KubeExecStatus>(&msg[1..]) {
                            status = Some(st);
                        }
                    }
                    255 => {
                        if proto == "v5.channel.k8s.io" && msg.len() == 2 {
                            closed.insert(msg[1]);
                        }
                    }
                    _ => {}
                }
            }
            Ok(Message::Close(_)) => break,
            Ok(_) => {}
            Err(tokio_tungstenite::tungstenite::Error::Capacity(_)) => {
                return Err(SandboxError::Other(format!(
                    "exec: message larger than {KUBE_EXEC_READ_LIMIT} bytes"
                )));
            }
            Err(_) => break,
        }
    }

    let truncated = out.truncated || errb.truncated;
    let stdout = out.into_string();
    let stderr = errb.into_string();

    match status {
        None => Err(SandboxError::Other(
            "exec stream ended without a status".to_string(),
        )),
        Some(st) if st.status == "Success" => Ok((stdout, stderr, truncated, 0)),
        Some(st) if st.reason == "NonZeroExitCode" => {
            for c in &st.details.causes {
                if c.reason == "ExitCode" {
                    if let Ok(n) = c.message.parse::<i32>() {
                        return Ok((stdout, stderr, truncated, n));
                    }
                }
            }
            Err(SandboxError::Other(
                "exec failed without an exit code".to_string(),
            ))
        }
        Some(st) => {
            let reason = if KUBE_REASON_RE.is_match(&st.reason) {
                st.reason
            } else {
                "unknown".to_string()
            };
            Err(SandboxError::Other(format!("exec failed: {reason}")))
        }
    }
}
