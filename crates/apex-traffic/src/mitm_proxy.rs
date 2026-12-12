//! Live async HTTP/HTTPS MITM capture proxy listener.
//!
//! Supports:
//! - Standard HTTP forward-proxy requests (`GET http://host/path HTTP/1.1`, etc.)
//! - `CONNECT host:port HTTP/1.1` with on-the-fly TLS MITM leaf certificates
//!   signed by [`crate::ca::ApexMitmCa`] (cached in memory per host), with
//!   automatic fallback to a transparent TCP tunnel if MITM TLS is disabled,
//!   unavailable, or the tunnel carries non-TLS traffic
//! - Request and response rewrite rules + tamper hooks (`apply_request_pipeline`
//!   and `apply_response_pipeline`)
//! - Full exchange capture into [`ApexTraffic`] SQLite + blob storage (and raw
//!   TCP capture for tunneled `CONNECT` streams)
//! - Bounded header/body sizes, safe connect/IO timeouts, and graceful shutdown
//!   via [`CancellationToken`]

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use chrono::Utc;
use parking_lot::Mutex;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
    ServerName, UnixTime,
};
use rustls::{ClientConfig, DigitallySignedStruct, ServerConfig, SignatureScheme};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::ca::{load_or_create_ca, ApexMitmCa};
use crate::crypto_util::canonical_header_key;
use crate::rewrite::{
    self, header_get, header_set, is_body_allowed_for_status, HeaderMap, TraceLine,
};
use crate::store::{header_lines, template_path, ApexTraffic};

pub const DEFAULT_MAX_HEADER_BYTES: usize = 64 * 1024;
pub const DEFAULT_MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
pub const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(60);
pub const DEFAULT_MAX_CERT_CACHE: usize = 2048;
const MAX_TUNNEL_CAPTURE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub max_header_bytes: usize,
    pub max_body_bytes: usize,
    pub connect_timeout: Duration,
    pub io_timeout: Duration,
    pub mitm_tls: bool,
    pub upstream_tls_insecure: bool,
    pub max_cert_cache: usize,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            max_header_bytes: DEFAULT_MAX_HEADER_BYTES,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            io_timeout: DEFAULT_IO_TIMEOUT,
            mitm_tls: true,
            upstream_tls_insecure: true,
            max_cert_cache: DEFAULT_MAX_CERT_CACHE,
        }
    }
}

pub struct ProxyHandle {
    local_addr: SocketAddr,
    cancel: CancellationToken,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl ProxyHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn cancel_token(&self) -> CancellationToken {
        self.cancel.clone()
    }

    pub fn shutdown(&self) {
        self.cancel.cancel();
    }

    pub async fn shutdown_and_wait(&self) {
        self.cancel.cancel();
        let handle = self.task.lock().take();
        if let Some(h) = handle {
            let _ = h.await;
        }
    }
}

impl Drop for ProxyHandle {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

/// Normalizes shorthand proxy listen addresses such as `":8788"` or `"8788"` to `"0.0.0.0:8788"`.
pub fn normalize_proxy_addr(addr: &str) -> anyhow::Result<String> {
    let trimmed = addr.trim();
    if trimmed.is_empty() {
        anyhow::bail!("proxy address is empty");
    }
    if let Some(port) = trimmed.strip_prefix(':') {
        let port = port.trim();
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            anyhow::bail!("invalid proxy port in {trimmed:?}");
        }
        return Ok(format!("0.0.0.0:{port}"));
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(format!("0.0.0.0:{trimmed}"));
    }
    Ok(trimmed.to_string())
}

pub async fn start_proxy(
    traffic: Arc<ApexTraffic>,
    proxy_addr: &str,
) -> anyhow::Result<ProxyHandle> {
    start_proxy_with_config(traffic, proxy_addr, ProxyConfig::default()).await
}

pub async fn start_proxy_with_config(
    traffic: Arc<ApexTraffic>,
    proxy_addr: &str,
    cfg: ProxyConfig,
) -> anyhow::Result<ProxyHandle> {
    let bind_addr = normalize_proxy_addr(proxy_addr)?;
    let listener = TcpListener::bind(&bind_addr).await?;
    let local_addr = listener.local_addr()?;

    let cert_cache = if cfg.mitm_tls {
        match load_or_create_ca(&traffic.dir) {
            Ok(ca) => match MitmCertCache::new(ca, cfg.max_cert_cache) {
                Ok(cache) => Some(Arc::new(cache)),
                Err(e) => {
                    warn!(err = %e, "[mitm_proxy] MITM CA parse failed; CONNECT will use TCP tunnel fallback");
                    None
                }
            },
            Err(e) => {
                warn!(err = %e, "[mitm_proxy] MITM CA unavailable; CONNECT will use TCP tunnel fallback");
                None
            }
        }
    } else {
        None
    };

    let upstream_tls = build_upstream_tls_config(cfg.upstream_tls_insecure)?;
    let state = Arc::new(ProxyState {
        traffic,
        cfg,
        cert_cache,
        upstream_tls,
    });

    let cancel = CancellationToken::new();
    let loop_cancel = cancel.clone();
    let task = tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                _ = loop_cancel.cancelled() => break,
                res = listener.accept() => res,
            };
            match accepted {
                Ok((stream, _peer)) => {
                    let st = Arc::clone(&state);
                    let conn_cancel = loop_cancel.clone();
                    tokio::spawn(async move {
                        if let Err(e) = handle_client_connection(st, stream, conn_cancel).await {
                            debug!(err = %e, "[mitm_proxy] connection closed");
                        }
                    });
                }
                Err(e) => {
                    warn!(err = %e, "[mitm_proxy] accept error");
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            }
        }
    });

    Ok(ProxyHandle {
        local_addr,
        cancel,
        task: Mutex::new(Some(task)),
    })
}

struct ProxyState {
    traffic: Arc<ApexTraffic>,
    cfg: ProxyConfig,
    cert_cache: Option<Arc<MitmCertCache>>,
    upstream_tls: Arc<ClientConfig>,
}

// ------------------------------------------------------------------ TLS & CA

#[allow(deprecated)]
fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

#[derive(Debug)]
struct InsecureServerCertVerifier {
    schemes: Vec<SignatureScheme>,
}

impl InsecureServerCertVerifier {
    fn new() -> Self {
        let schemes = ring_provider()
            .signature_verification_algorithms
            .supported_schemes();
        Self { schemes }
    }
}

impl ServerCertVerifier for InsecureServerCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.clone()
    }
}

fn build_upstream_tls_config(insecure: bool) -> anyhow::Result<Arc<ClientConfig>> {
    let provider = Arc::new(ring_provider());
    let mut cfg = if insecure {
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureServerCertVerifier::new()))
            .with_no_client_auth()
    } else {
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth()
    };
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct MitmCertCache {
    ca_cert_pem: Vec<u8>,
    ca_key_pem: Vec<u8>,
    max_entries: usize,
    cache: Mutex<HashMap<String, Arc<ServerConfig>>>,
}

impl MitmCertCache {
    fn new(ca: ApexMitmCa, max_entries: usize) -> anyhow::Result<Self> {
        let ca_cert_pem = extract_pem_block(&ca.cert_pem, "CERTIFICATE")
            .or_else(|| extract_pem_block(&ca.key_pem, "CERTIFICATE"))
            .ok_or_else(|| anyhow::anyhow!("MITM CA missing CERTIFICATE PEM block"))?;
        let ca_key_pem = extract_private_key_pem(&ca.key_pem)
            .ok_or_else(|| anyhow::anyhow!("MITM CA missing PRIVATE KEY PEM block"))?;
        Ok(Self {
            ca_cert_pem,
            ca_key_pem,
            max_entries: max_entries.max(16),
            cache: Mutex::new(HashMap::new()),
        })
    }

    async fn server_config_for(self: &Arc<Self>, raw_host: &str) -> anyhow::Result<Arc<ServerConfig>> {
        let host = sanitize_cert_host(raw_host)?;
        if let Some(existing) = self.cache.lock().get(&host).cloned() {
            return Ok(existing);
        }
        let ca_cert_pem = self.ca_cert_pem.clone();
        let ca_key_pem = self.ca_key_pem.clone();
        let host_for_gen = host.clone();
        let server_cfg = tokio::task::spawn_blocking(move || {
            generate_leaf_server_config(&host_for_gen, &ca_cert_pem, &ca_key_pem)
        })
        .await
        .map_err(|e| anyhow::anyhow!("leaf cert worker failed: {e}"))??;
        let server_cfg = Arc::new(server_cfg);
        let mut g = self.cache.lock();
        if g.len() >= self.max_entries {
            g.clear();
        }
        g.insert(host, Arc::clone(&server_cfg));
        Ok(server_cfg)
    }
}

fn sanitize_cert_host(raw: &str) -> anyhow::Result<String> {
    let trimmed = raw
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.len() > 253 {
        anyhow::bail!("invalid host for leaf certificate: {raw:?}");
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'_'))
    {
        anyhow::bail!("disallowed characters in leaf certificate host: {raw:?}");
    }
    Ok(trimmed)
}

fn generate_leaf_server_config(
    host: &str,
    ca_cert_pem: &[u8],
    ca_key_pem: &[u8],
) -> anyhow::Result<ServerConfig> {
    let dir = std::env::temp_dir().join(format!("apex-mitm-leaf-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir)?;
    let _guard = TempDirGuard(dir.clone());

    let ca_cert_path = dir.join("ca.crt");
    let ca_key_path = dir.join("ca.key");
    let leaf_key_path = dir.join("leaf.key");
    let leaf_csr_path = dir.join("leaf.csr");
    let leaf_crt_path = dir.join("leaf.crt");
    let ca_srl_path = dir.join("ca.srl");
    let ext_path = dir.join("ext.cnf");

    std::fs::write(&ca_cert_path, ca_cert_pem)?;
    write_private_file(&ca_key_path, ca_key_pem)?;

    let san = if host.parse::<IpAddr>().is_ok() {
        format!("IP:{host}")
    } else {
        format!("DNS:{host}")
    };
    let ext_body = format!(
        "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName={san}\n"
    );
    std::fs::write(&ext_path, ext_body)?;

    let csr_out = Command::new("openssl")
        .args([
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            leaf_key_path.to_str().unwrap(),
            "-out",
            leaf_csr_path.to_str().unwrap(),
            "-subj",
            &format!("/CN={host}"),
        ])
        .output()?;
    if !csr_out.status.success() {
        anyhow::bail!(
            "openssl req failed: {}",
            String::from_utf8_lossy(&csr_out.stderr)
        );
    }

    let sign_out = Command::new("openssl")
        .args([
            "x509",
            "-req",
            "-in",
            leaf_csr_path.to_str().unwrap(),
            "-CA",
            ca_cert_path.to_str().unwrap(),
            "-CAkey",
            ca_key_path.to_str().unwrap(),
            "-CAcreateserial",
            "-CAserial",
            ca_srl_path.to_str().unwrap(),
            "-out",
            leaf_crt_path.to_str().unwrap(),
            "-days",
            "365",
            "-sha256",
            "-extfile",
            ext_path.to_str().unwrap(),
        ])
        .output()?;
    if !sign_out.status.success() {
        anyhow::bail!(
            "openssl x509 sign failed: {}",
            String::from_utf8_lossy(&sign_out.stderr)
        );
    }

    let leaf_cert_pem = std::fs::read(&leaf_crt_path)?;
    let leaf_key_pem = std::fs::read(&leaf_key_path)?;

    let mut certs = parse_pem_certs(&leaf_cert_pem)?;
    if certs.is_empty() {
        anyhow::bail!("generated leaf certificate contained no PEM certificates");
    }
    if let Ok(ca_certs) = parse_pem_certs(ca_cert_pem) {
        certs.extend(ca_certs);
    }
    let key = parse_pem_private_key(&leaf_key_pem)?;

    let provider = Arc::new(ring_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(cfg)
}

fn write_private_file(path: &std::path::Path, data: &[u8]) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(data)?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, data)?;
        Ok(())
    }
}

fn extract_pem_block(pem: &[u8], label: &str) -> Option<Vec<u8>> {
    let s = String::from_utf8_lossy(pem);
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = s.find(&begin)?;
    let rest = &s[start..];
    let end_idx = rest.find(&end)?;
    let total_end = start + end_idx + end.len();
    let mut out = s[start..total_end].as_bytes().to_vec();
    out.push(b'\n');
    Some(out)
}

fn extract_private_key_pem(pem: &[u8]) -> Option<Vec<u8>> {
    for label in ["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"] {
        if let Some(block) = extract_pem_block(pem, label) {
            return Some(block);
        }
    }
    None
}

fn parse_pem_blocks(pem: &[u8]) -> Vec<(String, Vec<u8>)> {
    let s = String::from_utf8_lossy(pem);
    let mut out = Vec::new();
    let mut cur_label: Option<String> = None;
    let mut cur_b64 = String::new();
    for line in s.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("-----BEGIN ") {
            if let Some(label) = rest.strip_suffix("-----") {
                cur_label = Some(label.to_string());
                cur_b64.clear();
                continue;
            }
        }
        if let Some(label) = cur_label.as_ref() {
            if trimmed == format!("-----END {label}-----") {
                if let Ok(der) = base64::engine::general_purpose::STANDARD.decode(&cur_b64) {
                    out.push((label.clone(), der));
                }
                cur_label = None;
                cur_b64.clear();
                continue;
            }
            cur_b64.push_str(trimmed);
        }
    }
    out
}

pub(crate) fn parse_pem_certs(pem: &[u8]) -> anyhow::Result<Vec<CertificateDer<'static>>> {
    let mut certs = Vec::new();
    for (label, der) in parse_pem_blocks(pem) {
        if label == "CERTIFICATE" {
            certs.push(CertificateDer::from(der));
        }
    }
    Ok(certs)
}

pub(crate) fn parse_pem_private_key(pem: &[u8]) -> anyhow::Result<PrivateKeyDer<'static>> {
    for (label, der) in parse_pem_blocks(pem) {
        match label.as_str() {
            "PRIVATE KEY" => return Ok(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der))),
            "RSA PRIVATE KEY" => return Ok(PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(der))),
            "EC PRIVATE KEY" => return Ok(PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(der))),
            _ => {}
        }
    }
    anyhow::bail!("no supported private key found in PEM")
}

// ------------------------------------------------------------ Connection Loop

async fn handle_client_connection(
    state: Arc<ProxyState>,
    stream: TcpStream,
    cancel: CancellationToken,
) -> anyhow::Result<()> {
    let mut reader = BufReader::new(stream);
    loop {
        let parsed = tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            res = read_http_request(&mut reader, state.cfg.max_header_bytes, state.cfg.max_body_bytes, state.cfg.io_timeout) => res,
        };
        let Some(raw_req) = parsed? else {
            return Ok(());
        };

        if raw_req.method.eq_ignore_ascii_case("CONNECT") {
            let client_stream = reader.into_inner();
            return handle_connect(state, client_stream, &raw_req.target, cancel).await;
        }

        let client_wants_close = should_close_connection(&raw_req.version, &raw_req.headers);
        let outcome = handle_http_forward(&state, &mut reader, raw_req, client_wants_close).await;
        if let Err(e) = outcome {
            let _ = write_simple_error(reader.get_mut(), 502, "Bad Gateway", &e.to_string()).await;
            return Err(e);
        }
        if client_wants_close {
            return Ok(());
        }
    }
}

async fn handle_http_forward<S: AsyncRead + AsyncWrite + Unpin>(
    state: &ProxyState,
    client: &mut BufReader<S>,
    raw_req: RawHttpRequest,
    client_wants_close: bool,
) -> anyhow::Result<()> {
    let (scheme, host, port, path_query, full_url) = resolve_forward_target(&raw_req)?;
    let mut rw_req = rewrite::Request {
        method: raw_req.method.to_ascii_uppercase(),
        url: full_url,
        host: host.clone(),
        path_query,
        header: strip_proxy_hop_headers(raw_req.headers),
        body: raw_req.body,
    };

    let (_req_changed, mut trace_lines, mut tainted) =
        state.traffic.apply_request_pipeline(&mut rw_req, false);

    let (up_host, up_port, up_scheme) = extract_upstream_endpoint(&rw_req, &scheme, &host, port);
    let dial_addr = format_host_port(&up_host, up_port);
    let tcp = timeout(state.cfg.connect_timeout, TcpStream::connect(&dial_addr))
        .await
        .map_err(|_| anyhow::anyhow!("upstream connect timed out for {dial_addr}"))??;

    let raw_resp = if up_scheme.eq_ignore_ascii_case("https") {
        let sni = ServerName::try_from(up_host.clone())
            .map_err(|e| anyhow::anyhow!("invalid upstream server name {up_host:?}: {e}"))?;
        let connector = TlsConnector::from(Arc::clone(&state.upstream_tls));
        let mut tls = timeout(state.cfg.connect_timeout, connector.connect(sni, tcp))
            .await
            .map_err(|_| anyhow::anyhow!("upstream TLS handshake timed out for {dial_addr}"))??;
        write_upstream_request(&mut tls, &rw_req, &up_host, up_port, &up_scheme, true).await?;
        let mut up_reader = BufReader::new(tls);
        read_http_response(
            &mut up_reader,
            &rw_req.method,
            state.cfg.max_header_bytes,
            state.cfg.max_body_bytes,
            state.cfg.io_timeout,
        )
        .await?
    } else {
        let mut tcp = tcp;
        write_upstream_request(&mut tcp, &rw_req, &up_host, up_port, &up_scheme, true).await?;
        let mut up_reader = BufReader::new(tcp);
        read_http_response(
            &mut up_reader,
            &rw_req.method,
            state.cfg.max_header_bytes,
            state.cfg.max_body_bytes,
            state.cfg.io_timeout,
        )
        .await?
    };

    let mut rw_resp = rewrite::Response {
        status: raw_resp.status as i32,
        header: strip_hop_headers_for_client(raw_resp.headers),
        body: raw_resp.body,
    };
    let (_resp_changed, resp_lines) =
        state
            .traffic
            .apply_response_pipeline(&rw_req, &mut rw_resp, false, &mut tainted);
    trace_lines.extend(resp_lines);

    record_http_exchange(&state.traffic, &rw_req, &rw_resp, &trace_lines);

    write_client_response(
        client.get_mut(),
        &rw_req.method,
        &rw_resp,
        &raw_resp.reason,
        client_wants_close,
    )
    .await?;
    Ok(())
}

// --------------------------------------------------------- CONNECT & TLS MITM

async fn handle_connect(
    state: Arc<ProxyState>,
    mut client: TcpStream,
    target: &str,
    cancel: CancellationToken,
) -> anyhow::Result<()> {
    let (host, port) = parse_host_port(target, 443)?;
    let dial_addr = format_host_port(&host, port);
    let upstream = match timeout(state.cfg.connect_timeout, TcpStream::connect(&dial_addr)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            let _ = write_simple_error(&mut client, 502, "Bad Gateway", &e.to_string()).await;
            return Err(e.into());
        }
        Err(_) => {
            let _ = write_simple_error(&mut client, 504, "Gateway Timeout", "upstream connect timed out").await;
            anyhow::bail!("CONNECT upstream timed out for {dial_addr}");
        }
    };

    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    client.flush().await?;

    if state.cfg.mitm_tls {
        if let Some(cert_cache) = state.cert_cache.as_ref() {
            let mut peek_buf = [0u8; 1];
            let peek_res = tokio::select! {
                _ = cancel.cancelled() => return Ok(()),
                res = timeout(state.cfg.io_timeout, client.peek(&mut peek_buf)) => res,
            };
            let is_tls_client_hello = matches!(peek_res, Ok(Ok(1)) if peek_buf[0] == 0x16);
            if is_tls_client_hello {
                match cert_cache.server_config_for(&host).await {
                    Ok(server_cfg) => {
                        let acceptor = TlsAcceptor::from(server_cfg);
                        let client_tls = timeout(state.cfg.connect_timeout, acceptor.accept(client))
                            .await
                            .map_err(|_| anyhow::anyhow!("MITM client TLS handshake timed out"))??;
                        let sni = ServerName::try_from(host.clone())
                            .map_err(|e| anyhow::anyhow!("invalid SNI {host:?}: {e}"))?;
                        let connector = TlsConnector::from(Arc::clone(&state.upstream_tls));
                        let upstream_tls = timeout(
                            state.cfg.connect_timeout,
                            connector.connect(sni, upstream),
                        )
                        .await
                        .map_err(|_| anyhow::anyhow!("MITM upstream TLS handshake timed out"))??;
                        return serve_mitm_tls_http(
                            state,
                            client_tls,
                            upstream_tls,
                            host,
                            port,
                            cancel,
                        )
                        .await;
                    }
                    Err(e) => {
                        warn!(
                            host = %host,
                            err = %e,
                            "[mitm_proxy] leaf cert generation failed; falling back to transparent TCP tunnel"
                        );
                    }
                }
            }
        }
    }

    tunnel_tcp_and_record(&state.traffic, client, upstream, &host, port, cancel).await
}

async fn serve_mitm_tls_http<C, U>(
    state: Arc<ProxyState>,
    client: C,
    upstream: U,
    host: String,
    port: u16,
    cancel: CancellationToken,
) -> anyhow::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let mut client_reader = BufReader::new(client);
    let mut upstream_opt: Option<BufReader<U>> = Some(BufReader::new(upstream));
    let mut reconnected_opt: Option<BufReader<tokio_rustls::client::TlsStream<TcpStream>>> = None;

    loop {
        let parsed = tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            res = read_http_request(
                &mut client_reader,
                state.cfg.max_header_bytes,
                state.cfg.max_body_bytes,
                state.cfg.io_timeout,
            ) => res,
        };
        let Some(raw_req) = parsed? else {
            return Ok(());
        };

        let client_wants_close = should_close_connection(&raw_req.version, &raw_req.headers);
        let path_query = normalize_origin_target(&raw_req.target);
        let host_header = if port == 443 {
            host.clone()
        } else {
            format_host_port(&host, port)
        };
        let full_url = format!("https://{host_header}{path_query}");

        let mut rw_req = rewrite::Request {
            method: raw_req.method.to_ascii_uppercase(),
            url: full_url,
            host: host.clone(),
            path_query,
            header: strip_proxy_hop_headers(raw_req.headers),
            body: raw_req.body,
        };
        let (_req_changed, mut trace_lines, mut tainted) =
            state.traffic.apply_request_pipeline(&mut rw_req, false);

        let raw_resp = if let Some(mut up) = upstream_opt.take() {
            write_upstream_request(&mut up.get_mut(), &rw_req, &host, port, "https", false).await?;
            let resp = read_http_response(
                &mut up,
                &rw_req.method,
                state.cfg.max_header_bytes,
                state.cfg.max_body_bytes,
                state.cfg.io_timeout,
            )
            .await?;
            if !should_close_connection(&resp.version, &resp.headers) {
                upstream_opt = Some(up);
            }
            resp
        } else {
            let mut up = if let Some(existing) = reconnected_opt.take() {
                existing
            } else {
                let dial_addr = format_host_port(&host, port);
                let tcp = timeout(state.cfg.connect_timeout, TcpStream::connect(&dial_addr))
                    .await
                    .map_err(|_| anyhow::anyhow!("MITM reconnect timed out for {dial_addr}"))??;
                let sni = ServerName::try_from(host.clone())
                    .map_err(|e| anyhow::anyhow!("invalid SNI {host:?}: {e}"))?;
                let connector = TlsConnector::from(Arc::clone(&state.upstream_tls));
                let tls = timeout(state.cfg.connect_timeout, connector.connect(sni, tcp))
                    .await
                    .map_err(|_| anyhow::anyhow!("MITM reconnect TLS timed out for {dial_addr}"))??;
                BufReader::new(tls)
            };
            write_upstream_request(&mut up.get_mut(), &rw_req, &host, port, "https", false).await?;
            let resp = read_http_response(
                &mut up,
                &rw_req.method,
                state.cfg.max_header_bytes,
                state.cfg.max_body_bytes,
                state.cfg.io_timeout,
            )
            .await?;
            if !should_close_connection(&resp.version, &resp.headers) {
                reconnected_opt = Some(up);
            }
            resp
        };

        let mut rw_resp = rewrite::Response {
            status: raw_resp.status as i32,
            header: strip_hop_headers_for_client(raw_resp.headers),
            body: raw_resp.body,
        };
        let (_resp_changed, resp_lines) =
            state
                .traffic
                .apply_response_pipeline(&rw_req, &mut rw_resp, false, &mut tainted);
        trace_lines.extend(resp_lines);

        record_http_exchange(&state.traffic, &rw_req, &rw_resp, &trace_lines);

        write_client_response(
            client_reader.get_mut(),
            &rw_req.method,
            &rw_resp,
            &raw_resp.reason,
            client_wants_close,
        )
        .await?;

        if client_wants_close {
            return Ok(());
        }
    }
}

async fn tunnel_tcp_and_record(
    traffic: &ApexTraffic,
    client: TcpStream,
    upstream: TcpStream,
    host: &str,
    port: u16,
    cancel: CancellationToken,
) -> anyhow::Result<()> {
    let started = Utc::now().timestamp_millis();
    let (mut cr, mut cw) = client.into_split();
    let (mut ur, mut uw) = upstream.into_split();

    let c2s_cancel = cancel.clone();
    let c2s_fut = async move {
        let mut captured = Vec::new();
        let mut truncated = false;
        let mut buf = [0u8; 8192];
        loop {
            let n = tokio::select! {
                _ = c2s_cancel.cancelled() => break,
                r = cr.read(&mut buf) => r?,
            };
            if n == 0 {
                break;
            }
            uw.write_all(&buf[..n]).await?;
            if captured.len() < MAX_TUNNEL_CAPTURE_BYTES {
                let take = (MAX_TUNNEL_CAPTURE_BYTES - captured.len()).min(n);
                captured.extend_from_slice(&buf[..take]);
                if take < n {
                    truncated = true;
                }
            } else {
                truncated = true;
            }
        }
        let _ = uw.shutdown().await;
        Ok::<_, anyhow::Error>((captured, truncated))
    };

    let s2c_cancel = cancel;
    let s2c_fut = async move {
        let mut captured = Vec::new();
        let mut truncated = false;
        let mut buf = [0u8; 8192];
        loop {
            let n = tokio::select! {
                _ = s2c_cancel.cancelled() => break,
                r = ur.read(&mut buf) => r?,
            };
            if n == 0 {
                break;
            }
            cw.write_all(&buf[..n]).await?;
            if captured.len() < MAX_TUNNEL_CAPTURE_BYTES {
                let take = (MAX_TUNNEL_CAPTURE_BYTES - captured.len()).min(n);
                captured.extend_from_slice(&buf[..take]);
                if take < n {
                    truncated = true;
                }
            } else {
                truncated = true;
            }
        }
        let _ = cw.shutdown().await;
        Ok::<_, anyhow::Error>((captured, truncated))
    };

    let (c2s_res, s2c_res) = tokio::join!(c2s_fut, s2c_fut);
    let ended = Utc::now().timestamp_millis();
    let (c2s, c2s_trunc) = c2s_res.unwrap_or_default();
    let (s2c, s2c_trunc) = s2c_res.unwrap_or_default();
    let _ = traffic.record_raw_tcp(host, port, started, ended, &c2s, &s2c, c2s_trunc || s2c_trunc);
    Ok(())
}

// --------------------------------------------------------- HTTP/1.1 Wire I/O

struct RawHttpRequest {
    method: String,
    target: String,
    version: String,
    headers: HeaderMap,
    body: Vec<u8>,
}

struct RawHttpResponse {
    version: String,
    status: u16,
    reason: String,
    headers: HeaderMap,
    body: Vec<u8>,
}

async fn read_http_head<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_header_bytes: usize,
    io_timeout: Duration,
) -> anyhow::Result<Option<Vec<String>>> {
    let mut lines = Vec::new();
    let mut total_bytes = 0usize;
    loop {
        let mut line = String::new();
        let n = timeout(io_timeout, reader.read_line(&mut line))
            .await
            .map_err(|_| anyhow::anyhow!("timed out reading HTTP headers"))??;
        if n == 0 {
            if lines.is_empty() {
                return Ok(None);
            }
            anyhow::bail!("unexpected EOF while reading HTTP headers");
        }
        total_bytes += n;
        if total_bytes > max_header_bytes {
            anyhow::bail!("HTTP header block exceeds limit ({max_header_bytes} bytes)");
        }
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.is_empty() {
            if lines.is_empty() {
                continue;
            }
            return Ok(Some(lines));
        }
        lines.push(trimmed.to_string());
    }
}

async fn read_http_request<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_header_bytes: usize,
    max_body_bytes: usize,
    io_timeout: Duration,
) -> anyhow::Result<Option<RawHttpRequest>> {
    let Some(lines) = read_http_head(reader, max_header_bytes, io_timeout).await? else {
        return Ok(None);
    };
    let mut parts = lines[0].split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| anyhow::anyhow!("malformed HTTP request line"))?
        .to_string();
    let target = parts
        .next()
        .ok_or_else(|| anyhow::anyhow!("malformed HTTP request target"))?
        .to_string();
    let version = parts.next().unwrap_or("HTTP/1.1").to_string();
    let headers = parse_header_lines(&lines[1..]);

    let body = if method.eq_ignore_ascii_case("CONNECT") {
        Vec::new()
    } else {
        read_http_body(reader, &headers, max_body_bytes, false, io_timeout).await?
    };
    Ok(Some(RawHttpRequest {
        method,
        target,
        version,
        headers,
        body,
    }))
}

async fn read_http_response<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    req_method: &str,
    max_header_bytes: usize,
    max_body_bytes: usize,
    io_timeout: Duration,
) -> anyhow::Result<RawHttpResponse> {
    let lines = read_http_head(reader, max_header_bytes, io_timeout)
        .await?
        .ok_or_else(|| anyhow::anyhow!("upstream closed connection before response headers"))?;
    let mut split = lines[0].splitn(3, ' ');
    let version = split.next().unwrap_or("HTTP/1.1").to_string();
    let status: u16 = split
        .next()
        .ok_or_else(|| anyhow::anyhow!("malformed upstream status line: {:?}", lines[0]))?
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid upstream status code in {:?}", lines[0]))?;
    let reason = split.next().unwrap_or("").trim().to_string();
    let headers = parse_header_lines(&lines[1..]);

    let body = if req_method.eq_ignore_ascii_case("HEAD") || !is_body_allowed_for_status(status as i32) {
        Vec::new()
    } else {
        let eof_fallback = should_close_connection(&version, &headers);
        read_http_body(reader, &headers, max_body_bytes, eof_fallback, io_timeout).await?
    };

    Ok(RawHttpResponse {
        version,
        status,
        reason,
        headers,
        body,
    })
}

async fn read_http_body<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    headers: &HeaderMap,
    max_body_bytes: usize,
    read_until_eof_if_no_len: bool,
    io_timeout: Duration,
) -> anyhow::Result<Vec<u8>> {
    let te = header_get(headers, "Transfer-Encoding").to_ascii_lowercase();
    if te.contains("chunked") {
        let mut out = Vec::new();
        loop {
            let mut size_line = String::new();
            let n = timeout(io_timeout, reader.read_line(&mut size_line))
                .await
                .map_err(|_| anyhow::anyhow!("timed out reading chunk size"))??;
            if n == 0 {
                anyhow::bail!("unexpected EOF in chunked body");
            }
            let size_str = size_line
                .trim_end_matches(&['\r', '\n'][..])
                .split(';')
                .next()
                .unwrap_or("")
                .trim();
            let chunk_size = usize::from_str_radix(size_str, 16)
                .map_err(|_| anyhow::anyhow!("invalid chunk size {size_str:?}"))?;
            if chunk_size == 0 {
                // Drain trailers until blank line.
                loop {
                    let mut trailer = String::new();
                    let tn = timeout(io_timeout, reader.read_line(&mut trailer))
                        .await
                        .map_err(|_| anyhow::anyhow!("timed out reading chunk trailers"))??;
                    if tn == 0 || trailer.trim_end_matches(&['\r', '\n'][..]).is_empty() {
                        break;
                    }
                }
                break;
            }
            if out.len().saturating_add(chunk_size) > max_body_bytes {
                anyhow::bail!("HTTP chunked body exceeds limit ({max_body_bytes} bytes)");
            }
            let start = out.len();
            out.resize(start + chunk_size, 0);
            timeout(io_timeout, reader.read_exact(&mut out[start..]))
                .await
                .map_err(|_| anyhow::anyhow!("timed out reading chunk payload"))??;
            let mut crlf = [0u8; 2];
            timeout(io_timeout, reader.read_exact(&mut crlf))
                .await
                .map_err(|_| anyhow::anyhow!("timed out reading chunk CRLF"))??;
        }
        return Ok(out);
    }

    let cl_str = header_get(headers, "Content-Length");
    if !cl_str.trim().is_empty() {
        let cl: usize = cl_str
            .trim()
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid Content-Length {cl_str:?}"))?;
        if cl > max_body_bytes {
            anyhow::bail!("HTTP body exceeds limit ({cl} > {max_body_bytes} bytes)");
        }
        let mut buf = vec![0u8; cl];
        if cl > 0 {
            timeout(io_timeout, reader.read_exact(&mut buf))
                .await
                .map_err(|_| anyhow::anyhow!("timed out reading HTTP body"))??;
        }
        return Ok(buf);
    }

    if read_until_eof_if_no_len {
        let mut out = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let n = timeout(io_timeout, reader.read(&mut chunk))
                .await
                .map_err(|_| anyhow::anyhow!("timed out reading EOF-delimited body"))??;
            if n == 0 {
                break;
            }
            if out.len().saturating_add(n) > max_body_bytes {
                anyhow::bail!("HTTP response body exceeds limit ({max_body_bytes} bytes)");
            }
            out.extend_from_slice(&chunk[..n]);
        }
        return Ok(out);
    }

    Ok(Vec::new())
}

fn parse_header_lines(lines: &[String]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = canonical_header_key(k.trim());
            if !key.is_empty() {
                map.entry(key).or_default().push(v.trim().to_string());
            }
        }
    }
    map
}

fn should_close_connection(version: &str, headers: &HeaderMap) -> bool {
    let conn = header_get(headers, "Connection").to_ascii_lowercase();
    if conn.split(',').any(|t| t.trim() == "close") {
        return true;
    }
    if version.eq_ignore_ascii_case("HTTP/1.0") {
        return !conn.split(',').any(|t| t.trim() == "keep-alive");
    }
    false
}

fn strip_proxy_hop_headers(mut h: HeaderMap) -> HeaderMap {
    h.retain(|k, _| {
        !k.eq_ignore_ascii_case("Proxy-Connection")
            && !k.eq_ignore_ascii_case("Proxy-Authorization")
            && !k.eq_ignore_ascii_case("Keep-Alive")
            && !k.eq_ignore_ascii_case("TE")
            && !k.eq_ignore_ascii_case("Trailers")
            && !k.eq_ignore_ascii_case("Transfer-Encoding")
    });
    h
}

fn strip_hop_headers_for_client(mut h: HeaderMap) -> HeaderMap {
    h.retain(|k, _| {
        !k.eq_ignore_ascii_case("Keep-Alive")
            && !k.eq_ignore_ascii_case("Proxy-Authenticate")
            && !k.eq_ignore_ascii_case("Proxy-Connection")
            && !k.eq_ignore_ascii_case("TE")
            && !k.eq_ignore_ascii_case("Trailers")
            && !k.eq_ignore_ascii_case("Transfer-Encoding")
    });
    h
}

fn resolve_forward_target(
    raw: &RawHttpRequest,
) -> anyhow::Result<(String, String, u16, String, String)> {
    if raw.target.starts_with("http://") || raw.target.starts_with("https://") {
        let u = url::Url::parse(&raw.target)?;
        let scheme = u.scheme().to_string();
        let host = u
            .host_str()
            .filter(|h| !h.is_empty())
            .ok_or_else(|| anyhow::anyhow!("missing host in request URL {:?}", raw.target))?
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        let default_port = if scheme == "https" { 443 } else { 80 };
        let port = u.port().unwrap_or(default_port);
        let mut pq = u.path().to_string();
        if pq.is_empty() {
            pq.push('/');
        }
        if let Some(q) = u.query() {
            pq.push('?');
            pq.push_str(q);
        }
        return Ok((scheme, host, port, pq, u.to_string()));
    }

    let host_hdr = header_get(&raw.headers, "Host");
    if host_hdr.trim().is_empty() {
        anyhow::bail!("missing Host header for relative proxy request {:?}", raw.target);
    }
    let (host, port) = parse_host_port(&host_hdr, 80)?;
    let pq = normalize_origin_target(&raw.target);
    let authority = if port == 80 {
        host.clone()
    } else {
        format_host_port(&host, port)
    };
    let full_url = format!("http://{authority}{pq}");
    Ok(("http".to_string(), host, port, pq, full_url))
}

fn extract_upstream_endpoint(
    req: &rewrite::Request,
    fallback_scheme: &str,
    fallback_host: &str,
    fallback_port: u16,
) -> (String, u16, String) {
    if let Ok(u) = url::Url::parse(&req.url) {
        if let Some(h) = u.host_str().filter(|h| !h.is_empty()) {
            let scheme = u.scheme().to_string();
            let default_port = if scheme == "https" { 443 } else { 80 };
            let port = u.port().unwrap_or(default_port);
            return (
                h.trim_start_matches('[').trim_end_matches(']').to_string(),
                port,
                scheme,
            );
        }
    }
    (
        fallback_host.to_string(),
        fallback_port,
        fallback_scheme.to_string(),
    )
}

fn normalize_origin_target(target: &str) -> String {
    if target.starts_with('/') {
        target.to_string()
    } else if let Ok(u) = url::Url::parse(target) {
        let mut pq = u.path().to_string();
        if pq.is_empty() {
            pq.push('/');
        }
        if let Some(q) = u.query() {
            pq.push('?');
            pq.push_str(q);
        }
        pq
    } else if target.is_empty() {
        "/".to_string()
    } else {
        format!("/{target}")
    }
}

fn parse_host_port(raw: &str, default_port: u16) -> anyhow::Result<(String, u16)> {
    let s = raw.trim();
    if s.is_empty() {
        anyhow::bail!("empty host:port");
    }
    if let Some(rest) = s.strip_prefix('[') {
        let Some((host, after)) = rest.split_once(']') else {
            anyhow::bail!("malformed IPv6 host {raw:?}");
        };
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| anyhow::anyhow!("invalid port in {raw:?}"))?
        } else {
            default_port
        };
        return Ok((host.to_string(), port));
    }
    if let Some((host, port_str)) = s.rsplit_once(':') {
        if !host.contains(':') {
            let port = port_str
                .parse::<u16>()
                .map_err(|_| anyhow::anyhow!("invalid port in {raw:?}"))?;
            return Ok((host.to_string(), port));
        }
    }
    Ok((s.to_string(), default_port))
}

fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

async fn write_upstream_request<W: AsyncWrite + Unpin>(
    writer: &mut W,
    req: &rewrite::Request,
    host: &str,
    port: u16,
    scheme: &str,
    close_conn: bool,
) -> anyhow::Result<()> {
    let pq = req.request_uri();
    let default_port = if scheme.eq_ignore_ascii_case("https") {
        443
    } else {
        80
    };
    let host_val = if port == default_port {
        host.to_string()
    } else {
        format_host_port(host, port)
    };

    let mut head = format!("{} {} HTTP/1.1\r\n", req.method, pq);
    let mut has_host = false;
    for (k, vs) in &req.header {
        if k.eq_ignore_ascii_case("Content-Length")
            || k.eq_ignore_ascii_case("Transfer-Encoding")
            || k.eq_ignore_ascii_case("Connection")
        {
            continue;
        }
        if k.eq_ignore_ascii_case("Host") {
            has_host = true;
        }
        for v in vs {
            head.push_str(k);
            head.push_str(": ");
            head.push_str(v);
            head.push_str("\r\n");
        }
    }
    if !has_host {
        head.push_str(&format!("Host: {host_val}\r\n"));
    }
    if !req.body.is_empty()
        || matches!(req.method.as_str(), "POST" | "PUT" | "PATCH")
    {
        head.push_str(&format!("Content-Length: {}\r\n", req.body.len()));
    }
    if close_conn {
        head.push_str("Connection: close\r\n");
    } else {
        head.push_str("Connection: keep-alive\r\n");
    }
    head.push_str("\r\n");

    writer.write_all(head.as_bytes()).await?;
    if !req.body.is_empty() {
        writer.write_all(&req.body).await?;
    }
    writer.flush().await?;
    Ok(())
}

async fn write_client_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    req_method: &str,
    resp: &rewrite::Response,
    orig_reason: &str,
    close_conn: bool,
) -> anyhow::Result<()> {
    let reason = if !orig_reason.is_empty() {
        orig_reason
    } else {
        default_reason_phrase(resp.status)
    };
    let mut head = format!("HTTP/1.1 {} {}\r\n", resp.status, reason);
    for (k, vs) in &resp.header {
        if k.eq_ignore_ascii_case("Content-Length")
            || k.eq_ignore_ascii_case("Transfer-Encoding")
            || k.eq_ignore_ascii_case("Connection")
        {
            continue;
        }
        for v in vs {
            head.push_str(k);
            head.push_str(": ");
            head.push_str(v);
            head.push_str("\r\n");
        }
    }
    let send_body = !req_method.eq_ignore_ascii_case("HEAD") && is_body_allowed_for_status(resp.status);
    if send_body {
        head.push_str(&format!("Content-Length: {}\r\n", resp.body.len()));
    }
    head.push_str(if close_conn {
        "Connection: close\r\n\r\n"
    } else {
        "Connection: keep-alive\r\n\r\n"
    });

    writer.write_all(head.as_bytes()).await?;
    if send_body && !resp.body.is_empty() {
        writer.write_all(&resp.body).await?;
    }
    writer.flush().await?;
    Ok(())
}

async fn write_simple_error<W: AsyncWrite + Unpin>(
    writer: &mut W,
    status: u16,
    reason: &str,
    body: &str,
) -> anyhow::Result<()> {
    let msg = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    writer.write_all(msg.as_bytes()).await?;
    writer.flush().await?;
    Ok(())
}

fn default_reason_phrase(status: i32) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "OK",
    }
}

fn record_http_exchange(
    traffic: &ApexTraffic,
    req: &rewrite::Request,
    resp: &rewrite::Response,
    trace_lines: &[TraceLine],
) {
    let mut req_headers = req.header.clone();
    if header_get(&req_headers, "Host").is_empty() && !req.host.is_empty() {
        header_set(&mut req_headers, "Host", req.host.clone());
    }
    let req_head = format!(
        "{} {} HTTP/1.1\n{}",
        req.method,
        req.request_uri(),
        header_lines(&req_headers)
    );
    let resp_head = format!(
        "HTTP/1.1 {}\n{}",
        resp.status,
        header_lines(&resp.header)
    );
    let req_ct = header_get(&req.header, "Content-Type");
    let resp_ct = header_get(&resp.header, "Content-Type");
    let url_path = url::Url::parse(&req.url)
        .map(|u| u.path().to_string())
        .unwrap_or_else(|_| {
            req.request_uri()
                .split('?')
                .next()
                .unwrap_or("/")
                .to_string()
        });
    let tmpl = template_path(&url_path);
    let host = req.hostname();

    let _w = traffic.wmu.lock();
    let req_b = traffic.spill(&req.body, &req_ct);
    let resp_b = traffic.spill(&resp.body, &resp_ct);
    let n = traffic.seq.fetch_add(1, Ordering::Relaxed) + 1;
    let now = Utc::now().timestamp();
    let id = format!("{now}-{:04}", n % 10000);
    if let Err(e) = traffic.insert_exchange(
        &id,
        now,
        &host,
        &req.method,
        &tmpl,
        &req.url,
        resp.status,
        &resp_ct,
        req.body.len() as i64,
        resp.body.len() as i64,
        &req_head,
        &req_b,
        &resp_head,
        &resp_b,
    ) {
        warn!(err = %e, "[mitm_proxy] failed to record exchange");
        return;
    }
    if !trace_lines.is_empty() {
        if let Err(e) = traffic.record_rewrite_trace(&id, trace_lines) {
            warn!(err = %e, "[mitm_proxy] failed to record rewrite trace");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rewrite::{Matchers, Phase};
    use crate::rewrite_hooks::{HookSet, HookSpec};
    use crate::store::FilterOptions;

    #[test]
    fn test_normalize_proxy_addr() {
        assert_eq!(normalize_proxy_addr(":8788").unwrap(), "0.0.0.0:8788");
        assert_eq!(normalize_proxy_addr("8788").unwrap(), "0.0.0.0:8788");
        assert_eq!(normalize_proxy_addr("127.0.0.1:0").unwrap(), "127.0.0.1:0");
        assert_eq!(normalize_proxy_addr("[::1]:8788").unwrap(), "[::1]:8788");
        assert!(normalize_proxy_addr("   ").is_err());
        assert!(normalize_proxy_addr(":abc").is_err());
    }

    async fn spawn_http_echo_server() -> (SocketAddr, CancellationToken) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cancel = CancellationToken::new();
        let loop_cancel = cancel.clone();
        tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    _ = loop_cancel.cancelled() => break,
                    res = listener.accept() => res,
                };
                let Ok((stream, _)) = accepted else { break };
                tokio::spawn(async move {
                    let mut reader = BufReader::new(stream);
                    if let Ok(Some(req)) = read_http_request(
                        &mut reader,
                        DEFAULT_MAX_HEADER_BYTES,
                        DEFAULT_MAX_BODY_BYTES,
                        Duration::from_secs(5),
                    )
                    .await
                    {
                        let injected = header_get(&req.headers, "X-Apex-Hook");
                        let payload = serde_json::json!({
                            "method": req.method,
                            "target": req.target,
                            "hook": injected,
                            "body": String::from_utf8_lossy(&req.body),
                        })
                        .to_string();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            payload.len(),
                            payload
                        );
                        let _ = reader.get_mut().write_all(resp.as_bytes()).await;
                        let _ = reader.get_mut().flush().await;
                    }
                });
            }
        });
        (addr, cancel)
    }

    async fn spawn_https_echo_server() -> (SocketAddr, CancellationToken) {
        // Generate an ephemeral self-signed server cert for 127.0.0.1 via openssl.
        let tmp = tempfile::tempdir().unwrap();
        let key_path = tmp.path().join("srv.key");
        let crt_path = tmp.path().join("srv.crt");
        let ext_path = tmp.path().join("ext.cnf");
        std::fs::write(&ext_path, "subjectAltName=IP:127.0.0.1\n").unwrap();
        let out = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-keyout",
                key_path.to_str().unwrap(),
                "-out",
                crt_path.to_str().unwrap(),
                "-days",
                "1",
                "-subj",
                "/CN=127.0.0.1",
                "-addext",
                "subjectAltName=IP:127.0.0.1",
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "openssl self-signed server cert failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let certs = parse_pem_certs(&std::fs::read(&crt_path).unwrap()).unwrap();
        let key = parse_pem_private_key(&std::fs::read(&key_path).unwrap()).unwrap();
        let provider = Arc::new(ring_provider());
        let server_cfg = Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .unwrap(),
        );
        let acceptor = TlsAcceptor::from(server_cfg);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cancel = CancellationToken::new();
        let loop_cancel = cancel.clone();
        tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    _ = loop_cancel.cancelled() => break,
                    res = listener.accept() => res,
                };
                let Ok((stream, _)) = accepted else { break };
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acc.accept(stream).await else { return };
                    let mut reader = BufReader::new(tls);
                    if let Ok(Some(req)) = read_http_request(
                        &mut reader,
                        DEFAULT_MAX_HEADER_BYTES,
                        DEFAULT_MAX_BODY_BYTES,
                        Duration::from_secs(5),
                    )
                    .await
                    {
                        let body = format!("tls-echo:{}:{}", req.method, req.target);
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = reader.get_mut().write_all(resp.as_bytes()).await;
                        let _ = reader.get_mut().flush().await;
                    }
                });
            }
        });
        (addr, cancel)
    }

    #[tokio::test]
    async fn test_http_forward_proxy_captures_and_applies_hooks() {
        let (echo_addr, echo_cancel) = spawn_http_echo_server().await;
        let dir = tempfile::tempdir().unwrap();
        let traffic = ApexTraffic::open(dir.path(), "127.0.0.1:0").unwrap();

        // Install a request tamper hook + a response tamper hook.
        let hooks = HookSet::compile(
            &[
                HookSpec {
                    id: 1,
                    name: "inject-req-hdr".into(),
                    enabled: true,
                    phase: Phase::Request,
                    priority: 1,
                    version: 1,
                    matchers: Matchers::default(),
                    code: r#"
package hook

func OnRequest(req *Request) error {
    req.SetHeader("X-Apex-Hook", "injected-value")
    return nil
}
"#
                    .into(),
                    sensitive: false,
                },
                HookSpec {
                    id: 2,
                    name: "inject-resp-hdr".into(),
                    enabled: true,
                    phase: Phase::Response,
                    priority: 1,
                    version: 1,
                    matchers: Matchers::default(),
                    code: r#"
package hook

func OnResponse(req *Request, resp *Response) error {
    resp.SetHeader("X-Apex-Resp-Hook", "resp-applied")
    return nil
}
"#
                    .into(),
                    sensitive: false,
                },
            ],
            b"trace-key".to_vec(),
        );
        assert!(hooks.load_errors.is_empty(), "{:?}", hooks.load_errors);
        traffic.set_tamper_hooks(Some(Arc::new(hooks)));

        let proxy = start_proxy(Arc::clone(&traffic), "127.0.0.1:0")
            .await
            .unwrap();

        // Send a real HTTP forward-proxy request through the live listener.
        let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let body = r#"{"hello":"world"}"#;
        let req_bytes = format!(
            "POST http://127.0.0.1:{}/api/items/42?q=test HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            echo_addr.port(),
            echo_addr.port(),
            body.len(),
            body
        );
        client.write_all(req_bytes.as_bytes()).await.unwrap();
        client.flush().await.unwrap();

        let mut resp_reader = BufReader::new(client);
        let resp = read_http_response(
            &mut resp_reader,
            "POST",
            DEFAULT_MAX_HEADER_BYTES,
            DEFAULT_MAX_BODY_BYTES,
            Duration::from_secs(5),
        )
        .await
        .unwrap();

        assert_eq!(resp.status, 200);
        assert_eq!(
            header_get(&resp.headers, "X-Apex-Resp-Hook"),
            "resp-applied"
        );
        let echoed: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(echoed["method"], "POST");
        assert_eq!(echoed["target"], "/api/items/42?q=test");
        assert_eq!(echoed["hook"], "injected-value");
        assert_eq!(echoed["body"], body);

        // Verify the exchange is stored and queryable in ApexTraffic.
        let (rows, total) = traffic
            .filter(&FilterOptions {
                host: "127.0.0.1".into(),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(total, 1);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].method, "POST");
        assert_eq!(rows[0].status, 200);
        assert_eq!(rows[0].url_template, template_path("/api/items/42"));

        let detail = traffic.detail(&rows[0].id).unwrap().unwrap();
        assert_eq!(detail.req_body, body.as_bytes());
        assert!(detail.resp_head.contains("X-Apex-Resp-Hook: resp-applied"));
        assert!(detail.rewritten);

        proxy.shutdown_and_wait().await;
        echo_cancel.cancel();
    }

    #[tokio::test]
    async fn test_connect_tls_mitm_interception_captures_https_exchange() {
        let (https_addr, https_cancel) = spawn_https_echo_server().await;
        let dir = tempfile::tempdir().unwrap();
        let traffic = ApexTraffic::open(dir.path(), "127.0.0.1:0").unwrap();
        let proxy = start_proxy(Arc::clone(&traffic), "127.0.0.1:0")
            .await
            .unwrap();

        // Build a strict TLS client that trusts ONLY the generated MITM CA certificate.
        let ca_cert_pem = std::fs::read(dir.path().join("_ca").join(crate::ca::CA_CERT_NAME)).unwrap();
        let ca_certs = parse_pem_certs(&ca_cert_pem).unwrap();
        assert!(!ca_certs.is_empty());
        let mut roots = rustls::RootCertStore::empty();
        for c in ca_certs {
            roots.add(c).unwrap();
        }
        let provider = Arc::new(ring_provider());
        let client_tls_cfg = Arc::new(
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );

        let mut tcp = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let connect_req = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            https_addr.port(),
            https_addr.port()
        );
        tcp.write_all(connect_req.as_bytes()).await.unwrap();
        tcp.flush().await.unwrap();

        let mut br = BufReader::new(tcp);
        let head = read_http_head(&mut br, DEFAULT_MAX_HEADER_BYTES, Duration::from_secs(5))
            .await
            .unwrap()
            .unwrap();
        assert!(head[0].contains("200"), "unexpected CONNECT reply: {:?}", head);

        let connector = TlsConnector::from(client_tls_cfg);
        let sni = ServerName::try_from("127.0.0.1".to_string()).unwrap();
        let mut tls = connector.connect(sni, br.into_inner()).await.unwrap();
        let inner_req = format!(
            "GET /secret/99 HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
            https_addr.port()
        );
        tls.write_all(inner_req.as_bytes()).await.unwrap();
        tls.flush().await.unwrap();

        let mut tls_reader = BufReader::new(tls);
        let resp = read_http_response(
            &mut tls_reader,
            "GET",
            DEFAULT_MAX_HEADER_BYTES,
            DEFAULT_MAX_BODY_BYTES,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(
            String::from_utf8_lossy(&resp.body),
            "tls-echo:GET:/secret/99"
        );

        // Verify decrypted HTTPS exchange was captured in ApexTraffic store.
        let (rows, total) = traffic
            .filter(&FilterOptions {
                url_substr: "/secret/99".into(),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(total, 1);
        assert_eq!(rows[0].method, "GET");
        assert_eq!(rows[0].status, 200);
        assert!(rows[0].url.starts_with("https://127.0.0.1:"));
        let detail = traffic.detail(&rows[0].id).unwrap().unwrap();
        assert_eq!(detail.resp_body, b"tls-echo:GET:/secret/99");

        proxy.shutdown_and_wait().await;
        https_cancel.cancel();
    }

    #[tokio::test]
    async fn test_connect_tcp_tunnel_fallback_when_mitm_disabled() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf).await {
                    let _ = s.write_all(&buf[..n]).await;
                    let _ = s.shutdown().await;
                }
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let traffic = ApexTraffic::open(dir.path(), "127.0.0.1:0").unwrap();
        let cfg = ProxyConfig {
            mitm_tls: false,
            ..Default::default()
        };
        let proxy = start_proxy_with_config(Arc::clone(&traffic), "127.0.0.1:0", cfg)
            .await
            .unwrap();

        let mut tcp = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let connect_req = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            echo_addr.port(),
            echo_addr.port()
        );
        tcp.write_all(connect_req.as_bytes()).await.unwrap();
        tcp.flush().await.unwrap();

        let mut br = BufReader::new(tcp);
        let head = read_http_head(&mut br, DEFAULT_MAX_HEADER_BYTES, Duration::from_secs(5))
            .await
            .unwrap()
            .unwrap();
        assert!(head[0].contains("200"));

        let mut stream = br.into_inner();
        stream.write_all(b"ping-tunnel").await.unwrap();
        stream.flush().await.unwrap();
        let mut reply = [0u8; 11];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ping-tunnel");
        drop(stream);

        // Give the background tunnel recorder a brief moment to flush SQLite.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let streams = traffic.list_raw_tcp(Some("127.0.0.1"), 10).unwrap();
        assert_eq!(streams.len(), 1);
        assert_eq!(streams[0].c2s_preview, b"ping-tunnel");
        assert_eq!(streams[0].s2c_preview, b"ping-tunnel");

        proxy.shutdown_and_wait().await;
    }
}
