use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use std::fs;
use std::io;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUrl {
    pub scheme: String,
    pub userinfo: String,
    pub host: String,
    pub port: Option<u16>,
    pub path: String,
    pub query: Option<String>,
    pub fragment: Option<String>,
}

impl ParsedUrl {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let (scheme, rest) = raw
            .split_once("://")
            .ok_or_else(|| "missing scheme".to_string())?;
        let scheme = scheme.to_ascii_lowercase();

        let (before_frag, fragment) = match rest.split_once('#') {
            Some((a, f)) => (a, Some(f.to_string())),
            None => (rest, None),
        };
        let (before_query, query) = match before_frag.split_once('?') {
            Some((a, q)) => (a, Some(q.to_string())),
            None => (before_frag, None),
        };
        let (authority, path) = match before_query.split_once('/') {
            Some((auth, p)) => (auth, percent_decode(&format!("/{p}"))),
            None => (before_query, String::new()),
        };

        let (userinfo, hostport) = match authority.rsplit_once('@') {
            Some((u, hp)) => (u.to_string(), hp),
            None => (String::new(), authority),
        };

        let (host, port) = if hostport.starts_with('[') {
            if let Some(end) = hostport.find(']') {
                let h = &hostport[..=end];
                let after = &hostport[end + 1..];
                let p = if let Some(ps) = after.strip_prefix(':') {
                    Some(ps.parse::<u16>().map_err(|_| "invalid port".to_string())?)
                } else if after.is_empty() {
                    None
                } else {
                    return Err("invalid host".to_string());
                };
                (h.to_string(), p)
            } else {
                return Err("unclosed ipv6 bracket".to_string());
            }
        } else if let Some((h, ps)) = hostport.rsplit_once(':') {
            let p = ps.parse::<u16>().map_err(|_| "invalid port".to_string())?;
            (h.to_string(), Some(p))
        } else {
            (hostport.to_string(), None)
        };

        Ok(Self {
            scheme,
            userinfo,
            host,
            port,
            path,
            query,
            fragment,
        })
    }

    pub fn host_str(&self) -> &str {
        &self.host
    }

    pub fn effective_port(&self) -> u16 {
        self.port.unwrap_or(if self.scheme == "https" { 443 } else { 80 })
    }

    pub fn host_header(&self) -> String {
        match self.port {
            Some(p) => format!("{}:{p}", self.host),
            None => self.host.clone(),
        }
    }

    pub fn path_and_query(&self) -> String {
        let p = if self.path.is_empty() {
            "/"
        } else {
            &self.path
        };
        match &self.query {
            Some(q) if !q.is_empty() => format!("{p}?{q}"),
            Some(_) => format!("{p}?"),
            None => p.to_string(),
        }
    }

    pub fn query_pairs(&self) -> Vec<(String, String)> {
        let Some(q) = &self.query else {
            return Vec::new();
        };
        if q.is_empty() {
            return Vec::new();
        }
        q.split('&')
            .map(|pair| {
                let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                (k.to_string(), v.to_string())
            })
            .collect()
    }
}

#[derive(Debug)]
pub struct HttpResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct HttpClient {
    tls_config: Arc<ClientConfig>,
}

impl HttpClient {
    pub fn new(ca_bundle_path: Option<&str>) -> Result<Self, String> {
        let mut root_store = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if let Some(path) = ca_bundle_path {
            if !path.is_empty() {
                let pem = fs::read_to_string(path).map_err(|e| e.to_string())?;
                for der in parse_pem_certs(&pem)? {
                    root_store.add(der).map_err(|e| e.to_string())?;
                }
            }
        }
        #[allow(deprecated)]
        let cfg = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(root_store)
        .with_no_client_auth();

        Ok(Self {
            tls_config: Arc::new(cfg),
        })
    }

    pub async fn send(
        &self,
        method: Method,
        url: &ParsedUrl,
        headers: &HeaderMap,
        body: &[u8],
        timeout: Option<Duration>,
    ) -> Result<HttpResponse, String> {
        let dur = timeout.unwrap_or(Duration::from_secs(120));
        tokio::time::timeout(dur, self.send_inner(method, url, headers, body))
            .await
            .map_err(|_| "request timed out".to_string())?
    }

    async fn send_inner(
        &self,
        method: Method,
        url: &ParsedUrl,
        headers: &HeaderMap,
        body: &[u8],
    ) -> Result<HttpResponse, String> {
        let addr_host = url.host.trim_start_matches('[').trim_end_matches(']');
        let addr = format!("{addr_host}:{}", url.effective_port());
        let tcp = TcpStream::connect(&addr).await.map_err(|e| e.to_string())?;

        if url.scheme == "https" {
            let connector = TlsConnector::from(self.tls_config.clone());
            let server_name = ServerName::try_from(addr_host.to_string())
                .map_err(|e| format!("invalid server name: {e}"))?;
            let mut tls = connector
                .connect(server_name, tcp)
                .await
                .map_err(|e| e.to_string())?;
            exchange_http(&mut tls, &method, url, headers, body).await
        } else {
            let mut stream = tcp;
            exchange_http(&mut stream, &method, url, headers, body).await
        }
    }
}

async fn exchange_http<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    method: &Method,
    url: &ParsedUrl,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<HttpResponse, String> {
    let mut req = format!("{} {} HTTP/1.1\r\n", method.as_str(), url.path_and_query());
    if !headers.contains_key("host") {
        req.push_str(&format!("Host: {}\r\n", url.host_header()));
    }
    for (k, v) in headers {
        if let Ok(vs) = v.to_str() {
            req.push_str(&format!("{}: {vs}\r\n", k.as_str()));
        }
    }
    if !body.is_empty() && !headers.contains_key("content-length") {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("Connection: close\r\n\r\n");

    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    if !body.is_empty() {
        stream.write_all(body).await.map_err(|e| e.to_string())?;
    }
    stream.flush().await.map_err(|e| e.to_string())?;

    let mut raw = Vec::new();
    let mut tmp = [0u8; 8192];
    let header_end;
    loop {
        let n = stream.read(&mut tmp).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("unexpected EOF reading headers".to_string());
        }
        raw.extend_from_slice(&tmp[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }

    let head_str = String::from_utf8_lossy(&raw[..header_end - 4]);
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().ok_or_else(|| "missing status line".to_string())?;
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("invalid status line: {status_line}"))?;
    let status = StatusCode::from_u16(status_code).map_err(|e| e.to_string())?;

    let mut resp_headers = HeaderMap::new();
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kn = k.trim().to_ascii_lowercase();
            let vv = v.trim();
            if kn == "content-length" {
                content_length = vv.parse().ok();
            } else if kn == "transfer-encoding" && vv.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            }
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(kn.as_bytes()),
                HeaderValue::from_str(vv),
            ) {
                resp_headers.insert(hn, hv);
            }
        }
    }

    let mut rest = raw[header_end..].to_vec();
    if method == Method::HEAD || status == StatusCode::NO_CONTENT {
        return Ok(HttpResponse {
            status,
            headers: resp_headers,
            body: Vec::new(),
        });
    }

    if let Some(cl) = content_length {
        while rest.len() < cl {
            let n = stream.read(&mut tmp).await.map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            rest.extend_from_slice(&tmp[..n]);
        }
        rest.truncate(cl);
        return Ok(HttpResponse {
            status,
            headers: resp_headers,
            body: rest,
        });
    }

    loop {
        match stream.read(&mut tmp).await {
            Ok(0) => break,
            Ok(n) => rest.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(e.to_string()),
        }
    }

    if chunked {
        rest = decode_chunked(&rest)?;
    }

    Ok(HttpResponse {
        status,
        headers: resp_headers,
        body: rest,
    })
}

fn decode_chunked(mut data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = data.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_str = std::str::from_utf8(&data[..pos])
            .map_err(|_| "invalid chunk size".to_string())?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|_| format!("invalid chunk hex: {size_str}"))?;
        data = &data[pos + 2..];
        if size == 0 {
            break;
        }
        if data.len() < size + 2 {
            return Err("truncated chunked body".to_string());
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
    Ok(out)
}

fn parse_pem_certs(pem: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut certs = Vec::new();
    let mut rest = pem;
    while let Some(start) = rest.find(BEGIN) {
        let after_begin = &rest[start + BEGIN.len()..];
        let end = after_begin
            .find(END)
            .ok_or_else(|| "unclosed PEM certificate".to_string())?;
        let b64: String = after_begin[..end]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        let der = base64_decode(&b64)?;
        certs.push(CertificateDer::from(der));
        rest = &after_begin[end + END.len()..];
    }
    Ok(certs)
}

fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u8;
    for b in input.bytes() {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            _ => return Err("invalid base64 char".to_string()),
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Ok(out)
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
