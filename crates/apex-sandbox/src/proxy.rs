use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

use crate::policy::EgressPolicy;

type RespBody = BoxBody<Bytes, hyper::Error>;

fn full_body(s: impl Into<Bytes>) -> RespBody {
    Full::new(s.into())
        .map_err(|never| match never {})
        .boxed()
}

/// Serves both an HTTP/HTTPS CONNECT proxy and a SOCKS5 TCP proxy backed by
/// the same `EgressPolicy` (allowlist + DNS pinning + JSONL audit log).
pub struct EgressProxy {
    pub policy: Arc<EgressPolicy>,
    shutdown_tx: tokio::sync::Mutex<Option<oneshot::Sender<()>>>,
}

impl EgressProxy {
    pub fn new(policy: Arc<EgressPolicy>) -> Arc<Self> {
        Arc::new(Self {
            policy,
            shutdown_tx: tokio::sync::Mutex::new(None),
        })
    }

    pub fn split_host_port_default(raw: &str, default_port: u16) -> Result<(String, u16), String> {
        if raw.starts_with('[') {
            if let Some(end) = raw.find(']') {
                let host = &raw[1..end];
                let rest = &raw[end + 1..];
                if let Some(p_str) = rest.strip_prefix(':') {
                    let port: u16 = p_str.parse().map_err(|e| format!("bad port: {e}"))?;
                    return Ok((host.to_string(), port));
                }
                return Ok((host.to_string(), default_port));
            }
        }
        if let Some((h, p_str)) = raw.rsplit_once(':') {
            if !h.contains(':') {
                let port: u16 = p_str.parse().map_err(|e| format!("bad port: {e}"))?;
                return Ok((h.to_string(), port));
            }
        }
        Ok((
            raw.trim_start_matches('[').trim_end_matches(']').to_string(),
            default_port,
        ))
    }

    pub async fn handle_http(
        self: Arc<Self>,
        req: Request<Incoming>,
    ) -> Result<Response<RespBody>, hyper::Error> {
        if req.method() == Method::CONNECT {
            return Ok(self.handle_connect(req).await);
        }
        Ok(self.handle_plain_http(req).await)
    }

    async fn handle_connect(self: Arc<Self>, req: Request<Incoming>) -> Response<RespBody> {
        let raw_host = req
            .uri()
            .authority()
            .map(|a| a.as_str().to_string())
            .or_else(|| {
                req.headers()
                    .get(http::header::HOST)
                    .and_then(|v| v.to_str().ok())
                    .map(ToString::to_string)
            })
            .unwrap_or_default();

        let Ok((host, port)) = Self::split_host_port_default(&raw_host, 443) else {
            return Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .body(full_body("bad CONNECT host"))
                .unwrap();
        };

        let (mut up, addr) = match self.policy.dial_pinned(&host, port, "https-connect").await {
            Ok(v) => v,
            Err(e) => {
                return Response::builder()
                    .status(StatusCode::FORBIDDEN)
                    .body(full_body(e))
                    .unwrap();
            }
        };

        let policy = Arc::clone(&self.policy);
        tokio::spawn(async move {
            match hyper::upgrade::on(req).await {
                Ok(upgraded) => {
                    let mut io = TokioIo::new(upgraded);
                    if let Ok((c2u, u2c)) = tokio::io::copy_bidirectional(&mut io, &mut up).await {
                        let total = (c2u + u2c) as i64;
                        policy.log_decision(
                            &host,
                            port,
                            &addr.to_string(),
                            "https-connect",
                            "allow",
                            total,
                        );
                    }
                }
                Err(_) => {
                    let _ = up.shutdown().await;
                }
            }
        });

        Response::builder()
            .status(StatusCode::OK)
            .body(full_body(Bytes::new()))
            .unwrap()
    }

    async fn handle_plain_http(self: Arc<Self>, req: Request<Incoming>) -> Response<RespBody> {
        let uri = req.uri().clone();
        let Some(authority) = uri.authority() else {
            return Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .body(full_body("absolute URL required for proxy"))
                .unwrap();
        };
        let default_port = if uri
            .scheme_str()
            .map(|s| s.eq_ignore_ascii_case("https"))
            .unwrap_or(false)
        {
            443
        } else {
            80
        };
        let Ok((host, port)) = Self::split_host_port_default(authority.as_str(), default_port)
        else {
            return Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .body(full_body("bad target host"))
                .unwrap();
        };

        let (up, addr) = match self.policy.dial_pinned(&host, port, "http").await {
            Ok(v) => v,
            Err(e) => {
                return Response::builder()
                    .status(StatusCode::FORBIDDEN)
                    .body(full_body(e))
                    .unwrap();
            }
        };

        let io = TokioIo::new(up);
        let Ok((mut sender, conn)) = hyper::client::conn::http1::handshake(io).await else {
            self.policy
                .log_decision(&host, port, &addr.to_string(), "http", "error", 0);
            return Response::builder()
                .status(StatusCode::BAD_GATEWAY)
                .body(full_body("upstream handshake failed"))
                .unwrap();
        };
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let (mut parts, body) = req.into_parts();
        parts.headers.remove("proxy-connection");
        parts.headers.remove("proxy-authorization");
        let path_q = uri
            .path_and_query()
            .map(|pq| pq.as_str())
            .unwrap_or("/");
        parts.uri = path_q.parse().unwrap_or_else(|_| "/".parse().unwrap());
        let out_req = Request::from_parts(parts, body);

        match sender.send_request(out_req).await {
            Ok(resp) => {
                let (rparts, rbody) = resp.into_parts();
                let bytes = match rbody.collect().await {
                    Ok(c) => c.to_bytes(),
                    Err(e) => {
                        self.policy
                            .log_decision(&host, port, &addr.to_string(), "http", "error", 0);
                        return Response::builder()
                            .status(StatusCode::BAD_GATEWAY)
                            .body(full_body(e.to_string()))
                            .unwrap();
                    }
                };
                self.policy.log_decision(
                    &host,
                    port,
                    &addr.to_string(),
                    "http",
                    "allow",
                    bytes.len() as i64,
                );
                Response::from_parts(rparts, full_body(bytes))
            }
            Err(e) => {
                self.policy
                    .log_decision(&host, port, &addr.to_string(), "http", "error", 0);
                Response::builder()
                    .status(StatusCode::BAD_GATEWAY)
                    .body(full_body(e.to_string()))
                    .unwrap()
            }
        }
    }

    pub async fn serve_http_listener(self: Arc<Self>, ln: TcpListener) {
        loop {
            let Ok((stream, _)) = ln.accept().await else {
                break;
            };
            let this = Arc::clone(&self);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req| {
                    let this = Arc::clone(&this);
                    this.handle_http(req)
                });
                let _ = http1::Builder::new()
                    .preserve_header_case(true)
                    .serve_connection(io, svc)
                    .with_upgrades()
                    .await;
            });
        }
    }

    pub async fn serve_socks5(self: Arc<Self>, ln: TcpListener) {
        loop {
            let Ok((stream, _)) = ln.accept().await else {
                break;
            };
            let this = Arc::clone(&self);
            tokio::spawn(async move {
                this.handle_socks5_conn(stream).await;
            });
        }
    }

    async fn handle_socks5_conn(self: Arc<Self>, mut c: TcpStream) {
        let handshake = tokio::time::timeout(Duration::from_secs(15), async {
            let mut greeting = [0u8; 2];
            c.read_exact(&mut greeting).await.ok()?;
            if greeting[0] != 0x05 {
                return None;
            }
            let n_methods = greeting[1] as usize;
            let mut methods = vec![0u8; n_methods];
            c.read_exact(&mut methods).await.ok()?;
            c.write_all(&[0x05, 0x00]).await.ok()?;

            let mut hdr = [0u8; 4];
            c.read_exact(&mut hdr).await.ok()?;
            if hdr[0] != 0x05 {
                return None;
            }
            if hdr[1] != 0x01 {
                let _ = c
                    .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                return None;
            }
            let host = match hdr[3] {
                0x01 => {
                    let mut b = [0u8; 4];
                    c.read_exact(&mut b).await.ok()?;
                    Ipv4Addr::from(b).to_string()
                }
                0x03 => {
                    let mut len_b = [0u8; 1];
                    c.read_exact(&mut len_b).await.ok()?;
                    let mut b = vec![0u8; len_b[0] as usize];
                    c.read_exact(&mut b).await.ok()?;
                    String::from_utf8(b).ok()?
                }
                0x04 => {
                    let mut b = [0u8; 16];
                    c.read_exact(&mut b).await.ok()?;
                    Ipv6Addr::from(b).to_string()
                }
                _ => {
                    let _ = c
                        .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                    return None;
                }
            };
            let mut port_buf = [0u8; 2];
            c.read_exact(&mut port_buf).await.ok()?;
            let port = u16::from_be_bytes(port_buf);
            Some((host, port))
        })
        .await;

        let Ok(Some((host, port))) = handshake else {
            return;
        };

        let (mut up, addr) = match self.policy.dial_pinned(&host, port, "socks5").await {
            Ok(v) => v,
            Err(_) => {
                let _ = c
                    .write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                return;
            }
        };

        if c.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .is_err()
        {
            return;
        }
        if let Ok((c2u, u2c)) = tokio::io::copy_bidirectional(&mut c, &mut up).await {
            self.policy.log_decision(
                &host,
                port,
                &addr.to_string(),
                "socks5",
                "allow",
                (c2u + u2c) as i64,
            );
        }
    }

    pub async fn listen_and_serve(
        self: Arc<Self>,
        http_addr: &str,
        socks_addr: Option<&str>,
    ) -> Result<(), String> {
        let hln = TcpListener::bind(http_addr)
            .await
            .map_err(|e| format!("listen http proxy {http_addr}: {e}"))?;
        let sln = if let Some(sa) = socks_addr.filter(|s| !s.is_empty()) {
            Some(
                TcpListener::bind(sa)
                    .await
                    .map_err(|e| format!("listen socks5 proxy {sa}: {e}"))?,
            )
        } else {
            None
        };

        let (tx, rx) = oneshot::channel::<()>();
        *self.shutdown_tx.lock().await = Some(tx);

        let h_handle = tokio::spawn(Arc::clone(&self).serve_http_listener(hln));
        let s_handle = sln.map(|l| tokio::spawn(Arc::clone(&self).serve_socks5(l)));

        let _ = rx.await;
        h_handle.abort();
        if let Some(sh) = s_handle {
            sh.abort();
        }
        Ok(())
    }

    pub async fn close(&self) {
        if let Some(tx) = self.shutdown_tx.lock().await.take() {
            let _ = tx.send(());
        }
    }
}
