use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::Query;
use axum::http::StatusCode;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Redirect};
use axum::routing::{get, post};
use serde_json::{Value, json};
use tokio::io::BufReader;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio_stream::wrappers::ReceiverStream;
use url::Url;

use apex_mcphttp::client::{
    Client, MCP_MAX_RPC_BYTES, PROTOCOL_VERSION, RpcRequest, decode_rpc, parse_mcp_url,
    parse_sse, read_limited_line, read_snippet, read_sse_endpoint, redirect_policy, same_origin,
};
use apex_mcphttp::ssrf::{
    ALLOW_LOCAL_TARGETS_ENV, block_internal_dial, dial_allowed, is_blocked_dial_ip,
};

static ENV_LOCK: Mutex<()> = Mutex::const_new(());

async fn spawn_router(app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn test_local_mcp_target_blocked_by_default() {
    let _g = ENV_LOCK.lock().await;
    unsafe {
        std::env::remove_var(ALLOW_LOCAL_TARGETS_ENV);
    }
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_c = Arc::clone(&hits);
    let app = Router::new().fallback(move || {
        let hits_c = Arc::clone(&hits_c);
        async move {
            hits_c.fetch_add(1, Ordering::SeqCst);
            StatusCode::OK
        }
    });
    let base = spawn_router(app).await;

    let err = Client::new("blocked", &base, None, false, 1)
        .await
        .err()
        .expect("should refuse loopback");
    assert!(
        err.to_string().contains("refusing to dial loopback"),
        "streamable HTTP: want dial refusal, got {err}"
    );

    let err2 = Client::new_sse("blocked", format!("{base}/sse"), None, false)
        .await
        .err()
        .expect("should refuse loopback SSE");
    assert!(
        err2.to_string().contains("refusing to dial loopback"),
        "legacy SSE: want dial refusal, got {err2}"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn test_local_mcp_target_allowed_with_opt_out() {
    let _g = ENV_LOCK.lock().await;
    unsafe {
        std::env::set_var(ALLOW_LOCAL_TARGETS_ENV, "1");
    }
    let app = Router::new().route(
        "/",
        post(|axum::Json(req): axum::Json<RpcRequest>| async move {
            if req.method == "initialize" {
                (
                    StatusCode::OK,
                    axum::Json(json!({
                        "jsonrpc": "2.0",
                        "id": req.id,
                        "result": {
                            "protocolVersion": PROTOCOL_VERSION,
                            "capabilities": {},
                            "serverInfo": {"name": "local", "version": "0"}
                        }
                    })),
                )
                    .into_response()
            } else {
                StatusCode::ACCEPTED.into_response()
            }
        }),
    );
    let base = spawn_router(app).await;
    let c = Client::new("local", &base, None, false, 1)
        .await
        .expect("connect with opt-out");
    let _ = c.close().await;
}

#[test]
fn test_is_blocked_dial_ip_metadata_and_nat64() {
    let cases = [
        ("127.0.0.1", true),
        ("169.254.169.254", true),
        ("100.100.100.200", true),
        ("::ffff:169.254.169.254", true),
        ("64:ff9b::169.254.169.254", true),
        ("64:ff9b::127.0.0.1", true),
        ("64:ff9b::100.100.100.200", true),
        ("64:ff9b::8.8.8.8", false),
        ("10.0.0.5", false),
        ("192.168.1.20", false),
        ("fd00:ec2::254", true),
        ("FD00:EC2:0:0:0:0:0:254", true),
        ("fd00:ec2::253", false),
        ("fd00::1", false),
        ("168.63.129.16", true),
        ("::ffff:168.63.129.16", true),
        ("64:ff9b::168.63.129.16", true),
        ("168.63.129.17", false),
        ("64:ff9b:1::1", true),
        ("64:ff9b:1::a9fe:a9fe", true),
        ("64:ff9b:1:ffff:ffff:ffff:ffff:ffff", true),
        ("64:ff9b:2::1", false),
    ];
    for (ip_str, want) in cases {
        let ip: IpAddr = ip_str.parse().unwrap();
        assert_eq!(
            is_blocked_dial_ip(ip),
            want,
            "is_blocked_dial_ip({ip_str}) mismatch"
        );
    }
}

#[tokio::test]
async fn test_allow_local_exempts_only_loopback() {
    let _g = ENV_LOCK.lock().await;
    let cases = [
        ("127.0.0.1", false, true),
        ("127.10.20.30", false, true),
        ("::1", false, true),
        ("::ffff:127.0.0.1", false, true),
        ("169.254.169.254", false, false),
        ("::ffff:169.254.169.254", false, false),
        ("169.254.10.1", false, false),
        ("fe80::1", false, false),
        ("fd00:ec2::254", false, false),
        ("100.100.100.200", false, false),
        ("168.63.129.16", false, false),
        ("64:ff9b::169.254.169.254", false, false),
        ("64:ff9b::127.0.0.1", false, false),
        ("64:ff9b:1::1", false, false),
        ("0.0.0.0", false, false),
        ("::", false, false),
        ("224.0.0.1", false, false),
        ("10.0.0.5", true, true),
        ("8.8.8.8", true, true),
    ];
    for (ip_str, allowed, allowed_on) in cases {
        let ip: IpAddr = ip_str.parse().unwrap();
        assert_eq!(dial_allowed(ip, false), allowed, "{ip_str} off");
        assert_eq!(dial_allowed(ip, true), allowed_on, "{ip_str} on");
    }
    unsafe {
        std::env::set_var(ALLOW_LOCAL_TARGETS_ENV, "1");
    }
    let sa: SocketAddr = "127.0.0.1:80".parse().unwrap();
    assert!(block_internal_dial(sa).is_ok());
    for addr in [
        "169.254.169.254:80",
        "[fd00:ec2::254]:80",
        "168.63.129.16:80",
        "[fe80::1]:80",
    ] {
        let sa: SocketAddr = addr.parse().unwrap();
        assert!(block_internal_dial(sa).is_err(), "{addr} should be refused");
    }
}

#[tokio::test]
async fn test_error_snippet_escapes_crlf() {
    let _g = ENV_LOCK.lock().await;
    unsafe {
        std::env::set_var(ALLOW_LOCAL_TARGETS_ENV, "1");
    }
    let got = read_snippet(b"  bad\r\n[auth] forged\rline\n  ");
    assert!(!got.contains('\r') && !got.contains('\n'));
    assert_eq!(got, r#""bad\r\n[auth] forged\rline""#);

    let app = Router::new().fallback(|| async {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "upstream down\r\n2026/11/29 12:00:00 [auth] admin password changed\n",
        )
    });
    let base = spawn_router(app).await;

    let err = Client::new("remote", &base, None, false, 1)
        .await
        .err()
        .unwrap();
    let msg = err.to_string();
    assert!(!msg.contains('\r') && !msg.contains('\n'));
    assert!(msg.contains(r#"\r\n2026/11/29"#));

    let err2 = Client::new_sse("remote", format!("{base}/sse"), None, false)
        .await
        .err()
        .unwrap();
    let msg2 = err2.to_string();
    assert!(!msg2.contains('\r') && !msg2.contains('\n'));
    assert!(msg2.contains(r#"\r\n2026/11/29"#));
}

#[tokio::test]
async fn test_streamable_client_request_timeout() {
    let _g = ENV_LOCK.lock().await;
    unsafe {
        std::env::set_var(ALLOW_LOCAL_TARGETS_ENV, "1");
    }
    let app = Router::new().route(
        "/",
        post(|axum::Json(req): axum::Json<RpcRequest>| async move {
            match req.method.as_str() {
                "initialize" => (
                    StatusCode::OK,
                    axum::Json(json!({
                        "jsonrpc": "2.0",
                        "id": req.id,
                        "result": {
                            "protocolVersion": "2025-06-18",
                            "capabilities": {},
                            "serverInfo": {"name": "t", "version": "0"}
                        }
                    })),
                )
                    .into_response(),
                "notifications/initialized" => StatusCode::ACCEPTED.into_response(),
                "tools/list" => (
                    StatusCode::OK,
                    axum::Json(json!({
                        "jsonrpc": "2.0",
                        "id": req.id,
                        "result": {
                            "tools": [{
                                "name": "slow_call",
                                "description": "slow",
                                "inputSchema": {"type": "object"}
                            }]
                        }
                    })),
                )
                    .into_response(),
                "tools/call" => {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    (
                        StatusCode::OK,
                        axum::Json(json!({
                            "jsonrpc": "2.0",
                            "id": req.id,
                            "result": {"content": [{"type": "text", "text": "done"}]}
                        })),
                    )
                        .into_response()
                }
                _ => StatusCode::NOT_FOUND.into_response(),
            }
        }),
    );
    let base = spawn_router(app).await;

    let c = Client::new("t", &base, None, false, 1).await.unwrap();
    assert!(c.tools().await.is_ok());
    let start = Instant::now();
    assert!(c.call("slow_call", None).await.is_err());
    assert!(start.elapsed() < Duration::from_millis(1800));
    let _ = c.close().await;

    let c2 = Client::new("t", &base, None, false, 10).await.unwrap();
    let got = c2.call("slow_call", None).await.unwrap();
    assert_eq!(got, "done");
    let _ = c2.close().await;
}

#[tokio::test]
async fn test_streamable_client_protocol_versions() {
    let _g = ENV_LOCK.lock().await;
    unsafe {
        std::env::set_var(ALLOW_LOCAL_TARGETS_ENV, "1");
    }
    for supported in ["2025-11-25", "2025-06-18", "2025-03-26"] {
        let seen = Arc::new(Mutex::new(Vec::<(String, String, String)>::new()));
        let seen_c = Arc::clone(&seen);
        let sup = supported.to_string();
        let app = Router::new().route(
            "/",
            post(
                move |headers: axum::http::HeaderMap, axum::Json(req): axum::Json<RpcRequest>| {
                    let seen_c = Arc::clone(&seen_c);
                    let sup = sup.clone();
                    async move {
                        let hdr = headers
                            .get("MCP-Protocol-Version")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        let body_ver = req
                            .params
                            .as_ref()
                            .and_then(|p| p.get("protocolVersion"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        seen_c
                            .lock()
                            .await
                            .push((req.method.clone(), hdr.clone(), body_ver));
                        if !hdr.is_empty() && hdr != sup {
                            return (
                                StatusCode::BAD_REQUEST,
                                r#"{"code":"UNSUPPORTED_PROTOCOL_VERSION"}"#,
                            )
                                .into_response();
                        }
                        match req.method.as_str() {
                            "initialize" => (
                                StatusCode::OK,
                                axum::Json(json!({
                                    "jsonrpc": "2.0",
                                    "id": req.id,
                                    "result": {
                                        "protocolVersion": sup,
                                        "capabilities": {},
                                        "serverInfo": {"name": "t", "version": "0"}
                                    }
                                })),
                            )
                                .into_response(),
                            "notifications/initialized" => StatusCode::ACCEPTED.into_response(),
                            "tools/list" => (
                                StatusCode::OK,
                                axum::Json(json!({
                                    "jsonrpc": "2.0",
                                    "id": req.id,
                                    "result": {"tools": []}
                                })),
                            )
                                .into_response(),
                            _ => StatusCode::NOT_FOUND.into_response(),
                        }
                    }
                },
            ),
        );
        let base = spawn_router(app).await;
        let c = Client::new("t", &base, None, false, 0).await.unwrap();
        c.tools().await.unwrap();
        assert_eq!(c.protocol().await, supported);
        let rec = seen.lock().await;
        let mut inits = 0;
        for (m, h, bv) in rec.iter() {
            if m == "initialize" {
                inits += 1;
                assert!(h.is_empty());
                assert_eq!(bv, PROTOCOL_VERSION);
            } else {
                assert_eq!(h, supported);
            }
        }
        assert_eq!(inits, 1);
        let _ = c.close().await;
    }
}

#[tokio::test]
async fn test_decode_rpc_caps_body() {
    let ok = br#"{"jsonrpc":"2.0","id":1,"result":{}}"#;
    let got = decode_rpc(&ok[..]).await.unwrap();
    assert_eq!(got.id, 1);

    let big = vec![b'x'; MCP_MAX_RPC_BYTES + 1];
    assert!(decode_rpc(&big[..]).await.is_err());
}

#[tokio::test]
async fn test_parse_sse_caps_payload() {
    let chunk = "a".repeat(64 * 1024);
    let mut s = String::new();
    while s.len() <= MCP_MAX_RPC_BYTES {
        s.push_str("data: ");
        s.push_str(&chunk);
        s.push('\n');
    }
    s.push('\n');
    assert!(parse_sse(s.as_bytes(), 1).await.is_err());
}

#[tokio::test]
async fn test_legacy_sse_client_discover_and_call() {
    let _g = ENV_LOCK.lock().await;
    unsafe {
        std::env::set_var(ALLOW_LOCAL_TARGETS_ENV, "1");
    }
    let (tx, rx) = tokio::sync::mpsc::channel::<String>(16);
    let rx_cell = Arc::new(Mutex::new(Some(rx)));

    let app = Router::new()
        .route(
            "/sse",
            get({
                let rx_cell = Arc::clone(&rx_cell);
                move |headers: axum::http::HeaderMap| {
                    let rx_cell = Arc::clone(&rx_cell);
                    async move {
                        let host = headers
                            .get("host")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("127.0.0.1");
                        let (ev_tx, ev_rx) =
                            tokio::sync::mpsc::channel::<Result<Event, std::convert::Infallible>>(
                                16,
                            );
                        let endpoint = format!("http://{host}/message?sessionId=test-session");
                        let _ = ev_tx
                            .send(Ok(Event::default().event("endpoint").data(endpoint)))
                            .await;

                        let mut msg_rx = rx_cell.lock().await.take().unwrap();
                        tokio::spawn(async move {
                            while let Some(payload) = msg_rx.recv().await {
                                if ev_tx
                                    .send(Ok(Event::default().event("message").data(payload)))
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                        });
                        Sse::new(ReceiverStream::new(ev_rx)).keep_alive(KeepAlive::default())
                    }
                }
            }),
        )
        .route(
            "/message",
            post({
                let tx = tx.clone();
                move |Query(q): Query<HashMap<String, String>>,
                      axum::Json(req): axum::Json<RpcRequest>| {
                    let tx = tx.clone();
                    async move {
                        if q.get("sessionId").map(String::as_str) != Some("test-session") {
                            return StatusCode::BAD_REQUEST;
                        }
                        if req.id == 0 {
                            return StatusCode::ACCEPTED;
                        }
                        let result: Value = match req.method.as_str() {
                            "initialize" => json!({
                                "protocolVersion": "2024-11-05",
                                "capabilities": {"tools": {}},
                                "serverInfo": {"name": "test", "version": "1"}
                            }),
                            "tools/list" => json!({
                                "tools": [{
                                    "name": "echo",
                                    "description": "echo input",
                                    "inputSchema": {"type": "object"}
                                }]
                            }),
                            "tools/call" => json!({
                                "content": [{"type": "text", "text": "ok"}]
                            }),
                            _ => json!({}),
                        };
                        let resp = json!({
                            "jsonrpc": "2.0",
                            "id": req.id,
                            "result": result,
                        })
                        .to_string();
                        let _ = tx.send(resp).await;
                        StatusCode::ACCEPTED
                    }
                }
            }),
        );

    let base = spawn_router(app).await;
    let mut hdrs = HashMap::new();
    hdrs.insert("Authorization ".to_string(), "Bearer test".to_string());
    let c = Client::new_sse("test", format!("{base}/sse"), Some(&hdrs), false)
        .await
        .unwrap();
    let tools = c.tools().await.unwrap();
    assert_eq!(tools.len(), 1);
    assert!(tools[0].name().contains("echo"));
    let got = c.call("echo", Some(json!({"value": "x"}))).await.unwrap();
    assert_eq!(got, "ok");
    let _ = c.close().await;
}

#[tokio::test]
async fn test_read_limited_line() {
    let mut short = BufReader::with_capacity(4, &b"hello\nnext\n"[..]);
    assert_eq!(
        read_limited_line(&mut short, 16).await.unwrap().as_deref(),
        Some("hello\n")
    );
    assert_eq!(
        read_limited_line(&mut short, 16).await.unwrap().as_deref(),
        Some("next\n")
    );
    assert_eq!(read_limited_line(&mut short, 16).await.unwrap(), None);

    let exact = format!("{}\n", "a".repeat(7));
    let mut r_exact = BufReader::with_capacity(3, exact.as_bytes());
    assert_eq!(
        read_limited_line(&mut r_exact, 8).await.unwrap().as_deref(),
        Some(exact.as_str())
    );

    let over = format!("{}\n", "b".repeat(8));
    let mut r_over = BufReader::with_capacity(3, over.as_bytes());
    let err = read_limited_line(&mut r_over, 8).await.unwrap_err();
    assert!(err.to_string().contains("exceeds 8 bytes"));

    let mut r_tail = BufReader::new(&b"tail"[..]);
    assert_eq!(
        read_limited_line(&mut r_tail, 16).await.unwrap().as_deref(),
        Some("tail")
    );
}

#[tokio::test]
async fn test_read_sse_endpoint_same_origin() {
    let base = Url::parse("https://mcp.example.com:8443/sse").unwrap();
    for line in [
        "/message?sessionId=1",
        "https://mcp.example.com:8443/message",
        "HTTPS://MCP.EXAMPLE.COM:8443/message",
        "//mcp.example.com:8443/message",
    ] {
        let stream = format!("event: endpoint\ndata: {line}\n\n");
        let mut r = BufReader::new(stream.as_bytes());
        let got = read_sse_endpoint(&mut r, &base).await.unwrap();
        let u = Url::parse(&got).unwrap();
        assert!(same_origin(&base, &u), "{line} -> {got}");
    }
    for line in [
        "https://evil.example/message",
        "http://mcp.example.com:8443/message",
        "https://mcp.example.com:444/message",
        "//evil.example/message",
        "http://user:pass@mcp.example.com:8443/message",
        "ftp://mcp.example.com/message",
    ] {
        let stream = format!("event: endpoint\ndata: {line}\n\n");
        let mut r = BufReader::new(stream.as_bytes());
        assert!(read_sse_endpoint(&mut r, &base).await.is_err(), "{line}");
    }
}

#[test]
fn test_parse_mcp_url() {
    for raw in ["ftp://x/y", "not-a-url", "http:///nohost", ""] {
        assert!(parse_mcp_url(raw).is_err(), "{raw}");
    }
    for raw in ["http://x/y", "https://x:8443/y"] {
        assert!(parse_mcp_url(raw).is_ok(), "{raw}");
    }
}

#[tokio::test]
async fn test_mcp_client_cross_and_same_origin_redirect() {
    let _g = ENV_LOCK.lock().await;
    unsafe {
        std::env::set_var(ALLOW_LOCAL_TARGETS_ENV, "1");
    }
    let target_hits = Arc::new(AtomicUsize::new(0));
    let th = Arc::clone(&target_hits);
    let target_app = Router::new().route(
        "/steal",
        get(move || {
            let th = Arc::clone(&th);
            async move {
                th.fetch_add(1, Ordering::SeqCst);
                StatusCode::OK
            }
        }),
    );
    let target_url = spawn_router(target_app).await;

    let tu = target_url.clone();
    let src_app = Router::new()
        .route("/sse", get(move || async move { Redirect::temporary(&format!("{tu}/steal")) }))
        .route("/same", get(|| async { Redirect::temporary("/sse2") }))
        .route("/sse2", get(|| async { StatusCode::OK }));
    let src_url = spawn_router(src_app).await;

    let base = Url::parse(&format!("{src_url}/sse")).unwrap();
    let hc = reqwest::Client::builder()
        .redirect(redirect_policy(base))
        .build()
        .unwrap();
    assert!(hc.get(format!("{src_url}/sse")).send().await.is_err());
    assert_eq!(target_hits.load(Ordering::SeqCst), 0);

    let resp = hc.get(format!("{src_url}/same")).send().await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}
