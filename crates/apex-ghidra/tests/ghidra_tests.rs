use apex_ghidra::{Client, GhidraError, MAX_RESPONSE_BYTES};
use apex_support::llm::Context;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

struct TestReq {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

type HandlerFn = Arc<
    dyn Fn(TestReq) -> Pin<Box<dyn Future<Output = (u16, Vec<u8>)> + Send>> + Send + Sync,
>;

async fn start_server(handler: HandlerFn) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let h = handler.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end;
                loop {
                    let n = match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = pos + 4;
                        break;
                    }
                }
                let head = String::from_utf8_lossy(&buf[..header_end - 4]);
                let mut lines = head.split("\r\n");
                let req_line = lines.next().unwrap_or("");
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("").to_string();
                let target = parts.next().unwrap_or("").to_string();
                let mut headers = HashMap::new();
                let mut content_len = 0usize;
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        let kl = k.trim().to_ascii_lowercase();
                        let vt = v.trim().to_string();
                        if kl == "content-length" {
                            content_len = vt.parse().unwrap_or(0);
                        }
                        headers.insert(kl, vt);
                    }
                }
                while buf.len() < header_end + content_len {
                    let n = match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                }
                let body = buf[header_end..buf.len().min(header_end + content_len)].to_vec();
                let (status, resp_body) = h(TestReq {
                    method,
                    target,
                    headers,
                    body,
                })
                .await;
                let resp_head = format!(
                    "HTTP/1.1 {} OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    status,
                    resp_body.len()
                );
                let _ = sock.write_all(resp_head.as_bytes()).await;
                let _ = sock.write_all(&resp_body).await;
            });
        }
    });
    format!("http://{}", addr)
}

#[test]
fn test_client_configured() {
    assert!(!Client::new("", "").configured());
    assert!(Client::new("http://ghidra:9090/", "").configured());
    assert_eq!(Client::new("http://ghidra:9090/", "").base_url(), "http://ghidra:9090");
}

#[tokio::test]
async fn test_client_call_without_url_returns_err_not_configured() {
    let c = Client::new("", "");
    assert!(matches!(c.health(&Context::background()).await, Err(GhidraError::NotConfigured)));
    assert!(matches!(
        c.upload(&Context::background(), "a.bin", b"x").await,
        Err(GhidraError::NotConfigured)
    ));
}

#[tokio::test]
async fn test_client_sends_bearer_token_and_decodes_json() {
    let url = start_server(Arc::new(|req| {
        Box::pin(async move {
            assert_eq!(req.target, "/v1/health");
            assert_eq!(req.headers.get("authorization").unwrap(), "Bearer secret");
            assert_eq!(req.headers.get("accept").unwrap(), "application/json");
            (200, br#"{"status":"ok"}"#.to_vec())
        })
    }))
    .await;
    let got = Client::new(&url, "secret").health(&Context::background()).await.unwrap();
    assert_eq!(got["status"], "ok");
}

#[tokio::test]
async fn test_client_upload_posts_multipart_file() {
    let url = start_server(Arc::new(|req| {
        Box::pin(async move {
            assert_eq!(req.method, "POST");
            assert_eq!(req.target, "/v1/jobs");
            assert!(req.headers.get("content-type").unwrap().starts_with("multipart/form-data"));
            let s = String::from_utf8_lossy(&req.body);
            assert!(s.contains("filename=\"sample.bin\""));
            assert!(s.contains("\x7fELF payload"));
            (200, br#"{"job_id":"j1","status":"queued"}"#.to_vec())
        })
    }))
    .await;
    let got = Client::new(&url, "")
        .upload(&Context::background(), "sample.bin", b"\x7fELF payload")
        .await
        .unwrap();
    assert_eq!(got["job_id"], "j1");
}

#[tokio::test]
async fn test_client_upload_normalizes_deduplicated_response() {
    let url = start_server(Arc::new(|_| {
        Box::pin(async move { (200, br#"{"status":"done","cache_hit":true,"reused_job_id":"old-7"}"#.to_vec()) })
    }))
    .await;
    let got = Client::new(&url, "")
        .upload(&Context::background(), "same.bin", b"x")
        .await
        .unwrap();
    assert_eq!(got["job_id"], "old-7");
    assert_eq!(got["cache_hit"], true);
}

#[tokio::test]
async fn test_client_upload_rejects_empty_filename() {
    let res = Client::new("http://ghidra:9090", "")
        .upload(&Context::background(), "  ", b"x")
        .await;
    assert!(res.is_err());
}

#[tokio::test]
async fn test_client_paths_and_query() {
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_c = seen.clone();
    let url = start_server(Arc::new(move |req| {
        let seen_c = seen_c.clone();
        Box::pin(async move {
            seen_c.lock().push(req.target);
            (200, b"{}".to_vec())
        })
    }))
    .await;
    let c = Client::new(&url, "");
    let ctx = Context::background();

    let _ = c.job(&ctx, "job-1").await.unwrap();
    let _ = c.functions(&ctx, "job-1", "main", 20, 50).await.unwrap();
    let _ = c.decompile(&ctx, "job-1", "0x401000").await.unwrap();
    let _ = c.strings(&ctx, "job-1", 6, 0, 10).await.unwrap();
    let _ = c.security_functions(&ctx, "job-1", "high", "memory", "copy", 70, 0, 25).await.unwrap();

    let got = seen.lock().clone();
    assert_eq!(
        got,
        vec![
            "/v1/jobs/job-1",
            "/v1/results/job-1/functions?offset=20&limit=50&q=main",
            "/v1/results/job-1/function/0x401000/decompile",
            "/v1/results/job-1/strings?limit=10&min_length=6",
            "/v1/results/job-1/security/functions?limit=25&band=high&category=memory&q=copy&min_score=70",
        ]
    );
}

#[tokio::test]
async fn test_client_http_error_carries_status_and_body() {
    let url = start_server(Arc::new(|_| {
        Box::pin(async move { (404, br#"{"detail":"job not found"}"#.to_vec()) })
    }))
    .await;
    let err = Client::new(&url, "").summary(&Context::background(), "missing").await.unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("404"));
    assert!(msg.contains("job not found"));
}

#[tokio::test]
async fn test_client_response_size_is_capped() {
    let url = start_server(Arc::new(|_| {
        Box::pin(async move { (200, vec![b'x'; MAX_RESPONSE_BYTES + 1]) })
    }))
    .await;
    let err = Client::new(&url, "").health(&Context::background()).await.unwrap_err();
    assert!(err.to_string().contains("exceeds"));
}

#[tokio::test]
async fn test_client_valid_id_rejects_path_shaping() {
    let c = Client::new("http://ghidra:9090", "");
    let long_id = "a".repeat(129);
    for id in ["", "  ", "../etc/passwd", "a/b", "job?x=1", &long_id] {
        assert!(c.job(&Context::background(), id).await.is_err(), "id={}", id);
    }
}

#[tokio::test]
async fn test_client_decompile_requires_addr() {
    assert!(Client::new("http://ghidra:9090", "")
        .decompile(&Context::background(), "job-1", " ")
        .await
        .is_err());
}

#[tokio::test]
async fn test_client_context_cancellation_stops_request() {
    let url = start_server(Arc::new(|_| {
        Box::pin(async move {
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            (200, b"{}".to_vec())
        })
    }))
    .await;
    let token = CancellationToken::new();
    let ctx = Context::with_cancel(token.clone());
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        token.cancel();
    });
    let err = Client::new(&url, "").health(&ctx).await.unwrap_err();
    assert!(matches!(err, GhidraError::Canceled));
}
