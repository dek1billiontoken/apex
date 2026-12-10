use apex_egress::checkpoint::{
    detect_bot_checkpoint, detect_stream_bot_checkpoint, BotCheckpoint, MAX_CHECKPOINT_BODY_PREFIX,
};
use apex_egress::egress::{
    current, current_profile, do_governed, dynamic, host_key, profile_by_name, set_profile,
    EgressBody, EgressContext, EgressError, EgressRequest, EgressResponse, Governor, Profile,
    RoundTripper,
};
use apex_egress::pace::{is_pace_marker, mark_proxy_url, wait, PACE_USER};
use apex_intercept::context::{InterceptContext, TargetScope};
use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf};
use url::Url;

fn open_profile() -> Profile {
    Profile {
        name: "test".to_string(),
        rps: 1000.0,
        burst: 1000,
        max_per_host: 64,
        max_global: 64,
        jitter: 0.0,
        cache_ttl: Duration::from_secs(30),
        max_retries: 2,
        base_delay: Duration::from_millis(5),
        max_delay: Duration::from_millis(50),
        user_agent: String::new(),
    }
}

struct MockRT<F>
where
    F: Fn(&EgressRequest) -> Result<EgressResponse, EgressError> + Send + Sync,
{
    f: F,
}

#[async_trait]
impl<F> RoundTripper for MockRT<F>
where
    F: Fn(&EgressRequest) -> Result<EgressResponse, EgressError> + Send + Sync,
{
    async fn round_trip(
        &self,
        _ctx: &EgressContext,
        req: EgressRequest,
    ) -> Result<EgressResponse, EgressError> {
        (self.f)(&req)
    }
}

#[test]
fn test_mark_proxy_and_pace_marker() {
    assert_eq!(
        mark_proxy_url("http://127.0.0.1:8788"),
        format!("http://{PACE_USER}:{PACE_USER}@127.0.0.1:8788")
    );
    assert_eq!(
        mark_proxy_url("http://u:p@127.0.0.1:8788"),
        "http://u:p@127.0.0.1:8788"
    );
    assert_eq!(mark_proxy_url(""), "");
    assert_eq!(mark_proxy_url("127.0.0.1:8788"), "127.0.0.1:8788");
    assert_eq!(
        mark_proxy_url("socks5://proxy.example.test:1080"),
        format!("socks5://{PACE_USER}:{PACE_USER}@proxy.example.test:1080")
    );

    assert!(is_pace_marker(&format!(
        "Basic {}",
        STANDARD.encode(format!("{PACE_USER}:{PACE_USER}"))
    )));
    assert!(is_pace_marker(&format!(
        "basic {}",
        STANDARD.encode("artex-pace:x")
    )));
    assert!(!is_pace_marker(&format!(
        "Basic {}",
        STANDARD.encode("user:pass")
    )));
    assert!(!is_pace_marker(&format!(
        "Bearer {}",
        STANDARD.encode("apex-pace:apex-pace")
    )));
    assert!(!is_pace_marker("Basic !!!"));
    assert!(!is_pace_marker("Basic"));
    assert!(!is_pace_marker(""));
}

#[tokio::test]
async fn test_pace_wait() {
    let off = Governor::new(Profile {
        name: "off".to_string(),
        ..Default::default()
    });
    let ctx = EgressContext::default();
    off.wait(&ctx, "a.example").await.unwrap();
    assert!(off.snapshot().is_empty());

    let g = Governor::new(Profile {
        name: "test".to_string(),
        rps: 10.0,
        burst: 1,
        max_per_host: 1,
        max_global: 1,
        ..Default::default()
    });
    let start = Instant::now();
    for _ in 0..2 {
        g.wait(&ctx, "a.example").await.unwrap();
    }
    assert!(start.elapsed() >= Duration::from_millis(80));
    let snap = g.snapshot();
    assert_eq!(snap.len(), 1);
    assert_eq!(snap[0].rpm, 2);
    assert_eq!(snap[0].inflight, 0);
    assert_eq!(snap[0].peak_inflight, 0);

    // Bounded wait returns DeadlineExceeded and still counts
    let slow = Governor::new(Profile {
        name: "test".to_string(),
        rps: 0.5,
        burst: 1,
        max_per_host: 1,
        max_global: 1,
        ..Default::default()
    });
    slow.wait(&ctx, "b.example").await.unwrap();
    let bounded_ctx = EgressContext::default().with_timeout(Duration::from_millis(20));
    let err = slow.wait(&bounded_ctx, "b.example").await.unwrap_err();
    assert!(matches!(err, EgressError::DeadlineExceeded));
    let snap2 = slow.snapshot();
    assert_eq!(snap2.len(), 1);
    assert_eq!(snap2[0].rpm, 2);

    set_profile(Profile {
        name: "off".to_string(),
        ..Default::default()
    });
    wait(&ctx, "c.example").await.unwrap();
    assert!(current().snapshot().is_empty());
}

#[test]
fn test_host_key_equivalent_spellings() {
    for group in [
        vec![
            "http://example.test",
            "http://EXAMPLE.test./",
            "http://example.test:00080",
            "HTTP://EXAMPLE.test:80",
        ],
        vec!["https://example.test:8443", "https://EXAMPLE.test.:08443"],
        vec!["http://[2001:db8::1]", "http://[2001:0db8:0:0:0:0:0:1]"],
        vec!["http://192.0.2.1", "http://[::ffff:192.0.2.1]"],
        vec!["https://bücher.example", "https://xn--bcher-kva.example."],
    ] {
        let first = Url::parse(group[0]).unwrap();
        for raw in &group[1..] {
            let u = Url::parse(raw).unwrap();
            assert_eq!(host_key(&u), host_key(&first), "for {raw}");
        }
    }
    for (a, b) in [
        ("http://a.example", "http://b.example"),
        ("http://example.test:8080", "http://example.test:8081"),
    ] {
        assert_ne!(
            host_key(&Url::parse(a).unwrap()),
            host_key(&Url::parse(b).unwrap())
        );
    }
}

#[tokio::test]
async fn test_host_aliases_share_concurrency_and_backoff() {
    let a = Url::parse("https://example.test").unwrap();
    let b = Url::parse("https://EXAMPLE.test.").unwrap();
    let g = Governor::new(Profile {
        rps: 1000.0,
        burst: 10,
        max_per_host: 1,
        max_global: 2,
        ..Default::default()
    });
    let ctx = EgressContext::default();
    let rel = g.acquire(&ctx, &host_key(&a)).await.unwrap();
    let bounded = EgressContext::default().with_timeout(Duration::from_millis(30));
    let err = g.acquire(&bounded, &host_key(&b)).await.err().unwrap();
    assert!(matches!(err, EgressError::DeadlineExceeded));
    rel.release();

    g.set_not_before_for_test(&host_key(&a), Instant::now() + Duration::from_secs(3600));
    let bounded2 = EgressContext::default().with_timeout(Duration::from_millis(30));
    let err2 = g.acquire(&bounded2, &host_key(&b)).await.err().unwrap();
    assert!(matches!(err2, EgressError::DeadlineExceeded));
}

#[test]
fn test_detect_bot_checkpoint() {
    for code in [403u16, 429, 503] {
        let mut h = HeaderMap::new();
        h.insert("X-Vercel-Mitigated", HeaderValue::from_static("challenge"));
        assert_eq!(
            detect_bot_checkpoint(code, &h, ""),
            Some(BotCheckpoint::new("vercel", "x-vercel-mitigated"))
        );

        let mut h2 = HeaderMap::new();
        h2.insert("Cf-Mitigated", HeaderValue::from_static(" CHALLENGE "));
        assert_eq!(
            detect_bot_checkpoint(code, &h2, ""),
            Some(BotCheckpoint::new("cloudflare", "cf-mitigated"))
        );

        let mut h3 = HeaderMap::new();
        h3.insert("X-Amzn-Waf-Action", HeaderValue::from_static(" Challenge "));
        assert_eq!(
            detect_bot_checkpoint(code, &h3, ""),
            Some(BotCheckpoint::new("aws-waf", "x-amzn-waf-action"))
        );

        assert_eq!(
            detect_bot_checkpoint(code, &HeaderMap::new(), "<title>VeRcEl SeCuRiTy ChEcKpOiNt</title>"),
            Some(BotCheckpoint::new("vercel", "html-challenge-marker"))
        );

        let mut h_cdn = HeaderMap::new();
        h_cdn.insert("Server", HeaderValue::from_static("cloudflare"));
        h_cdn.insert("Cf-Ray", HeaderValue::from_static("12345"));
        assert_eq!(detect_bot_checkpoint(code, &h_cdn, ""), None);
    }

    let mut h_vercel = HeaderMap::new();
    h_vercel.insert("X-Vercel-Mitigated", HeaderValue::from_static("challenge"));
    assert_eq!(
        detect_bot_checkpoint(200, &h_vercel, "Vercel Security Checkpoint"),
        None
    );
}

#[tokio::test]
async fn test_checkpoint_peek_and_transport_retry() {
    // Marker beyond peek limit does not trigger and preserves full body
    let body_str = format!("{}Vercel Security Checkpoint", "x".repeat(MAX_CHECKPOINT_BODY_PREFIX));
    let (cp, mut reader) = detect_stream_bot_checkpoint(
        403,
        &HeaderMap::new(),
        std::io::Cursor::new(body_str.as_bytes().to_vec()),
    )
    .await;
    assert!(cp.is_none());
    let mut out = String::new();
    reader.read_to_string(&mut out).await.unwrap();
    assert_eq!(out, body_str);

    // Transport retries 429 for GET and stops on checkpoint
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_c = calls.clone();
    let base = Arc::new(MockRT {
        f: move |_req| {
            let n = calls_c.fetch_add(1, Ordering::SeqCst);
            if n < 2 {
                let mut h = HeaderMap::new();
                h.insert("Retry-After", HeaderValue::from_static("0"));
                Ok(EgressResponse {
                    status: StatusCode::TOO_MANY_REQUESTS,
                    headers: h,
                    body: EgressBody::from_bytes(Bytes::from_static(b"slow down")),
                    content_length: Some(9),
                })
            } else {
                Ok(EgressResponse {
                    status: StatusCode::OK,
                    headers: HeaderMap::new(),
                    body: EgressBody::from_bytes(Bytes::from_static(b"ok")),
                    content_length: Some(2),
                })
            }
        },
    });
    let g = Governor::new(open_profile());
    let tr = g.transport_arc("ns", base);
    let ctx = EgressContext::default();
    let req = EgressRequest::new(Method::GET, Url::parse("https://example.test/item").unwrap());
    let resp = tr.round_trip(&ctx, req).await.unwrap();
    assert_eq!(resp.status, StatusCode::OK);
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    assert_eq!(resp.body.read_all().await.unwrap(), Bytes::from_static(b"ok"));

    // Coalescing & caching for task GETs
    let calls2 = Arc::new(AtomicUsize::new(0));
    let calls2_c = calls2.clone();
    let base2 = Arc::new(MockRT {
        f: move |_req| {
            calls2_c.fetch_add(1, Ordering::SeqCst);
            Ok(EgressResponse {
                status: StatusCode::OK,
                headers: HeaderMap::new(),
                body: EgressBody::from_bytes(Bytes::from_static(b"cached")),
                content_length: Some(6),
            })
        },
    });
    let tr2 = g.transport_arc("ns", base2);
    let task_ctx = EgressContext::from_intercept(
        InterceptContext::default().with_target_scope(TargetScope {
            task_id: "t-1".to_string(),
            ..Default::default()
        }),
    );
    for _ in 0..3 {
        let r = tr2
            .round_trip(
                &task_ctx,
                EgressRequest::new(Method::GET, Url::parse("https://cache.example/x").unwrap()),
            )
            .await
            .unwrap();
        assert_eq!(r.body.read_all().await.unwrap(), Bytes::from_static(b"cached"));
    }
    assert_eq!(calls2.load(Ordering::SeqCst), 1);

    // do_governed & dynamic & profile_by_name
    set_profile(Profile {
        name: "off".to_string(),
        ..Default::default()
    });
    assert_eq!(current_profile().name, "off");
    assert!(profile_by_name("OFF").1);
    assert!(!profile_by_name("unknown").1);

    let dyn_tr = dynamic(
        "dyn",
        Arc::new(MockRT {
            f: |_| {
                Ok(EgressResponse {
                    status: StatusCode::NO_CONTENT,
                    headers: HeaderMap::new(),
                    body: EgressBody::Empty,
                    content_length: Some(0),
                })
            },
        }),
    );
    let r = dyn_tr
        .round_trip(
            &ctx,
            EgressRequest::new(Method::GET, Url::parse("https://dyn.example/").unwrap()),
        )
        .await
        .unwrap();
    assert_eq!(r.status, StatusCode::NO_CONTENT);

    let res = do_governed(
        &g,
        &ctx,
        &Url::parse("https://governed.example/").unwrap(),
        || async { Ok(42usize) },
    )
    .await
    .unwrap();
    assert_eq!(res, 42);
}

// Keep unused imports silent if any
struct _UnusedPinTest(Pin<Box<dyn AsyncRead + Send>>);
impl AsyncRead for _UnusedPinTest {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.0.as_mut().poll_read(cx, buf)
    }
}
