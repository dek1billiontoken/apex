use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::post;
use reqwest::dns::{Name, Resolve};
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

use apex_mcphttp::client::{Client, PROTOCOL_VERSION, RpcRequest};
use apex_mcphttp::ssrf::{
    ALLOW_LOCAL_TARGETS_ENV, SsrfGuardResolver, allow_local_targets, block_internal_dial,
    dial_allowed, is_blocked_dial_ip, resolve_and_check_host,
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

#[test]
fn test_ssrf_loopback_link_local_metadata_rfc1918_and_mapped() {
    let cases = [
        // Loopback
        ("127.0.0.1", true),
        ("127.0.0.2", true),
        ("127.10.20.30", true),
        ("::1", true),
        ("::ffff:127.0.0.1", true),
        // Link-local & cloud metadata
        ("169.254.169.254", true),
        ("169.254.10.1", true),
        ("fe80::1", true),
        ("100.100.100.200", true), // Alibaba Cloud metadata
        ("168.63.129.16", true),   // Azure WireServer
        ("168.63.129.17", false),
        ("fd00:ec2::254", true),   // AWS IPv6 IMDS
        ("FD00:EC2:0:0:0:0:0:254", true),
        ("fd00:ec2::253", false),
        ("fd00::1", false),
        // IPv6-mapped IPv4
        ("::ffff:169.254.169.254", true),
        ("::ffff:168.63.129.16", true),
        ("::ffff:100.100.100.200", true),
        ("::ffff:0.0.0.0", true),
        ("::ffff:224.0.0.1", true),
        ("::ffff:8.8.8.8", false),
        // NAT64 well-known (64:ff9b::/96) and local-use (64:ff9b:1::/48)
        ("64:ff9b::169.254.169.254", true),
        ("64:ff9b::127.0.0.1", true),
        ("64:ff9b::100.100.100.200", true),
        ("64:ff9b::168.63.129.16", true),
        ("64:ff9b::8.8.8.8", false),
        ("64:ff9b:1::1", true),
        ("64:ff9b:1::a9fe:a9fe", true),
        ("64:ff9b:1:ffff:ffff:ffff:ffff:ffff", true),
        ("64:ff9b:2::1", false),
        // Unspecified & multicast
        ("0.0.0.0", true),
        ("::", true),
        ("224.0.0.1", true),
        ("ff02::1", true),
        // RFC1918 (intentionally allowed by dial guard for LAN MCP servers)
        ("10.0.0.5", false),
        ("172.16.0.1", false),
        ("192.168.1.20", false),
        ("::ffff:10.0.0.5", false),
        // Public
        ("8.8.8.8", false),
        ("93.184.216.34", false),
    ];

    for (ip_str, want_blocked) in cases {
        let ip: IpAddr = ip_str.parse().unwrap();
        assert_eq!(
            is_blocked_dial_ip(ip),
            want_blocked,
            "is_blocked_dial_ip({ip_str}) mismatch"
        );
    }
}

#[tokio::test]
async fn test_ssrf_allow_local_exempts_only_loopback() {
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
        ("192.168.1.20", true, true),
        ("8.8.8.8", true, true),
    ];

    for (ip_str, off, on) in cases {
        let ip: IpAddr = ip_str.parse().unwrap();
        assert_eq!(dial_allowed(ip, false), off, "dial_allowed({ip_str}, false)");
        assert_eq!(dial_allowed(ip, true), on, "dial_allowed({ip_str}, true)");
    }

    unsafe {
        std::env::set_var(ALLOW_LOCAL_TARGETS_ENV, "1");
    }
    assert!(allow_local_targets());
    assert!(block_internal_dial("127.0.0.1:80".parse::<SocketAddr>().unwrap()).is_ok());
    assert!(block_internal_dial("[::1]:80".parse::<SocketAddr>().unwrap()).is_ok());

    for addr in [
        "169.254.169.254:80",
        "[fd00:ec2::254]:80",
        "168.63.129.16:80",
        "100.100.100.200:80",
        "[fe80::1]:80",
        "[64:ff9b::169.254.169.254]:80",
        "[64:ff9b::127.0.0.1]:80",
        "[64:ff9b:1::1]:80",
    ] {
        let sa: SocketAddr = addr.parse().unwrap();
        assert!(
            block_internal_dial(sa).is_err(),
            "{addr} must stay blocked even with {ALLOW_LOCAL_TARGETS_ENV}=1"
        );
    }

    unsafe {
        std::env::remove_var(ALLOW_LOCAL_TARGETS_ENV);
    }
    assert!(!allow_local_targets());
}

#[tokio::test]
async fn test_ssrf_resolve_and_check_host_and_dns_resolver() {
    let _g = ENV_LOCK.lock().await;
    unsafe {
        std::env::remove_var(ALLOW_LOCAL_TARGETS_ENV);
    }

    // Literal blocked IPs rejected by resolve_and_check_host
    for host in [
        "127.0.0.1",
        "::1",
        "169.254.169.254",
        "::ffff:169.254.169.254",
        "64:ff9b::169.254.169.254",
        "fd00:ec2::254",
    ] {
        assert!(
            resolve_and_check_host(host, 80).await.is_err(),
            "{host} should be blocked by resolve_and_check_host"
        );
    }

    // Public and RFC1918 literal IPs pass resolve_and_check_host
    assert_eq!(
        resolve_and_check_host("8.8.8.8", 443).await.unwrap(),
        vec!["8.8.8.8:443".parse::<SocketAddr>().unwrap()]
    );
    assert_eq!(
        resolve_and_check_host("10.0.0.5", 8080).await.unwrap(),
        vec!["10.0.0.5:8080".parse::<SocketAddr>().unwrap()]
    );

    // DNS resolution of "localhost" (simulating DNS rebinding / hostname -> loopback)
    // is blocked when ALLOW_LOCAL_TARGETS_ENV is unset.
    assert!(
        resolve_and_check_host("localhost", 80).await.is_err(),
        "localhost must be blocked when opt-out is unset"
    );

    // SsrfGuardResolver also blocks localhost and metadata IPs by default.
    let resolver = SsrfGuardResolver;
    let name_localhost: Name = "localhost".parse().unwrap();
    assert!(
        resolver.resolve(name_localhost).await.is_err(),
        "SsrfGuardResolver must block localhost by default"
    );
    let name_imds: Name = "169.254.169.254".parse().unwrap();
    assert!(
        resolver.resolve(name_imds).await.is_err(),
        "SsrfGuardResolver must block IMDS IP"
    );

    // With ALLOW_LOCAL_TARGETS_ENV=1, localhost resolves and passes, while IMDS stays blocked.
    unsafe {
        std::env::set_var(ALLOW_LOCAL_TARGETS_ENV, "1");
    }
    assert!(resolve_and_check_host("localhost", 80).await.is_ok());
    let name_localhost2: Name = "localhost".parse().unwrap();
    assert!(resolver.resolve(name_localhost2).await.is_ok());
    let name_imds2: Name = "169.254.169.254".parse().unwrap();
    assert!(resolver.resolve(name_imds2).await.is_err());

    unsafe {
        std::env::remove_var(ALLOW_LOCAL_TARGETS_ENV);
    }
}

#[tokio::test]
async fn test_ssrf_client_blocks_loopback_by_default_and_allows_opt_out() {
    let _g = ENV_LOCK.lock().await;
    unsafe {
        std::env::remove_var(ALLOW_LOCAL_TARGETS_ENV);
    }

    let hits = Arc::new(AtomicUsize::new(0));
    let hits_c = Arc::clone(&hits);
    let app = Router::new().route(
        "/",
        post(move |axum::Json(req): axum::Json<RpcRequest>| {
            let hits_c = Arc::clone(&hits_c);
            async move {
                hits_c.fetch_add(1, Ordering::SeqCst);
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
            }
        }),
    );
    let base = spawn_router(app).await;

    let err = Client::new("blocked", &base, None, false, 1)
        .await
        .err()
        .expect("streamable HTTP must refuse loopback by default");
    assert!(err.to_string().contains("refusing to dial loopback"), "got {err}");

    let err_sse = Client::new_sse("blocked", format!("{base}/sse"), None, false)
        .await
        .err()
        .expect("legacy SSE must refuse loopback by default");
    assert!(
        err_sse.to_string().contains("refusing to dial loopback"),
        "got {err_sse}"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    unsafe {
        std::env::set_var(ALLOW_LOCAL_TARGETS_ENV, "1");
    }
    let client = Client::new("local", &base, None, false, 1)
        .await
        .expect("opt-out should allow loopback");
    let _ = client.close().await;
    assert!(hits.load(Ordering::SeqCst) >= 1);

    unsafe {
        std::env::remove_var(ALLOW_LOCAL_TARGETS_ENV);
    }
}
