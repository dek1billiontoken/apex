use apex_enrich::{
    extract_title, host_of, normalize_resolver, resolve_resolver_list, system_resolvers, Engine,
};
use apex_support::db::AssetStore;
use apex_support::llm::Context;
use apex_support::sandbox::EgressPolicy;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[test]
fn test_normalize_resolver() {
    assert_eq!(normalize_resolver("1.1.1.1").unwrap(), "udp:1.1.1.1:53");
    assert_eq!(normalize_resolver("udp:8.8.8.8:5353").unwrap(), "udp:8.8.8.8:5353");
    assert_eq!(normalize_resolver("dns.local:53").unwrap(), "udp:dns.local:53");
    assert!(normalize_resolver("tcp:1.1.1.1:53").is_err());
    assert!(normalize_resolver("http://1.1.1.1").is_err());
    assert!(normalize_resolver("1.1.1.1:0").is_err());
}

#[test]
fn test_resolve_resolver_list() {
    let (list, disabled) = resolve_resolver_list("off", |_| unreachable!()).unwrap();
    assert!(disabled);
    assert!(list.is_empty());

    let (list, disabled) = resolve_resolver_list("", |_| {
        Ok("nameserver 10.0.0.2\nnameserver 10.0.0.2\nnameserver 10.0.0.3\n".to_string())
    })
    .unwrap();
    assert!(!disabled);
    assert_eq!(list, vec!["udp:10.0.0.2:53", "udp:10.0.0.3:53"]);

    assert!(system_resolvers(|_| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "no"))).is_empty());
}

#[test]
fn test_extract_title_and_host_of() {
    assert_eq!(
        extract_title(b"<html><head><TITLE>Hello &amp; Welcome</TITLE></head></html>"),
        "Hello & Welcome"
    );
    assert_eq!(host_of("https://sub.example.com:8443/path"), "sub.example.com");
}

#[tokio::test]
async fn test_engine_probes_site_and_enforces_sandbox_policy() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 512];
            let _ = sock.read(&mut buf).await;
            let body = "<html><title>Test Page</title></html>";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let store = AssetStore::new();
    let eng = Engine::new(store.clone(), None, 1);

    let policy = Arc::new(EgressPolicy {
        allowed_domains: vec!["127.0.0.1".to_string()],
        deny_private_ips: false,
    });
    eng.set_sandbox_policy(Arc::new(move |_| Some(policy.clone())));

    assert!(eng.lookup_allowed(&Context::background(), "127.0.0.1").is_ok());
    assert!(eng.lookup_allowed(&Context::background(), "evil.com").is_err());

    eng.probe_site(Context::background(), 1, &format!("http://{}/", addr));
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    eng.close();

    let svcs = store.http_services.lock();
    assert_eq!(svcs.len(), 1);
    assert_eq!(svcs[0].status_code, Some(200));
    assert_eq!(svcs[0].page_title, "Test Page");
}
