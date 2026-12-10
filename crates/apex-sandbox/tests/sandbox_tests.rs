use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use ipnet::Ipv4Net;

use apex_sandbox::docker::{demux_docker_stream, scope_fingerprint};
use apex_sandbox::docker_mcp::{mcp_container_name, mcp_payload_args};
use apex_sandbox::kube::{
    DEFAULT_PROXY_DENIED_CIDRS, KubeConfig, KubeTask, KubernetesBackend, kube_config_from_env,
    kube_exec_argv, kube_task_hash, kube_task_id, scope_prefixes, worker_base_env,
};
use apex_sandbox::kube_client::{CappedBuffer, KubeClient, new_kube_api_error};
use apex_sandbox::never::{
    NEVER_CIDRS, is_v4_in_v6, join_prefixes, must_parse_prefixes, nat64_embedded_v4, nat64_prefix,
    unmap_ip, with_nat64_never,
};
use apex_sandbox::policy::{
    EgressLogEntry, EgressLogger, EgressPolicy, is_default_denied_addr, is_never_allowed_ip,
    parse_csv,
};
use apex_sandbox::proxy::EgressProxy;
use apex_sandbox::runner::{Backend, RunnerServer};
use apex_sandbox::types::{
    ExecRequest, ExecResponse, MAX_ENV_VALUE_BYTES, SandboxError,
};
use apex_sandbox::validate::{
    MAX_SCOPE_BYTES, MAX_SCOPE_ENTRIES, canon_scope_cidr, canon_scope_domain, filter_panel_env,
    is_forbidden_env_name, is_reserved_env_name, is_valid_env_name, is_valid_task_id, validate_env,
    validate_exec_request, validate_task_id,
};

#[test]
fn test_validate_task_id() {
    assert!(is_valid_task_id("task-123_abc.xyz"));
    assert!(validate_task_id("task-123").is_ok());
    assert!(validate_task_id("").is_err());
    assert!(validate_task_id("..").is_err());
    assert!(validate_task_id("a/b").is_err());
    assert!(validate_task_id("a b").is_err());
    assert!(kube_task_id(" task-1").is_err());
    assert!(kube_task_id("task-1").is_ok());
}

#[test]
fn test_validate_env_and_filter_panel_env() {
    assert!(is_valid_env_name("FOO_BAR_1"));
    assert!(!is_valid_env_name("1FOO"));
    assert!(!is_valid_env_name("FOO=BAR"));
    assert!(is_reserved_env_name("LD_PRELOAD"));
    assert!(is_reserved_env_name("ld_library_path"));
    assert!(is_reserved_env_name("BASH_ENV"));
    assert!(is_forbidden_env_name("AWS_SECRET_ACCESS_KEY"));
    assert!(is_forbidden_env_name("APEX_TOKEN"));
    assert!(is_reserved_env_name("HTTP_PROXY"));
    assert!(is_reserved_env_name("http_proxy"));
    assert!(is_forbidden_env_name("APEX_RUNNER_TOKEN"));
    assert!(!is_reserved_env_name("MY_CUSTOM_VAR"));

    let mut env = HashMap::new();
    env.insert("GOOD_VAR".to_string(), "ok".to_string());
    assert!(validate_env(&env).is_ok());

    let mut bad = HashMap::new();
    bad.insert("LD_PRELOAD".to_string(), "/tmp/evil.so".to_string());
    assert!(validate_env(&bad).is_err());

    let mut too_big = HashMap::new();
    too_big.insert("BIG".to_string(), "x".repeat(MAX_ENV_VALUE_BYTES + 1));
    assert!(validate_env(&too_big).is_err());

    let filtered = filter_panel_env(&[
        "GOOD=1".to_string(),
        "LD_PRELOAD=/bad".to_string(),
        "HTTP_PROXY=http://evil".to_string(),
        "INVALID=val\0null".to_string(),
        "NOEQUALS".to_string(),
    ]);
    assert_eq!(filtered.get("GOOD").map(|s| s.as_str()), Some("1"));
    assert!(!filtered.contains_key("LD_PRELOAD"));
    assert!(!filtered.contains_key("HTTP_PROXY"));
    assert!(!filtered.contains_key("INVALID"));
}

#[test]
fn test_validate_exec_request_and_scope_canon() {
    assert_eq!(canon_scope_domain("Example.COM."), Some("Example.COM.".to_string()));
    assert_eq!(canon_scope_domain("*.Example.COM"), Some("*.Example.COM".to_string()));
    assert_eq!(canon_scope_domain("https://api.example.com/v1"), None);
    assert_eq!(canon_scope_domain(""), None);

    assert_eq!(canon_scope_cidr("1.2.3.4"), Some("1.2.3.4".to_string()));
    assert_eq!(canon_scope_cidr("8.8.8.0/24"), Some("8.8.8.0/24".to_string()));
    assert_eq!(canon_scope_cidr("not-a-cidr"), None);

    let mut req = ExecRequest {
        argv: vec!["echo".to_string(), "hi".to_string()],
        workdir: "/workspace/sub".to_string(),
        timeout_ms: 0,
        scope_domains: vec!["API.GitHub.COM.".to_string(), "bad domain!".to_string()],
        scope_cidrs: vec!["1.1.1.1".to_string(), "bad".to_string()],
        ..Default::default()
    };
    validate_exec_request(&mut req).unwrap();
    assert_eq!(req.scope_domains, vec!["API.GitHub.COM."]);
    assert_eq!(req.scope_cidrs, vec!["1.1.1.1"]);
    assert_eq!(req.dropped_scope.len(), 2);

    let mut bad_wd = ExecRequest {
        argv: vec!["ls".to_string()],
        workdir: "/etc".to_string(),
        ..Default::default()
    };
    assert!(validate_exec_request(&mut bad_wd).is_err());

    let mut traversal = ExecRequest {
        argv: vec!["ls".to_string()],
        workdir: "/workspace/../etc".to_string(),
        ..Default::default()
    };
    assert!(validate_exec_request(&mut traversal).is_err());

    let mut too_many = ExecRequest {
        argv: vec!["ls".to_string()],
        scope_domains: (0..=MAX_SCOPE_ENTRIES).map(|i| format!("d{i}.com")).collect(),
        ..Default::default()
    };
    assert!(validate_exec_request(&mut too_many).is_err());

    let mut too_long = ExecRequest {
        argv: vec!["ls".to_string()],
        scope_domains: (0..600).map(|i| format!("d{i}-{}.example.com", "a".repeat(210))).collect(),
        ..Default::default()
    };
    assert!(validate_exec_request(&mut too_long).is_err());

    let entry_count = (MAX_SCOPE_BYTES / 200) + 10;
    let mut over_bytes = ExecRequest {
        argv: vec!["ls".to_string()],
        scope_domains: (0..entry_count)
            .map(|i| format!("h{i:04}-{}.example.com", "x".repeat(180)))
            .collect(),
        ..Default::default()
    };
    assert!(validate_exec_request(&mut over_bytes).is_err());
}

#[test]
fn test_never_and_nat64_invariants() {
    assert!(is_never_allowed_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
    assert!(is_never_allowed_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))));
    assert!(is_never_allowed_ip(IpAddr::V4(Ipv4Addr::new(100, 100, 100, 200))));
    assert!(is_never_allowed_ip(IpAddr::V4(Ipv4Addr::new(168, 63, 129, 16))));
    assert!(!is_never_allowed_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));

    let mapped = IpAddr::V6("::ffff:127.0.0.1".parse().unwrap());
    assert!(is_v4_in_v6(mapped));
    assert_eq!(unmap_ip(mapped), IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
    assert!(is_never_allowed_ip(mapped));

    let nat64_local: Ipv6Addr = "64:ff9b::127.0.0.1".parse().unwrap();
    assert_eq!(
        nat64_embedded_v4(nat64_local),
        Some(Ipv4Addr::new(127, 0, 0, 1))
    );
    assert!(is_never_allowed_ip(IpAddr::V6(nat64_local)));

    let p4: Ipv4Net = "10.0.0.0/8".parse().unwrap();
    let n64 = nat64_prefix(p4);
    assert_eq!(n64.to_string(), "64:ff9b::a00:0/104");

    let (never, denied) = with_nat64_never(must_parse_prefixes(NEVER_CIDRS), &[]);
    assert!(denied.len() >= DEFAULT_PROXY_DENIED_CIDRS.len());
    assert!(never.iter().any(|p| p.to_string() == "64:ff9b::7f00:0/104"));
    assert!(!join_prefixes(&never).is_empty());

    assert!(is_default_denied_addr(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))));
    assert!(!is_default_denied_addr(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))));
}

#[test]
fn test_egress_policy_domains_and_cidrs() {
    let logger = EgressLogger::new("task-1", "", None);
    let policy = EgressPolicy::new(
        "task-1",
        &["example.com".to_string(), "*.github.com".to_string()],
        &["93.184.216.0/24".to_string()],
        Some(logger),
    )
    .unwrap();
    assert!(policy.domain_allowed("example.com"));
    assert!(policy.domain_allowed("api.github.com"));
    assert!(policy.domain_allowed("github.com"));
    assert!(!policy.domain_allowed("evil.com"));
    assert!(policy.ip_in_scope_cidr("93.184.216.34".parse().unwrap()));
    assert!(!policy.ip_in_scope_cidr("10.0.0.1".parse().unwrap()));
    assert!(is_never_allowed_ip("169.254.169.254".parse().unwrap()));
    assert_eq!(parse_csv("a, b , ,c"), vec!["a", "b", "c"]);

    let (h, p) = EgressProxy::split_host_port_default("example.com", 443).unwrap();
    assert_eq!(h, "example.com");
    assert_eq!(p, 443);
    let (h6, p6) = EgressProxy::split_host_port_default("[2001:db8::1]:8443", 443).unwrap();
    assert_eq!(h6, "2001:db8::1");
    assert_eq!(p6, 8443);

    let entry = EgressLogEntry {
        task_id: "t".to_string(),
        ts: "now".to_string(),
        host: "example.com".to_string(),
        port: 443,
        resolved_ip: "93.184.216.34".to_string(),
        protocol: "connect".to_string(),
        decision: "allow".to_string(),
        bytes: 0,
    };
    assert_eq!(entry.decision, "allow");
}

#[test]
fn test_docker_demux_and_mcp_helpers() {
    // Frame: stream 1 (stdout), len 5, "hello" + stream 2 (stderr), len 3, "err"
    let mut raw = Vec::new();
    raw.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 5]);
    raw.extend_from_slice(b"hello");
    raw.extend_from_slice(&[2, 0, 0, 0, 0, 0, 0, 3]);
    raw.extend_from_slice(b"err");
    let (out, err, trunc) = demux_docker_stream(&raw, 1024).unwrap();
    assert_eq!(out, "hello");
    assert_eq!(err, "err");
    assert!(!trunc);

    let (out_t, _, trunc2) = demux_docker_stream(&raw, 3).unwrap();
    assert_eq!(out_t, "hel");
    assert!(trunc2);

    let fp1 = scope_fingerprint(&["b.com".into(), "a.com".into()], &["1.1.1.1/32".into()]);
    let fp2 = scope_fingerprint(&["a.com".into(), "b.com".into()], &["1.1.1.1/32".into()]);
    assert_eq!(fp1, fp2);

    assert_eq!(mcp_payload_args(b"hello"), vec!["aGVsbG8"]);
    let cname = mcp_container_name("task-1", "github");
    assert!(cname.starts_with("apex-mcp-"));
}

#[test]
fn test_kube_helpers_and_client() {
    assert_eq!(kube_task_hash("task-1").len(), 32);
    assert_eq!(kube_task_hash("task-1"), kube_task_hash("task-1"));

    let env = worker_base_env("10.96.0.10");
    assert!(env.iter().any(|(k, v)| *k == "HTTP_PROXY" && v == "http://10.96.0.10:3128"));
    assert!(env.iter().any(|(k, v)| *k == "ALL_PROXY" && v == "socks5h://10.96.0.10:1080"));

    let mut req = ExecRequest {
        argv: vec!["echo".into(), "ok".into()],
        workdir: "/workspace/sub".into(),
        timeout_ms: 5000,
        ..Default::default()
    };
    req.env.insert("Z".into(), "1".into());
    req.env.insert("A".into(), "2".into());
    let argv = kube_exec_argv(&req, "10.96.0.10");
    assert_eq!(&argv[0..4], &["/usr/bin/env", "-i", "-C", "/workspace/sub"]);
    assert_eq!(argv[4], "A=2");
    assert_eq!(argv[5], "Z=1");
    assert!(argv.contains(&"/usr/local/bin/apex-exec-wrap".to_string()));

    // Plain HTTP rejected unless allow_plain_http = true
    assert!(KubeClient::new("http://127.0.0.1:8080", "/nonexistent", "/nonexistent", "default", false).is_err());
    assert!(KubeClient::new("http://127.0.0.1:8080", "/nonexistent", "/nonexistent", "default", true).is_ok());

    let (ae, _) = new_kube_api_error(409, br#"{"reason":"AlreadyExists"}"#);
    assert_eq!(ae.code, 409);
    assert_eq!(ae.reason, "AlreadyExists");

    let (ae_bad, _) = new_kube_api_error(500, br#"{"reason":"bad reason with spaces"}"#);
    assert_eq!(ae_bad.reason, "");

    let mut cb = CappedBuffer::new(4);
    cb.write(b"ab");
    cb.write(b"cdef");
    assert!(cb.truncated);
    assert_eq!(cb.into_string(), "abcd");

    let sp = scope_prefixes(&["1.2.3.4".into(), "::ffff:8.8.8.0/120".into()]);
    assert_eq!(sp[0].to_string(), "1.2.3.4/32");
    assert_eq!(sp[1].to_string(), "8.8.8.0/24");

    let backend = KubernetesBackend::new(KubeConfig {
        api_server: "http://127.0.0.1:8080".into(),
        token_path: "/tmp/nonexistent-token".into(),
        namespace: "apex-tasks".into(),
        data_claim: "apex-data".into(),
        allow_plain_http: true,
        ..Default::default()
    })
    .unwrap();
    assert_eq!(backend.namespace(), "apex-tasks");
    assert_eq!(backend.scope_for_cluster(&["10.0.0.0/8".into(), "8.8.8.8/32".into()]), vec!["8.8.8.8/32"]);

    let kt = KubeTask::default();
    let wp = backend.worker_policy_obj("wp", &kt);
    assert_eq!(wp["kind"], "NetworkPolicy");
    let pp = backend.proxy_policy_obj("pp", &kt, &["8.8.8.8/32".into()]);
    assert_eq!(pp["kind"], "NetworkPolicy");

    assert!(kube_config_from_env().is_ok());
}

struct MockBackend {
    execs: Mutex<Vec<String>>,
}

#[async_trait]
impl Backend for MockBackend {
    async fn ping(&self) -> Result<(), SandboxError> {
        Ok(())
    }
    async fn recover(&self) -> Result<usize, SandboxError> {
        Ok(0)
    }
    fn worker_count(&self) -> usize {
        1
    }
    async fn exec(&self, task_id: &str, _req: ExecRequest) -> Result<ExecResponse, SandboxError> {
        self.execs.lock().unwrap().push(task_id.to_string());
        Ok(ExecResponse {
            exit_code: 0,
            stdout: "ok\n".to_string(),
            stderr: String::new(),
            truncated: false,
            timed_out: false,
            duration_ms: 1,
        })
    }
    async fn kill(&self, _task_id: &str) -> Result<(), SandboxError> {
        Ok(())
    }
    async fn delete(&self, _task_id: &str) -> Result<(), SandboxError> {
        Ok(())
    }
}

#[tokio::test]
async fn test_runner_server_routes_and_auth() {
    let backend = Arc::new(MockBackend {
        execs: Mutex::new(Vec::new()),
    });
    let srv = RunnerServer::new("secret-tok", "0.2.0", backend).unwrap();
    let app = srv.router();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let client = reqwest::Client::new();
    let base = format!("http://{addr}");

    let resp = client.get(format!("{base}/v1/health")).header("Authorization", "Bearer secret-tok").send().await.unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    // Unauthorized without bearer token
    let unauth = client
        .post(format!("{base}/v1/tasks/t1/exec"))
        .body(r#"{"argv":["echo","hi"]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Authorized exec
    let ok = client
        .post(format!("{base}/v1/tasks/t1/exec"))
        .header("Authorization", "Bearer secret-tok")
        .header("Content-Type", "application/json")
        .body(r#"{"argv":["echo","hi"]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), reqwest::StatusCode::OK);
}

fn table_resolver(answers: HashMap<String, Vec<String>>) -> apex_sandbox::policy::ResolverFn {
    let answers = Arc::new(answers);
    Arc::new(move |host: &str| {
        let answers = Arc::clone(&answers);
        let host = host.to_string();
        Box::pin(async move {
            match answers.get(&host) {
                Some(ips) => Ok(ips
                    .iter()
                    .map(|s| s.parse::<IpAddr>().expect("valid test ip"))
                    .collect()),
                None => Err(format!("lookup {host}: no such host")),
            }
        })
    })
}

fn dns_policy(cidrs: &[&str], answers: HashMap<String, Vec<String>>) -> EgressPolicy {
    let cidrs: Vec<String> = cidrs.iter().map(|s| s.to_string()).collect();
    let mut p = EgressPolicy::new("dns-egress", &["allowed.example".to_string()], &cidrs, None)
        .expect("valid dns policy");
    p.resolver = Some(table_resolver(answers));
    p
}

#[tokio::test]
async fn test_check_url_denies_on_dns_error_and_empty_answer() {
    let mut answers = HashMap::new();
    answers.insert("empty.allowed.example".to_string(), vec![]);
    let p = dns_policy(&[], answers);

    let err_nx = p
        .check_url("http://nxdomain.allowed.example/")
        .await
        .expect_err("nxdomain must be denied");
    assert!(err_nx.contains("egress denied"), "got {err_nx}");
    assert!(
        err_nx.contains("lookup nxdomain.allowed.example: no such host"),
        "got {err_nx}"
    );

    let err_empty = p
        .check_url("https://empty.allowed.example/x")
        .await
        .expect_err("empty answer must be denied");
    assert!(err_empty.contains("egress denied"), "got {err_empty}");
    assert!(!err_empty.contains("<nil>"), "got {err_empty}");
}

#[tokio::test]
async fn test_check_url_denies_dual_a_with_metadata_or_private() {
    let mut answers = HashMap::new();
    answers.insert(
        "imds-first.allowed.example".into(),
        vec!["169.254.169.254".into(), "93.184.216.34".into()],
    );
    answers.insert(
        "public-first.allowed.example".into(),
        vec!["93.184.216.34".into(), "169.254.169.254".into()],
    );
    answers.insert(
        "private.allowed.example".into(),
        vec!["93.184.216.34".into(), "10.0.0.7".into()],
    );
    answers.insert(
        "v6-imds.allowed.example".into(),
        vec!["93.184.216.34".into(), "fd00:ec2::254".into()],
    );
    let p = dns_policy(&[], answers);
    for host in ["imds-first", "public-first", "private", "v6-imds"] {
        let u = format!("http://{host}.allowed.example/latest/meta-data/");
        let err = p.check_url(&u).await.expect_err(&format!("{u} must be denied"));
        assert!(err.contains("egress denied"), "{u}: {err}");
    }
}

#[tokio::test]
async fn test_check_url_allows_when_every_answer_allowed() {
    let mut answers = HashMap::new();
    answers.insert(
        "public.allowed.example".into(),
        vec!["93.184.216.34".into(), "93.184.216.35".into()],
    );
    answers.insert(
        "scoped.allowed.example".into(),
        vec!["10.0.0.7".into(), "93.184.216.34".into()],
    );
    let p = dns_policy(&["10.0.0.0/24"], answers);
    for u in ["http://public.allowed.example/", "http://scoped.allowed.example/"] {
        p.check_url(u).await.expect(&format!("{u} should be allowed"));
    }
}

#[tokio::test]
async fn test_check_url_dual_stack_and_ipv6_policy() {
    let mut answers = HashMap::new();
    for (k, v) in [
        ("dual-v4-first.allowed.example", vec!["93.184.216.34", "2600:9000:2091:e400:1c:2adc:4dc0:93a1"]),
        ("dual-v6-first.allowed.example", vec!["2600:9000:2091:e400:1c:2adc:4dc0:93a1", "93.184.216.34"]),
        ("v6-only.allowed.example", vec!["2600:9000:2091:e400:1c:2adc:4dc0:93a1"]),
        ("v6-multi.allowed.example", vec!["2600:9000:2091:e400:1c:2adc:4dc0:93a1", "2606:2800:220:1:248:1893:25c8:1946"]),
        ("badv4-goodv6.allowed.example", vec!["10.0.0.7", "2600:9000:2091:e400:1c:2adc:4dc0:93a1"]),
        ("ula.allowed.example", vec!["93.184.216.34", "fc00::1"]),
        ("linklocal.allowed.example", vec!["93.184.216.34", "fe80::1"]),
        ("loopback6.allowed.example", vec!["93.184.216.34", "::1"]),
        ("nat64.allowed.example", vec!["93.184.216.34", "64:ff9b::a9fe:a9fe"]),
        ("nat64-local.allowed.example", vec!["93.184.216.34", "64:ff9b:1::1"]),
        ("sixtofour.allowed.example", vec!["93.184.216.34", "2002:a9fe:a9fe::1"]),
        ("teredo.allowed.example", vec!["93.184.216.34", "2001::1"]),
        ("bench6.allowed.example", vec!["93.184.216.34", "2001:2::1"]),
        ("doc6.allowed.example", vec!["93.184.216.34", "2001:db8::1"]),
        ("doc6-new.allowed.example", vec!["93.184.216.34", "3fff::1"]),
        ("mapped-imds.allowed.example", vec!["93.184.216.34", "::ffff:169.254.169.254"]),
        ("mapped-loopback.allowed.example", vec!["93.184.216.34", "::ffff:127.0.0.1"]),
    ] {
        answers.insert(k.to_string(), v.into_iter().map(String::from).collect());
    }
    let p = dns_policy(&[], answers);

    for host in ["dual-v4-first", "dual-v6-first", "v6-only", "v6-multi"] {
        let u = format!("https://{host}.allowed.example/");
        p.check_url(&u).await.expect(&format!("{u} should be allowed"));
    }

    for host in [
        "ula", "linklocal", "loopback6", "nat64", "nat64-local",
        "sixtofour", "teredo", "bench6", "doc6", "doc6-new",
        "mapped-imds", "mapped-loopback",
    ] {
        let u = format!("https://{host}.allowed.example/");
        let err = p.check_url(&u).await.expect_err(&format!("{u} must be denied"));
        assert!(err.contains("egress denied"), "{u}: {err}");
    }

    // Literal public IPv6 URLs require explicit ScopeCIDRs.
    let lit_err = p
        .check_url("https://[2600:9000:2091:e400:1c:2adc:4dc0:93a1]/")
        .await
        .expect_err("literal public IPv6 without ScopeCIDRs must be denied");
    assert!(lit_err.contains("egress denied"));

    // resolve_and_check prefers IPv4 over IPv6 even when AAAA comes first, and falls back to allowed IPv6.
    assert_eq!(
        p.resolve_and_check("dual-v6-first.allowed.example").await.unwrap().to_string(),
        "93.184.216.34"
    );
    assert_eq!(
        p.resolve_and_check("v6-only.allowed.example").await.unwrap().to_string(),
        "2600:9000:2091:e400:1c:2adc:4dc0:93a1"
    );
    assert_eq!(
        p.resolve_and_check("badv4-goodv6.allowed.example").await.unwrap().to_string(),
        "2600:9000:2091:e400:1c:2adc:4dc0:93a1"
    );
    assert_eq!(
        p.resolve_and_check("v6-multi.allowed.example").await.unwrap().to_string(),
        "2600:9000:2091:e400:1c:2adc:4dc0:93a1"
    );

    // Never overrides both default-allowed public IPv6 and explicit ScopeCIDRs.
    let mut never_ans = HashMap::new();
    never_ans.insert(
        "never6.allowed.example".into(),
        vec!["2600:9000:2091:e400:1c:2adc:4dc0:93a1".into()],
    );
    let mut with_never = dns_policy(&["2600:9000::/32"], never_ans);
    with_never.never = vec!["2600:9000::/32".parse().unwrap()];
    assert!(with_never.check_url("https://never6.allowed.example/").await.is_err());
    assert!(with_never.resolve_and_check("never6.allowed.example").await.is_err());
}

#[tokio::test]
async fn test_host_in_scope_preserves_never_prefixes() {
    let mut p = EgressPolicy::new(
        "task",
        &["owned.invalid".to_string()],
        &["0.0.0.0/0".to_string()],
        None,
    )
    .unwrap();
    p.never = vec!["10.0.0.0/8".parse().unwrap()];
    let mut ans = HashMap::new();
    ans.insert("owned.invalid".into(), vec!["10.1.2.3".into()]);
    p.resolver = Some(table_resolver(ans));

    assert!(!p.host_in_scope("10.1.2.3"));
    assert!(p.host_in_scope("198.51.100.1"));
    for host in ["10.1.2.3", "owned.invalid"] {
        assert!(p.resolve_and_check(host).await.is_err(), "dial allowed {host}");
        assert!(p.check_url(&format!("http://{host}/")).await.is_err(), "URL allowed {host}");
    }
}

fn bracket_ip(h: &str) -> String {
    if let Ok(IpAddr::V6(_)) = h.parse::<IpAddr>() {
        format!("[{h}]")
    } else {
        h.to_string()
    }
}

#[tokio::test]
async fn test_egress_policy_nat64_and_mapped_forms() {
    let refused = [
        "64:ff9b::7f00:1",
        "64:ff9b::127.0.0.1",
        "64:FF9B::7F00:1",
        "0064:ff9b:0000:0000:0000:0000:7f00:0001",
        "64:ff9b::",
        "64:ff9b::a00:1",
        "64:ff9b::ac10:1",
        "64:ff9b::c0a8:101",
        "64:ff9b::6440:1",
        "64:ff9b::a9fe:a9fe",
        "64:ff9b::a83f:8110",
        "64:ff9b::6464:64c8",
        "64:ff9b::e000:1",
        "64:ff9b::ffff:ffff",
        "::ffff:127.0.0.1",
        "::ffff:a9fe:a9fe",
        "::ffff:10.0.0.1",
    ];
    let allowed = [
        "64:ff9b::cb00:710a",
        "64:ff9b::1:0:0",
        "64:ff9a:ffff:ffff:ffff:ffff:7f00:1",
        "2001:db8::1",
    ];

    struct Case<'a> {
        name: &'a str,
        cidrs: &'a [&'a str],
        never: &'a [&'a str],
        allowed: &'a [&'a str],
        refused: &'a [&'a str],
    }

    let cases = [
        Case {
            name: "::/0",
            cidrs: &["::/0"],
            never: &[],
            allowed: &allowed,
            refused: &refused,
        },
        Case {
            name: "64:ff9b::/96",
            cidrs: &["64:ff9b::/96"],
            never: &[],
            allowed: &["64:ff9b::cb00:710a"],
            refused: &refused,
        },
        Case {
            name: "IPv4 scope",
            cidrs: &["::/0", "10.0.0.0/8"],
            never: &[],
            allowed: &["::ffff:10.0.0.1", "10.0.0.1", "64:ff9b::cb00:710a"],
            refused: &["64:ff9b::a00:1", "64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "64:ff9b::ac10:1", "127.0.0.1"],
        },
        Case {
            name: "NAT64 scope",
            cidrs: &["64:ff9b::a00:0/104", "64:ff9b::a9fe:a9fe/128", "64:ff9b::cb00:7100/120"],
            never: &[],
            allowed: &["64:ff9b::cb00:710a"],
            refused: &["64:ff9b::a00:1", "64:ff9b::a9fe:a9fe", "10.0.0.1"],
        },
        Case {
            name: "never",
            cidrs: &["::/0", "169.254.0.0/16", "198.51.100.0/24"],
            never: &["169.254.0.0/16", "198.51.100.0/24"],
            allowed: &["64:ff9b::cb00:710a"],
            refused: &["64:ff9b::a9fe:a9fe", "169.254.169.254", "64:ff9b::c633:6407", "198.51.100.7"],
        },
        Case {
            name: "IPv4 only",
            cidrs: &["10.0.0.0/8", "203.0.113.0/24"],
            never: &[],
            allowed: &["10.0.0.1", "203.0.113.10", "::ffff:203.0.113.10"],
            refused: &["127.0.0.1", "169.254.169.254", "192.168.1.1", "100.64.0.1", "64:ff9b::a00:1", "64:ff9b::cb00:710a"],
        },
    ];

    for c in cases {
        let cidrs: Vec<String> = c.cidrs.iter().map(|s| s.to_string()).collect();
        let mut p = EgressPolicy::new("nat64", &[], &cidrs, None).unwrap();
        for n in c.never {
            p.never.push(n.parse().unwrap());
        }
        for h in c.allowed {
            p.resolve_and_check(h)
                .await
                .expect(&format!("{}: resolve_and_check({h}) want allowed", c.name));
            p.check_url(&format!("http://{}/", bracket_ip(h)))
                .await
                .expect(&format!("{}: check_url({h}) want allowed", c.name));
        }
        for h in c.refused {
            assert!(
                p.resolve_and_check(&bracket_ip(h)).await.is_err(),
                "{}: resolve_and_check({h}) want denied",
                c.name
            );
            assert!(
                p.check_url(&format!("http://{}:8080/", bracket_ip(h)))
                    .await
                    .is_err(),
                "{}: check_url({h}) want denied",
                c.name
            );
        }
    }
}

#[tokio::test]
async fn test_egress_policy_nat64_answers_and_dial_pinned() {
    let mut answers = HashMap::new();
    answers.insert("private.allowed.example".into(), vec!["64:ff9b::a00:7".into()]);
    answers.insert("imds.allowed.example".into(), vec!["64:ff9b::a9fe:a9fe".into()]);
    answers.insert("public.allowed.example".into(), vec!["64:ff9b::cb00:710a".into()]);
    answers.insert(
        "mixed.allowed.example".into(),
        vec!["64:ff9b::a9fe:a9fe".into(), "64:ff9b::cb00:710a".into()],
    );
    answers.insert(
        "v4mixed.allowed.example".into(),
        vec!["64:ff9b::a00:7".into(), "203.0.113.10".into()],
    );

    let mut p = dns_policy(&["::/0"], answers.clone());
    for h in ["private", "imds"] {
        let host = format!("{h}.allowed.example");
        assert!(p.resolve_and_check(&host).await.is_err());
        assert!(p.check_url(&format!("https://{host}/")).await.is_err());
    }
    assert_eq!(
        p.resolve_and_check("public.allowed.example").await.unwrap().to_string(),
        "64:ff9b::cb00:710a"
    );
    p.check_url("https://public.allowed.example/").await.unwrap();

    // resolve_and_check picks the allowed answer; check_url pins nothing and refuses mixed.
    assert_eq!(
        p.resolve_and_check("mixed.allowed.example").await.unwrap().to_string(),
        "64:ff9b::cb00:710a"
    );
    assert!(p.check_url("https://mixed.allowed.example/").await.is_err());
    assert_eq!(
        p.resolve_and_check("v4mixed.allowed.example").await.unwrap().to_string(),
        "203.0.113.10"
    );
    assert!(p.check_url("https://v4mixed.allowed.example/").await.is_err());

    // Without IPv6 scope a NAT64 answer stays denied.
    let p_no_v6 = dns_policy(&[], answers);
    assert!(p_no_v6.resolve_and_check("public.allowed.example").await.is_err());

    // dial_pinned must never invoke dialer for refused NAT64 / private targets.
    let dialled = Arc::new(Mutex::new(Vec::<String>::new()));
    let dialled_c = Arc::clone(&dialled);
    p.dialer = Some(Arc::new(move |sa| {
        let dialled_c = Arc::clone(&dialled_c);
        Box::pin(async move {
            dialled_c.lock().unwrap().push(sa.to_string());
            Err("mock dial".to_string())
        })
    }));
    for h in [
        "64:ff9b::a9fe:a9fe",
        "[64:ff9b::7f00:1]",
        "64:ff9b::169.254.169.254",
        "private.allowed.example",
    ] {
        assert!(p.dial_pinned(h, 443, "test").await.is_err());
    }
    assert!(dialled.lock().unwrap().is_empty(), "dialer must not be called for refused targets");
}
