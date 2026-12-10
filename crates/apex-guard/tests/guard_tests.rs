use apex_guard::{
    Guard, HookEvent, NullInterceptDb, TARGET_APPROVAL_PENDING, TargetGate, block_message,
    target_block_message,
};
use apex_intercept::{
    Completer, Decision, InterceptContext, InterceptRule, Interceptor, Reviewer,
    StatefulTargetGuard, TARGET_DENIED, TARGET_GATE_UNAVAILABLE, TARGET_RESOLVE_FAILED,
    TARGET_RULE_BLOCKED, TARGET_TOO_MANY, TargetRequest, TargetResult, TargetScope,
    prompt::ReviewInput,
};
use async_trait::async_trait;
use chrono::{TimeZone, Utc};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn gate_on(task_id: &str, wait_bound: Duration) -> InterceptContext {
    InterceptContext::default().with_target_scope(TargetScope {
        task_id: task_id.to_string(),
        wait_bound,
        enabled: Some(Arc::new(|| true)),
        ..Default::default()
    })
}

async fn pre(g: &Guard, ctx: &InterceptContext, tool: &str, input: &str) -> (bool, String) {
    let res = g
        .pre_tool_use(
            ctx,
            HookEvent {
                tool_name: tool.to_string(),
                input: input.as_bytes().to_vec(),
                ..Default::default()
            },
        )
        .await;
    (res.decision == "block", res.message)
}

struct FakeGate {
    checks: AtomicUsize,
    asked: Mutex<Vec<Vec<TargetRequest>>>,
    check_fn: Box<dyn Fn(usize) -> (Vec<TargetRequest>, TargetResult) + Send + Sync>,
    request_fn: Box<dyn Fn(usize, &[TargetRequest]) -> TargetResult + Send + Sync>,
}

impl FakeGate {
    fn new(
        check_fn: impl Fn(usize) -> (Vec<TargetRequest>, TargetResult) + Send + Sync + 'static,
        request_fn: impl Fn(usize, &[TargetRequest]) -> TargetResult + Send + Sync + 'static,
    ) -> Self {
        Self {
            checks: AtomicUsize::new(0),
            asked: Mutex::new(Vec::new()),
            check_fn: Box::new(check_fn),
            request_fn: Box::new(request_fn),
        }
    }
}

#[async_trait]
impl TargetGate for FakeGate {
    async fn check_targets(
        &self,
        _ctx: &InterceptContext,
        _scope: &TargetScope,
        _tool_name: &str,
        _input: &[u8],
    ) -> (Vec<TargetRequest>, TargetResult) {
        let n = self.checks.fetch_add(1, Ordering::SeqCst) + 1;
        (self.check_fn)(n)
    }

    async fn request_targets(
        &self,
        _ctx: &InterceptContext,
        _scope: &TargetScope,
        _tool_name: &str,
        _input: &[u8],
        targets: &[TargetRequest],
        _ask: Option<&Decision>,
    ) -> TargetResult {
        self.asked.lock().unwrap().push(targets.to_vec());
        let n = self.asked.lock().unwrap().len();
        (self.request_fn)(n, targets)
    }
}

fn unpinned_once(pass: usize) -> (Vec<TargetRequest>, TargetResult) {
    if pass == 1 {
        (
            vec![TargetRequest {
                host: "app.example.com".to_string(),
                port: 443,
                ..Default::default()
            }],
            TargetResult::default(),
        )
    } else {
        (Vec::new(), TargetResult::default())
    }
}

#[tokio::test]
async fn test_pre_tool_use_passthrough_and_audit() {
    let g = Guard::new();
    let hooks = g.hooks();
    let ctx = InterceptContext::default();

    for (tool, input) in [
        ("Bash", r#"{"command":"ls -la"}"#),
        ("Bash", r#"{"command":"rm -rf /"}"#),
        ("Read", r#"{"path":"/etc/passwd"}"#),
    ] {
        let res = hooks.pre_tool_use(&ctx, tool, input.as_bytes()).await;
        assert_ne!(res.decision, "block");
    }
    assert_eq!(g.audit().len(), 3);

    let _ = hooks
        .post_tool_use(&ctx, "Bash", b"{}", b"HTTP 403 Forbidden WAF", false)
        .await;
    let _ = hooks
        .post_tool_use(&ctx, "Bash", b"{}", b"exit 1", true)
        .await;
    let _ = hooks
        .post_tool_use(&ctx, "Bash", b"{}", b"ok", false)
        .await;
    let attr = g.attributions();
    assert_eq!(attr.get("blocked").copied(), Some(1));
    assert_eq!(attr.get("error").copied(), Some(1));
    assert_eq!(attr.get("ok").copied(), Some(1));
}

#[tokio::test]
async fn test_pre_tool_use_audit_is_final_decision() {
    let ic = Arc::new(Interceptor::new(Arc::new(NullInterceptDb)));
    ic.set_rules_for_test(vec![InterceptRule {
        id: 1,
        name: "deny rm".to_string(),
        enabled: true,
        priority: 50,
        match_target: "tool_input".to_string(),
        match_type: "string".to_string(),
        pattern: "rm -rf".to_string(),
        action: "deny".to_string(),
        message: "destructive".to_string(),
        ..Default::default()
    }]);
    let g = Guard::new_with_interceptor(ic);
    let ctx = InterceptContext::default();

    let (block, msg) = pre(&g, &ctx, "Bash", r#"{"command":"rm -rf /tmp/x"}"#).await;
    assert!(block);
    assert!(msg.contains("destructive"));
    assert!(msg.contains("[APEX platform control, not target defense]"));

    let audit = g.audit();
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].action, "block");
    assert_eq!(audit[0].command, "rm -rf /tmp/x");
}

#[tokio::test]
async fn test_argv_allow_keeps_deny_and_target_gate() {
    let ic = Arc::new(Interceptor::new(Arc::new(NullInterceptDb)));
    ic.set_rules_for_test(vec![
        InterceptRule {
            id: 1,
            name: "no force flag".to_string(),
            enabled: true,
            priority: 50,
            match_target: "tool_input".to_string(),
            match_type: "string".to_string(),
            pattern: "--force".to_string(),
            action: "deny".to_string(),
            message: "force push is forbidden".to_string(),
            ..Default::default()
        },
        InterceptRule {
            id: 2,
            name: "argv allow curl".to_string(),
            enabled: true,
            priority: -1000,
            match_target: "tool_input".to_string(),
            match_type: "argv".to_string(),
            pattern: r#"["curl"]"#.to_string(),
            action: "allow".to_string(),
            ..Default::default()
        },
        InterceptRule {
            id: 3,
            name: "argv allow whois".to_string(),
            enabled: true,
            priority: -1000,
            match_target: "tool_input".to_string(),
            match_type: "argv".to_string(),
            pattern: r#"["whois"]"#.to_string(),
            action: "allow".to_string(),
            ..Default::default()
        },
    ]);

    let g = Guard::new_with_interceptor(ic);
    let gate = Arc::new(FakeGate::new(unpinned_once, |_, _| TargetResult {
        code: TARGET_DENIED.to_string(),
        host: "app.example.com".to_string(),
        port: 443,
        reason: "the request was denied".to_string(),
        ..Default::default()
    }));
    g.set_gate(Some(gate.clone()));
    let ctx = gate_on("7", Duration::from_secs(60));

    let (block, msg) = pre(&g, &ctx, "Bash", r#"{"command":"whois --force 10.0.0.1"}"#).await;
    assert!(block);
    assert!(msg.contains("force push is forbidden"));
    assert_eq!(gate.checks.load(Ordering::SeqCst), 0);

    let (block, msg) = pre(&g, &ctx, "Bash", r#"{"command":"curl https://app.example.com/"}"#).await;
    assert!(block);
    assert!(msg.contains(TARGET_DENIED));
    assert_eq!(gate.checks.load(Ordering::SeqCst), 1);
    assert_eq!(gate.asked.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn test_rule_match_does_not_call_judge() {
    struct CountingJudge(Arc<AtomicUsize>);
    #[async_trait]
    impl Completer for CountingJudge {
        async fn complete(
            &self,
            _ctx: &InterceptContext,
            _profile_id: i64,
            _system: &str,
            _user: &str,
        ) -> Result<(String, i64), String> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok((String::new(), 0))
        }
    }
    #[async_trait]
    impl Reviewer for CountingJudge {
        async fn review(
            &self,
            _ctx: &InterceptContext,
            _profile_id: i64,
            _prompt: &str,
            _input: ReviewInput,
        ) -> Result<Decision, String> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(Decision {
                action: "allow".to_string(),
                ..Default::default()
            })
        }
    }

    let ic = Arc::new(Interceptor::new(Arc::new(NullInterceptDb)));
    ic.set_rules_for_test(vec![
        InterceptRule {
            id: 1,
            name: "deny marker".to_string(),
            enabled: true,
            priority: 50,
            match_target: "tool_input".to_string(),
            match_type: "string".to_string(),
            action: "deny".to_string(),
            pattern: "deny-marker".to_string(),
            message: "denied by rule".to_string(),
            ..Default::default()
        },
        InterceptRule {
            id: 2,
            name: "allow marker".to_string(),
            enabled: true,
            priority: 40,
            match_target: "tool_input".to_string(),
            match_type: "string".to_string(),
            action: "allow".to_string(),
            pattern: "allow-marker".to_string(),
            ..Default::default()
        },
    ]);
    let calls = Arc::new(AtomicUsize::new(0));
    let cj = Arc::new(CountingJudge(Arc::clone(&calls)));
    ic.set_completer(Some(cj.clone()));
    ic.set_reviewer(Some(cj));

    let g = Guard::new_with_interceptor(ic);
    let ctx = InterceptContext::default();
    let (block, _) = pre(&g, &ctx, "Bash", r#"{"command":"echo deny-marker"}"#).await;
    assert!(block);
    let (block, msg) = pre(&g, &ctx, "Bash", r#"{"command":"echo allow-marker"}"#).await;
    assert!(!block, "allow rule blocked: {msg}");
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn test_target_only_guard_skips_user_rules_and_applies_builtin_deny() {
    let ic = Arc::new(Interceptor::new(Arc::new(NullInterceptDb)));
    ic.set_rules_for_test(vec![
        InterceptRule {
            id: 1,
            name: "user deny".to_string(),
            enabled: true,
            priority: 50,
            match_target: "tool_input".to_string(),
            match_type: "string".to_string(),
            pattern: "user-secret".to_string(),
            action: "deny".to_string(),
            message: "user denied".to_string(),
            ..Default::default()
        },
        InterceptRule {
            id: 2,
            name: "[built-in] builtin deny".to_string(),
            enabled: true,
            priority: 90,
            match_target: "tool_input".to_string(),
            match_type: "string".to_string(),
            pattern: "rm -rf /".to_string(),
            action: "deny".to_string(),
            message: "builtin denied".to_string(),
            ..Default::default()
        },
    ]);

    let g = Guard::new_target_only(ic);
    let ctx = InterceptContext::default();
    let (block, _) = pre(&g, &ctx, "Bash", r#"{"command":"echo user-secret"}"#).await;
    assert!(!block, "target-only guard must skip user rules");
    assert!(g.audit().is_empty(), "target-only guard records blocks only");

    let (block, msg) = pre(&g, &ctx, "Bash", r#"{"command":"rm -rf /"}"#).await;
    assert!(block, "target-only guard must enforce built-in deny rules");
    assert!(msg.contains("builtin denied"));
    assert_eq!(g.audit().len(), 1);
    assert_eq!(g.audit()[0].action, "block");
}

#[tokio::test]
async fn test_deny_and_target_block_reasons_are_capped() {
    let long_reason = "x".repeat(5000);
    let msg = block_message(&long_reason);
    assert!(msg.contains("…(truncated)"));
    assert!(msg.len() < 4200);

    let short = block_message("short reason");
    assert!(!short.contains("truncated"));
    assert!(short.contains("short reason"));

    let tmsg = target_block_message(&TargetResult {
        code: TARGET_DENIED.to_string(),
        host: "app.example.com".to_string(),
        port: 443,
        reason: long_reason,
        ..Default::default()
    });
    assert!(tmsg.contains("…(truncated)"));
    assert!(tmsg.contains("app.example.com:443"));
    assert!(tmsg.contains(TARGET_DENIED));
}

#[tokio::test]
async fn test_target_block_messages_cover_all_codes() {
    for code in [
        TARGET_APPROVAL_PENDING,
        TARGET_DENIED,
        TARGET_RESOLVE_FAILED,
        TARGET_RULE_BLOCKED,
        TARGET_TOO_MANY,
        TARGET_GATE_UNAVAILABLE,
    ] {
        let msg = target_block_message(&TargetResult {
            code: code.to_string(),
            host: "10.0.0.1".to_string(),
            port: 80,
            reason: "blocked".to_string(),
            ..Default::default()
        });
        assert!(msg.contains(code), "{code}: {msg}");
        assert!(msg.contains("10.0.0.1:80"), "{code}: {msg}");
    }
}

#[tokio::test]
async fn test_execute_extra_tool_stricter_decision_wins() {
    let ic = Arc::new(Interceptor::new(Arc::new(NullInterceptDb)));
    ic.set_rules_for_test(vec![
        InterceptRule {
            id: 1,
            name: "allow wrapper".to_string(),
            enabled: true,
            priority: 10,
            match_target: "tool_name".to_string(),
            match_type: "string".to_string(),
            pattern: "ExecuteExtraTool".to_string(),
            action: "allow".to_string(),
            ..Default::default()
        },
        InterceptRule {
            id: 2,
            name: "deny inner".to_string(),
            enabled: true,
            priority: 20,
            match_target: "tool_name".to_string(),
            match_type: "string".to_string(),
            pattern: "danger_tool".to_string(),
            action: "deny".to_string(),
            message: "inner blocked".to_string(),
            ..Default::default()
        },
    ]);
    let g = Guard::new_with_interceptor(ic);
    let ctx = InterceptContext::default();
    let (block, msg) = pre(
        &g,
        &ctx,
        "ExecuteExtraTool",
        r#"{"tool_name":"danger_tool","params":{}}"#,
    )
    .await;
    assert!(block);
    assert!(msg.contains("inner blocked"));
}

#[tokio::test]
async fn test_target_request_loop_is_bounded_to_three_passes() {
    let ic = Arc::new(Interceptor::new(Arc::new(NullInterceptDb)));
    let g = Guard::new_with_interceptor(ic);
    let gate = Arc::new(FakeGate::new(
        |_| {
            (
                vec![TargetRequest {
                    host: "changing.example.com".to_string(),
                    port: 443,
                    ..Default::default()
                }],
                TargetResult::default(),
            )
        },
        |_, _| TargetResult::default(),
    ));
    g.set_gate(Some(gate.clone()));
    let ctx = gate_on("9", Duration::from_secs(60));
    let (block, msg) = pre(&g, &ctx, "WebFetch", r#"{"url":"https://changing.example.com"}"#).await;
    assert!(block);
    assert!(msg.contains(TARGET_APPROVAL_PENDING));
    assert!(msg.contains("3 approval rounds"));
    assert_eq!(gate.asked.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn test_guard_pre_post_hooks_refresh_stateful_lease_heartbeat() {
    let now = Arc::new(Mutex::new(Utc.with_ymd_and_hms(2026, 11, 27, 22, 0, 0).unwrap()));
    let sg = Arc::new(StatefulTargetGuard::new());
    let now_c = Arc::clone(&now);
    sg.set_clock(Arc::new(move || *now_c.lock().unwrap()));
    sg.record_baseline("task-g", "api.lab.local");
    let (ok, _) = sg.acquire_mutation_lease("task-g", "api.lab.local", 10);
    assert!(ok);

    let g = Guard::new();
    let ctx = InterceptContext::default()
        .with_stateful_guard(Arc::clone(&sg))
        .with_stateful_actor("task-g", 10);

    *now.lock().unwrap() += chrono::Duration::seconds(250);
    let res = g
        .pre_tool_use(
            &ctx,
            HookEvent {
                tool_name: "WebFetch".to_string(),
                input: br#"{"url":"https://api.lab.local/health"}"#.to_vec(),
                ..Default::default()
            },
        )
        .await;
    assert_ne!(res.decision, "block");
    let sts = sg.lease_statuses("task-g", "api.lab.local");
    assert_eq!(sts.len(), 1);
    assert_eq!(sts[0].last_heartbeat_age_seconds, 0);
    assert_eq!(sts[0].age_seconds, 250);

    *now.lock().unwrap() += chrono::Duration::seconds(200);
    g.post_tool_use(
        &ctx,
        HookEvent {
            tool_name: "Bash".to_string(),
            input: br#"{"command":"sleep 1"}"#.to_vec(),
            is_error: true,
            ..Default::default()
        },
    )
    .await;
    let sts = sg.lease_statuses("task-g", "api.lab.local");
    assert_eq!(sts.len(), 1);
    assert_eq!(sts[0].last_heartbeat_age_seconds, 0);
    assert_eq!(sts[0].age_seconds, 450);
    assert!(!sts[0].stale);
}
