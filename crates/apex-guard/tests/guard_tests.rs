use apex_guard::{
    Guard, HookEvent, NullInterceptDb, TARGET_APPROVAL_PENDING, TargetGate, block_message,
    target_block_message,
};
use apex_intercept::{
    Activity, AssetInterceptRule, Completer, DbResult, DbTargetRequest, Decision,
    InterceptApprovalRow, InterceptAudit, InterceptContext, InterceptDb, InterceptDetail,
    InterceptRule, Interceptor, JUDGE_MODE_FREEFORM, JudgeConfig, Reviewer, ScopeEgress,
    StatefulTargetGuard, TARGET_DENIED, TARGET_GATE_UNAVAILABLE, TARGET_RESOLVE_FAILED,
    TARGET_RULE_BLOCKED, TARGET_TOO_MANY, TargetAddresses, TargetDecision, TargetExemption,
    TargetPin, TargetRequest, TargetResult, TargetScope, TargetScopeRef, prompt::ReviewInput,
};
use async_trait::async_trait;
use chrono::{TimeZone, Utc};
use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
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
    asks: Mutex<Vec<Option<Decision>>>,
    check_fn: Mutex<Box<dyn Fn(usize) -> (Vec<TargetRequest>, TargetResult) + Send + Sync>>,
    request_fn:
        Mutex<Box<dyn Fn(usize, &[TargetRequest], Option<&Decision>) -> TargetResult + Send + Sync>>,
}

impl FakeGate {
    fn new(
        check_fn: impl Fn(usize) -> (Vec<TargetRequest>, TargetResult) + Send + Sync + 'static,
        request_fn: impl Fn(usize, &[TargetRequest]) -> TargetResult + Send + Sync + 'static,
    ) -> Self {
        Self {
            checks: AtomicUsize::new(0),
            asked: Mutex::new(Vec::new()),
            asks: Mutex::new(Vec::new()),
            check_fn: Mutex::new(Box::new(check_fn)),
            request_fn: Mutex::new(Box::new(move |n, t, _| request_fn(n, t))),
        }
    }

    fn with_ask(
        check_fn: impl Fn(usize) -> (Vec<TargetRequest>, TargetResult) + Send + Sync + 'static,
        request_fn: impl Fn(usize, &[TargetRequest], Option<&Decision>) -> TargetResult
            + Send
            + Sync
            + 'static,
    ) -> Self {
        Self {
            checks: AtomicUsize::new(0),
            asked: Mutex::new(Vec::new()),
            asks: Mutex::new(Vec::new()),
            check_fn: Mutex::new(Box::new(check_fn)),
            request_fn: Mutex::new(Box::new(request_fn)),
        }
    }
}

#[async_trait]
impl TargetGate for FakeGate {
    async fn check_targets(
        &self,
        _ctx: &InterceptContext,
        scope: &TargetScope,
        _tool_name: &str,
        _input: &[u8],
    ) -> (Vec<TargetRequest>, TargetResult) {
        assert!(
            scope.enabled.as_ref().is_some_and(|f| f()),
            "the gate was reached with the gate off"
        );
        let n = self.checks.fetch_add(1, Ordering::SeqCst) + 1;
        let f = self.check_fn.lock().unwrap();
        f(n)
    }

    async fn request_targets(
        &self,
        _ctx: &InterceptContext,
        _scope: &TargetScope,
        _tool_name: &str,
        _input: &[u8],
        targets: &[TargetRequest],
        ask: Option<&Decision>,
    ) -> TargetResult {
        self.asked.lock().unwrap().push(targets.to_vec());
        self.asks.lock().unwrap().push(ask.cloned());
        let n = self.asked.lock().unwrap().len();
        let f = self.request_fn.lock().unwrap();
        f(n, targets, ask)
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

#[allow(dead_code)]
#[derive(Clone)]
struct DecidedRecord {
    rule_id: i64,
    tool_name: String,
    status: String,
    reason: String,
}

struct MemInterceptDb {
    settings: Mutex<HashMap<String, String>>,
    decided: Mutex<Vec<DecidedRecord>>,
    pending_status: Mutex<String>,
    next_id: AtomicI64,
}

impl MemInterceptDb {
    fn new() -> Self {
        Self {
            settings: Mutex::new(HashMap::new()),
            decided: Mutex::new(Vec::new()),
            pending_status: Mutex::new("allowed".to_string()),
            next_id: AtomicI64::new(1),
        }
    }

    fn set_ask_outcome(&self, status: &str) {
        *self.pending_status.lock().unwrap() = status.to_string();
    }

    fn decided_records(&self) -> Vec<DecidedRecord> {
        self.decided.lock().unwrap().clone()
    }
}

#[async_trait]
impl InterceptDb for MemInterceptDb {
    async fn list_intercept_rules(&self) -> DbResult<Vec<InterceptRule>> {
        Ok(Vec::new())
    }
    async fn get_setting(&self, key: &str) -> DbResult<Option<String>> {
        Ok(self.settings.lock().unwrap().get(key).cloned())
    }
    async fn set_setting(&self, key: &str, value: &str) -> DbResult<()> {
        self.settings
            .lock()
            .unwrap()
            .insert(key.to_string(), value.to_string());
        Ok(())
    }
    async fn get_bool(&self, key: &str, default: bool) -> bool {
        self.settings
            .lock()
            .unwrap()
            .get(key)
            .map(|v| v == "true" || v == "1")
            .unwrap_or(default)
    }
    async fn set_bool(&self, key: &str, value: bool) -> DbResult<()> {
        self.settings.lock().unwrap().insert(
            key.to_string(),
            if value { "true" } else { "false" }.to_string(),
        );
        Ok(())
    }
    async fn create_decided_intercept(
        &self,
        rule_id: i64,
        _conv_id: i64,
        _task_id: &str,
        _agent_name: &str,
        tool_name: &str,
        _input: &[u8],
        status: &str,
        reason: &str,
        _audit: &InterceptAudit,
    ) -> DbResult<i64> {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        self.decided.lock().unwrap().push(DecidedRecord {
            rule_id,
            tool_name: tool_name.to_string(),
            status: status.to_string(),
            reason: reason.to_string(),
        });
        Ok(id)
    }
    async fn create_intercept_pending(
        &self,
        rule_id: i64,
        _conv_id: i64,
        _task_id: &str,
        _agent_name: &str,
        tool_name: &str,
        _input: &[u8],
        reason: &str,
        _audit: &InterceptAudit,
    ) -> DbResult<i64> {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let status = self.pending_status.lock().unwrap().clone();
        self.decided.lock().unwrap().push(DecidedRecord {
            rule_id,
            tool_name: tool_name.to_string(),
            status,
            reason: reason.to_string(),
        });
        Ok(id)
    }
    async fn get_intercept_detail(&self, id: i64) -> DbResult<Option<InterceptDetail>> {
        let status = self.pending_status.lock().unwrap().clone();
        Ok(Some(InterceptDetail {
            row: InterceptApprovalRow {
                id,
                rule_id: None,
                conversation_id: None,
                task_id: None,
                agent_name: None,
                tool_name: String::new(),
                tool_input: Vec::new(),
                status,
                reason: String::new(),
                decided_at: None,
                created_at: Utc::now(),
                decision_source: "rule".to_string(),
                decided_by: String::new(),
                conv_title: String::new(),
                conv_agent_key: String::new(),
                rule_name: String::new(),
            },
            audit: None,
        }))
    }
    async fn append_conv_activity(&self, _conv_id: i64, _activity: Activity) -> DbResult<i64> {
        Ok(1)
    }
    async fn resolve_intercept(
        &self,
        _id: i64,
        _status: &str,
        _action: &str,
        _reason: &str,
        _decided_by: &str,
    ) -> DbResult<bool> {
        Ok(true)
    }
    async fn resolve_intercept_by(
        &self,
        _id: i64,
        _status: &str,
        _action: &str,
        _reason: &str,
        _decided_by: &str,
        _approver: &str,
        _remote_addr: &str,
    ) -> DbResult<bool> {
        Ok(true)
    }
    async fn complete_intercept(
        &self,
        _id: i64,
        _run_id: &str,
        _tool_use_id: &str,
        _status: &str,
        _output: &str,
        _truncated: bool,
    ) -> DbResult<()> {
        Ok(())
    }
    async fn target_request_key(&self, _pending_id: i64) -> DbResult<String> {
        Ok(String::new())
    }
    async fn resolve_target_request_with(
        &self,
        _pending_id: i64,
        _allowed: bool,
        _approver: &str,
        _remote_addr: &str,
        _addrs: Option<&TargetAddresses>,
    ) -> DbResult<(Option<TargetPin>, bool)> {
        Ok((None, false))
    }
    async fn open_target_request(&self, _req: DbTargetRequest) -> DbResult<(i64, bool)> {
        Ok((1, false))
    }
    async fn settle_target_request(
        &self,
        _pending_id: i64,
        _status: &str,
        _reason: &str,
    ) -> DbResult<bool> {
        Ok(true)
    }
    async fn list_asset_intercept_rules(&self) -> DbResult<Vec<AssetInterceptRule>> {
        Ok(Vec::new())
    }
    async fn task_intercept_rules_split(
        &self,
        _task_id: i64,
    ) -> DbResult<(Vec<AssetInterceptRule>, Vec<AssetInterceptRule>)> {
        Ok((Vec::new(), Vec::new()))
    }
    async fn list_target_pins(&self, _scope: TargetScopeRef) -> DbResult<Vec<TargetPin>> {
        Ok(Vec::new())
    }
    async fn task_egress_grants(&self, _task_id: i64) -> DbResult<Vec<ScopeEgress>> {
        Ok(Vec::new())
    }
    async fn target_exemptions(&self) -> DbResult<(Vec<TargetExemption>, String)> {
        Ok((Vec::new(), String::new()))
    }
    async fn log_target_decision(&self, _dec: TargetDecision) -> DbResult<i64> {
        Ok(1)
    }
}

struct FixedJudge {
    action: String,
    calls: AtomicUsize,
}

impl FixedJudge {
    fn new(action: &str) -> Self {
        Self {
            action: action.to_string(),
            calls: AtomicUsize::new(0),
        }
    }
}

#[async_trait]
impl Reviewer for FixedJudge {
    async fn review(
        &self,
        _ctx: &InterceptContext,
        _profile_id: i64,
        _prompt: &str,
        _input: ReviewInput,
    ) -> Result<Decision, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(Decision {
            action: self.action.clone(),
            message: format!("judge says {}", self.action),
            ..Default::default()
        })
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
    assert!(gate.asks.lock().unwrap()[0].is_none());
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
    let cases = [
        (
            TARGET_RESOLVE_FAILED,
            "app.example.com",
            443,
            "the platform could not resolve app.example.com (lookup timed out after 3s), so it cannot compare the address with the approved pin (v2: 203.0.113.7)",
            vec![
                "TARGET_RESOLVE_FAILED: the platform could not resolve app.example.com (lookup timed out after 3s), so it cannot compare the address with the approved pin (v2: 203.0.113.7). The call was not executed and no approval was requested.",
                "resolver failure on the platform side, not a block by the target",
                "Do not rewrite the command, switch tools or substitute an IP address",
                "Retry the same call later, or report the failure.",
            ],
        ),
        (
            TARGET_APPROVAL_PENDING,
            "app.example.com",
            443,
            "no approval within the wait bound; the request stays open",
            vec![
                "TARGET_APPROVAL_PENDING: target app.example.com:443: no approval within the wait bound; the request stays open. The call was not executed.",
                "retry the same call later",
            ],
        ),
        (
            TARGET_DENIED,
            "2001:db8::1",
            8443,
            "the request was denied",
            vec![
                "TARGET_DENIED: target [2001:db8::1]:8443: the request was denied. The call was not executed.",
                "do not retry it",
            ],
        ),
        (
            TARGET_DENIED,
            "203.0.113.0/24",
            0,
            "the request was denied",
            vec!["TARGET_DENIED: target 203.0.113.0/24: the request was denied."],
        ),
        (
            TARGET_RULE_BLOCKED,
            "app.example.gov",
            443,
            "app.example.gov:443 is blocked by an asset rule. Matched asset interception rule [Domain (fuzzy): .gov]",
            vec![
                "TARGET_RULE_BLOCKED: app.example.gov:443 is blocked by an asset rule.",
                "no approval was requested",
                "do not reach it another way",
            ],
        ),
        (
            TARGET_TOO_MANY,
            "198.51.100.1",
            0,
            "this call names 6 targets that are not approved (198.51.100.1, ...); at most 5 are requested per call",
            vec![
                "TARGET_TOO_MANY: this call names 6 targets",
                "Name fewer new targets per call.",
            ],
        ),
        (
            TARGET_GATE_UNAVAILABLE,
            "app.example.com",
            443,
            "the pins could not be read: connection refused",
            vec![
                "TARGET_GATE_UNAVAILABLE: target app.example.com:443: the pins could not be read: connection refused.",
                "failure on the platform side",
            ],
        ),
    ];

    for (code, host, port, reason, wants) in cases {
        let msg = target_block_message(&TargetResult {
            code: code.to_string(),
            host: host.to_string(),
            port,
            reason: reason.to_string(),
            ..Default::default()
        });
        assert!(
            msg.starts_with(&format!("[APEX platform control, not target defense] {code}: ")),
            "{code}: {msg}"
        );
        for want in wants {
            assert!(msg.contains(want), "{code}: {msg} missing {want}");
        }
        assert!(!msg.contains("This operation is forbidden"), "{code}: {msg}");
        assert!(!msg.ends_with(' '), "{code}: {msg}");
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
    assert_eq!(gate.checks.load(Ordering::SeqCst), 4);

    // A block found by a recheck ends the loop at once.
    let gate2 = Arc::new(FakeGate::new(
        |n| {
            if n == 1 {
                (
                    vec![TargetRequest {
                        host: "app.example.com".to_string(),
                        port: 443,
                        ..Default::default()
                    }],
                    TargetResult::default(),
                )
            } else {
                (
                    Vec::new(),
                    TargetResult {
                        code: TARGET_RESOLVE_FAILED.to_string(),
                        host: "app.example.com".to_string(),
                        port: 443,
                        reason: "the platform could not resolve app.example.com (no such host)"
                            .to_string(),
                        ..Default::default()
                    },
                )
            }
        },
        |_, _| TargetResult::default(),
    ));
    g.set_gate(Some(gate2.clone()));
    let (block, msg) = pre(&g, &ctx, "WebFetch", r#"{"url":"https://app.example.com"}"#).await;
    assert!(block);
    assert!(msg.contains(TARGET_RESOLVE_FAILED));
    assert_eq!(gate2.asked.lock().unwrap().len(), 1);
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

#[tokio::test]
async fn test_target_gate_runs_outside_enabled_tool_set() {
    let calls = [
        ("Monitor", r#"{"command":"tail -f /dev/null | nc 203.0.113.7 4444"}"#),
        ("mcp__scan__run", r#"{"target":"203.0.113.7"}"#),
        (
            "ExecuteExtraTool",
            r#"{"tool_name":"mcp__scan__run","params":{"target":"203.0.113.7"}}"#,
        ),
        ("my_custom_tool", r#"{"url":"https://app.example.com/"}"#),
        ("WebFetch", r#"{"url":"https://app.example.com/login"}"#),
    ];
    let ctx = gate_on("7", Duration::from_secs(60));
    let ic = Arc::new(Interceptor::new(Arc::new(NullInterceptDb)));
    let guards = [
        ("guard without rules", Guard::new()),
        ("target-only guard", Guard::new_target_only(ic)),
    ];

    for (name, g) in guards {
        let gate = Arc::new(FakeGate::new(|_| (Vec::new(), TargetResult::default()), |_, _| {
            TargetResult::default()
        }));
        g.set_gate(Some(gate.clone()));
        for (tool, input) in calls {
            let (block, msg) = pre(&g, &ctx, tool, input).await;
            assert!(!block, "{name}: {tool} blocked ({msg})");
        }
        assert_eq!(gate.checks.load(Ordering::SeqCst), calls.len());
        assert_eq!(gate.asked.lock().unwrap().len(), 0);

        // A block of the gate blocks the call, with the gate's own text.
        *gate.check_fn.lock().unwrap() = Box::new(|_| {
            (
                Vec::new(),
                TargetResult {
                    code: TARGET_RULE_BLOCKED.to_string(),
                    host: "203.0.113.7".to_string(),
                    reason: "203.0.113.7 is blocked by an asset rule. Matched asset interception rule [CIDR range: 203.0.113.0/24]".to_string(),
                    ..Default::default()
                },
            )
        });
        for (tool, input) in calls {
            let (block, msg) = pre(&g, &ctx, tool, input).await;
            assert!(
                block
                    && msg.starts_with(
                        "[APEX platform control, not target defense] TARGET_RULE_BLOCKED: 203.0.113.7 is blocked by an asset rule."
                    ),
                "{name}: {tool} block={block} msg={msg}"
            );
        }
        assert_eq!(gate.asked.lock().unwrap().len(), 0);

        // An unpinned target is requested, and the call runs once it is approved.
        gate.checks.store(0, Ordering::SeqCst);
        *gate.check_fn.lock().unwrap() = Box::new(unpinned_once);
        let (block, msg) = pre(&g, &ctx, "Monitor", calls[0].1).await;
        assert!(!block, "{name}: approved target still blocked: {msg}");
        assert_eq!(gate.asked.lock().unwrap().len(), 1);
        assert_eq!(gate.asked.lock().unwrap()[0][0].host, "app.example.com");
        assert!(gate.asks.lock().unwrap()[0].is_none());
        assert_eq!(gate.checks.load(Ordering::SeqCst), 2);
    }
}

#[tokio::test]
async fn test_target_only_guard_records_blocks_only() {
    let task = Guard::new();
    let _ = pre(&task, &InterceptContext::default(), "Bash", r#"{"command":"id"}"#).await;
    let before = task.audit();

    let ic = Arc::new(Interceptor::new(Arc::new(NullInterceptDb)));
    let g = Guard::new_target_only(ic);
    let gate = Arc::new(FakeGate::new(|_| (Vec::new(), TargetResult::default()), |_, _| {
        TargetResult::default()
    }));
    g.set_gate(Some(gate.clone()));
    let ctx = gate_on("7", Duration::from_secs(60));
    let calls = [
        ("Bash", r#"{"command":"curl https://app.example.com/"}"#),
        ("WebFetch", r#"{"url":"https://app.example.com/login"}"#),
        ("TodoWrite", r#"{"todos":[]}"#),
        ("add_intent", r#"{"summary":"probe https://app.example.com/"}"#),
        ("shell_send", r#"{"text":"nc 203.0.113.7 22\n"}"#),
        (
            "ExecuteExtraTool",
            r#"{"tool_name":"mcp__scan__run","params":{"target":"203.0.113.7"}}"#,
        ),
    ];
    for _ in 0..50 {
        for (tool, input) in calls {
            let (block, msg) = pre(&g, &ctx, tool, input).await;
            assert!(!block, "{tool} blocked: {msg}");
        }
    }
    // An approved call is a passing call too.
    gate.checks.store(0, Ordering::SeqCst);
    *gate.check_fn.lock().unwrap() = Box::new(unpinned_once);
    let (block, msg) = pre(&g, &ctx, "WebFetch", r#"{"url":"https://app.example.com/login"}"#).await;
    assert!(!block, "approved call blocked: {msg}");
    assert_eq!(gate.asked.lock().unwrap().len(), 1);

    // Gate off: nothing is recorded either.
    let (block, _) = pre(
        &g,
        &InterceptContext::default(),
        "WebFetch",
        r#"{"url":"https://app.example.com/login"}"#,
    )
    .await;
    assert!(!block);
    assert!(g.audit().is_empty(), "passing calls must leave audit empty");

    // One block: one entry.
    *gate.check_fn.lock().unwrap() = Box::new(|_| {
        (
            Vec::new(),
            TargetResult {
                code: TARGET_RESOLVE_FAILED.to_string(),
                host: "app.example.com".to_string(),
                port: 443,
                reason: "the platform could not resolve app.example.com (no such host)".to_string(),
                ..Default::default()
            },
        )
    });
    let (block, msg) = pre(&g, &ctx, "WebFetch", r#"{"url":"https://app.example.com/login"}"#).await;
    assert!(block);
    let audit = g.audit();
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].tool, "WebFetch");
    assert_eq!(audit[0].action, "block");
    assert_eq!(audit[0].reason, msg);
    assert!(msg.contains(TARGET_RESOLVE_FAILED));

    // Block after request: second entry.
    gate.checks.store(0, Ordering::SeqCst);
    *gate.check_fn.lock().unwrap() = Box::new(unpinned_once);
    *gate.request_fn.lock().unwrap() = Box::new(|_, _, _| TargetResult {
        code: TARGET_DENIED.to_string(),
        host: "app.example.com".to_string(),
        port: 443,
        reason: "the request was denied".to_string(),
        ..Default::default()
    });
    let (block, _) = pre(&g, &ctx, "WebFetch", r#"{"url":"https://app.example.com/login"}"#).await;
    assert!(block);
    assert_eq!(g.audit().len(), 2);
    assert_eq!(g.audit()[1].action, "block");

    // Target-only guard never counts attributions, and task's guard ring is untouched.
    g.hooks()
        .post_tool_use(&ctx, "Bash", b"{}", br#""403 forbidden""#, true)
        .await;
    assert!(g.attributions().is_empty());
    assert_eq!(task.audit(), before);
}

#[tokio::test]
async fn test_gate_off_leaves_every_branch_unchanged() {
    let db = Arc::new(MemInterceptDb::new());
    let ic = Arc::new(Interceptor::new(db.clone()));
    ic.set_rules_for_test(vec![
        InterceptRule {
            id: 1,
            name: "deny rule".to_string(),
            enabled: true,
            priority: 50,
            match_target: "tool_input".to_string(),
            match_type: "string".to_string(),
            pattern: "m-deny".to_string(),
            action: "deny".to_string(),
            message: "deny by the guard test".to_string(),
            ..Default::default()
        },
        InterceptRule {
            id: 2,
            name: "allow rule".to_string(),
            enabled: true,
            priority: 40,
            match_target: "tool_input".to_string(),
            match_type: "string".to_string(),
            pattern: "m-allow".to_string(),
            action: "allow".to_string(),
            ..Default::default()
        },
        InterceptRule {
            id: 3,
            name: "ask rule".to_string(),
            enabled: true,
            priority: 30,
            match_target: "tool_input".to_string(),
            match_type: "string".to_string(),
            pattern: "m-ask".to_string(),
            action: "ask".to_string(),
            message: "ask by the guard test".to_string(),
            ..Default::default()
        },
    ]);

    let guard = Guard::new_with_interceptor(ic);
    let gate = Arc::new(FakeGate::new(
        |_| panic!("check_targets called with gate off"),
        |_, _| panic!("request_targets called with gate off"),
    ));
    guard.set_gate(Some(gate));

    let off_contexts = [
        InterceptContext::default(),
        InterceptContext::default().with_target_scope(TargetScope {
            task_id: "7".to_string(),
            wait_bound: Duration::from_secs(60),
            enabled: None,
            ..Default::default()
        }),
        InterceptContext::default().with_target_scope(TargetScope {
            task_id: "7".to_string(),
            wait_bound: Duration::from_secs(60),
            enabled: Some(Arc::new(|| false)),
            ..Default::default()
        }),
    ];

    for ctx in &off_contexts {
        // Tools outside enabled set pass even with deny marker.
        for (tool, input) in [
            ("list_assets", r#"{"note":"m-deny"}"#),
            ("mcp__scan__run", r#"{"target":"203.0.113.7","note":"m-deny"}"#),
        ] {
            let (block, msg) = pre(&guard, ctx, tool, input).await;
            assert!(!block, "{tool} blocked: {msg}");
        }
        // No rule, judge off: passes.
        let (block, _) = pre(&guard, ctx, "Bash", r#"{"command":"curl https://app.example.com/"}"#).await;
        assert!(!block);
        // Deny: classic block message.
        let (block, msg) = pre(&guard, ctx, "Bash", r#"{"command":"curl https://app.example.com/ # m-deny"}"#).await;
        assert!(block);
        assert_eq!(msg, block_message("deny by the guard test"));
        // Allow: passes.
        let (block, _) = pre(&guard, ctx, "Bash", r#"{"command":"curl https://app.example.com/ # m-allow"}"#).await;
        assert!(!block);
        // Ask: allowed vs rejected.
        db.set_ask_outcome("allowed");
        let (block, _) = pre(&guard, ctx, "Bash", r#"{"command":"curl https://app.example.com/ # m-ask"}"#).await;
        assert!(!block);

        db.set_ask_outcome("denied");
        let (block, msg) = pre(&guard, ctx, "Bash", r#"{"command":"curl https://app.example.com/ # m-ask"}"#).await;
        assert!(block);
        assert_eq!(
            msg,
            block_message("manual approval not granted (user rejected or approval timed out)")
        );
    }
}

#[tokio::test]
async fn test_deny_rule_and_judge_deny_win_before_target_request() {
    let db = Arc::new(MemInterceptDb::new());
    let ic = Arc::new(Interceptor::new(db.clone()));
    ic.set_rules_for_test(vec![InterceptRule {
        id: 1,
        name: "deny rule".to_string(),
        enabled: true,
        priority: 50,
        match_target: "tool_input".to_string(),
        match_type: "string".to_string(),
        pattern: "deny-marker".to_string(),
        action: "deny".to_string(),
        message: "deny by the guard test".to_string(),
        ..Default::default()
    }]);

    let guard = Guard::new_with_interceptor(ic.clone());
    let gate = Arc::new(FakeGate::new(unpinned_once, |_, _| TargetResult::default()));
    guard.set_gate(Some(gate.clone()));
    let ctx = gate_on("7", Duration::from_secs(60));

    let (block, msg) = pre(&guard, &ctx, "Bash", r#"{"command":"curl https://app.example.com/ # deny-marker"}"#).await;
    assert!(block);
    assert_eq!(msg, block_message("deny by the guard test"));
    assert_eq!(gate.checks.load(Ordering::SeqCst), 0);
    assert_eq!(gate.asked.lock().unwrap().len(), 0);

    // Judge deny takes the same branch without reaching the gate.
    ic.set_judge_config(&JudgeConfig {
        enabled: true,
        mode: JUDGE_MODE_FREEFORM.to_string(),
        ..Default::default()
    })
    .await
    .unwrap();
    let judge = Arc::new(FixedJudge::new("deny"));
    ic.set_reviewer(Some(judge.clone()));

    let (block, msg) = pre(&guard, &ctx, "Bash", r#"{"command":"curl https://judged.example.com/"}"#).await;
    assert!(block);
    assert!(msg.contains("judge says deny"));
    assert!(!msg.contains("TARGET_"));
    assert_eq!(judge.calls.load(Ordering::SeqCst), 1);
    assert_eq!(gate.checks.load(Ordering::SeqCst), 0);
    assert_eq!(gate.asked.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn test_gate_block_wins_over_rule_and_judge_allow_and_ask() {
    for (by, action) in [
        ("rule", "allow"),
        ("judge", "allow"),
        ("rule", "ask"),
        ("judge", "ask"),
    ] {
        let db = Arc::new(MemInterceptDb::new());
        let ic = Arc::new(Interceptor::new(db.clone()));
        if by == "rule" {
            ic.set_rules_for_test(vec![InterceptRule {
                id: 1,
                name: format!("{action} rule"),
                enabled: true,
                priority: 50,
                match_target: "tool_input".to_string(),
                match_type: "string".to_string(),
                pattern: "marker".to_string(),
                action: action.to_string(),
                message: format!("{action} by rule"),
                ..Default::default()
            }]);
        } else {
            ic.set_rules_for_test(Vec::new());
            ic.set_judge_config(&JudgeConfig {
                enabled: true,
                mode: JUDGE_MODE_FREEFORM.to_string(),
                ..Default::default()
            })
            .await
            .unwrap();
            ic.set_reviewer(Some(Arc::new(FixedJudge::new(action))));
        }

        let guard = Guard::new_with_interceptor(ic);
        let gate = Arc::new(FakeGate::new(
            |_| {
                (
                    Vec::new(),
                    TargetResult {
                        code: TARGET_RULE_BLOCKED.to_string(),
                        host: "app.example.com".to_string(),
                        port: 443,
                        reason: "app.example.com:443 is blocked by an asset rule".to_string(),
                        ..Default::default()
                    },
                )
            },
            |_, _| panic!("request_targets must not be called on gate block"),
        ));
        guard.set_gate(Some(gate.clone()));
        let ctx = gate_on("7", Duration::from_secs(60));

        let (block, msg) = pre(
            &guard,
            &ctx,
            "Bash",
            r#"{"command":"curl https://app.example.com/blocked-path # marker"}"#,
        )
        .await;
        assert!(block, "{by} {action} was not blocked by gate");
        assert!(msg.contains(TARGET_RULE_BLOCKED), "{by} {action}: {msg}");
        assert_eq!(gate.asked.lock().unwrap().len(), 0);
        // An allow is not logged when the gate blocks the call.
        assert!(
            db.decided_records().is_empty(),
            "{by} {action}: unexpected decided rows logged"
        );
    }
}

#[tokio::test]
async fn test_rule_and_judge_allow_do_not_satisfy_gate() {
    for by in ["rule", "judge"] {
        let db = Arc::new(MemInterceptDb::new());
        let ic = Arc::new(Interceptor::new(db.clone()));
        if by == "rule" {
            ic.set_rules_for_test(vec![InterceptRule {
                id: 1,
                name: "allow rule".to_string(),
                enabled: true,
                priority: 50,
                match_target: "tool_input".to_string(),
                match_type: "string".to_string(),
                pattern: "allow-marker".to_string(),
                action: "allow".to_string(),
                ..Default::default()
            }]);
        } else {
            ic.set_rules_for_test(Vec::new());
            ic.set_judge_config(&JudgeConfig {
                enabled: true,
                mode: JUDGE_MODE_FREEFORM.to_string(),
                ..Default::default()
            })
            .await
            .unwrap();
            ic.set_reviewer(Some(Arc::new(FixedJudge::new("allow"))));
        }

        let guard = Guard::new_with_interceptor(ic);
        let gate = Arc::new(FakeGate::new(unpinned_once, |_, _| TargetResult {
            code: TARGET_DENIED.to_string(),
            host: "app.example.com".to_string(),
            port: 443,
            reason: "the request was denied".to_string(),
            ..Default::default()
        }));
        guard.set_gate(Some(gate.clone()));
        let ctx = gate_on("7", Duration::from_secs(60));

        let (block, msg) = pre(
            &guard,
            &ctx,
            "Bash",
            r#"{"command":"curl https://app.example.com/ # allow-marker"}"#,
        )
        .await;
        assert!(block, "{by} allow bypassed the gate");
        assert!(msg.contains("TARGET_DENIED: target app.example.com:443: the request was denied"));
        assert_eq!(gate.asked.lock().unwrap().len(), 1);
        assert!(gate.asks.lock().unwrap()[0].is_none());

        let records = db.decided_records();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].status, "allowed");
    }
}

#[tokio::test]
async fn test_ask_and_unpinned_target_merges_and_ask_alone_is_unchanged() {
    let db = Arc::new(MemInterceptDb::new());
    let ic = Arc::new(Interceptor::new(db.clone()));
    ic.set_rules_for_test(vec![InterceptRule {
        id: 42,
        name: "ask rule".to_string(),
        enabled: true,
        priority: 50,
        match_target: "tool_input".to_string(),
        match_type: "string".to_string(),
        pattern: "ask-marker".to_string(),
        action: "ask".to_string(),
        message: "ask by the guard test".to_string(),
        ..Default::default()
    }]);

    let guard = Guard::new_with_interceptor(ic);
    let gate = Arc::new(FakeGate::with_ask(unpinned_once, |_, _, _| TargetResult {
        code: TARGET_DENIED.to_string(),
        host: "app.example.com".to_string(),
        port: 443,
        reason: "the request was denied".to_string(),
        ..Default::default()
    }));
    guard.set_gate(Some(gate.clone()));
    let ctx = gate_on("7", Duration::from_secs(60));

    // When unpinned target + ask rule occur together, ask is passed to request_targets.
    let (block, msg) = pre(
        &guard,
        &ctx,
        "Bash",
        r#"{"command":"curl https://app.example.com/ # ask-marker"}"#,
    )
    .await;
    assert!(block);
    assert!(msg.contains(TARGET_DENIED));
    assert_eq!(gate.asked.lock().unwrap().len(), 1);
    let asks = gate.asks.lock().unwrap();
    let ask_seen = asks[0].as_ref().expect("ask should be offered");
    assert_eq!(ask_seen.rule_id, 42);
    assert_eq!(ask_seen.action, "ask");

    // When target is already pinned (no unpinned targets), classic ask runs alone.
    let gate_pinned = Arc::new(FakeGate::new(
        |_| (Vec::new(), TargetResult::default()),
        |_, _| panic!("request_targets must not run when target is pinned"),
    ));
    guard.set_gate(Some(gate_pinned.clone()));

    db.set_ask_outcome("allowed");
    let (block, _) = pre(
        &guard,
        &ctx,
        "Bash",
        r#"{"command":"curl https://app.example.com/ # ask-marker"}"#,
    )
    .await;
    assert!(!block);

    db.set_ask_outcome("denied");
    let (block, msg) = pre(
        &guard,
        &ctx,
        "Bash",
        r#"{"command":"curl https://app.example.com/ # ask-marker"}"#,
    )
    .await;
    assert!(block);
    assert_eq!(
        msg,
        block_message("manual approval not granted (user rejected or approval timed out)")
    );
}
