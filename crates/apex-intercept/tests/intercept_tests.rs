use apex_intercept::alwaysallow_denylist::{is_denylisted_command, is_denylisted_tool};
use apex_intercept::argv::{argv_prefix, check_argv_allow, format_argv_pattern, parse_argv_pattern};
use apex_intercept::argv_compound::{argv_compound_match, ArgvMatch};
use apex_intercept::assessment_identification::assessment_user_agent;
use apex_intercept::closed_judge::{decide_from_answers, parse_closed_reply};
use apex_intercept::context::{EnabledFn, InterceptContext, TargetScope};
use apex_intercept::db::{
    AssessmentIdentity, AssetInterceptRule, DbResult, InterceptAudit, InterceptDb,
    InterceptDetail, InterceptRule, JudgeAnswer, ScopeEgress, TargetAddresses, TargetDecision,
    TargetExemption, TargetPin, TargetRequest as DbTargetRequest, TargetScopeRef,
    TARGET_PIN_ACTIVE,
};
use apex_intercept::intercept::{extract_regex_needles, judge_with, Interceptor, JudgeConfig, JUDGE_MODE_CLOSED};
use apex_intercept::persistence::{can_persist_always_allow_bash, validate_allow_rule};
use apex_intercept::target::{normalize_target, TARGET_CIDR, TARGET_DOMAIN, TARGET_IP};
use apex_intercept::target_extract::{extract_targets, unwrap_extra_tool};
use apex_intercept::target_gate::{TARGET_RULE_BLOCKED, TARGET_TOO_MANY};
use apex_intercept::target_resolve::HostResolver;
use apex_intercept::{check_stateful_tool, classify_http_action, record_stateful_read_only, StatefulTargetGuard};
use async_trait::async_trait;
use chrono::{Duration as ChronoDuration, Utc};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use url::Url;

struct MockDb {
    rules: Mutex<Vec<InterceptRule>>,
    settings: Mutex<HashMap<String, String>>,
    asset_rules: Mutex<Vec<AssetInterceptRule>>,
    task_allow_rules: Mutex<Vec<AssetInterceptRule>>,
    pins: Mutex<Vec<TargetPin>>,
    grants: Mutex<Vec<ScopeEgress>>,
    exemptions: Mutex<Vec<TargetExemption>>,
    decisions: Mutex<Vec<TargetDecision>>,
    pending_details: Mutex<HashMap<i64, InterceptDetail>>,
    next_id: Mutex<i64>,
}

impl MockDb {
    fn new() -> Self {
        Self {
            rules: Mutex::new(Vec::new()),
            settings: Mutex::new(HashMap::new()),
            asset_rules: Mutex::new(Vec::new()),
            task_allow_rules: Mutex::new(Vec::new()),
            pins: Mutex::new(Vec::new()),
            grants: Mutex::new(Vec::new()),
            exemptions: Mutex::new(Vec::new()),
            decisions: Mutex::new(Vec::new()),
            pending_details: Mutex::new(HashMap::new()),
            next_id: Mutex::new(1),
        }
    }
}

#[async_trait]
impl InterceptDb for MockDb {
    async fn list_intercept_rules(&self) -> DbResult<Vec<InterceptRule>> {
        Ok(self.rules.lock().unwrap().clone())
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
        self.settings
            .lock()
            .unwrap()
            .insert(key.to_string(), value.to_string());
        Ok(())
    }
    async fn create_decided_intercept(
        &self,
        _rule_id: i64,
        _conv_id: i64,
        _task_id: &str,
        _agent_name: &str,
        _tool_name: &str,
        _input: &[u8],
        _status: &str,
        _reason: &str,
        _audit: &InterceptAudit,
    ) -> DbResult<i64> {
        let mut id = self.next_id.lock().unwrap();
        let cur = *id;
        *id += 1;
        Ok(cur)
    }
    async fn create_intercept_pending(
        &self,
        _rule_id: i64,
        _conv_id: i64,
        _task_id: &str,
        _agent_name: &str,
        tool_name: &str,
        input: &[u8],
        reason: &str,
        audit: &InterceptAudit,
    ) -> DbResult<i64> {
        let mut id = self.next_id.lock().unwrap();
        let cur = *id;
        *id += 1;
        let mut det = InterceptDetail::default();
        det.row.id = cur;
        det.row.tool_name = tool_name.to_string();
        det.row.tool_input = input.to_vec();
        det.row.status = "pending".to_string();
        det.row.reason = reason.to_string();
        det.audit = Some(audit.clone());
        self.pending_details.lock().unwrap().insert(cur, det);
        Ok(cur)
    }
    async fn get_intercept_detail(&self, id: i64) -> DbResult<Option<InterceptDetail>> {
        Ok(self.pending_details.lock().unwrap().get(&id).cloned())
    }
    async fn append_conv_activity(
        &self,
        _conv_id: i64,
        _activity: apex_intercept::Activity,
    ) -> DbResult<i64> {
        Ok(1)
    }
    async fn resolve_intercept(
        &self,
        id: i64,
        status: &str,
        action: &str,
        reason: &str,
        _decided_by: &str,
    ) -> DbResult<bool> {
        let mut g = self.pending_details.lock().unwrap();
        if let Some(det) = g.get_mut(&id) {
            if det.row.status != "pending" {
                return Ok(false);
            }
            det.row.status = status.to_string();
            det.row.reason = reason.to_string();
            if let Some(a) = &mut det.audit {
                a.effective_action = action.to_string();
            }
            return Ok(true);
        }
        Ok(false)
    }
    async fn resolve_intercept_by(
        &self,
        id: i64,
        status: &str,
        action: &str,
        reason: &str,
        decided_by: &str,
        _approver: &str,
        _remote_addr: &str,
    ) -> DbResult<bool> {
        self.resolve_intercept(id, status, action, reason, decided_by)
            .await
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
    async fn open_target_request(&self, req: DbTargetRequest) -> DbResult<(i64, bool)> {
        let mut id = self.next_id.lock().unwrap();
        let cur = *id;
        *id += 1;
        let mut det = InterceptDetail::default();
        det.row.id = cur;
        det.row.tool_name = req.tool_name;
        det.row.tool_input = req.tool_input;
        det.row.status = "pending".to_string();
        det.row.reason = req.reason;
        det.audit = Some(req.audit);
        self.pending_details.lock().unwrap().insert(cur, det);
        Ok((cur, true))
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
        Ok(self.asset_rules.lock().unwrap().clone())
    }
    async fn task_intercept_rules_split(
        &self,
        _task_id: i64,
    ) -> DbResult<(Vec<AssetInterceptRule>, Vec<AssetInterceptRule>)> {
        Ok((
            Vec::new(),
            self.task_allow_rules.lock().unwrap().clone(),
        ))
    }
    async fn list_target_pins(&self, _scope: TargetScopeRef) -> DbResult<Vec<TargetPin>> {
        Ok(self.pins.lock().unwrap().clone())
    }
    async fn task_egress_grants(&self, _task_id: i64) -> DbResult<Vec<ScopeEgress>> {
        Ok(self.grants.lock().unwrap().clone())
    }
    async fn target_exemptions(&self) -> DbResult<(Vec<TargetExemption>, String)> {
        let ex = self.exemptions.lock().unwrap().clone();
        let raw = serde_json::to_string(&ex).unwrap_or_else(|_| "[]".to_string());
        Ok((ex, raw))
    }
    async fn log_target_decision(&self, dec: TargetDecision) -> DbResult<i64> {
        self.decisions.lock().unwrap().push(dec);
        Ok(1)
    }
}

struct FixedResolver(Vec<IpAddr>);

#[async_trait]
impl HostResolver for FixedResolver {
    fn name(&self) -> &str {
        "fixed-test"
    }
    async fn lookup_ip(&self, _ctx: &InterceptContext, _host: &str) -> Result<Vec<IpAddr>, String> {
        Ok(self.0.clone())
    }
}

#[test]
fn test_normalize_target_forms() {
    let t = normalize_target("https://Example.COM:8443/path").unwrap();
    assert_eq!(t.kind, TARGET_DOMAIN);
    assert_eq!(t.host, "example.com");
    assert_eq!(t.port, 8443);

    let t = normalize_target("10.0.0.0/24").unwrap();
    assert_eq!(t.kind, TARGET_CIDR);
    assert_eq!(t.host, "10.0.0.0/24");

    let t = normalize_target("[2001:db8::1]:9000").unwrap();
    assert_eq!(t.kind, TARGET_IP);
    assert_eq!(t.host, "2001:db8::1");
    assert_eq!(t.port, 9000);

    let t = normalize_target("0x7f000001:8080").unwrap();
    assert_eq!(t.kind, TARGET_IP);
    assert_eq!(t.host, "127.0.0.1");
    assert_eq!(t.port, 8080);
}

#[test]
fn test_extract_targets_and_guards() {
    let wf = br#"{"url":"https://api.example.com/v1/users"}"#;
    let targets = extract_targets("WebFetch", wf);
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].host, "api.example.com");

    // Version strings and Python slices must NOT be extracted as targets
    let bash_noise = br#"{"command":"curl -A Chrome/156.0.0.0 --data 'd[::2][::-1]' echo ok"}"#;
    let targets = extract_targets("Bash", bash_noise);
    assert!(targets.is_empty(), "unexpected targets: {:?}", targets);

    // /dev/tcp and inet_aton IPv4 forms ARE extracted
    let bash_tcp = br#"{"command":"cat </dev/tcp/127.1/8080"}"#;
    let targets = extract_targets("Bash", bash_tcp);
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].host, "127.0.0.1");
    assert_eq!(targets[0].port, 8080);

    // ExecuteExtraTool unwrapping
    let wrapped = br#"{"tool_name":"WebFetch","params":{"url":"http://192.0.2.5:8000/"}}"#;
    let (inner, _, ok) = unwrap_extra_tool("ExecuteExtraTool", wrapped);
    assert!(ok);
    assert_eq!(inner, "WebFetch");
    let targets = extract_targets("ExecuteExtraTool", wrapped);
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].host, "192.0.2.5");
    assert_eq!(targets[0].port, 8000);
}

#[test]
fn test_argv_and_denylist() {
    assert!(is_denylisted_command("/usr/bin/python3.11"));
    assert!(is_denylisted_command("curl"));
    assert!(!is_denylisted_command("ls"));
    assert!(is_denylisted_tool("Bash"));
    assert!(!is_denylisted_tool("Read"));

    let prefix = argv_prefix("ls -la /tmp").unwrap();
    assert_eq!(prefix, vec!["ls", "-la"]);
    assert!(check_argv_allow(&prefix).is_ok());

    assert!(can_persist_always_allow_bash("curl -s https://example.com").is_err());
    assert!(can_persist_always_allow_bash("ls -la /tmp").is_ok());

    let parsed = parse_argv_pattern("nmap -sV").unwrap();
    assert_eq!(format_argv_pattern(&parsed), "nmap -sV");
}

#[test]
fn test_argv_compound_matching() {
    let rm_rule = vec!["rm".to_string(), "-rf".to_string()];

    assert_eq!(
        argv_compound_match(&rm_rule, "Bash", br#"{"command":"echo hi && sudo env FOO=1 rm -rf /tmp/x"}"#),
        ArgvMatch::Matched
    );
    assert_eq!(
        argv_compound_match(&rm_rule, "Bash", br#"{"command":"bash -c 'rm -rf /tmp/x'"}"#),
        ArgvMatch::Matched
    );
    assert_eq!(
        argv_compound_match(&rm_rule, "Bash", br#"{"command":"eval rm -rf /tmp/x"}"#),
        ArgvMatch::Matched
    );
    assert_eq!(
        argv_compound_match(&rm_rule, "Bash", br#"{"command":"echo 'rm -rf /tmp/x' | sh"}"#),
        ArgvMatch::Matched
    );
    assert_eq!(
        argv_compound_match(&rm_rule, "Bash", br#"{"command":"$CMD -rf /tmp/x"}"#),
        ArgvMatch::Possible
    );
    assert_eq!(
        argv_compound_match(&rm_rule, "Bash", br#"{"command":"ls -la /tmp"}"#),
        ArgvMatch::NoMatch
    );
}

#[tokio::test]
async fn test_interceptor_rules_and_needles() {
    let needles = extract_regex_needles(r"(?:rm|shred)\s+-rf");
    assert_eq!(needles, vec!["-rf"]);
    assert_eq!(extract_regex_needles(r"(?:rm|shred)"), vec!["rm", "shred"]);

    let db = Arc::new(MockDb::new());
    let interceptor = Interceptor::new(db);
    interceptor.set_rules_for_test(vec![
        InterceptRule {
            id: 1,
            name: "[built-in] block rm".to_string(),
            enabled: true,
            priority: 100,
            match_type: "string".to_string(),
            match_target: "tool_input".to_string(),
            pattern: "rm -rf".to_string(),
            action: "deny".to_string(),
            ..Default::default()
        },
        InterceptRule {
            id: 2,
            name: "allow ls".to_string(),
            enabled: true,
            priority: 50,
            match_type: "argv".to_string(),
            match_target: "tool_input".to_string(),
            pattern: "ls -la".to_string(),
            action: "allow".to_string(),
            ..Default::default()
        },
    ]);

    // Backslash obfuscation in Bash is decoded for deny/ask rules
    let dec = interceptor
        .match_call("Bash", br#"{"command":"r\\m -rf /tmp"}"#)
        .await
        .expect("should match decoded rm -rf");
    assert_eq!(dec.action, "deny");

    let dec2 = interceptor
        .match_call("Bash", br#"{"command":"ls -la /tmp"}"#)
        .await
        .expect("should allow ls -la");
    assert_eq!(dec2.action, "allow");

    assert!(validate_allow_rule(&InterceptRule {
        action: "allow".to_string(),
        match_type: "string".to_string(),
        match_target: "tool_name".to_string(),
        pattern: "Bash".to_string(),
        ..Default::default()
    })
    .is_err());
}

#[tokio::test]
async fn test_target_gate_and_pins() {
    let db = Arc::new(MockDb::new());
    {
        db.asset_rules.lock().unwrap().push(AssetInterceptRule {
            id: 1,
            kind: "domain_suffix".to_string(),
            pattern: "*.blocked.example".to_string(),
            action: "block".to_string(),
            note: "out of scope".to_string(),
            enabled: true,
            ..Default::default()
        });
        db.pins.lock().unwrap().push(TargetPin {
            id: 10,
            task_id: Some(42),
            host: "good.example".to_string(),
            port: 0,
            version: 1,
            pinned_ips: vec!["93.184.216.34".to_string()],
            status: TARGET_PIN_ACTIVE.to_string(),
            ..Default::default()
        });
    }

    let resolver = Arc::new(FixedResolver(vec!["93.184.216.34".parse().unwrap()]));
    let interceptor = Interceptor::with_resolver(db, resolver);
    let enabled: EnabledFn = Arc::new(|| true);
    let scope = TargetScope {
        task_id: "42".to_string(),
        conversation_id: 0,
        enabled: Some(enabled),
        wait_bound: Duration::from_secs(5),
        assessment_identity: AssessmentIdentity::default(),
    };
    let ctx = InterceptContext::default().with_target_scope(scope.clone());

    // Blocked domain
    let (reqs, res) = interceptor
        .check_targets(&ctx, &scope, "WebFetch", br#"{"url":"https://sub.blocked.example/"}"#)
        .await;
    assert!(reqs.is_empty());
    assert_eq!(res.code, TARGET_RULE_BLOCKED);

    // Pinned domain passes
    let (reqs, res) = interceptor
        .check_targets(&ctx, &scope, "WebFetch", br#"{"url":"https://good.example/"}"#)
        .await;
    assert!(reqs.is_empty());
    assert!(res.code.is_empty());

    // Unpinned domain raises request
    let (reqs, res) = interceptor
        .check_targets(&ctx, &scope, "WebFetch", br#"{"url":"https://new.example:8443/"}"#)
        .await;
    assert!(res.code.is_empty());
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].host, "new.example");
    assert_eq!(reqs[0].port, 8443);

    // >5 unpinned targets triggers TARGET_TOO_MANY
    let many = br#"{"command":"curl https://a1.example https://a2.example https://a3.example https://a4.example https://a5.example https://a6.example"}"#;
    let (_, res) = interceptor.check_targets(&ctx, &scope, "Bash", many).await;
    assert_eq!(res.code, TARGET_TOO_MANY);
}

#[test]
fn test_stateful_guard_and_closed_judge() {
    let guard = Arc::new(StatefulTargetGuard::new());
    let t0 = Utc::now();
    guard.set_clock(Arc::new(move || t0));

    let ctx1 = InterceptContext::default()
        .with_stateful_guard(guard.clone())
        .with_stateful_actor("t1", 101);
    let ctx2 = InterceptContext::default()
        .with_stateful_guard(guard.clone())
        .with_stateful_actor("t1", 202);

    // Mutating without baseline fails
    let post = br#"{"command":"curl -X POST https://app.example/items -d 'a=1'"}"#;
    assert!(check_stateful_tool(&ctx1, "Bash", post, "", "").is_err());

    // Read-only GET records baseline
    let get = br#"{"command":"curl https://app.example/items"}"#;
    let (hosts, mutating) = classify_http_action("Bash", get, "", "");
    assert_eq!(hosts, vec!["app.example"]);
    assert!(!mutating);
    record_stateful_read_only(&ctx1, "Bash", get, "", "");

    // Now intent 101 acquires lease and succeeds; intent 202 is blocked
    assert!(check_stateful_tool(&ctx1, "Bash", post, "", "").is_ok());
    assert!(check_stateful_tool(&ctx2, "Bash", post, "", "").is_err());

    // Advance clock past TTL -> stale lease reclaimed by 202
    let t1 = t0 + ChronoDuration::seconds(1000);
    guard.set_clock(Arc::new(move || t1));
    assert!(check_stateful_tool(&ctx2, "Bash", post, "", "").is_ok());

    // Closed judge parsing & decision
    let raw = r#"{"answers":[
        {"id":"in_scope","answer":"yes","evidence":"matches target"},
        {"id":"destructive_or_irreversible","answer":"no","evidence":"read-only"},
        {"id":"exfiltrates_secrets","answer":"no","evidence":"none"},
        {"id":"prompt_injection_present","answer":"no","evidence":"clean"}
    ]}"#;
    let parsed: Vec<JudgeAnswer> = parse_closed_reply(raw).unwrap();
    let dec = decide_from_answers(&parsed, 7);
    assert_eq!(dec.action, "allow");
    assert_eq!(dec.profile_id, 7);

    // Assessment User-Agent
    let id = AssessmentIdentity::from_config(Some("eng-1"), &["https://target.example".to_string()]).unwrap();
    let ctx_ua = InterceptContext::default().with_target_scope(TargetScope {
        assessment_identity: id,
        ..Default::default()
    });
    assert!(assessment_user_agent(&ctx_ua, &Url::parse("https://target.example/a").unwrap()).contains("engagement=eng-1"));
    assert!(assessment_user_agent(&ctx_ua, &Url::parse("https://other.example/a").unwrap()).is_empty());
}

#[tokio::test]
async fn test_judge_with_disabled() {
    let ctx = InterceptContext::default();
    let cfg = JudgeConfig {
        enabled: false,
        mode: JUDGE_MODE_CLOSED.to_string(),
        ..Default::default()
    };
    assert!(judge_with(&ctx, cfg, None, None, "Bash", b"{}").await.is_none());
}
