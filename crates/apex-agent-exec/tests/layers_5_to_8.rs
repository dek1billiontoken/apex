use std::collections::{HashMap, HashSet};
use std::io::BufReader;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};

use apex_agent_exec::core::{
    ApexCoreTool,
    ApexAssetInterceptRule, ApexAssetStore, ApexCompletionRequest,
    ApexDeferredInfo, ApexEgressPolicy, ApexExplorationStore, ApexLLMMessage, ApexLLMProvider,
    ApexPlanningSnapshot, ApexRecordFindingInput, ApexTodo, ApexTodoStatus, ApexToolContext,
    ApexUsage, KIND_FACT, KIND_FINDING, KIND_GOAL, KIND_INTENT,
};
use apex_agent_exec::layer5::bbot_ingest::parse_bbot_jsonl;
use apex_agent_exec::layer5::finding_fingerprint::{
    apex_finding_fingerprint, fingerprint_duplicate,
};
use apex_agent_exec::layer5::finding_workflow::finding_binding_off_tool_note;
use apex_agent_exec::layer5::retester::RETESTER_DEFAULT_PROMPT;
use apex_agent_exec::layer5::scan_ingest::{read_nmap_xml, ApexScanIngest};
use apex_agent_exec::layer5::triage::{build_duplicate_state, ApexTriageCandidate};
use apex_agent_exec::core::{obj_schema, str_prop, ApexSpecTool, ApexToolResult};
use apex_agent_exec::layer6::filetools::ApexConfinedFileTool;
use apex_agent_exec::layer6::network_access::network_access_tool;
use apex_agent_exec::layer6::sandbox::sandbox_scope_webfetch_check;
use apex_agent_exec::layer6::webfetch::with_web_fetch;
use apex_agent_exec::layer7::deferred::{deferred_system, render_deferred_tools_block};
use apex_agent_exec::layer7::knowledge_tool::knowledge_lookup_tool;
use apex_agent_exec::layer7::toolcatalog::{builtin_tool_seeds, builtin_tools_by_agent};
use apex_agent_exec::layer7::toolrag::{bm25_score, project_tools};
use apex_agent_exec::layer7::tools::ApexToolSet;
use apex_agent_exec::layer7::tools_creds::{list_task_credentials_tool, save_task_credential_tool};
use apex_agent_exec::layer7::tools_ghidra::validate_ghidra_filter;
use apex_agent_exec::layer8::antipoll::ApexPollLoopDetector;
use apex_agent_exec::layer8::capability::{
    reset_capability_strict_mode, set_capability_strict_mode,
};
use apex_agent_exec::layer8::chat::{
    is_orchestration_chat_agent, valid_chat_session_id, ApexChatAgent,
};
use apex_agent_exec::layer8::failloop::ApexFailLoopDetector;
use apex_agent_exec::layer8::mainagent::ApexMainAgent;
use apex_agent_exec::layer8::planner::{planner_goal_anchor, render_planner_todos, ApexPlanner};
use apex_agent_exec::layer8::planner_progress::check_planning_progress;
use apex_agent_exec::layer8::worker::{default_tools_except, worker_session_id, ApexWorker};

struct MockProvider {
    turns: Mutex<Vec<ApexLLMMessage>>,
    calls: AtomicUsize,
}

impl MockProvider {
    fn new(turns: Vec<ApexLLMMessage>) -> Self {
        Self {
            turns: Mutex::new(turns),
            calls: AtomicUsize::new(0),
        }
    }
}

impl ApexLLMProvider for MockProvider {
    fn complete(
        &self,
        _req: &ApexCompletionRequest,
    ) -> anyhow::Result<(ApexLLMMessage, String, ApexUsage)> {
        let idx = self.calls.fetch_add(1, Ordering::SeqCst);
        let turns = self.turns.lock().unwrap();
        let msg = turns.get(idx).cloned().unwrap_or_else(|| ApexLLMMessage {
            role: "assistant".to_string(),
            text: "done".to_string(),
            tool_uses: Vec::new(),
        });
        Ok((msg, "end_turn".to_string(), ApexUsage::default()))
    }
}

#[test]
fn layer5_finding_fingerprint_and_dedup() {
    let store = Arc::new(ApexExplorationStore::new(1, 10));
    let input = ApexRecordFindingInput {
        name: "SQLi in login".to_string(),
        vuln_class: "sql_injection".to_string(),
        severity: "high".to_string(),
        summary: "SQL injection on https://example.com/api/login?user=admin".to_string(),
        evidence: "error in SQL syntax".to_string(),
        asset_ids: vec![],
        intent_id: 0,
        remediation: "Use parameterized queries".to_string(),
    };
    let fp = apex_finding_fingerprint(&input);
    assert!(fp.starts_with("fp:"), "expected fp: prefix, got {}", fp);

    // No duplicate before registration
    assert!(fingerprint_duplicate(&store, 10, &input).is_none());

    // Register existing finding node with finding_id = 77
    store.insert_existing_node(apex_agent_exec::core::ApexNode {
        id: 1,
        kind: KIND_FINDING.to_string(),
        state: "confirmed".to_string(),
        worker: "worker-1".to_string(),
        payload: json!({
            "vulnclass": "sql_injection",
            "name": "SQLi in login",
            "severity": "high",
            "summary": "SQL injection on https://example.com/api/login?user=admin",
            "evidence": "error in SQL syntax",
            "status": "open"
        }),
        finding_id: 77,
        inherited: false,
        source_task_id: 0,
        anchors: vec![42],
    });

    // Now fingerprint_duplicate must hit
    let dup = fingerprint_duplicate(&store, 10, &input).expect("expected duplicate hit");
    assert_eq!(dup.finding_id, 77);
    assert_eq!(dup.fingerprint, fp);

    // And add_finding detects the duplicate without force_register
    let ts = ApexToolSet::new(Some(store.clone()), "worker-1");
    ts.set_task_id(10);
    let res = ts
        .add_finding()
        .call(
            json!({
                "vulnclass": "sql_injection",
                "name": "SQLi in login",
                "severity": "high",
                "summary": "SQL injection on https://example.com/api/login?user=admin",
                "evidence": "error in SQL syntax",
                "asset_ids": []
            }),
            None,
        )
        .unwrap();
    assert!(res.text.contains("duplicate_not_registered"));

    // Different endpoint does not collide
    let mut other = input.clone();
    other.summary = "SQL injection on https://example.com/api/search?q=1".to_string();
    assert!(fingerprint_duplicate(&store, 10, &other).is_none());
}

#[test]
fn layer5_triage_bbot_scan_and_retester() {
    let cand = ApexTriageCandidate {
        vuln_class: "xss".to_string(),
        severity: "medium".to_string(),
        name: "XSS".to_string(),
        summary: "Reflected XSS on /search?q=1".to_string(),
        ..Default::default()
    };
    let state = build_duplicate_state(&cand, &[]);
    assert!(state.contains("xss"));
    assert!(RETESTER_DEFAULT_PROMPT.contains("get_finding_retest_context"));
    assert!(finding_binding_off_tool_note("report_finding").contains("automatic traffic binding is OFF"));

    let bbot_data = r#"{"type":"DNS_NAME","host":"app.example.com","scope_distance":0,"module":"subfinder"}
{"type":"OPEN_TCP_PORT","host":"app.example.com","port":443,"scope_distance":0,"module":"nmap"}
{"type":"DNS_NAME","host":"other.example.net","scope_distance":1,"module":"crtsh"}"#;
    let bbot = parse_bbot_jsonl(BufReader::new(bbot_data.as_bytes())).unwrap();
    assert_eq!(bbot.in_scope.len(), 2);
    assert_eq!(bbot.intel.len(), 1);

    let nmap_xml = r#"<nmaprun><host><status state="up"/><address addr="93.184.216.34" addrtype="ipv4"/><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port></ports></host></nmaprun>"#;
    let mut scan = ApexScanIngest::default();
    read_nmap_xml(nmap_xml.as_bytes(), &mut scan).unwrap();
    assert_eq!(scan.ports, 1);
    assert!(!scan.assets.is_empty());
}

#[test]
fn layer6_confinement_egress_and_webfetch() {
    let tmp = std::env::temp_dir().join("apex_test_layer6_base");
    let work = tmp.join("tasks").join("t1");
    let _ = std::fs::create_dir_all(&work);
    let inside_file = work.join("hello.txt");
    std::fs::write(&inside_file, "secret-ok").unwrap();

    let mut props = serde_json::Map::new();
    props.insert("file_path".to_string(), str_prop("path"));
    let inner_read = Arc::new(ApexSpecTool {
        name: "Read".to_string(),
        description: "mock read".to_string(),
        input_schema: obj_schema(props, &["file_path"]),
        read_only: true,
        concurrency_safe: true,
        accepts_raw_input: false,
        run: Arc::new(|input, _tc| {
            let p = input.get("file_path").and_then(|v| v.as_str()).unwrap_or("");
            Ok(ApexToolResult::text(std::fs::read_to_string(p).unwrap_or_default()))
        }),
    });
    let read_tool = ApexConfinedFileTool {
        inner: inner_read,
        base: tmp.to_string_lossy().to_string(),
    };
    let tc = ApexToolContext {
        working_dir: work.to_string_lossy().to_string(),
        ..Default::default()
    };

    // Allowed inside base
    let ok_res = read_tool
        .call(json!({ "file_path": inside_file.to_string_lossy() }), Some(&tc))
        .unwrap();
    assert!(!ok_res.is_error, "expected ok read, got: {}", ok_res.text);

    // Blocked outside base
    let bad_res = read_tool
        .call(json!({ "file_path": "/etc/passwd" }), Some(&tc))
        .unwrap();
    assert!(bad_res.is_error, "expected path confinement error for /etc/passwd");

    // Egress / WebFetch policy check
    let pol = ApexEgressPolicy::new("t1", vec!["example.com".to_string()], vec![]).unwrap();
    assert!(pol.check_url("https://api.example.com/v1").is_ok());
    assert!(pol.check_url("http://127.0.0.1:8080/admin").is_err());
    assert!(sandbox_scope_webfetch_check(Some(&pol), &json!({"url": "https://api.example.com/v1"})).is_none());

    let net_tool = network_access_tool(1, None, None);
    assert_eq!(net_tool.name(), "network_access");

    let wf_tools = with_web_fetch(Vec::new(), "", "", None, None);
    assert_eq!(wf_tools.len(), 1);
    assert_eq!(wf_tools[0].name(), "WebFetch");

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn layer7_catalog_rag_deferred_creds_ghidra_insert_and_tools() {
    let by_agent = builtin_tools_by_agent();
    assert!(by_agent.contains_key("planner"));
    assert!(by_agent.contains_key("worker"));
    let seeds = builtin_tool_seeds();
    assert!(!seeds.is_empty());

    // ToolRAG BM25 projection
    let planner_tools = by_agent.get("planner").unwrap().clone();
    let keep: HashSet<String> = ["graph_overview", "add_intent"]
        .into_iter()
        .map(str::to_string)
        .collect();
    let (projected, applied) =
        project_tools("vulnerability finding evidence", planner_tools, &keep, 5, bm25_score)
            .unwrap();
    assert!(applied);
    assert!(projected.iter().any(|t| t.name() == "graph_overview"));

    // Deferred system prompt
    let def = ApexDeferredInfo {
        global_names: vec!["ghidra_analyze".to_string()],
        ..Default::default()
    };
    let (sys, boundary) = deferred_system("Base prompt", &def);
    assert_eq!(boundary, 2);
    assert!(sys[1].contains("ghidra_analyze"));
    assert!(render_deferred_tools_block(&["a".to_string()]).contains("a"));

    // Ghidra filter validation
    assert!(validate_ghidra_filter("func", "main").is_ok());
    assert!(validate_ghidra_filter("func", "bad\x01ctrl").is_err());

    // Knowledge tool
    let kt = knowledge_lookup_tool();
    assert_eq!(kt.name(), "knowledge_lookup");

    // Store-backed tools: creds, insert_assets with intercept rule, record_fact, add_intent, prove_goal
    let store = Arc::new(ApexExplorationStore::new(1, 100));
    let asset_store = Arc::new(ApexAssetStore::new());
    asset_store.add_intercept_rule(ApexAssetInterceptRule {
        id: 1,
        pattern: "forbidden.corp".to_string(),
        kind: "domain".to_string(),
        action: "block".to_string(),
    });

    let save_cred = save_task_credential_tool(Some(store.clone()), 100);
    let list_cred = list_task_credentials_tool(Some(store.clone()), 100);
    let res = save_cred
        .call(
            json!({
                "domain": "app.example.com",
                "username": "alice",
                "password": "secret",
                "source": "operator"
            }),
            None,
        )
        .unwrap();
    assert!(!res.is_error);
    let listed = list_cred.call(json!({}), None).unwrap();
    assert!(listed.text.contains("alice"));

    let ts = ApexToolSet::new(Some(store.clone()), "worker-1");
    ts.set_asset_store(Some(asset_store.clone()), Some(asset_store.companies()));
    ts.set_task_id(100);

    let ins_res = ts
        .insert_assets_call(json!({
            "assets": [
                { "type": "subdomain", "domain": "ok.example.com" },
                { "type": "subdomain", "domain": "api.forbidden.corp" }
            ]
        }))
        .unwrap();
    let ins_v: Value = serde_json::from_str(&ins_res.text).unwrap();
    assert_eq!(ins_v["results"].as_array().unwrap().len(), 1);
    assert_eq!(ins_v["errors"].as_array().unwrap().len(), 1);

    // Goal + intent + fact + prove_goal
    let goal_id = store
        .add_node(KIND_GOAL, json!({ "text": "Verify auth bypass" }), 0, "open", "human", vec![])
        .unwrap();
    let add_int = ts.add_intent();
    let int_res = add_int
        .call(json!({ "summary": "Test /admin auth bypass (serves goal)" }), None)
        .unwrap();
    assert!(!int_res.is_error);
    assert_eq!(store.list_by_kind(KIND_INTENT, 10).unwrap().len(), 1);

    let fact_tool = ts.record_fact();
    let f_res = fact_tool
        .call(
            json!({
                "summary": "Confirmed /admin returns 200 without cookie",
                "source": "target_response",
                "confidence": "observed"
            }),
            None,
        )
        .unwrap();
    assert!(!f_res.is_error);
    let facts = store.list_by_kind(KIND_FACT, 10).unwrap();
    assert_eq!(facts.len(), 1);

    let prove = ts.prove_goal();
    let p_res = prove
        .call(json!({ "goal_id": goal_id, "evidence_id": facts[0].id }), None)
        .unwrap();
    assert!(!p_res.is_error);
    assert!(ts.goal_met_flag());
}

#[test]
fn layer8_antipoll_failloop_capability_and_agents() {
    // AntiPoll
    let mut ap = ApexPollLoopDetector::new();
    for i in 0..3 {
        let id = format!("c{}", i);
        ap.on_tool_use(&id, "Bash", r#"{"command":"curl https://example.com/status"}"#);
        let hit = ap.on_tool_result(&id, "pending", false);
        assert_eq!(hit, i == 2);
        ap.on_tool_use(&format!("s{}", i), "Sleep", "{}");
    }

    // FailLoop
    let mut fl = ApexFailLoopDetector::new();
    for i in 0..3 {
        let id = format!("f{}", i);
        fl.on_tool_use(&id, "Bash", r#"{"command":"nmap 10.0.0.1"}"#);
        let err = fl.on_tool_result(&id, "connection refused", true);
        assert_eq!(err.is_some(), i == 2);
    }

    // Capability strict mode
    set_capability_strict_mode(true);
    let store = Arc::new(ApexExplorationStore::new(1, 200));
    let ts = ApexToolSet::new(Some(store.clone()), "planner");
    let cap_tool = ts.record_capability_full();
    let cap_res = cap_tool
        .call(
            json!({
                "status": "closed",
                "holder": "anon",
                "verb": "read",
                "object": "/secret",
                "evidence": "403 Forbidden",
                "confidence": "observed",
                "close_reason": "enforced by gateway"
            }),
            None,
        )
        .unwrap();
    assert!(!cap_res.is_error);
    let (_held, _req, closed) = ts.capability_overview();
    assert_eq!(closed.len(), 1);
    reset_capability_strict_mode();

    // Planner helpers & execution loop
    let todos = render_planner_todos(
        &[ApexTodo {
            content: "Check SSRF".to_string(),
            status: ApexTodoStatus::Pending,
        }],
        &apex_agent_exec::core::ApexDataEnvelope::new("n1"),
    );
    assert!(todos.contains("Check SSRF"));
    assert!(planner_goal_anchor("Find RCE", "").contains("Find RCE"));

    // Planner::plan with mock provider adding an intent
    let planner_prov = Arc::new(MockProvider::new(vec![
        ApexLLMMessage {
            role: "assistant".to_string(),
            text: String::new(),
            tool_uses: vec![apex_agent_exec::core::ApexToolUseBlock {
                id: "tu1".to_string(),
                name: "add_intent".to_string(),
                input: json!({ "summary": "Probe /api/health (serves the task goal)", "priority": 7 }),
            }],
        },
        ApexLLMMessage {
            role: "assistant".to_string(),
            text: "Dispatched intent.".to_string(),
            tool_uses: Vec::new(),
        },
    ]));
    let planner = ApexPlanner::new(planner_prov, "mock-model", "/tmp", 32000, 4);
    let (_met, msg) = planner
        .plan(200, None, Some(store.clone()), "Audit API", &[], None)
        .unwrap();
    assert_eq!(msg, "Dispatched intent.");
    assert_eq!(store.list_by_kind(KIND_INTENT, 10).unwrap().len(), 1);

    // Worker::execute with mock provider recording a fact
    let worker_prov = Arc::new(MockProvider::new(vec![
        ApexLLMMessage {
            role: "assistant".to_string(),
            text: String::new(),
            tool_uses: vec![apex_agent_exec::core::ApexToolUseBlock {
                id: "w1".to_string(),
                name: "record_fact".to_string(),
                input: json!({
                    "summary": "/api/health returned 200 OK",
                    "source": "target_response",
                    "confidence": "observed"
                }),
            }],
        },
        ApexLLMMessage {
            role: "assistant".to_string(),
            text: "Recorded health fact.".to_string(),
            tool_uses: Vec::new(),
        },
    ]));
    let worker = ApexWorker::new(worker_prov, "mock-model", "/tmp", 32000, 4, Vec::new());
    let w_out = worker
        .execute("worker-1", 200, 1, "Probe /api/health", "Audit API", None, Some(store.clone()), None)
        .unwrap();
    assert_eq!(w_out, "Recorded health fact.");
    assert!(worker_session_id(1, 5).contains("exp1-worker-i5"));
    assert!(!default_tools_except("/tmp", &["Bash"]).iter().any(|t| t.name() == "Bash"));

    // MainAgent::chat & ChatAgent::chat
    let main_prov = Arc::new(MockProvider::new(vec![ApexLLMMessage {
        role: "assistant".to_string(),
        text: "All systems nominal.".to_string(),
        tool_uses: Vec::new(),
    }]));
    let main_agent = ApexMainAgent::new(main_prov, "mock-model", "/tmp", 32000, 2);
    let m_out = main_agent
        .chat(200, 0, None, Some(store.clone()), "Audit API", "status?", None, None, None, None, None)
        .unwrap();
    assert_eq!(m_out, "All systems nominal.");

    assert!(is_orchestration_chat_agent("auto"));
    assert!(valid_chat_session_id("conv-123"));
    assert!(!valid_chat_session_id("../escape"));

    let chat_prov = Arc::new(MockProvider::new(vec![ApexLLMMessage {
        role: "assistant".to_string(),
        text: "Chat reply.".to_string(),
        tool_uses: Vec::new(),
    }]));
    let chat_agent = ApexChatAgent::new(chat_prov, "mock-model", "/tmp", 32000);
    let c_out = chat_agent
        .chat("auto", "conv-123", "hello", 2, Duration::from_secs(10), false, None)
        .unwrap();
    assert_eq!(c_out, "Chat reply.");

    // Planning progress check on empty open_goals
    let snap = ApexPlanningSnapshot::default();
    assert!(check_planning_progress(&store, None, &snap, "completed", false, &[], 0).is_ok());

    let _ = HashMap::<String, String>::new();
    let _ = KIND_FINDING;
}
