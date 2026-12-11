//! End to end through the live runtime on Postgres: a scripted fake provider
//! drives the planner (add_intent), a worker claims the intent and runs a
//! tool-calling loop (record_fact, report_finding), and the intent settles
//! `done`. Needs `APEX_TEST_DATABASE_URL`.

use std::sync::Arc;
use std::time::Duration;

use apex_agent::provider::ProviderConfig;
use apex_db::testpg::TestDb;
use apex_server::manager::Manager;
use apex_server::runtime_live::LlmAgentBackend;
use apex_server::task_llm::{ResolvedProvider, TaskLlmSource};
use apex_server::{Server, ServerOptions};
use apex_support::llm::{
    BlockType, CompletionRequest, ContentBlock, Context, LlmError, Message, Provider, Role,
    StreamResult, Usage,
};
use async_trait::async_trait;
use parking_lot::Mutex;
use serde_json::json;

#[derive(Default)]
struct Seen {
    /// (role, tool names offered) per call.
    calls: Vec<(String, Vec<String>)>,
}

struct Scripted {
    seen: Mutex<Seen>,
}

fn tool_use(id: &str, name: &str, input: serde_json::Value) -> Message {
    Message {
        role: Role::Assistant,
        content: vec![ContentBlock {
            block_type: BlockType::ToolUse,
            id: id.into(),
            name: name.into(),
            input: serde_json::to_vec(&input).unwrap(),
            ..Default::default()
        }],
    }
}

fn text(s: &str) -> Message {
    apex_support::llm::assistant_text(s)
}

fn all_text(req: &CompletionRequest) -> String {
    let mut s = String::new();
    for m in &req.messages {
        for b in &m.content {
            s.push_str(&b.text);
            s.push('\n');
        }
    }
    s
}

fn results(req: &CompletionRequest) -> usize {
    req.messages
        .iter()
        .flat_map(|m| m.content.iter())
        .filter(|b| b.block_type == BlockType::ToolResult)
        .count()
}

#[async_trait]
impl Provider for Scripted {
    async fn stream(&self, _ctx: &Context, _req: CompletionRequest) -> StreamResult {
        Box::pin(futures::stream::empty())
    }

    async fn complete(
        &self,
        _ctx: &Context,
        req: CompletionRequest,
    ) -> Result<(Message, String, Usage), LlmError> {
        let system = req.system.join("\n");
        let role = if system.contains("planner of") {
            "planner"
        } else if system.contains("worker of") {
            "worker"
        } else if system.contains("main agent of") {
            "main"
        } else {
            "other"
        };
        let names: Vec<String> = req.tools.iter().map(|t| t.name.clone()).collect();
        self.seen.lock().calls.push((role.into(), names));
        let usage = Usage {
            input_tokens: 10,
            output_tokens: 5,
            ..Default::default()
        };
        let body = all_text(&req);
        let n = results(&req);
        let msg = match role {
            "planner" if body.contains("- done") => text("nothing more to dispatch"),
            "planner" if n == 0 => tool_use(
                "p1",
                "add_intent",
                json!({"summary": "probe the login form for SQL injection", "priority": 7}),
            ),
            "planner" => text("dispatched one intent"),
            "worker" => {
                let intent: i64 = body
                    .split("Intent ")
                    .nth(1)
                    .and_then(|r| r.split(':').next())
                    .and_then(|n| n.trim().parse().ok())
                    .unwrap_or(0);
                match n {
                    0 => tool_use(
                        "w1",
                        "record_fact",
                        json!({"summary": "login form posts to /login", "source": "inference"}),
                    ),
                    1 => tool_use(
                        "w2",
                        "report_finding",
                        json!({
                            "vulnclass": "sqli",
                            "name": "SQL injection in login",
                            "severity": "high",
                            "summary": "the username parameter is injectable",
                            "evidence": "' OR 1=1 -- returned 200",
                            "intent_id": intent,
                        }),
                    ),
                    _ => text("tested the login form and recorded one finding"),
                }
            }
            "main" if n == 0 => tool_use("m1", "graph_overview", json!({})),
            "main" => text("the graph has been read"),
            _ => text("ok"),
        };
        let stop = if msg.tool_uses().is_empty() {
            "end_turn"
        } else {
            "tool_use"
        };
        Ok((msg, stop.into(), usage))
    }
}

struct FakeSource {
    provider: Arc<Scripted>,
}

#[async_trait]
impl TaskLlmSource for FakeSource {
    async fn agent_binding_provider(&self, _key: &str) -> Option<ResolvedProvider> {
        None
    }
    async fn provider_for_profile(&self, _id: i64) -> Option<(Arc<dyn Provider>, ProviderConfig)> {
        None
    }
    async fn load_profile_config(&self, _id: i64) -> Option<ProviderConfig> {
        None
    }
    async fn global_provider(&self) -> Option<ResolvedProvider> {
        Some(ResolvedProvider {
            provider: self.provider.clone(),
            cfg: ProviderConfig::default(),
            profile_id: 0,
            pooled: false,
        })
    }
}

async fn server(t: &TestDb) -> (Arc<Server>, std::path::PathBuf) {
    t.init_secrets().await.unwrap();
    let dir = std::env::temp_dir().join(format!("apex-e2e-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let mgr = Manager::from_db(Arc::new(t.db.clone()), &dir, "");
    let srv = Server::new(
        mgr,
        dir.join("skills"),
        dir.join("data"),
        dir.join("keys"),
        ServerOptions::default(),
    )
    .await
    .unwrap();
    (srv, dir)
}

#[tokio::test]
async fn planner_worker_finding_end_to_end() {
    let t = apex_db::require_pg!();
    let (srv, dir) = server(&t).await;
    let provider = Arc::new(Scripted {
        seen: Mutex::new(Seen::default()),
    });
    let backend = LlmAgentBackend::new(
        srv.mgr.db.clone(),
        Arc::new(FakeSource {
            provider: provider.clone(),
        }),
        None,
    );
    backend.set_env(srv.agent_env.get().cloned().expect("agent env"));
    srv.runtime.set_backend(backend);
    srv.runtime.set_sandbox(None, "off");

    let db = srv.mgr.db.clone();
    let task = db
        .create_task_with_options(
            "e2e",
            "find injection in the login form",
            Default::default(),
        )
        .await
        .unwrap();
    srv.runtime.admit_new_task(task.id).await.unwrap();

    let exp = db.exploration(task.exploration_id);
    let mut done = false;
    let mut findings = 0;
    for _ in 0..300 {
        let intents = exp.list_by_kind("intent", 50).await.unwrap();
        findings = exp.list_by_kind("finding", 50).await.unwrap().len();
        if findings > 0 && intents.iter().any(|n| n.state == "done") {
            done = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let intents = exp.list_by_kind("intent", 50).await.unwrap();
    srv.runtime.stop_task(task.id).await;
    assert!(done, "intent did not finish: {intents:?}");
    assert_eq!(findings, 1);
    assert_eq!(
        intents.len(),
        1,
        "the planner must not re-dispatch after done"
    );
    assert_eq!(intents[0].origin, "planner");

    // The fact and the finding hang off the intent.
    let facts = exp.list_by_kind("fact", 50).await.unwrap();
    assert!(
        facts
            .iter()
            .any(|f| f.payload["summary"] == "login form posts to /login")
    );
    let edges = exp.edges(100).await.unwrap();
    assert!(
        edges
            .iter()
            .any(|e| e.rel == "yields" && e.from == intents[0].id)
    );

    // The activity feed has the worker's tool calls with results.
    let (acts, _) = exp
        .activity_list(Some(intents[0].id), 0, 200)
        .await
        .unwrap();
    let kinds: Vec<&str> = acts.iter().map(|a| a.kind.as_str()).collect();
    assert!(kinds.contains(&"tool_use"), "{kinds:?}");
    assert!(kinds.contains(&"tool_result"), "{kinds:?}");
    assert!(
        acts.iter()
            .any(|a| a.tool == "report_finding" && a.worker.starts_with("work")),
        "{:?}",
        acts.iter()
            .map(|a| (a.kind.clone(), a.tool.clone(), a.worker.clone()))
            .collect::<Vec<_>>()
    );

    // Tool schemas were really sent: the planner can dispatch, the worker can
    // run commands and report, neither has the other's write tools.
    let seen = provider.seen.lock();
    let planner = seen
        .calls
        .iter()
        .find(|c| c.0 == "planner")
        .expect("planner call");
    assert!(planner.1.contains(&"add_intent".to_string()), "{planner:?}");
    assert!(!planner.1.contains(&"Bash".to_string()), "{planner:?}");
    let worker = seen
        .calls
        .iter()
        .find(|c| c.0 == "worker")
        .expect("worker call");
    for want in ["Bash", "record_fact", "report_finding"] {
        assert!(
            worker.1.contains(&want.to_string()),
            "{want} missing in {worker:?}"
        );
    }
    assert!(!worker.1.contains(&"add_intent".to_string()), "{worker:?}");
    drop(seen);

    // The worker conversation was persisted for resume.
    let sid = apex_agent::worker::worker_session_id(task.exploration_id, intents[0].id);
    let saved = std::fs::read_to_string(
        dir.join("data")
            .join("transcripts")
            .join(format!("{sid}.json")),
    )
    .or_else(|_| {
        std::fs::read_to_string(
            srv.mgr
                .data_dir
                .join("transcripts")
                .join(format!("{sid}.json")),
        )
    })
    .expect("worker transcript saved");
    assert!(saved.contains("report_finding"));
    let _ = std::fs::remove_dir_all(dir);
}

/// A main-agent turn calls graph tools and keeps its conversation.
#[tokio::test]
async fn main_agent_turn_uses_graph_tools() {
    use apex_server::task_runtime::{AgentBackend, ChatRequest};
    let t = apex_db::require_pg!();
    let (srv, dir) = server(&t).await;
    let provider = Arc::new(Scripted {
        seen: Mutex::new(Seen::default()),
    });
    let backend = LlmAgentBackend::new(
        srv.mgr.db.clone(),
        Arc::new(FakeSource {
            provider: provider.clone(),
        }),
        None,
    );
    backend.set_env(srv.agent_env.get().cloned().expect("agent env"));
    let task = srv
        .mgr
        .db
        .create_task_with_options("chat", "a goal", Default::default())
        .await
        .unwrap();
    let emitted = Arc::new(Mutex::new(Vec::new()));
    let sink = emitted.clone();
    let answer = backend
        .chat(ChatRequest {
            ctx: apex_agent::ctx::AgentContext::background(),
            task: task.clone(),
            message: "what is going on?".into(),
            emit: Arc::new(move |a| sink.lock().push(a.kind)),
            handle: srv.runtime.handle(task.id),
        })
        .await
        .unwrap();
    assert_eq!(answer, "the graph has been read");
    let kinds = emitted.lock().clone();
    assert!(
        kinds.iter().any(|k| k == "tool_use") && kinds.iter().any(|k| k == "tool_result"),
        "{kinds:?}"
    );
    let seen = provider.seen.lock();
    let main = seen
        .calls
        .iter()
        .find(|c| c.0 == "main")
        .expect("main call");
    assert!(main.1.contains(&"graph_overview".to_string()), "{main:?}");
    assert!(!main.1.contains(&"add_intent".to_string()), "{main:?}");
    let _ = std::fs::remove_dir_all(dir);
}
