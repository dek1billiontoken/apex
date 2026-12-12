use apex_llmrec::{
    current_capture, measure_context, parse_session, with_exploration_id,
    with_exploration_id_if_unset, with_stop_sink, with_task_id, with_usage_sink, with_worker,
    with_worker_if_unset, Capture, RecordStore, Recorder, MAX_ATTEMPT_BODY, MAX_CAPTURE_ATTEMPTS,
};
use apex_support::db::{LLMContext, LLMRecord, LLMUsage, DB};
use apex_support::llm::{
    assistant_text, user_text, BlockType, CompletionRequest, ContentBlock, Context, LlmError,
    Message, Provider, Role, StreamEvent, StreamEventType, StreamResult, ToolSchema, Usage,
};
use apex_support::transcript;
use async_trait::async_trait;
use futures::stream::StreamExt;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

struct MockProvider {
    events: Vec<Result<StreamEvent, LlmError>>,
    complete_msg: Message,
    complete_stop: String,
    complete_usage: Usage,
}

#[async_trait]
impl Provider for MockProvider {
    async fn stream(&self, _ctx: &Context, _req: CompletionRequest) -> StreamResult {
        if let Some(c) = current_capture() {
            c.set_request(r#"{"wire":"request"}"#);
            c.record_attempt_bytes(200, b"data: {\"type\":\"message_stop\"}\n\n");
        }
        Box::pin(futures::stream::iter(self.events.clone()))
    }

    async fn complete(
        &self,
        _ctx: &Context,
        _req: CompletionRequest,
    ) -> Result<(Message, String, Usage), LlmError> {
        Ok((
            self.complete_msg.clone(),
            self.complete_stop.clone(),
            self.complete_usage,
        ))
    }
}

struct FailingProvider {
    err: LlmError,
}

#[async_trait]
impl Provider for FailingProvider {
    async fn stream(&self, _ctx: &Context, _req: CompletionRequest) -> StreamResult {
        if let Some(c) = current_capture() {
            c.set_request(r#"{"wire":"fail-stream"}"#);
            c.record_attempt_bytes(503, b"service unavailable");
        }
        Box::pin(futures::stream::iter(vec![Err(self.err.clone())]))
    }

    async fn complete(
        &self,
        _ctx: &Context,
        _req: CompletionRequest,
    ) -> Result<(Message, String, Usage), LlmError> {
        if let Some(c) = current_capture() {
            c.set_request(r#"{"wire":"fail-complete"}"#);
            c.record_attempt_bytes(429, b"quota exceeded");
        }
        Err(self.err.clone())
    }
}

struct HangingProvider;

#[async_trait]
impl Provider for HangingProvider {
    async fn stream(&self, _ctx: &Context, _req: CompletionRequest) -> StreamResult {
        Box::pin(futures::stream::pending())
    }

    async fn complete(
        &self,
        _ctx: &Context,
        _req: CompletionRequest,
    ) -> Result<(Message, String, Usage), LlmError> {
        futures::future::pending().await
    }
}

struct MemoryRecordStore {
    bodies_enabled: AtomicBool,
    usages: Mutex<Vec<LLMUsage>>,
    records: Mutex<Vec<LLMRecord>>,
    contexts: Mutex<Vec<LLMContext>>,
}

impl MemoryRecordStore {
    fn new(bodies_enabled: bool) -> Arc<Self> {
        Arc::new(Self {
            bodies_enabled: AtomicBool::new(bodies_enabled),
            usages: Mutex::new(Vec::new()),
            records: Mutex::new(Vec::new()),
            contexts: Mutex::new(Vec::new()),
        })
    }
}

#[async_trait]
impl RecordStore for MemoryRecordStore {
    async fn insert_llm_usage(&self, row: &LLMUsage) -> Result<(), String> {
        self.usages.lock().push(row.clone());
        Ok(())
    }

    async fn insert_llm_record(&self, row: &LLMRecord) -> Result<(), String> {
        self.records.lock().push(row.clone());
        Ok(())
    }

    async fn insert_llm_context(&self, row: &LLMContext) -> Result<(), String> {
        self.contexts.lock().push(row.clone());
        Ok(())
    }

    async fn record_bodies_enabled(&self) -> bool {
        self.bodies_enabled.load(Ordering::SeqCst)
    }
}

#[test]
fn test_parse_session() {
    assert_eq!(parse_session("exp1-worker-i3"), ("1".to_string(), "worker".to_string()));
    assert_eq!(parse_session("exp2-planner"), ("2".to_string(), "planner".to_string()));
    assert_eq!(parse_session("other"), (String::new(), String::new()));
}

#[test]
fn test_capture_bounds_and_formatting() {
    let c = Capture::new();
    c.set_request("first");
    c.set_request("second");
    assert_eq!(c.raw_request(), "first");

    let huge = vec![b'a'; MAX_ATTEMPT_BODY + 100];
    c.record_attempt_bytes(503, &huge);
    assert_eq!(c.attempts()[0].body.len(), MAX_ATTEMPT_BODY);

    let c2 = Capture::new();
    for i in 0..(MAX_CAPTURE_ATTEMPTS + 2) {
        c2.record_attempt_bytes(429, format!("err {}", i).as_bytes());
    }
    assert_eq!(c2.attempts().len(), MAX_CAPTURE_ATTEMPTS);
    let raw = c2.raw_response();
    assert!(raw.contains("attempt 1/8 — HTTP 429"));
}

#[test]
fn test_measure_context_splits_system_and_counts_blocks() {
    let req = CompletionRequest {
        system: vec!["  static1  ".to_string(), " ".to_string(), "static2".to_string(), "dyn".to_string()],
        dynamic_boundary: 3,
        tools: vec![ToolSchema {
            name: "bash".to_string(),
            description: "run".to_string(),
            input_schema: HashMap::new(),
        }],
        messages: vec![
            user_text("hello"),
            Message {
                role: Role::Assistant,
                content: vec![ContentBlock::text("ok")],
            },
            Message {
                role: Role::User,
                content: vec![ContentBlock::tool_result_text("t1", "out", false)],
            },
        ],
        ..Default::default()
    };
    let m = measure_context(&req);
    assert_eq!(m.system_static_bytes, ("static1".len() + 2 + "static2".len()) as i64);
    assert_eq!(m.system_dynamic_bytes, "dyn".len() as i64);
    assert_eq!(m.tool_count, 1);
    assert_eq!(m.message_count, 3);
    assert!(m.tools_bytes > 0);
    assert!(m.tool_result_bytes > 0);
    assert!(m.last_message_bytes > 0);
}

#[tokio::test]
async fn test_recorder_stream_writes_usage_context_and_record() {
    let db = DB::open_in_memory().unwrap();
    let prov = Arc::new(MockProvider {
        events: vec![
            Ok(StreamEvent {
                event_type: StreamEventType::MessageStart,
                usage: Some(Usage {
                    input_tokens: 100,
                    cache_read_input_tokens: 20,
                    ..Default::default()
                }),
                ..Default::default()
            }),
            Ok(StreamEvent {
                event_type: StreamEventType::TextDelta,
                text: "hello world".to_string(),
                ..Default::default()
            }),
            Ok(StreamEvent {
                event_type: StreamEventType::MessageDelta,
                stop_reason: "end_turn".to_string(),
                usage: Some(Usage {
                    input_tokens: 100,
                    output_tokens: 15,
                    cache_read_input_tokens: 20,
                    ..Default::default()
                }),
                ..Default::default()
            }),
            Ok(StreamEvent {
                event_type: StreamEventType::MessageStop,
                ..Default::default()
            }),
        ],
        complete_msg: assistant_text(""),
        complete_stop: String::new(),
        complete_usage: Usage::default(),
    });

    let rec = Recorder::wrap(prov, Some(db.clone()), "claude-4", "primary", "enabled", "high", None);
    let seen_usage = Arc::new(Mutex::new(None::<Usage>));
    let seen_stop = Arc::new(Mutex::new(String::new()));
    let su = seen_usage.clone();
    let ss = seen_stop.clone();

    let mut s = transcript::with_session_id(
        "exp7-worker-i1".to_string(),
        with_task_id(
            "task-7",
            with_worker(
                "judge",
                with_usage_sink(
                    Arc::new(move |u| *su.lock() = Some(u)),
                    with_stop_sink(
                        Arc::new(move |sr| *ss.lock() = sr.to_string()),
                        rec.stream(&Context::background(), CompletionRequest {
                            system: vec!["sys".to_string()],
                            messages: vec![user_text("hi")],
                            ..Default::default()
                        }),
                    ),
                ),
            ),
        ),
    )
    .await;

    while s.next().await.is_some() {}
    tokio::time::sleep(Duration::from_millis(20)).await;

    let usages = db.list_llm_usage().unwrap();
    assert_eq!(usages.len(), 1);
    assert_eq!(usages[0].task_id, "task-7");
    assert_eq!(usages[0].exploration_id, 7);
    assert_eq!(usages[0].worker, "judge");
    assert_eq!(usages[0].input_tokens, 100);
    assert_eq!(usages[0].output_tokens, 15);
    assert_eq!(usages[0].status, "ok");

    let recs = db.list_llm_records().unwrap();
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].raw_request, r#"{"wire":"request"}"#);
    assert!(recs[0].response_body.contains("hello world"));

    let ctxs = db.list_llm_context().unwrap();
    assert_eq!(ctxs.len(), 1);
    assert_eq!(ctxs[0].message_count, 1);

    assert_eq!(seen_usage.lock().unwrap().output_tokens, 15);
    assert_eq!(*seen_stop.lock(), "end_turn");
}

#[tokio::test]
async fn test_recorder_complete_records_thinking() {
    let db = DB::open_in_memory().unwrap();
    let prov = Arc::new(MockProvider {
        events: vec![],
        complete_msg: Message {
            role: Role::Assistant,
            content: vec![
                ContentBlock {
                    block_type: BlockType::Thinking,
                    thinking: "deep thought".to_string(),
                    ..Default::default()
                },
                ContentBlock::text("answer"),
            ],
        },
        complete_stop: "end_turn".to_string(),
        complete_usage: Usage {
            input_tokens: 10,
            output_tokens: 5,
            ..Default::default()
        },
    });
    let rec = Recorder::wrap(prov, Some(db.clone()), "m", "p", "", "", None);
    let (msg, _, _) = rec
        .complete(&Context::background(), CompletionRequest::default())
        .await
        .unwrap();
    assert_eq!(msg.text(), "answer");
    let recs = db.list_llm_records().unwrap();
    assert_eq!(recs.len(), 1);
    assert!(recs[0].response_body.contains("deep thought"));
}

#[tokio::test]
async fn test_recorder_toggle_off_records_usage_but_skips_records() {
    let store = MemoryRecordStore::new(false);
    let prov = Arc::new(MockProvider {
        events: vec![
            Ok(StreamEvent {
                event_type: StreamEventType::MessageStart,
                usage: Some(Usage {
                    input_tokens: 40,
                    cache_creation_input_tokens: 10,
                    ..Default::default()
                }),
                ..Default::default()
            }),
            Ok(StreamEvent {
                event_type: StreamEventType::MessageDelta,
                stop_reason: "end_turn".into(),
                usage: Some(Usage {
                    input_tokens: 40,
                    output_tokens: 12,
                    cache_creation_input_tokens: 10,
                    ..Default::default()
                }),
                ..Default::default()
            }),
            Ok(StreamEvent {
                event_type: StreamEventType::MessageStop,
                ..Default::default()
            }),
        ],
        complete_msg: assistant_text("hello"),
        complete_stop: "end_turn".into(),
        complete_usage: Usage {
            input_tokens: 25,
            output_tokens: 8,
            cache_read_input_tokens: 5,
            cache_creation_input_tokens: 2,
        },
    });
    let rec = Recorder::wrap_with_store(
        prov,
        Some(store.clone()),
        "claude-sonnet-4",
        "primary-prof",
        "",
        "",
        None,
    );

    // 1. Complete with toggle off: usage recorded, llm_records skipped.
    with_task_id(
        "42",
        with_exploration_id(
            99,
            with_worker(
                "planner",
                rec.complete(&Context::background(), CompletionRequest::default()),
            ),
        ),
    )
    .await
    .unwrap();

    // 2. Stream with toggle off: usage recorded, llm_records skipped.
    let mut s = with_task_id(
        "42",
        with_exploration_id(
            99,
            with_worker(
                "worker",
                rec.stream(&Context::background(), CompletionRequest::default()),
            ),
        ),
    )
    .await;
    while s.next().await.is_some() {}
    tokio::time::sleep(Duration::from_millis(25)).await;

    {
        let usages = store.usages.lock();
        assert_eq!(usages.len(), 2);
        assert_eq!(usages[0].task_id, "42");
        assert_eq!(usages[0].exploration_id, 99);
        assert_eq!(usages[0].worker, "planner");
        assert_eq!(usages[0].model, "claude-sonnet-4");
        assert_eq!(usages[0].profile_name, "primary-prof");
        assert_eq!(usages[0].input_tokens, 25);
        assert_eq!(usages[0].output_tokens, 8);
        assert_eq!(usages[0].cache_read, 5);
        assert_eq!(usages[0].cache_write, 2);
        assert_eq!(usages[0].status, "ok");

        assert_eq!(usages[1].worker, "worker");
        assert_eq!(usages[1].input_tokens, 40);
        assert_eq!(usages[1].output_tokens, 12);
        assert_eq!(usages[1].cache_write, 10);
    }

    assert!(store.records.lock().is_empty());

    // 3. Flip toggle on: subsequent call writes llm_records too.
    store.bodies_enabled.store(true, Ordering::SeqCst);
    rec.complete(&Context::background(), CompletionRequest::default())
        .await
        .unwrap();
    assert_eq!(store.records.lock().len(), 1);
}

#[tokio::test]
async fn test_recorder_error_writes_usage_and_record_with_status_error() {
    let store = MemoryRecordStore::new(true);
    let prov = Arc::new(FailingProvider {
        err: LlmError::HttpStatus {
            provider: "anthropic".into(),
            status: 429,
            body: "insufficient_quota".into(),
        },
    });
    // Even with empty model name and 0 tokens, errors must still be recorded.
    let rec = Recorder::wrap_with_store(prov, Some(store.clone()), "", "backup", "", "", None);
    let err = transcript::with_session_id(
        "conv12".into(),
        with_worker(
            "chat",
            rec.complete(&Context::background(), CompletionRequest::default()),
        ),
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("insufficient_quota"));

    let usages = store.usages.lock();
    assert_eq!(usages.len(), 1);
    assert_eq!(usages[0].status, "error");
    assert_eq!(usages[0].profile_name, "backup");
    assert_eq!(usages[0].worker, "chat");
    assert_eq!(usages[0].task_id, "");
    assert_eq!(usages[0].exploration_id, 0);

    let recs = store.records.lock();
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].status, "error");
    assert_eq!(recs[0].session_id, "conv12");
    assert!(recs[0].error.contains("insufficient_quota"));
    assert!(recs[0].response_body.contains("insufficient_quota"));
    assert_eq!(recs[0].raw_request, r#"{"wire":"fail-complete"}"#);
    assert!(recs[0].raw_response.contains("quota exceeded"));
}

#[tokio::test]
async fn test_recorder_records_tool_uses_and_model_override() {
    let store = MemoryRecordStore::new(true);
    let prov = Arc::new(MockProvider {
        events: vec![
            Ok(StreamEvent {
                event_type: StreamEventType::ToolUseStart,
                tool_use_id: "tu_stream".into(),
                tool_name: "Bash".into(),
                ..Default::default()
            }),
            Ok(StreamEvent {
                event_type: StreamEventType::ToolInputJSON,
                input_json: r#"{"cmd":"id"}"#.into(),
                ..Default::default()
            }),
            Ok(StreamEvent {
                event_type: StreamEventType::MessageDelta,
                stop_reason: "tool_use".into(),
                usage: Some(Usage {
                    input_tokens: 15,
                    output_tokens: 9,
                    ..Default::default()
                }),
                ..Default::default()
            }),
            Ok(StreamEvent {
                event_type: StreamEventType::MessageStop,
                ..Default::default()
            }),
        ],
        complete_msg: Message {
            role: Role::Assistant,
            content: vec![ContentBlock {
                block_type: BlockType::ToolUse,
                id: "tu_comp".into(),
                name: "Read".into(),
                input: br#"{"file_path":"/etc/hosts"}"#.to_vec(),
                ..Default::default()
            }],
        },
        complete_stop: "tool_use".into(),
        complete_usage: Usage {
            input_tokens: 20,
            output_tokens: 11,
            ..Default::default()
        },
    });
    let rec = Recorder::wrap_with_store(
        prov,
        Some(store.clone()),
        "default-model",
        "prof",
        "",
        "",
        None,
    );

    let req = CompletionRequest {
        model: "override-model".into(),
        messages: vec![user_text("run")],
        ..Default::default()
    };
    rec.complete(&Context::background(), req.clone())
        .await
        .unwrap();

    let mut s = rec.stream(&Context::background(), req).await;
    while s.next().await.is_some() {}
    tokio::time::sleep(Duration::from_millis(25)).await;

    let recs = store.records.lock();
    assert_eq!(recs.len(), 2);
    assert_eq!(recs[0].model, "override-model");
    assert!(recs[0].request_body.contains("override-model"));
    assert!(recs[0].response_body.contains("tu_comp"));
    assert!(recs[0].response_body.contains("Read"));

    assert_eq!(recs[1].model, "override-model");
    assert!(recs[1].response_body.contains("tu_stream"));
    assert!(recs[1].response_body.contains("Bash"));
}

#[tokio::test]
async fn test_recorder_if_unset_helpers_preserve_outer_scope() {
    let store = MemoryRecordStore::new(false);
    let prov = Arc::new(MockProvider {
        events: vec![],
        complete_msg: assistant_text("ok"),
        complete_stop: "end_turn".into(),
        complete_usage: Usage {
            input_tokens: 5,
            output_tokens: 3,
            ..Default::default()
        },
    });
    let rec = Recorder::wrap_with_store(prov, Some(store.clone()), "m", "p", "", "", None);

    with_worker(
        "judge",
        with_exploration_id(
            77,
            with_worker_if_unset(
                "worker",
                with_exploration_id_if_unset(
                    11,
                    rec.complete(&Context::background(), CompletionRequest::default()),
                ),
            ),
        ),
    )
    .await
    .unwrap();

    with_worker_if_unset(
        "planner",
        with_exploration_id_if_unset(
            55,
            rec.complete(&Context::background(), CompletionRequest::default()),
        ),
    )
    .await
    .unwrap();

    let usages = store.usages.lock();
    assert_eq!(usages.len(), 2);
    assert_eq!(usages[0].worker, "judge");
    assert_eq!(usages[0].exploration_id, 77);
    assert_eq!(usages[1].worker, "planner");
    assert_eq!(usages[1].exploration_id, 55);
}

#[tokio::test]
async fn test_recorder_complete_and_stream_drop_record_cancellation() {
    let store = MemoryRecordStore::new(true);
    let rec = Recorder::wrap_with_store(
        Arc::new(HangingProvider),
        Some(store.clone()),
        "claude-4",
        "prof",
        "",
        "",
        None,
    );

    // Timeout drops in-flight complete future -> CompleteDropGuard records error.
    let timed_out = tokio::time::timeout(
        Duration::from_millis(20),
        with_task_id(
            "9",
            with_worker(
                "worker",
                rec.complete(&Context::background(), CompletionRequest::default()),
            ),
        ),
    )
    .await;
    assert!(timed_out.is_err());

    // Dropping a hanging stream mid-flight wakes pump via tx.closed() and records error.
    {
        let _s = with_task_id(
            "9",
            with_worker(
                "planner",
                rec.stream(&Context::background(), CompletionRequest::default()),
            ),
        )
        .await;
    }

    tokio::time::sleep(Duration::from_millis(40)).await;

    let usages = store.usages.lock();
    assert_eq!(usages.len(), 2);
    assert!(usages.iter().all(|u| u.status == "error"));
    assert!(usages.iter().all(|u| u.task_id == "9"));

    let recs = store.records.lock();
    assert_eq!(recs.len(), 2);
    assert!(recs.iter().all(|r| r.status == "error"));
    assert!(recs.iter().any(|r| r.error.contains("context canceled")));
    assert!(recs.iter().any(|r| r.error.contains("stopped reading")));
}
