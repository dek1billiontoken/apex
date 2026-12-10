use apex_llmrec::{
    current_capture, measure_context, parse_session, with_stop_sink, with_task_id, with_usage_sink,
    with_worker, Capture, Recorder, MAX_ATTEMPT_BODY, MAX_CAPTURE_ATTEMPTS,
};
use apex_support::db::DB;
use apex_support::llm::{
    assistant_text, user_text, BlockType, CompletionRequest, ContentBlock, Context, LlmError,
    Message, Provider, Role, StreamEvent, StreamEventType, StreamResult, ToolSchema, Usage,
};
use apex_support::transcript;
use async_trait::async_trait;
use futures::stream::StreamExt;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::sync::Arc;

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
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;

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
