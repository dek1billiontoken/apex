use apex_sidequestion::{
    ContextOptions, Exchange, Memory, Model, Parent, Replay, SideQuestionError,
    SideQuestionService, Snapshot, attach, bind, finish, with_publisher,
};
use apex_support::harness::QueryDeps;
use apex_support::llm::{
    BlockType, CompletionRequest, ContentBlock, Context, LlmError, Message, Provider, Role,
    StreamEvent, StreamEventType, StreamResult, Usage, assistant_text, user_text,
};
use async_trait::async_trait;
use futures::stream::StreamExt;
use parking_lot::Mutex;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

struct ScriptedProvider {
    stream_fn: Box<
        dyn Fn(&Context, CompletionRequest) -> Vec<Result<StreamEvent, LlmError>> + Send + Sync,
    >,
    complete_fn: Box<
        dyn Fn(&Context, CompletionRequest) -> Result<(Message, String, Usage), LlmError>
            + Send
            + Sync,
    >,
}

#[async_trait]
impl Provider for ScriptedProvider {
    async fn stream(&self, ctx: &Context, req: CompletionRequest) -> StreamResult {
        Box::pin(futures::stream::iter((self.stream_fn)(ctx, req)))
    }
    async fn complete(
        &self,
        ctx: &Context,
        req: CompletionRequest,
    ) -> Result<(Message, String, Usage), LlmError> {
        (self.complete_fn)(ctx, req)
    }
}

#[tokio::test]
async fn test_answer_stream_usage_echo_counted_once() {
    let cases = [
        (
            "full_echo",
            Usage {
                input_tokens: 23,
                output_tokens: 0,
                cache_read_input_tokens: 5,
                cache_creation_input_tokens: 3,
            },
            Usage {
                input_tokens: 23,
                output_tokens: 5,
                cache_read_input_tokens: 5,
                cache_creation_input_tokens: 3,
            },
            Usage {
                input_tokens: 23,
                output_tokens: 5,
                cache_read_input_tokens: 5,
                cache_creation_input_tokens: 3,
            },
        ),
        (
            "partial_echo",
            Usage {
                input_tokens: 740,
                output_tokens: 0,
                cache_read_input_tokens: 200,
                cache_creation_input_tokens: 40,
            },
            Usage {
                input_tokens: 500,
                output_tokens: 77,
                cache_read_input_tokens: 0,
                cache_creation_input_tokens: 0,
            },
            Usage {
                input_tokens: 740,
                output_tokens: 77,
                cache_read_input_tokens: 200,
                cache_creation_input_tokens: 40,
            },
        ),
        (
            "no_echo",
            Usage {
                input_tokens: 23,
                output_tokens: 0,
                cache_read_input_tokens: 5,
                cache_creation_input_tokens: 3,
            },
            Usage {
                input_tokens: 0,
                output_tokens: 5,
                cache_read_input_tokens: 0,
                cache_creation_input_tokens: 0,
            },
            Usage {
                input_tokens: 23,
                output_tokens: 5,
                cache_read_input_tokens: 5,
                cache_creation_input_tokens: 3,
            },
        ),
    ];

    for (name, start, delta, want) in cases {
        let p = Arc::new(ScriptedProvider {
            stream_fn: Box::new(move |_, _| {
                vec![
                    Ok(StreamEvent {
                        event_type: StreamEventType::MessageStart,
                        usage: Some(start),
                        ..Default::default()
                    }),
                    Ok(StreamEvent {
                        event_type: StreamEventType::TextDelta,
                        text: "answer".to_string(),
                        ..Default::default()
                    }),
                    Ok(StreamEvent {
                        event_type: StreamEventType::MessageDelta,
                        stop_reason: "end_turn".to_string(),
                        usage: Some(delta),
                        ..Default::default()
                    }),
                    Ok(StreamEvent {
                        event_type: StreamEventType::MessageStop,
                        ..Default::default()
                    }),
                ]
            }),
            complete_fn: Box::new(|_, _| unreachable!()),
        });
        let out = SideQuestionService::new(p)
            .answer(
                &Context::background(),
                CompletionRequest::default(),
                true,
                None::<fn(_)>,
            )
            .await
            .unwrap();
        assert_eq!(out.text, "answer", "{}", name);
        assert_eq!(out.usage, want, "{}", name);
    }
}

#[tokio::test]
async fn test_capture_and_finish_publishes_snapshots() {
    let snapshots = Arc::new(Mutex::new(Vec::<Snapshot>::new()));
    let snaps_c = snapshots.clone();
    let pub_fn = Arc::new(move |s: Snapshot| {
        snaps_c.lock().push(s);
    });

    let inner = Arc::new(ScriptedProvider {
        stream_fn: Box::new(|_, _| {
            vec![
                Ok(StreamEvent {
                    event_type: StreamEventType::TextDelta,
                    text: "hi".to_string(),
                    ..Default::default()
                }),
                Ok(StreamEvent {
                    event_type: StreamEventType::MessageStop,
                    ..Default::default()
                }),
            ]
        }),
        complete_fn: Box::new(|_, _| {
            Ok((
                assistant_text("hi"),
                "end_turn".to_string(),
                Usage::default(),
            ))
        }),
    });

    let model = Model {
        profile_id: 1,
        name: "m".to_string(),
        streaming: true,
        window_tokens: 100_000,
        ..Default::default()
    };
    let bound = bind(inner, model);
    let (cap, deps) = with_publisher(pub_fn, async move {
        attach(
            Parent {
                conversation_id: 42,
                ..Default::default()
            },
            QueryDeps::default(),
            bound,
            None,
        )
    })
    .await;

    let req = CompletionRequest {
        messages: vec![
            user_text("<system-reminder>stay focused</system-reminder>"),
            user_text("hello"),
        ],
        ..Default::default()
    };
    let mut s = (deps.call_model.unwrap())(Context::background(), req).await;
    while s.next().await.is_some() {}
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    finish(cap.as_ref(), &[user_text("hello"), assistant_text("hi")]);

    let list = snapshots.lock().clone();
    assert_eq!(list.len(), 3);
    assert_eq!(list[0].parent.key(), "conv-42");
    assert_eq!(list[2].request.messages.len(), 3);
    assert!(
        list[2].request.messages[0]
            .text()
            .starts_with("<system-reminder>")
    );
}

#[tokio::test]
async fn test_respond_folds_history_and_recovers_overflow() {
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_c = calls.clone();
    let p = Arc::new(ScriptedProvider {
        stream_fn: Box::new(|_, _| unreachable!()),
        complete_fn: Box::new(move |_, req| {
            let n = calls_c.fetch_add(1, Ordering::SeqCst);
            if req
                .system
                .first()
                .map(|s| s.contains("short summary"))
                .unwrap_or(false)
            {
                return Ok((
                    assistant_text("compact summary"),
                    "end_turn".to_string(),
                    Usage {
                        input_tokens: 10,
                        output_tokens: 5,
                        ..Default::default()
                    },
                ));
            }
            if n == 0 {
                return Err(LlmError::HttpStatus {
                    provider: "openai".to_string(),
                    status: 400,
                    body: "context_length_exceeded".to_string(),
                });
            }
            Ok((
                assistant_text("final answer"),
                "end_turn".to_string(),
                Usage {
                    input_tokens: 20,
                    output_tokens: 10,
                    ..Default::default()
                },
            ))
        }),
    });

    let snap = Snapshot {
        parent: Parent {
            task_id: 1,
            exploration_id: 2,
            ..Default::default()
        },
        run_id: 1,
        version: 1,
        captured_at: chrono::Utc::now(),
        model: Model {
            window_tokens: 50_000,
            streaming: false,
            ..Default::default()
        },
        request: CompletionRequest {
            messages: vec![
                user_text("a".repeat(2000)),
                assistant_text("b".repeat(2000)),
                user_text("c".repeat(2000)),
                assistant_text("d".repeat(2000)),
            ],
            ..Default::default()
        },
    };

    let saved = Arc::new(Mutex::new(Memory::default()));
    let saved_c = saved.clone();
    let replay = Replay {
        memory: Memory::default(),
        load: None,
        save: Some(Arc::new(move |_, m| {
            let saved_c = saved_c.clone();
            Box::pin(async move {
                *saved_c.lock() = m;
                Ok(())
            })
        })),
    };

    let (res, info) = SideQuestionService::new(p)
        .respond(
            &Context::background(),
            &snap,
            "what happened?",
            replay,
            ContextOptions::default(),
            None::<fn(_, _)>,
        )
        .await;
    let ans = res.unwrap();
    assert_eq!(ans.text, "final answer");
    assert!(info.overflow_retried);
    assert!(info.snapshot_summarized);
    assert_eq!(saved.lock().snapshot_summary, "compact summary");
}

#[test]
fn test_message_groups_never_bisects_tool_pair() {
    let msgs = vec![
        Message {
            role: Role::Assistant,
            content: vec![ContentBlock {
                block_type: BlockType::ToolUse,
                id: "t1".to_string(),
                name: "bash".to_string(),
                ..Default::default()
            }],
        },
        Message {
            role: Role::User,
            content: vec![ContentBlock::tool_result_text("t1", "ok", false)],
        },
        user_text("next"),
    ];
    let groups = apex_sidequestion::context::message_groups(&msgs);
    assert_eq!(groups.len(), 2);
    assert_eq!(groups[0].len(), 2);
    assert_eq!(groups[1].len(), 1);
}

#[tokio::test]
async fn test_tool_only_answer_returns_guidance() {
    let p = Arc::new(ScriptedProvider {
        stream_fn: Box::new(|_, _| {
            vec![
                Ok(StreamEvent {
                    event_type: StreamEventType::ToolUseStart,
                    tool_name: "bash".to_string(),
                    ..Default::default()
                }),
                Ok(StreamEvent {
                    event_type: StreamEventType::MessageStop,
                    ..Default::default()
                }),
            ]
        }),
        complete_fn: Box::new(|_, _| unreachable!()),
    });
    let out = SideQuestionService::new(p)
        .answer(
            &Context::background(),
            CompletionRequest::default(),
            true,
            None::<fn(_)>,
        )
        .await
        .unwrap();
    assert!(out.tool_use);
    assert!(
        out.text
            .contains("Side questions cannot execute tool operations")
    );
}

#[tokio::test]
async fn test_empty_answer_errors() {
    let p = Arc::new(ScriptedProvider {
        stream_fn: Box::new(|_, _| {
            vec![Ok(StreamEvent {
                event_type: StreamEventType::MessageStop,
                ..Default::default()
            })]
        }),
        complete_fn: Box::new(|_, _| unreachable!()),
    });
    let err = SideQuestionService::new(p)
        .answer(
            &Context::background(),
            CompletionRequest::default(),
            true,
            None::<fn(_)>,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, SideQuestionError::EmptyAnswer));
}
