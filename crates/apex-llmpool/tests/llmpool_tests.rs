use apex_llmpool::{
    is_hard_failure, should_failover, trim_err, Member, Pool, PoolError, Registry, State,
    RANK_ACTIVE, SOFT_TRIP_AFTER,
};
use apex_support::llm::{
    user_text, Accumulator, CompletionRequest, Context, LlmError, Message, Provider, StreamEvent,
    StreamEventType, StreamResult, Usage,
};
use async_trait::async_trait;
use chrono::{Duration, Utc};
use futures::stream::StreamExt;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

struct FakeProv {
    #[allow(dead_code)]
    name: String,
    calls: AtomicUsize,
    events: Vec<Vec<StreamEvent>>,
    errs: Vec<Option<LlmError>>,
}

impl FakeProv {
    fn ok(name: &str, text: &str) -> Arc<Self> {
        Arc::new(Self {
            name: name.to_string(),
            calls: AtomicUsize::new(0),
            events: vec![vec![StreamEvent {
                event_type: StreamEventType::TextDelta,
                text: text.to_string(),
                ..Default::default()
            }]],
            errs: vec![],
        })
    }

    fn fail(name: &str, status: u16) -> Arc<Self> {
        Arc::new(Self {
            name: name.to_string(),
            calls: AtomicUsize::new(0),
            events: vec![],
            errs: vec![Some(LlmError::HttpStatus {
                provider: "anthropic".to_string(),
                status,
                body: "nope".to_string(),
            })],
        })
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

fn at<T: Clone>(s: &[T], n: usize) -> Option<T> {
    if s.is_empty() {
        return None;
    }
    let idx = if n >= s.len() { s.len() - 1 } else { n };
    Some(s[idx].clone())
}

#[async_trait]
impl Provider for FakeProv {
    async fn stream(&self, _ctx: &Context, _req: CompletionRequest) -> StreamResult {
        let n = self.calls.fetch_add(1, Ordering::SeqCst);
        let mut out = Vec::new();
        if let Some(evs) = at(&self.events, n) {
            for e in evs {
                out.push(Ok(e));
            }
        }
        if let Some(Some(err)) = at(&self.errs, n) {
            out.push(Err(err));
        } else {
            out.push(Ok(StreamEvent {
                event_type: StreamEventType::MessageStop,
                ..Default::default()
            }));
        }
        Box::pin(futures::stream::iter(out))
    }

    async fn complete(
        &self,
        ctx: &Context,
        req: CompletionRequest,
    ) -> Result<(Message, String, Usage), LlmError> {
        let mut s = self.stream(ctx, req).await;
        let mut acc = Accumulator::new();
        while let Some(item) = s.next().await {
            let ev = item?;
            acc.add(&ev);
        }
        Ok((acc.message(), acc.stop_reason, acc.usage))
    }
}

fn member(id: i64, name: &str, rank: i32, prov: Arc<dyn Provider>) -> Arc<Member> {
    Arc::new(Member {
        id,
        name: name.to_string(),
        model: format!("m{}", name),
        format: String::new(),
        priority: 0,
        active: false,
        rank,
        window_tokens: 0,
        prov,
    })
}

async fn drain(mut s: StreamResult) -> (String, Option<LlmError>) {
    let mut out = String::new();
    while let Some(item) = s.next().await {
        match item {
            Err(e) => return (out, Some(e)),
            Ok(ev) => {
                if ev.event_type == StreamEventType::TextDelta {
                    out.push_str(&ev.text);
                }
            }
        }
    }
    (out, None)
}

#[tokio::test]
async fn test_failover_on_no_credit() {
    let a = FakeProv::fail("a", 402);
    let b = FakeProv::ok("b", "hello");
    let p = Pool::new(
        vec![member(1, "a", 10, a.clone()), member(2, "b", 5, b.clone())],
        Some(Registry::new(None, None)),
    )
    .unwrap();

    let (got, err) = drain(p.stream(&Context::background(), CompletionRequest::default()).await).await;
    assert!(err.is_none(), "expected failover to succeed, got {:?}", err);
    assert_eq!(got, "hello");
    assert_eq!(a.calls(), 1);
    assert_eq!(b.calls(), 1);
}

#[tokio::test]
async fn test_hard_failure_trips_breaker_immediately() {
    let a = FakeProv::fail("a", 402);
    let b = FakeProv::ok("b", "x");
    let reg = Registry::new(None, None);
    let p = Pool::new(
        vec![member(1, "a", 10, a.clone()), member(2, "b", 5, b.clone())],
        Some(reg.clone()),
    )
    .unwrap();

    drain(p.stream(&Context::background(), CompletionRequest::default()).await).await;
    assert!(reg.is_open(1));
    drain(p.stream(&Context::background(), CompletionRequest::default()).await).await;
    assert_eq!(a.calls(), 1);
    assert_eq!(b.calls(), 2);
}

#[test]
fn test_soft_failure_needs_repeats() {
    let reg = Registry::new(None, None);
    for _ in 1..SOFT_TRIP_AFTER {
        assert!(!reg.trip(1, "429", false));
    }
    assert!(reg.trip(1, "429", false));
    assert!(reg.is_open(1));
}

#[test]
fn test_pass_resets_counters() {
    let reg = Registry::new(None, None);
    reg.trip(1, "429", false);
    reg.trip(1, "429", false);
    reg.pass(1);
    assert_eq!(reg.get(1).fails, 0);
    assert!(!reg.trip(1, "429", false));
}

#[test]
fn test_backoff_ladder_grows() {
    let reg = Registry::new(None, None);
    let mut prev = Duration::zero();
    for i in 0..4 {
        reg.reset(1);
        reg.restore(
            1,
            State {
                trips: i,
                ..Default::default()
            },
        );
        reg.trip(1, "402", true);
        let d = reg.get(1).open_until.unwrap() - Utc::now();
        if i > 0 {
            assert!(d >= prev - Duration::seconds(1));
        }
        prev = d;
    }
    assert!(prev >= Duration::minutes(25));
}

#[tokio::test]
async fn test_no_failover_after_emit() {
    let a = Arc::new(FakeProv {
        name: "a".to_string(),
        calls: AtomicUsize::new(0),
        events: vec![vec![StreamEvent {
            event_type: StreamEventType::TextDelta,
            text: "partial".to_string(),
            ..Default::default()
        }]],
        errs: vec![Some(LlmError::HttpStatus {
            provider: "anthropic".to_string(),
            status: 500,
            body: "mid-stream drop".to_string(),
        })],
    });
    let b = FakeProv::ok("b", "full");
    let p = Pool::new(
        vec![member(1, "a", 10, a.clone()), member(2, "b", 5, b.clone())],
        Some(Registry::new(None, None)),
    )
    .unwrap();

    let (got, err) = drain(p.stream(&Context::background(), CompletionRequest::default()).await).await;
    assert!(err.is_some());
    assert_eq!(got, "partial");
    assert_eq!(b.calls(), 0);
}

#[tokio::test]
async fn test_no_failover_on_cancel() {
    let token = CancellationToken::new();
    token.cancel();
    let ctx = Context::with_cancel(token);
    let a = Arc::new(FakeProv {
        name: "a".to_string(),
        calls: AtomicUsize::new(0),
        events: vec![],
        errs: vec![Some(LlmError::Canceled)],
    });
    let b = FakeProv::ok("b", "x");
    let reg = Registry::new(None, None);
    let p = Pool::new(
        vec![member(1, "a", 10, a), member(2, "b", 5, b.clone())],
        Some(reg.clone()),
    )
    .unwrap();

    let (_, err) = drain(p.stream(&ctx, CompletionRequest::default()).await).await;
    assert!(matches!(err, Some(LlmError::Canceled)));
    assert_eq!(b.calls(), 0);
    assert_eq!(reg.get(1).fails, 0);
}

#[test]
fn test_should_failover_by_status() {
    let ctx = Context::background();
    let cases = [
        (400, false),
        (401, true),
        (402, true),
        (403, true),
        (404, true),
        (408, true),
        (429, true),
        (500, true),
        (503, true),
        (200, false),
    ];
    for (status, want) in cases {
        let err = LlmError::HttpStatus {
            provider: "openai".to_string(),
            status,
            body: "body".to_string(),
        };
        assert_eq!(should_failover(&ctx, &err), want, "status {}", status);
    }
    assert!(should_failover(
        &ctx,
        &LlmError::Transport("dial tcp: connection reset by peer".to_string())
    ));
}

#[test]
fn test_hard_vs_soft_classification() {
    for s in [401u16, 402, 403, 404] {
        assert!(is_hard_failure(&LlmError::HttpStatus {
            provider: "p".to_string(),
            status: s,
            body: "x".to_string()
        }));
    }
    for s in [408u16, 429, 500, 502, 503] {
        assert!(!is_hard_failure(&LlmError::HttpStatus {
            provider: "p".to_string(),
            status: s,
            body: "x".to_string()
        }));
    }
}

#[tokio::test]
async fn test_skips_members_too_small_for_request() {
    let small = FakeProv::ok("small", "s");
    let big = FakeProv::ok("big", "b");
    let mut ms = (*member(1, "small", 10, small.clone())).clone();
    ms.window_tokens = 1000;
    let mut mb = (*member(2, "big", 5, big.clone())).clone();
    mb.window_tokens = 1_000_000;
    let p = Pool::new(vec![Arc::new(ms), Arc::new(mb)], Some(Registry::new(None, None))).unwrap();

    let req = CompletionRequest {
        messages: vec![user_text("x".repeat(100_000))],
        ..Default::default()
    };
    let (got, err) = drain(p.stream(&Context::background(), req).await).await;
    assert!(err.is_none());
    assert_eq!(got, "b");
    assert_eq!(small.calls(), 0);
}

#[tokio::test]
async fn test_all_tripped_still_probes_head() {
    let a = FakeProv::ok("a", "a");
    let b = FakeProv::ok("b", "b");
    let reg = Registry::new(None, None);
    reg.trip(1, "402", true);
    reg.trip(2, "402", true);
    let p = Pool::new(
        vec![member(1, "a", 10, a.clone()), member(2, "b", 5, b)],
        Some(reg),
    )
    .unwrap();

    let (got, err) = drain(p.stream(&Context::background(), CompletionRequest::default()).await).await;
    assert!(err.is_none());
    assert_eq!(got, "a");
    assert_eq!(a.calls(), 1);
}

#[tokio::test]
async fn test_exhausted_chain_reports_clearly() {
    let a = FakeProv::fail("a", 402);
    let b = FakeProv::fail("b", 402);
    let p = Pool::new(
        vec![member(1, "a", 10, a), member(2, "b", 5, b)],
        Some(Registry::new(None, None)),
    )
    .unwrap();

    let (_, err) = drain(p.stream(&Context::background(), CompletionRequest::default()).await).await;
    let msg = err.unwrap().to_string();
    assert!(msg.contains(&PoolError::Exhausted.to_string()));
}

#[tokio::test]
async fn test_equal_rank_rotates() {
    let a = FakeProv::ok("a", "a");
    let b = FakeProv::ok("b", "b");
    let head = member(1, "head", RANK_ACTIVE, FakeProv::fail("head", 402));
    let p = Pool::new(
        vec![head, member(2, "a", 5, a), member(3, "b", 5, b)],
        Some(Registry::new(None, None)),
    )
    .unwrap();

    let mut first: HashMap<String, usize> = HashMap::new();
    for _ in 0..4 {
        let (txt, _) = drain(p.stream(&Context::background(), CompletionRequest::default()).await).await;
        *first.entry(txt).or_insert(0) += 1;
    }
    assert!(first.get("a").copied().unwrap_or(0) > 0);
    assert!(first.get("b").copied().unwrap_or(0) > 0);
}

#[tokio::test]
async fn test_head_always_first() {
    let head = FakeProv::ok("head", "H");
    let p = Pool::new(
        vec![
            member(1, "head", RANK_ACTIVE, head),
            member(2, "a", 5, FakeProv::ok("a", "a")),
            member(3, "b", 5, FakeProv::ok("b", "b")),
        ],
        Some(Registry::new(None, None)),
    )
    .unwrap();
    for _ in 0..5 {
        let (txt, _) = drain(p.stream(&Context::background(), CompletionRequest::default()).await).await;
        assert_eq!(txt, "H");
    }
}

#[tokio::test]
async fn test_single_member_passthrough() {
    let a = FakeProv::ok("a", "solo");
    let p = Pool::new(
        vec![member(1, "a", RANK_ACTIVE, a)],
        Some(Registry::new(None, None)),
    )
    .unwrap();
    let (got, err) = drain(p.stream(&Context::background(), CompletionRequest::default()).await).await;
    assert!(err.is_none());
    assert_eq!(got, "solo");
}

#[test]
fn test_new_empty_chain_is_none() {
    assert!(Pool::new(vec![], None).is_none());
}

#[test]
fn test_expired_window_is_closed() {
    let reg = Registry::new(None, None);
    reg.restore(
        1,
        State {
            trips: 1,
            open_until: Some(Utc::now() - Duration::seconds(1)),
            ..Default::default()
        },
    );
    assert!(!reg.is_open(1));
}

#[test]
fn test_trim_err_keeps_valid_utf8() {
    let err = LlmError::Other(format!(
        "openai: status 503: {}",
        "服务暂时不可用，请稍后重试。".repeat(10)
    ));
    let got = trim_err(&err);
    assert!(got.ends_with('…'));
    assert!(got.len() <= 300 + "…".len());
}

#[tokio::test]
async fn test_window_filter_charges_max_tokens() {
    let small = FakeProv::ok("small", "s");
    let big = FakeProv::ok("big", "b");
    let mut ms = (*member(1, "small", 10, small.clone())).clone();
    ms.window_tokens = 20_000;
    let mut mb = (*member(2, "big", 5, big.clone())).clone();
    mb.window_tokens = 1_000_000;
    let p = Pool::new(vec![Arc::new(ms), Arc::new(mb)], Some(Registry::new(None, None))).unwrap();

    let req = CompletionRequest {
        messages: vec![user_text("x".repeat(56_000))],
        max_tokens: 8192,
        ..Default::default()
    };
    let (got, err) = drain(p.stream(&Context::background(), req).await).await;
    assert!(err.is_none());
    assert_eq!(got, "b");
    assert_eq!(small.calls(), 0);
}

#[test]
fn test_should_failover_content_policy() {
    let ctx = Context::background();
    let cases = [
        (r#"openai: status 400: {"error":{"code":"cyber_policy"}}"#, true),
        ("openai: status 400: content_policy_violation", true),
        (r#"openai: status 400: {"code":"invalid_prompt"}"#, true),
        (r#"azure: status 400: {"code":"content_filter"}"#, true),
        ("openai: status 400: Unknown parameter: 'safety_identifier'", false),
        ("gemini: status 400: invalid safety_settings", false),
        ("openai: status 400: bad request", false),
        ("openai: status 500: down", true),
    ];
    for (msg, want) in cases {
        let err = LlmError::Other(msg.to_string());
        assert_eq!(should_failover(&ctx, &err), want, "{}", msg);
    }
}

#[test]
fn test_set_policy_overrides_threshold_and_cooldown() {
    let reg = Registry::new(None, None);
    reg.set_policy(2, Some(Duration::seconds(90)));
    assert!(!reg.trip(1, "429", false));
    assert!(reg.trip(1, "429", false));
    let d = reg.get(1).open_until.unwrap() - Utc::now();
    assert!(d >= Duration::seconds(80) && d <= Duration::seconds(90));
    reg.trip(1, "429", true);
    let d2 = reg.get(1).open_until.unwrap() - Utc::now();
    assert!(d2 >= Duration::seconds(80) && d2 <= Duration::seconds(90));
}

#[test]
fn test_set_policy_disables_soft_trip() {
    let reg = Registry::new(None, None);
    reg.set_policy(-1, None);
    for _ in 0..10 {
        assert!(!reg.trip(1, "429", false));
    }
    assert!(!reg.is_open(1));
    assert!(reg.trip(1, "no credit", true));
    let d = reg.get(1).open_until.unwrap() - Utc::now();
    assert!(d >= Duration::seconds(50) && d <= Duration::seconds(60));
}

#[test]
fn test_zero_policy_keeps_defaults() {
    let reg = Registry::new(None, None);
    reg.set_policy(0, None);
    for _ in 1..SOFT_TRIP_AFTER {
        assert!(!reg.trip(1, "429", false));
    }
    assert!(reg.trip(1, "429", false));
    let d = reg.get(1).open_until.unwrap() - Utc::now();
    assert!(d >= Duration::seconds(50) && d <= Duration::seconds(60));
}

#[test]
fn test_health_callbacks_stay_in_state_order() {
    let order = Arc::new(Mutex::new(Vec::<&'static str>::new()));
    let entered = Arc::new(AtomicI32::new(0));
    let (tx, rx) = std::sync::mpsc::channel();
    let (rel_tx, rel_rx) = std::sync::mpsc::channel::<()>();
    let rel_rx = Arc::new(Mutex::new(rel_rx));

    let entered_p = entered.clone();
    let order_p = order.clone();
    let tx_p = tx.clone();
    let rel_p = rel_rx.clone();
    let persist = Arc::new(move |_: i64, _: State| {
        order_p.lock().push("persist");
        if entered_p.fetch_add(1, Ordering::SeqCst) == 0 {
            let _ = tx_p.send(());
            let _ = rel_p.lock().recv();
        }
    });

    let entered_f = entered.clone();
    let order_f = order.clone();
    let forget = Arc::new(move |_: i64| {
        order_f.lock().push("forget");
        entered_f.fetch_add(1, Ordering::SeqCst);
    });

    let reg = Registry::new(Some(persist), Some(forget));
    let reg1 = reg.clone();
    let h1 = std::thread::spawn(move || {
        reg1.trip(1, "down", true);
    });
    rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap();

    let (pass_tx, pass_rx) = std::sync::mpsc::channel();
    let reg2 = reg.clone();
    let h2 = std::thread::spawn(move || {
        reg2.pass(1);
        let _ = pass_tx.send(());
    });
    assert!(pass_rx
        .recv_timeout(std::time::Duration::from_millis(50))
        .is_err());
    rel_tx.send(()).unwrap();
    pass_rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .unwrap();
    h1.join().unwrap();
    h2.join().unwrap();
    assert_eq!(entered.load(Ordering::SeqCst), 2);
    assert_eq!(*order.lock(), vec!["persist", "forget"]);
}

#[test]
fn test_record_call_policy() {
    let ctx = Context::background();
    let soft = LlmError::HttpStatus {
        provider: "openai".to_string(),
        status: 500,
        body: "down".to_string(),
    };
    let bad = LlmError::HttpStatus {
        provider: "openai".to_string(),
        status: 400,
        body: "bad request".to_string(),
    };

    let seed = || {
        let reg = Registry::new(None, None);
        reg.record_call(&ctx, 7, false, false, Some(&soft));
        assert_eq!(reg.get(7).fails, 1);
        assert_eq!(reg.get(7).trips, 0);
        reg
    };

    // success clears
    {
        let reg = seed();
        reg.record_call(&ctx, 7, false, false, None);
        assert_eq!(reg.get(7).fails, 0);
        assert!(!reg.get(7).open());
    }
    // atomic non-failover clears
    {
        let reg = seed();
        reg.record_call(&ctx, 7, false, false, Some(&bad));
        assert_eq!(reg.get(7).fails, 0);
    }
    // stream non-failover keeps
    {
        let reg = seed();
        reg.record_call(&ctx, 7, true, false, Some(&bad));
        assert_eq!(reg.get(7).fails, 1);
    }
    // stream cancel keeps
    {
        let reg = seed();
        reg.record_call(&ctx, 7, true, false, Some(&LlmError::Canceled));
        assert_eq!(reg.get(7).fails, 1);
    }
    // committed stream failure keeps
    {
        let reg = seed();
        reg.record_call(&ctx, 7, true, true, Some(&soft));
        assert_eq!(reg.get(7).fails, 1);
    }
    // hard failure trips at once
    {
        let reg = Registry::new(None, None);
        let auth = LlmError::HttpStatus {
            provider: "openai".to_string(),
            status: 401,
            body: "bad key".to_string(),
        };
        reg.record_call(&ctx, 7, false, false, Some(&auth));
        assert_eq!(reg.get(7).trips, 1);
        assert!(reg.get(7).open());
    }
    // profile 0 is a no-op
    {
        let reg = Registry::new(None, None);
        reg.record_call(&ctx, 0, false, false, Some(&soft));
        assert!(reg.snapshot().is_empty());
    }
}

#[test]
fn test_record_call_content_policy_neutral() {
    let ctx = Context::background();
    let refusal = LlmError::Other(
        r#"openai: status 400: {"error":{"code":"cyber_policy","message":"flagged"}}"#.to_string(),
    );
    let reg = Registry::new(None, None);
    for _ in 0..5 {
        let (tripped, _) = reg.record_call(&ctx, 9, false, false, Some(&refusal));
        assert!(!tripped);
    }
    assert_eq!(reg.get(9).fails, 0);
    assert_eq!(reg.get(9).trips, 0);
    assert!(!reg.get(9).open());

    let down = LlmError::HttpStatus {
        provider: "openai".to_string(),
        status: 500,
        body: "down".to_string(),
    };
    reg.record_call(&ctx, 9, false, false, Some(&down));
    reg.record_call(&ctx, 9, false, false, Some(&refusal));
    assert_eq!(reg.get(9).fails, 1);
}
