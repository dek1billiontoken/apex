use apex_support::harness::QueryDeps;
use apex_support::llm::{
    CompletionRequest, Context, LlmError, Message, Provider, StreamEventType, StreamResult, Usage,
    messages_for_api, new_accumulator,
};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use futures::stream::StreamExt;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Parent {
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub conversation_id: i64,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub task_id: i64,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub exploration_id: i64,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub intent_id: i64,
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

impl Parent {
    pub fn key(&self) -> String {
        if self.conversation_id > 0 {
            return format!("conv-{}", self.conversation_id);
        }
        if self.intent_id > 0 {
            return format!(
                "task-{}-exp-{}-worker-i{}",
                self.task_id, self.exploration_id, self.intent_id
            );
        }
        format!("task-{}-exp-{}-main", self.task_id, self.exploration_id)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Model {
    pub profile_id: i64,
    pub name: String,
    pub format: String,
    pub model: String,
    pub identity: String,
    pub streaming: bool,
    pub window_tokens: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub parent: Parent,
    pub run_id: i64,
    pub version: i64,
    pub captured_at: DateTime<Utc>,
    pub model: Model,
    pub request: CompletionRequest,
}

pub fn clone_request(req: &CompletionRequest) -> Result<CompletionRequest, serde_json::Error> {
    let b = serde_json::to_vec(req)?;
    serde_json::from_slice(&b)
}

pub type Publisher = Arc<dyn Fn(Snapshot) + Send + Sync>;

tokio::task_local! {
    static PUBLISHER_LOCAL: Publisher;
    static CAPTURE_LOCAL: Arc<Capture>;
    static ATTEMPT_LOCAL: Arc<Capture>;
}

#[derive(Clone, Default)]
pub struct CaptureState {
    pub publisher: Option<Publisher>,
    pub capture: Option<Arc<Capture>>,
}

pub async fn with_publisher<F, R>(publish: Publisher, fut: F) -> R
where
    F: std::future::Future<Output = R>,
{
    PUBLISHER_LOCAL.scope(publish, fut).await
}

pub fn current_publisher() -> Option<Publisher> {
    PUBLISHER_LOCAL.try_with(|p| p.clone()).ok()
}

pub struct Capture {
    inner: Mutex<CaptureInner>,
    parent: Parent,
    run_id: i64,
    publish: Publisher,
}

struct CaptureInner {
    version: i64,
    last: Option<Snapshot>,
}

impl Capture {
    pub fn new(parent: Parent, publish: Publisher) -> Arc<Self> {
        let run_id = Utc::now().timestamp_nanos_opt().unwrap_or(0);
        Arc::new(Self {
            inner: Mutex::new(CaptureInner {
                version: 0,
                last: None,
            }),
            parent,
            run_id,
            publish,
        })
    }

    pub fn save(&self, req: &CompletionRequest, model: &Model) {
        let Ok(copy) = clone_request(req) else {
            return;
        };
        let s = {
            let mut g = self.inner.lock();
            g.version += 1;
            let s = Snapshot {
                parent: self.parent.clone(),
                run_id: self.run_id,
                version: g.version,
                captured_at: Utc::now(),
                model: model.clone(),
                request: copy,
            };
            g.last = Some(s.clone());
            s
        };
        (self.publish)(s);
    }

    pub fn finish(&self, messages: &[Message]) {
        let last = {
            let g = self.inner.lock();
            g.last.clone()
        };
        let Some(s) = last else {
            return;
        };
        let mut req = s.request;
        let mut prefix = Vec::new();
        if let Some(first) = req.messages.first() {
            if first.text().starts_with("<system-reminder>") {
                prefix.push(first.clone());
            }
        }
        prefix.extend(messages_for_api(messages));
        req.messages = prefix;
        self.save(&req, &s.model);
    }
}

pub fn attach(
    parent: Parent,
    mut deps: QueryDeps,
    provider: Arc<dyn Provider>,
    publish: Option<Publisher>,
) -> (Option<Arc<Capture>>, QueryDeps) {
    let publish = publish.or_else(current_publisher);
    let Some(publish) = publish else {
        return (None, deps);
    };
    let cap = Capture::new(parent, publish);
    let stream_prov = provider.clone();
    let complete_prov = provider;
    let orig_stream = deps.call_model.take();
    let orig_complete = deps.call_model_sync.take();

    let cap_s = cap.clone();
    deps.call_model = Some(Arc::new(move |ctx, req| {
        let cap_c = cap_s.clone();
        let orig = orig_stream.clone();
        let prov = stream_prov.clone();
        Box::pin(ATTEMPT_LOCAL.scope(cap_c, async move {
            if let Some(f) = orig {
                f(ctx, req).await
            } else {
                prov.stream(&ctx, req).await
            }
        }))
    }));

    let cap_c2 = cap.clone();
    deps.call_model_sync = Some(Arc::new(move |ctx, req| {
        let cap_c = cap_c2.clone();
        let orig = orig_complete.clone();
        let prov = complete_prov.clone();
        Box::pin(ATTEMPT_LOCAL.scope(cap_c, async move {
            if let Some(f) = orig {
                f(ctx, req).await
            } else {
                prov.complete(&ctx, req).await
            }
        }))
    }));

    (Some(cap), deps)
}

pub fn finish(cap: Option<&Arc<Capture>>, messages: &[Message]) {
    if let Some(c) = cap {
        c.finish(messages);
    }
}

struct BoundProvider {
    inner: Arc<dyn Provider>,
    model: Model,
}

pub fn bind(inner: Arc<dyn Provider>, model: Model) -> Arc<dyn Provider> {
    Arc::new(BoundProvider { inner, model })
}

#[async_trait]
impl Provider for BoundProvider {
    async fn stream(&self, ctx: &Context, req: CompletionRequest) -> StreamResult {
        let cap = ATTEMPT_LOCAL.try_with(|c| c.clone()).ok();
        let Some(c) = cap else {
            return self.inner.stream(ctx, req).await;
        };
        c.save(&req, &self.model);
        let mut inner_stream = self.inner.stream(ctx, req.clone()).await;
        let model = self.model.clone();
        let ctx_c = ctx.clone();

        let (tx, rx) = tokio::sync::mpsc::channel(64);
        tokio::spawn(async move {
            let mut acc = new_accumulator();
            let mut failed = false;
            let mut complete = false;
            while let Some(item) = inner_stream.next().await {
                match &item {
                    Err(_) => failed = true,
                    Ok(ev) => {
                        acc.add(ev);
                        if ev.event_type == StreamEventType::MessageStop {
                            complete = true;
                        }
                    }
                }
                if tx.send(item).await.is_err() {
                    return;
                }
            }
            if !failed && complete && !ctx_c.is_cancelled() {
                let msg = acc.message();
                let mut next_req = req;
                let mut msgs = next_req.messages.clone();
                msgs.push(msg);
                next_req.messages = messages_for_api(&msgs);
                c.save(&next_req, &model);
            }
        });

        Box::pin(MpscStream(rx))
    }

    async fn complete(
        &self,
        ctx: &Context,
        req: CompletionRequest,
    ) -> Result<(Message, String, Usage), LlmError> {
        let cap = ATTEMPT_LOCAL.try_with(|c| c.clone()).ok();
        if let Some(ref c) = cap {
            c.save(&req, &self.model);
        }
        let (msg, stop, usage) = self.inner.complete(ctx, req.clone()).await?;
        if let Some(ref c) = cap {
            if !ctx.is_cancelled() {
                let mut next_req = req;
                let mut msgs = next_req.messages.clone();
                msgs.push(msg.clone());
                next_req.messages = messages_for_api(&msgs);
                c.save(&next_req, &self.model);
            }
        }
        Ok((msg, stop, usage))
    }
}

struct MpscStream<T>(tokio::sync::mpsc::Receiver<T>);

impl<T> futures::Stream for MpscStream<T> {
    type Item = T;
    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.0.poll_recv(cx)
    }
}
