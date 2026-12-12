use crate::capture::{with_capture, Capture};
use crate::context_telemetry::{context_telemetry_enabled, measure_context, ContextMetrics};
use apex_support::db::{parse_exp_id, LLMContext, LLMRecord, LLMUsage, DB};
use apex_support::llm::{
    BlockType, CompletionRequest, Context, LlmError, Message, Provider, StreamEventType,
    StreamResult, Usage,
};
use apex_support::transcript;
use async_trait::async_trait;
use futures::stream::StreamExt;
use serde::Serialize;
use std::future::Future;
use std::sync::Arc;
use std::time::Instant;
use tracing::error;

pub type UsageSink = Arc<dyn Fn(Usage) + Send + Sync>;
pub type StopSink = Arc<dyn Fn(&str) + Send + Sync>;
pub type EnabledFn = Arc<dyn Fn() -> bool + Send + Sync>;

/// Persistence sink for LLM usage metering (`llm_usage`), full request/response
/// telemetry (`llm_records`), and context size metrics (`llm_context`).
#[async_trait]
pub trait RecordStore: Send + Sync {
    async fn insert_llm_usage(&self, row: &LLMUsage) -> Result<(), String>;
    async fn insert_llm_record(&self, row: &LLMRecord) -> Result<(), String>;
    async fn insert_llm_context(&self, row: &LLMContext) -> Result<(), String>;

    /// Whether full request/response recording (`llm_records`) is enabled.
    /// Metering (`llm_usage`) is always recorded regardless of this toggle.
    async fn record_bodies_enabled(&self) -> bool {
        true
    }
}

#[async_trait]
impl RecordStore for DB {
    async fn insert_llm_usage(&self, row: &LLMUsage) -> Result<(), String> {
        DB::insert_llm_usage(self, row).map_err(|e| e.to_string())
    }

    async fn insert_llm_record(&self, row: &LLMRecord) -> Result<(), String> {
        DB::insert_llm_record(self, row).map_err(|e| e.to_string())
    }

    async fn insert_llm_context(&self, row: &LLMContext) -> Result<(), String> {
        DB::insert_llm_context(self, row).map_err(|e| e.to_string())
    }
}

tokio::task_local! {
    static TASK_ID_LOCAL: String;
    static EXPLORATION_ID_LOCAL: i64;
    static WORKER_LOCAL: String;
    static USAGE_SINK_LOCAL: UsageSink;
    static STOP_SINK_LOCAL: StopSink;
}

pub async fn with_task_id<F, R>(task_id: &str, fut: F) -> R
where
    F: Future<Output = R>,
{
    let t = task_id.trim().to_string();
    if t.is_empty() {
        fut.await
    } else {
        TASK_ID_LOCAL.scope(t, fut).await
    }
}

pub fn task_id_from() -> String {
    TASK_ID_LOCAL
        .try_with(|s| s.trim().to_string())
        .unwrap_or_default()
}

pub async fn with_exploration_id<F, R>(exploration_id: i64, fut: F) -> R
where
    F: Future<Output = R>,
{
    if exploration_id <= 0 {
        fut.await
    } else {
        EXPLORATION_ID_LOCAL.scope(exploration_id, fut).await
    }
}

pub async fn with_exploration_id_if_unset<F, R>(exploration_id: i64, fut: F) -> R
where
    F: Future<Output = R>,
{
    if exploration_id <= 0 || exploration_id_from() > 0 {
        fut.await
    } else {
        EXPLORATION_ID_LOCAL.scope(exploration_id, fut).await
    }
}

pub fn exploration_id_from() -> i64 {
    EXPLORATION_ID_LOCAL.try_with(|id| *id).unwrap_or(0)
}

pub async fn with_worker<F, R>(worker: &str, fut: F) -> R
where
    F: Future<Output = R>,
{
    let w = worker.trim().to_string();
    if w.is_empty() {
        fut.await
    } else {
        WORKER_LOCAL.scope(w, fut).await
    }
}

pub async fn with_worker_if_unset<F, R>(worker: &str, fut: F) -> R
where
    F: Future<Output = R>,
{
    if !worker_from().is_empty() {
        fut.await
    } else {
        with_worker(worker, fut).await
    }
}

pub fn worker_from() -> String {
    WORKER_LOCAL
        .try_with(|s| s.trim().to_string())
        .unwrap_or_default()
}

pub async fn with_usage_sink<F, R>(sink: UsageSink, fut: F) -> R
where
    F: Future<Output = R>,
{
    USAGE_SINK_LOCAL.scope(sink, fut).await
}

pub async fn with_stop_sink<F, R>(sink: StopSink, fut: F) -> R
where
    F: Future<Output = R>,
{
    STOP_SINK_LOCAL.scope(sink, fut).await
}

pub fn report_stop(stop_reason: &str) {
    if let Ok(sink) = STOP_SINK_LOCAL.try_with(|s| s.clone()) {
        sink(stop_reason);
    }
}

pub fn parse_session(s: &str) -> (String, String) {
    if !s.starts_with("exp") {
        return (String::new(), String::new());
    }
    let rest = &s[3..];
    let Some(i) = rest.find('-') else {
        return (rest.to_string(), String::new());
    };
    let task_id = rest[..i].to_string();
    let rest2 = &rest[i + 1..];
    let worker = if let Some(j) = rest2.find('-') {
        rest2[..j].to_string()
    } else {
        rest2.to_string()
    };
    (task_id, worker)
}

#[derive(Debug, Clone, Serialize)]
struct RecordedToolUse {
    id: String,
    name: String,
    input: serde_json::Value,
}

fn elapsed_ms_i32(start: Instant) -> i32 {
    start.elapsed().as_millis().min(i32::MAX as u128) as i32
}

fn should_record_usage_row(model: &str, usage: Usage, status: &str) -> bool {
    status != "ok"
        || !model.is_empty()
        || usage.input_tokens != 0
        || usage.output_tokens != 0
        || usage.cache_read_input_tokens != 0
        || usage.cache_creation_input_tokens != 0
}

fn build_response_body(
    text: &str,
    thinking: &str,
    tool_uses: &[RecordedToolUse],
    usage: Usage,
    stop_reason: &str,
    stream_err: Option<&str>,
) -> String {
    let mut resp = serde_json::json!({
        "text": text,
        "stop_reason": stop_reason,
        "usage": {
            "input_tokens": usage.input_tokens,
            "output_tokens": usage.output_tokens,
            "cache_read_tokens": usage.cache_read_input_tokens,
            "cache_write_tokens": usage.cache_creation_input_tokens,
        }
    });
    if !thinking.is_empty() {
        resp["thinking"] = serde_json::Value::String(thinking.to_string());
    }
    if !tool_uses.is_empty() {
        resp["tool_uses"] = serde_json::to_value(tool_uses).unwrap_or(serde_json::Value::Null);
    }
    if let Some(err) = stream_err {
        if !err.is_empty() {
            resp["error"] = serde_json::Value::String(err.to_string());
        }
    }
    serde_json::to_string(&resp).unwrap_or_default()
}

pub struct Recorder {
    pub inner: Arc<dyn Provider>,
    pub store: Option<Arc<dyn RecordStore>>,
    pub model: String,
    pub prof: String,
    pub thinking_type: String,
    pub reasoning_effort: String,
    pub enabled: Option<EnabledFn>,
}

impl Recorder {
    pub fn wrap(
        inner: Arc<dyn Provider>,
        pg: Option<Arc<DB>>,
        model: &str,
        prof_name: &str,
        thinking_type: &str,
        reasoning_effort: &str,
        enabled: Option<EnabledFn>,
    ) -> Arc<Self> {
        Self::wrap_with_store(
            inner,
            pg.map(|d| d as Arc<dyn RecordStore>),
            model,
            prof_name,
            thinking_type,
            reasoning_effort,
            enabled,
        )
    }

    pub fn wrap_with_store(
        inner: Arc<dyn Provider>,
        store: Option<Arc<dyn RecordStore>>,
        model: &str,
        prof_name: &str,
        thinking_type: &str,
        reasoning_effort: &str,
        enabled: Option<EnabledFn>,
    ) -> Arc<Self> {
        Arc::new(Self {
            inner,
            store,
            model: model.to_string(),
            prof: prof_name.to_string(),
            thinking_type: thinking_type.to_string(),
            reasoning_effort: reasoning_effort.to_string(),
            enabled,
        })
    }

    fn effective_model(&self, req: &CompletionRequest) -> String {
        if !req.model.is_empty() {
            req.model.clone()
        } else {
            self.model.clone()
        }
    }

    async fn should_record_bodies(&self) -> bool {
        if let Some(ref f) = self.enabled {
            return f();
        }
        if let Some(ref store) = self.store {
            return store.record_bodies_enabled().await;
        }
        true
    }

    async fn record_usage_to_store(
        &self,
        task_id: &str,
        exp_id: i64,
        worker: &str,
        model: &str,
        usage: Usage,
        latency_ms: i32,
        status: &str,
    ) {
        if !should_record_usage_row(model, usage, status) {
            return;
        }
        let Some(ref store) = self.store else {
            return;
        };
        let row = LLMUsage {
            id: 0,
            task_id: task_id.to_string(),
            exploration_id: exp_id,
            worker: worker.to_string(),
            model: model.to_string(),
            profile_name: self.prof.clone(),
            latency_ms,
            input_tokens: usage.input_tokens,
            output_tokens: usage.output_tokens,
            cache_read: usage.cache_read_input_tokens,
            cache_write: usage.cache_creation_input_tokens,
            status: status.to_string(),
        };
        if let Err(err) = store.insert_llm_usage(&row).await {
            error!(err = %err, "[llmusage] insert failed");
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn record_usage(
        &self,
        task_id: &str,
        exp_id: i64,
        worker: &str,
        model: &str,
        usage: Usage,
        latency_ms: i32,
        status: &str,
    ) {
        if !should_record_usage_row(model, usage, status) {
            return;
        }
        if let Ok(sink) = USAGE_SINK_LOCAL.try_with(|s| s.clone()) {
            sink(usage);
        }
        self.record_usage_to_store(task_id, exp_id, worker, model, usage, latency_ms, status)
            .await;
    }

    #[allow(clippy::too_many_arguments)]
    async fn record(
        &self,
        session: &str,
        task_id: &str,
        worker: &str,
        model: &str,
        req_body: &str,
        capt: Option<&Capture>,
        latency_ms: i32,
        text: &str,
        thinking: &str,
        tool_uses: &[RecordedToolUse],
        usage: Usage,
        stop_reason: &str,
        stream_err: Option<&str>,
    ) {
        let Some(ref store) = self.store else {
            return;
        };
        let (status, err_msg) = match stream_err {
            Some(e) => ("error", e.to_string()),
            None => ("ok", String::new()),
        };

        let resp_body =
            build_response_body(text, thinking, tool_uses, usage, stop_reason, stream_err);

        let rec = LLMRecord {
            id: 0,
            session_id: session.to_string(),
            task_id: task_id.to_string(),
            worker: worker.to_string(),
            model: model.to_string(),
            profile_name: self.prof.clone(),
            latency_ms,
            input_tokens: usage.input_tokens,
            output_tokens: usage.output_tokens,
            cache_read: usage.cache_read_input_tokens,
            cache_write: usage.cache_creation_input_tokens,
            status: status.to_string(),
            error: err_msg,
            request_body: req_body.to_string(),
            response_body: resp_body,
            raw_request: capt.map(|c| c.raw_request()).unwrap_or_default(),
            raw_response: capt.map(|c| c.raw_response()).unwrap_or_default(),
        };
        if let Err(err) = store.insert_llm_record(&rec).await {
            error!(err = %err, "[llmrec] insert failed");
        }
    }

    pub fn serialize_request(&self, req: &CompletionRequest) -> String {
        self.serialize_request_with_model(&self.effective_model(req), req)
    }

    fn serialize_request_with_model(&self, model: &str, req: &CompletionRequest) -> String {
        let mut m = serde_json::Map::new();
        if !model.is_empty() {
            m.insert("model".to_string(), serde_json::json!(model));
        }
        m.insert("system".to_string(), serde_json::json!(req.system));
        m.insert("messages".to_string(), serde_json::json!(req.messages));
        m.insert("max_tokens".to_string(), serde_json::json!(req.max_tokens));

        let eff_type = if !req.thinking.is_empty() {
            req.thinking.as_str()
        } else {
            self.thinking_type.as_str()
        };
        if !eff_type.is_empty() || !self.reasoning_effort.is_empty() {
            m.insert(
                "thinking".to_string(),
                serde_json::json!({"type": eff_type, "effort": self.reasoning_effort}),
            );
        }
        if !req.tools.is_empty() {
            let names: Vec<&str> = req.tools.iter().map(|t| t.name.as_str()).collect();
            m.insert("tools".to_string(), serde_json::json!(names));
            m.insert("tools_count".to_string(), serde_json::json!(req.tools.len()));
        }
        if let Some(temp) = req.temperature {
            m.insert("temperature".to_string(), serde_json::json!(temp));
        }
        if !req.stop.is_empty() {
            m.insert("stop".to_string(), serde_json::json!(req.stop));
        }
        serde_json::to_string(&m).unwrap_or_default()
    }
}

fn thinking_text(msg: &Message) -> String {
    let mut b = String::new();
    for block in &msg.content {
        if block.block_type == BlockType::Thinking && !block.thinking.is_empty() {
            b.push_str(&block.thinking);
        }
    }
    b
}

fn message_tool_uses(msg: &Message) -> Vec<RecordedToolUse> {
    msg.tool_uses()
        .into_iter()
        .map(|b| {
            let input = if b.input.is_empty() {
                serde_json::json!({})
            } else {
                serde_json::from_slice(&b.input).unwrap_or_else(|_| {
                    serde_json::Value::String(String::from_utf8_lossy(&b.input).into_owned())
                })
            };
            RecordedToolUse {
                id: b.id.clone(),
                name: b.name.clone(),
                input,
            }
        })
        .collect()
}

/// Ensures an in-flight `Recorder::complete` call that is dropped mid-request
/// (for instance by a `tokio::select!` deadline or `tokio::time::timeout`)
/// still records an error row to `llm_usage` / `llm_records` / `llm_context`.
struct CompleteDropGuard {
    armed: bool,
    store: Option<Arc<dyn RecordStore>>,
    model: String,
    prof: String,
    session: String,
    task_id: String,
    exp_id: i64,
    worker: String,
    req_body: String,
    capt: Option<Arc<Capture>>,
    ctx_metrics: Option<ContextMetrics>,
    record_bodies: bool,
    start: Instant,
}

impl Drop for CompleteDropGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let Some(store) = self.store.take() else {
            return;
        };
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let latency_ms = elapsed_ms_i32(self.start);
        let model = std::mem::take(&mut self.model);
        let prof = std::mem::take(&mut self.prof);
        let session = std::mem::take(&mut self.session);
        let task_id = std::mem::take(&mut self.task_id);
        let exp_id = self.exp_id;
        let worker = std::mem::take(&mut self.worker);
        let req_body = std::mem::take(&mut self.req_body);
        let capt = self.capt.take();
        let ctx_metrics = self.ctx_metrics.take();
        let record_bodies = self.record_bodies;

        handle.spawn(async move {
            let helper = Recorder {
                inner: Arc::new(DummyProv),
                store: Some(store),
                model: model.clone(),
                prof,
                thinking_type: String::new(),
                reasoning_effort: String::new(),
                enabled: None,
            };
            let usage = Usage::default();
            helper
                .record_usage_to_store(&task_id, exp_id, &worker, &model, usage, latency_ms, "error")
                .await;
            if let Some(ref m) = ctx_metrics {
                helper
                    .record_context(&task_id, &worker, &model, m, usage, "error")
                    .await;
            }
            if record_bodies {
                helper
                    .record(
                        &session,
                        &task_id,
                        &worker,
                        &model,
                        &req_body,
                        capt.as_deref(),
                        latency_ms,
                        "",
                        "",
                        &[],
                        usage,
                        "",
                        Some("context canceled"),
                    )
                    .await;
            }
        });
    }
}

fn resolve_call_context() -> (String, String, i64, String) {
    let session = transcript::session_id_from();
    let (parsed_id, mut worker) = parse_session(&session);
    let ov = worker_from();
    if !ov.is_empty() {
        worker = ov;
    }
    let exp_ov = exploration_id_from();
    let exp_id = if exp_ov > 0 {
        exp_ov
    } else {
        parse_exp_id(&parsed_id)
    };
    let mut task_id = task_id_from();
    if task_id.is_empty() {
        task_id = parsed_id;
    }
    (session, task_id, exp_id, worker)
}

#[async_trait]
impl Provider for Recorder {
    async fn stream(&self, ctx: &Context, req: CompletionRequest) -> StreamResult {
        let record_bodies = self.should_record_bodies().await;
        let collect_context = context_telemetry_enabled();
        let start = Instant::now();
        let (session, task_id, exp_id, worker) = resolve_call_context();
        let eff_model = self.effective_model(&req);

        let ctx_metrics: Option<ContextMetrics> = if collect_context {
            Some(measure_context(&req))
        } else {
            None
        };

        let req_body = if record_bodies {
            self.serialize_request_with_model(&eff_model, &req)
        } else {
            String::new()
        };
        let capt = if record_bodies {
            Some(Capture::new())
        } else {
            None
        };

        let mut inner_stream = if let Some(ref c) = capt {
            with_capture(c.clone(), self.inner.stream(ctx, req.clone())).await
        } else {
            self.inner.stream(ctx, req.clone()).await
        };

        let usage_sink = USAGE_SINK_LOCAL.try_with(|s| s.clone()).ok();
        let stop_sink = STOP_SINK_LOCAL.try_with(|s| s.clone()).ok();
        let store = self.store.clone();
        let model = eff_model;
        let prof = self.prof.clone();
        let thinking_type = self.thinking_type.clone();
        let reasoning_effort = self.reasoning_effort.clone();
        let ctx_c = ctx.clone();

        let (tx, rx) = tokio::sync::mpsc::channel(64);
        tokio::spawn(async move {
            let rec_helper = Recorder {
                inner: Arc::new(DummyProv),
                store,
                model: model.clone(),
                prof,
                thinking_type,
                reasoning_effort,
                enabled: None,
            };
            let mut text_buf = String::new();
            let mut thinking_buf = String::new();
            let mut tool_uses: Vec<RecordedToolUse> = Vec::new();
            let mut cur_tool: Option<(String, String, String)> = None;
            let mut usage = Usage::default();
            let mut stop_reason = String::new();
            let mut complete = false;
            let mut stream_err: Option<String> = None;

            let pump = async {
                loop {
                    let item = tokio::select! {
                        biased;
                        next = inner_stream.next() => match next {
                            Some(it) => it,
                            None => break,
                        },
                        _ = tx.closed() => {
                            if !complete && stream_err.is_none() {
                                if ctx_c.is_cancelled() {
                                    stream_err = Some("context canceled".to_string());
                                } else {
                                    stream_err = Some(
                                        "llmrec: consumer stopped reading before message_stop"
                                            .to_string(),
                                    );
                                }
                            }
                            break;
                        }
                    };
                    match item {
                        Err(e) => {
                            stream_err = Some(e.to_string());
                            let _ = tx.send(Err(e)).await;
                            break;
                        }
                        Ok(ev) => {
                            match ev.event_type {
                                StreamEventType::TextDelta if record_bodies => {
                                    text_buf.push_str(&ev.text);
                                }
                                StreamEventType::ThinkingDelta if record_bodies => {
                                    thinking_buf.push_str(&ev.thinking);
                                }
                                StreamEventType::ToolUseStart if record_bodies => {
                                    if let Some((id, name, raw)) = cur_tool.take() {
                                        let input = serde_json::from_str(&raw)
                                            .unwrap_or_else(|_| serde_json::Value::String(raw));
                                        tool_uses.push(RecordedToolUse { id, name, input });
                                    }
                                    cur_tool = Some((
                                        ev.tool_use_id.clone(),
                                        ev.tool_name.clone(),
                                        String::new(),
                                    ));
                                }
                                StreamEventType::ToolInputJSON if record_bodies => {
                                    if let Some((_, _, ref mut raw)) = cur_tool {
                                        raw.push_str(&ev.input_json);
                                    }
                                }
                                StreamEventType::MessageStart => {
                                    if let Some(u) = ev.usage {
                                        usage.add(u);
                                    }
                                }
                                StreamEventType::MessageDelta => {
                                    if !ev.stop_reason.is_empty() {
                                        stop_reason = ev.stop_reason.clone();
                                    }
                                    if let Some(u) = ev.usage {
                                        usage.merge_echo(u);
                                    }
                                }
                                StreamEventType::MessageStop => {
                                    complete = true;
                                }
                                _ => {}
                            }
                            if tx.send(Ok(ev)).await.is_err() {
                                if ctx_c.is_cancelled() {
                                    stream_err = Some("context canceled".to_string());
                                } else if !complete {
                                    stream_err = Some(
                                        "llmrec: consumer stopped reading before message_stop"
                                            .to_string(),
                                    );
                                }
                                break;
                            }
                        }
                    }
                }
            };

            if let Some(ref c) = capt {
                with_capture(c.clone(), pump).await;
            } else {
                pump.await;
            }

            if let Some((id, name, raw)) = cur_tool.take() {
                let input = if raw.is_empty() {
                    serde_json::json!({})
                } else {
                    serde_json::from_str(&raw).unwrap_or_else(|_| serde_json::Value::String(raw))
                };
                tool_uses.push(RecordedToolUse { id, name, input });
            }

            if stream_err.is_none() {
                if let Some(ref s) = stop_sink {
                    s(&stop_reason);
                }
            }
            let status = if stream_err.is_some() { "error" } else { "ok" };
            let latency_ms = elapsed_ms_i32(start);
            if let Some(ref sink) = usage_sink {
                if should_record_usage_row(&model, usage, status) {
                    sink(usage);
                }
            }
            rec_helper
                .record_usage_to_store(&task_id, exp_id, &worker, &model, usage, latency_ms, status)
                .await;
            if let Some(ref m) = ctx_metrics {
                rec_helper
                    .record_context(&task_id, &worker, &model, m, usage, status)
                    .await;
            }
            if record_bodies {
                rec_helper
                    .record(
                        &session,
                        &task_id,
                        &worker,
                        &model,
                        &req_body,
                        capt.as_deref(),
                        latency_ms,
                        &text_buf,
                        &thinking_buf,
                        &tool_uses,
                        usage,
                        &stop_reason,
                        stream_err.as_deref(),
                    )
                    .await;
            }
        });

        Box::pin(MpscStream(rx))
    }

    async fn complete(
        &self,
        ctx: &Context,
        req: CompletionRequest,
    ) -> Result<(Message, String, Usage), LlmError> {
        let record_bodies = self.should_record_bodies().await;
        let collect_context = context_telemetry_enabled();
        let start = Instant::now();
        let (session, task_id, exp_id, worker) = resolve_call_context();
        let eff_model = self.effective_model(&req);

        let ctx_metrics = if collect_context {
            Some(measure_context(&req))
        } else {
            None
        };
        let req_body = if record_bodies {
            self.serialize_request_with_model(&eff_model, &req)
        } else {
            String::new()
        };
        let capt = if record_bodies {
            Some(Capture::new())
        } else {
            None
        };

        let mut drop_guard = CompleteDropGuard {
            armed: true,
            store: self.store.clone(),
            model: eff_model.clone(),
            prof: self.prof.clone(),
            session: session.clone(),
            task_id: task_id.clone(),
            exp_id,
            worker: worker.clone(),
            req_body: req_body.clone(),
            capt: capt.clone(),
            ctx_metrics: ctx_metrics.clone(),
            record_bodies,
            start,
        };

        let res = if let Some(ref c) = capt {
            with_capture(c.clone(), self.inner.complete(ctx, req)).await
        } else {
            self.inner.complete(ctx, req).await
        };

        drop_guard.armed = false;
        let latency_ms = elapsed_ms_i32(start);

        match &res {
            Ok((msg, stop_reason, usage)) => {
                report_stop(stop_reason);
                self.record_usage(
                    &task_id,
                    exp_id,
                    &worker,
                    &eff_model,
                    *usage,
                    latency_ms,
                    "ok",
                )
                .await;
                if let Some(ref m) = ctx_metrics {
                    self.record_context(&task_id, &worker, &eff_model, m, *usage, "ok")
                        .await;
                }
                if record_bodies {
                    let tools = message_tool_uses(msg);
                    self.record(
                        &session,
                        &task_id,
                        &worker,
                        &eff_model,
                        &req_body,
                        capt.as_deref(),
                        latency_ms,
                        &msg.text(),
                        &thinking_text(msg),
                        &tools,
                        *usage,
                        stop_reason,
                        None,
                    )
                    .await;
                }
            }
            Err(err) => {
                let usage = Usage::default();
                self.record_usage(
                    &task_id,
                    exp_id,
                    &worker,
                    &eff_model,
                    usage,
                    latency_ms,
                    "error",
                )
                .await;
                if let Some(ref m) = ctx_metrics {
                    self.record_context(&task_id, &worker, &eff_model, m, usage, "error")
                        .await;
                }
                if record_bodies {
                    let err_s = err.to_string();
                    self.record(
                        &session,
                        &task_id,
                        &worker,
                        &eff_model,
                        &req_body,
                        capt.as_deref(),
                        latency_ms,
                        "",
                        "",
                        &[],
                        usage,
                        "",
                        Some(&err_s),
                    )
                    .await;
                }
            }
        }
        res
    }
}

struct DummyProv;

#[async_trait]
impl Provider for DummyProv {
    async fn stream(&self, _ctx: &Context, _req: CompletionRequest) -> StreamResult {
        Box::pin(futures::stream::empty())
    }
    async fn complete(
        &self,
        _ctx: &Context,
        _req: CompletionRequest,
    ) -> Result<(Message, String, Usage), LlmError> {
        Err(LlmError::Other("dummy".to_string()))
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
