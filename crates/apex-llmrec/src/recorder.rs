use crate::capture::{with_capture, Capture};
use crate::context_telemetry::{context_telemetry_enabled, measure_context, ContextMetrics};
use apex_support::db::{parse_exp_id, LLMRecord, LLMUsage, DB};
use apex_support::llm::{
    BlockType, CompletionRequest, Context, LlmError, Message, Provider, StreamEventType,
    StreamResult, Usage,
};
use apex_support::transcript;
use async_trait::async_trait;
use futures::stream::StreamExt;
use std::future::Future;
use std::sync::Arc;
use std::time::Instant;
use tracing::error;

pub type UsageSink = Arc<dyn Fn(Usage) + Send + Sync>;
pub type StopSink = Arc<dyn Fn(&str) + Send + Sync>;
pub type EnabledFn = Arc<dyn Fn() -> bool + Send + Sync>;

tokio::task_local! {
    static TASK_ID_LOCAL: String;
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

pub struct Recorder {
    pub inner: Arc<dyn Provider>,
    pub pg: Option<Arc<DB>>,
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
        Arc::new(Self {
            inner,
            pg,
            model: model.to_string(),
            prof: prof_name.to_string(),
            thinking_type: thinking_type.to_string(),
            reasoning_effort: reasoning_effort.to_string(),
            enabled,
        })
    }

    fn record_usage(
        &self,
        task_id: &str,
        exp_id: i64,
        worker: &str,
        usage: Usage,
        latency_ms: i32,
        status: &str,
    ) {
        if self.model.is_empty()
            && usage.input_tokens == 0
            && usage.output_tokens == 0
            && usage.cache_read_input_tokens == 0
            && usage.cache_creation_input_tokens == 0
        {
            return;
        }
        if let Ok(sink) = USAGE_SINK_LOCAL.try_with(|s| s.clone()) {
            sink(usage);
        }
        let Some(ref pg) = self.pg else {
            return;
        };
        let row = LLMUsage {
            id: 0,
            task_id: task_id.to_string(),
            exploration_id: exp_id,
            worker: worker.to_string(),
            model: self.model.clone(),
            profile_name: self.prof.clone(),
            latency_ms,
            input_tokens: usage.input_tokens,
            output_tokens: usage.output_tokens,
            cache_read: usage.cache_read_input_tokens,
            cache_write: usage.cache_creation_input_tokens,
            status: status.to_string(),
        };
        if let Err(err) = pg.insert_llm_usage(&row) {
            error!(err = %err, "[llmusage] insert failed");
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record(
        &self,
        session: &str,
        task_id: &str,
        worker: &str,
        req_body: &str,
        capt: Option<&Capture>,
        start: Instant,
        text: &str,
        thinking: &str,
        usage: Usage,
        stop_reason: &str,
        stream_err: Option<&str>,
    ) {
        let Some(ref pg) = self.pg else {
            return;
        };
        let latency = start.elapsed().as_millis() as i32;
        let (status, err_msg) = match stream_err {
            Some(e) => ("error", e.to_string()),
            None => ("ok", String::new()),
        };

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
        let resp_body = serde_json::to_string(&resp).unwrap_or_default();

        let rec = LLMRecord {
            id: 0,
            session_id: session.to_string(),
            task_id: task_id.to_string(),
            worker: worker.to_string(),
            model: self.model.clone(),
            profile_name: self.prof.clone(),
            latency_ms: latency,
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
        if let Err(err) = pg.insert_llm_record(&rec) {
            error!(err = %err, "[llmrec] insert failed");
        }
    }

    pub fn serialize_request(&self, req: &CompletionRequest) -> String {
        let mut m = serde_json::Map::new();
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

#[async_trait]
impl Provider for Recorder {
    async fn stream(&self, ctx: &Context, req: CompletionRequest) -> StreamResult {
        let record_bodies = self.enabled.as_ref().map(|f| f()).unwrap_or(true);
        let collect_context = context_telemetry_enabled();
        let start = Instant::now();
        let session = transcript::session_id_from();
        let (parsed_id, mut worker) = parse_session(&session);
        let ov = worker_from();
        if !ov.is_empty() {
            worker = ov;
        }
        let exp_id = parse_exp_id(&parsed_id);
        let mut task_id = task_id_from();
        if task_id.is_empty() {
            task_id = parsed_id;
        }

        let ctx_metrics: Option<ContextMetrics> = if collect_context {
            Some(measure_context(&req))
        } else {
            None
        };

        let req_body = if record_bodies {
            self.serialize_request(&req)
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
        let pg = self.pg.clone();
        let model = self.model.clone();
        let prof = self.prof.clone();
        let thinking_type = self.thinking_type.clone();
        let reasoning_effort = self.reasoning_effort.clone();
        let ctx_c = ctx.clone();

        let (tx, rx) = tokio::sync::mpsc::channel(64);
        tokio::spawn(async move {
            let rec_helper = Recorder {
                inner: Arc::new(DummyProv),
                pg,
                model,
                prof,
                thinking_type,
                reasoning_effort,
                enabled: None,
            };
            let mut text_buf = String::new();
            let mut thinking_buf = String::new();
            let mut usage = Usage::default();
            let mut stop_reason = String::new();
            let mut complete = false;
            let mut stream_err: Option<String> = None;

            while let Some(item) = inner_stream.next().await {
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
                                stream_err =
                                    Some("llmrec: consumer stopped reading before message_stop".to_string());
                            }
                            break;
                        }
                    }
                }
            }

            if stream_err.is_none() {
                if let Some(ref s) = stop_sink {
                    s(&stop_reason);
                }
            }
            let status = if stream_err.is_some() { "error" } else { "ok" };
            if let Some(ref sink) = usage_sink {
                if !(rec_helper.model.is_empty()
                    && usage.input_tokens == 0
                    && usage.output_tokens == 0
                    && usage.cache_read_input_tokens == 0
                    && usage.cache_creation_input_tokens == 0)
                {
                    sink(usage);
                }
            }
            // Write usage without re-invoking task-local sink
            if let Some(ref pg) = rec_helper.pg {
                if !(rec_helper.model.is_empty()
                    && usage.input_tokens == 0
                    && usage.output_tokens == 0
                    && usage.cache_read_input_tokens == 0
                    && usage.cache_creation_input_tokens == 0)
                {
                    let _ = pg.insert_llm_usage(&LLMUsage {
                        id: 0,
                        task_id: task_id.clone(),
                        exploration_id: exp_id,
                        worker: worker.clone(),
                        model: rec_helper.model.clone(),
                        profile_name: rec_helper.prof.clone(),
                        latency_ms: start.elapsed().as_millis() as i32,
                        input_tokens: usage.input_tokens,
                        output_tokens: usage.output_tokens,
                        cache_read: usage.cache_read_input_tokens,
                        cache_write: usage.cache_creation_input_tokens,
                        status: status.to_string(),
                    });
                }
            }
            if let Some(ref m) = ctx_metrics {
                rec_helper.record_context(&task_id, &worker, m, usage, status);
            }
            if record_bodies {
                rec_helper.record(
                    &session,
                    &task_id,
                    &worker,
                    &req_body,
                    capt.as_deref(),
                    start,
                    &text_buf,
                    &thinking_buf,
                    usage,
                    &stop_reason,
                    stream_err.as_deref(),
                );
            }
        });

        Box::pin(MpscStream(rx))
    }

    async fn complete(
        &self,
        ctx: &Context,
        req: CompletionRequest,
    ) -> Result<(Message, String, Usage), LlmError> {
        let record_bodies = self.enabled.as_ref().map(|f| f()).unwrap_or(true);
        let collect_context = context_telemetry_enabled();
        let start = Instant::now();
        let session = transcript::session_id_from();
        let (parsed_id, mut worker) = parse_session(&session);
        let ov = worker_from();
        if !ov.is_empty() {
            worker = ov;
        }
        let exp_id = parse_exp_id(&parsed_id);
        let mut task_id = task_id_from();
        if task_id.is_empty() {
            task_id = parsed_id;
        }

        let ctx_metrics = if collect_context {
            Some(measure_context(&req))
        } else {
            None
        };
        let req_body = if record_bodies {
            self.serialize_request(&req)
        } else {
            String::new()
        };
        let capt = if record_bodies {
            Some(Capture::new())
        } else {
            None
        };

        let res = if let Some(ref c) = capt {
            with_capture(c.clone(), self.inner.complete(ctx, req)).await
        } else {
            self.inner.complete(ctx, req).await
        };

        match &res {
            Ok((msg, stop_reason, usage)) => {
                report_stop(stop_reason);
                self.record_usage(
                    &task_id,
                    exp_id,
                    &worker,
                    *usage,
                    start.elapsed().as_millis() as i32,
                    "ok",
                );
                if let Some(ref m) = ctx_metrics {
                    self.record_context(&task_id, &worker, m, *usage, "ok");
                }
                if record_bodies {
                    self.record(
                        &session,
                        &task_id,
                        &worker,
                        &req_body,
                        capt.as_deref(),
                        start,
                        &msg.text(),
                        &thinking_text(msg),
                        *usage,
                        stop_reason,
                        None,
                    );
                }
            }
            Err(err) => {
                let usage = Usage::default();
                self.record_usage(
                    &task_id,
                    exp_id,
                    &worker,
                    usage,
                    start.elapsed().as_millis() as i32,
                    "error",
                );
                if let Some(ref m) = ctx_metrics {
                    self.record_context(&task_id, &worker, m, usage, "error");
                }
                if record_bodies {
                    let err_s = err.to_string();
                    self.record(
                        &session,
                        &task_id,
                        &worker,
                        &req_body,
                        capt.as_deref(),
                        start,
                        "",
                        "",
                        usage,
                        "",
                        Some(&err_s),
                    );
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
