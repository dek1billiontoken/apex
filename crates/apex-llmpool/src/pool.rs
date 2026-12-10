use crate::health::Registry;
use apex_support::llm::{
    CompletionRequest, ContentBlock, Context, LlmError, Message, Provider, StreamEvent,
    StreamResult, Usage,
};
use async_trait::async_trait;
use futures::stream::StreamExt;
use regex::Regex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use tracing::{error, warn};

/// RANK_ACTIVE is the Rank the caller gives the chain head.
pub const RANK_ACTIVE: i32 = i32::MAX - 1;

#[derive(Debug, thiserror::Error)]
pub enum PoolError {
    #[error("LLM failover: all profiles unavailable")]
    Exhausted,
}

#[derive(Clone)]
pub struct Member {
    pub id: i64,
    pub name: String,
    pub model: String,
    pub format: String,
    pub priority: i32,
    pub active: bool,
    pub rank: i32,
    pub window_tokens: usize,
    pub prov: Arc<dyn Provider>,
}

pub struct Pool {
    members: Vec<Arc<Member>>,
    health: Arc<Registry>,
    rr: AtomicU64,
}

impl Pool {
    pub fn new(members: Vec<Arc<Member>>, health: Option<Arc<Registry>>) -> Option<Arc<Self>> {
        if members.is_empty() {
            return None;
        }
        let health = health.unwrap_or_else(|| Registry::new(None, None));
        Some(Arc::new(Self {
            members,
            health,
            rr: AtomicU64::new(0),
        }))
    }

    pub fn members(&self) -> &[Arc<Member>] {
        &self.members
    }

    pub fn head(&self) -> &Arc<Member> {
        &self.members[0]
    }

    pub fn order(&self, req: &CompletionRequest) -> Vec<Arc<Member>> {
        let est = estimate_tokens(req);
        let mut open = Vec::new();
        for m in &self.members {
            if self.health.is_open(m.id) {
                continue;
            }
            if m.window_tokens > 0 && est > m.window_tokens {
                continue;
            }
            open.push(Arc::clone(m));
        }
        if open.is_empty() {
            return vec![Arc::clone(&self.members[0])];
        }
        let n = self.rr.fetch_add(1, Ordering::Relaxed);
        rotate_groups(&open, n)
    }
}

#[async_trait]
impl Provider for Pool {
    async fn stream(&self, ctx: &Context, req: CompletionRequest) -> StreamResult {
        let order = self.order(&req);
        let health = Arc::clone(&self.health);
        let ctx_cloned = ctx.clone();

        let s = async_stream_events(order, health, ctx_cloned, req);
        Box::pin(s)
    }

    async fn complete(
        &self,
        ctx: &Context,
        req: CompletionRequest,
    ) -> Result<(Message, String, Usage), LlmError> {
        let order = self.order(&req);
        let mut last_err: Option<LlmError> = None;
        for (i, m) in order.iter().enumerate() {
            match m.prov.complete(ctx, req.clone()).await {
                Ok((msg, sr, usage)) => {
                    self.health.record_call(ctx, m.id, false, false, None);
                    return Ok((msg, sr, usage));
                }
                Err(err) => {
                    if !should_failover(ctx, &err) {
                        self.health.record_call(ctx, m.id, false, false, Some(&err));
                        return Err(err);
                    }
                    let (tripped, reason) =
                        self.health.record_call(ctx, m.id, false, false, Some(&err));
                    if tripped {
                        warn!(
                            profile = %m.name,
                            model = %m.model,
                            reason = %reason,
                            "[llmpool] profile breaker tripped"
                        );
                    }
                    if i + 1 < order.len() {
                        let n = &order[i + 1];
                        warn!(
                            from_profile = %m.name,
                            from_model = %m.model,
                            to_profile = %n.name,
                            to_model = %n.model,
                            reason = %trim_err(&err),
                            "[llmpool] LLM failover"
                        );
                    }
                    last_err = Some(err);
                }
            }
        }
        let last = last_err.unwrap_or_else(|| LlmError::Other(PoolError::Exhausted.to_string()));
        error!(
            profiles = order.len(),
            last_err = %trim_err(&last),
            "[llmpool] failover chain exhausted, all profiles failed"
        );
        Err(LlmError::Other(format!("{}: {}", PoolError::Exhausted, last)))
    }
}

fn async_stream_events(
    order: Vec<Arc<Member>>,
    health: Arc<Registry>,
    ctx: Context,
    req: CompletionRequest,
) -> impl futures::Stream<Item = Result<StreamEvent, LlmError>> + Send + 'static {
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    tokio::spawn(async move {
        let mut last_err: Option<LlmError> = None;
        for (i, m) in order.iter().enumerate() {
            let mut stream = m.prov.stream(&ctx, req.clone()).await;
            let mut emitted = false;
            let mut failed: Option<LlmError> = None;
            while let Some(item) = stream.next().await {
                match item {
                    Err(err) if !emitted && should_failover(&ctx, &err) => {
                        failed = Some(err);
                        break;
                    }
                    Err(err) => {
                        let _ = tx.send(Err(err)).await;
                        return;
                    }
                    Ok(ev) => {
                        emitted = true;
                        if tx.send(Ok(ev)).await.is_err() {
                            return;
                        }
                    }
                }
            }
            if failed.is_none() {
                health.record_call(&ctx, m.id, true, false, None);
                return;
            }
            let err = failed.unwrap();
            let (tripped, reason) = health.record_call(&ctx, m.id, true, false, Some(&err));
            if tripped {
                warn!(
                    profile = %m.name,
                    model = %m.model,
                    reason = %reason,
                    "[llmpool] profile breaker tripped"
                );
            }
            if i + 1 < order.len() {
                let n = &order[i + 1];
                warn!(
                    from_profile = %m.name,
                    from_model = %m.model,
                    to_profile = %n.name,
                    to_model = %n.model,
                    reason = %trim_err(&err),
                    "[llmpool] LLM failover"
                );
            }
            last_err = Some(err);
        }
        let last = last_err.unwrap_or_else(|| LlmError::Other(PoolError::Exhausted.to_string()));
        error!(
            profiles = order.len(),
            last_err = %trim_err(&last),
            "[llmpool] failover chain exhausted, all profiles failed"
        );
        let _ = tx
            .send(Err(LlmError::Other(format!(
                "{}: {}",
                PoolError::Exhausted,
                last
            ))))
            .await;
    });
    tokio_stream_from_mpsc(rx)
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

fn tokio_stream_from_mpsc<T>(rx: tokio::sync::mpsc::Receiver<T>) -> MpscStream<T> {
    MpscStream(rx)
}

pub fn rotate_groups(in_members: &[Arc<Member>], n: u64) -> Vec<Arc<Member>> {
    let mut out = Vec::with_capacity(in_members.len());
    let mut i = 0;
    while i < in_members.len() {
        let mut j = i + 1;
        while j < in_members.len() && in_members[j].rank == in_members[i].rank {
            j += 1;
        }
        let g = &in_members[i..j];
        if g.len() > 1 {
            let off = (n as usize) % g.len();
            for k in 0..g.len() {
                out.push(Arc::clone(&g[(k + off) % g.len()]));
            }
        } else {
            for m in g {
                out.push(Arc::clone(m));
            }
        }
        i = j;
    }
    out
}

fn status_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"status (\d{3})").unwrap())
}

pub fn status_of(err: &LlmError) -> u16 {
    match err {
        LlmError::HttpStatus { status, .. } => *status,
        _ => {
            let msg = err.to_string();
            status_re()
                .captures(&msg)
                .and_then(|c| c.get(1))
                .and_then(|m| m.as_str().parse::<u16>().ok())
                .unwrap_or(0)
        }
    }
}

pub fn should_failover(ctx: &Context, err: &LlmError) -> bool {
    if ctx.is_cancelled() || err.is_canceled_or_deadline() {
        return false;
    }
    let code = status_of(err);
    match code {
        0 => true,
        400 => is_content_policy_refusal(err),
        401 | 402 | 403 | 404 | 408 | 429 => true,
        c if c >= 500 => true,
        _ => false,
    }
}

pub fn is_content_policy_refusal(err: &LlmError) -> bool {
    let s = err.to_string().to_lowercase();
    for code in [
        "cyber_policy",
        "content_policy_violation",
        "invalid_prompt",
        "content_filter",
    ] {
        if s.contains(code) {
            return true;
        }
    }
    false
}

pub fn is_hard_failure(err: &LlmError) -> bool {
    matches!(status_of(err), 401 | 402 | 403 | 404)
}

pub fn trim_err(err: &LlmError) -> String {
    let s = err.to_string().replace('\n', " ");
    let s = s.trim();
    if s.len() > 300 {
        let mut cut = 300;
        while cut > 0 && !s.is_char_boundary(cut) {
            cut -= 1;
        }
        format!("{}…", &s[..cut])
    } else {
        s.to_string()
    }
}

pub fn estimate_tokens(req: &CompletionRequest) -> usize {
    let mut n = 0usize;
    for s in &req.system {
        n += s.len();
    }
    for m in &req.messages {
        n += blocks_len(&m.content);
    }
    for t in &req.tools {
        n += t.name.len() + t.description.len() + t.input_schema.len() * 120;
    }
    if req.max_tokens > 0 {
        n += req.max_tokens * 7 / 2;
    }
    n * 2 / 7
}

fn blocks_len(bs: &[ContentBlock]) -> usize {
    let mut n = 0usize;
    for b in bs {
        n += b.text.len() + b.thinking.len() + b.input.len() + b.name.len();
        if !b.content.is_empty() {
            n += blocks_len(&b.content);
        }
    }
    n
}
