use std::future::Future;
use std::sync::Arc;

use parking_lot::Mutex;

use crate::ctx::AgentContext;

pub fn is_refusal_stop(stop_reason: &str) -> bool {
    stop_reason == "refusal" || stop_reason == "content_filter"
}

#[derive(Default)]
struct StopTracker {
    last: Mutex<String>,
}

impl StopTracker {
    fn set(&self, stop_reason: String) {
        *self.last.lock() = stop_reason;
    }

    fn get(&self) -> String {
        self.last.lock().clone()
    }
}

const STOP_TRACKER_KEY: &str = "apex.agent.stop_tracker";

pub fn with_stop_tracker(ctx: &AgentContext) -> (AgentContext, apex_llmrec::StopSink) {
    let t = Arc::new(StopTracker::default());
    let t_clone = t.clone();
    let ctx = ctx.with_value(STOP_TRACKER_KEY, t);
    let sink: apex_llmrec::StopSink = Arc::new(move |reason: &str| {
        t_clone.set(reason.to_string());
    });
    (ctx, sink)
}

pub async fn run_with_stop_tracker<F, Fut, R>(ctx: &AgentContext, f: F) -> R
where
    F: FnOnce(AgentContext) -> Fut,
    Fut: Future<Output = R>,
{
    let (ctx, sink) = with_stop_tracker(ctx);
    apex_llmrec::with_stop_sink(sink, f(ctx)).await
}

pub fn last_stop_reason(ctx: &AgentContext) -> String {
    ctx.get_value::<Arc<StopTracker>>(STOP_TRACKER_KEY)
        .map(|t| t.get())
        .unwrap_or_default()
}
