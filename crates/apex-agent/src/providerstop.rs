use std::sync::Arc;

use apex_support::llm::Context;
use parking_lot::Mutex;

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

pub fn with_stop_tracker(ctx: &Context) -> Context {
    let t = Arc::new(StopTracker::default());
    ctx.with_value(STOP_TRACKER_KEY, t)
}

pub async fn run_with_stop_tracker<F, R>(ctx: &Context, fut: F) -> (Context, R)
where
    F: std::future::Future<Output = R>,
{
    let t = Arc::new(StopTracker::default());
    let t_clone = t.clone();
    let ctx = ctx.with_value(STOP_TRACKER_KEY, t);
    let res = apex_llmrec::with_stop_sink(
        Arc::new(move |reason: &str| {
            t_clone.set(reason.to_string());
        }),
        fut,
    )
    .await;
    (ctx, res)
}

pub fn last_stop_reason(ctx: &Context) -> String {
    ctx.get_value::<Arc<StopTracker>>(STOP_TRACKER_KEY)
        .map(|t| t.get())
        .unwrap_or_default()
}
