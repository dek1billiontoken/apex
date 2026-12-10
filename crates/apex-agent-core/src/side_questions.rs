use std::sync::Arc;

use apex_sidequestion::{attach, Capture, Parent, Publisher};
use apex_support::harness::{QueryDeps, SessionOptions};

use crate::ctx::AgentContext;
use crate::runinfo::run_info_from;

/// Attaches side-question snapshot capture to `opts` when the context carries
/// either a conversation session (`conv-<id>`) or a valid task/exploration pair.
pub fn attach_side_capture(
    ctx: &AgentContext,
    opts: &mut SessionOptions,
    publish: Option<Publisher>,
) -> Option<Arc<Capture>> {
    let ri = run_info_from(ctx);
    let mut p = Parent {
        task_id: ri.task_id,
        exploration_id: ri.exploration_id,
        intent_id: ri.intent_id,
        conversation_id: 0,
    };
    if let Some(after) = ri.session_id.strip_prefix("conv-") {
        p.conversation_id = after.parse::<i64>().unwrap_or(0);
    }
    if p.conversation_id == 0 && (p.task_id == 0 || p.exploration_id == 0) {
        return None;
    }
    let prov = opts.provider.clone()?;
    let deps = opts.deps.take().unwrap_or_else(QueryDeps::default);
    let (cap, next_deps) = attach(p, deps, prov, publish);
    opts.deps = Some(next_deps);
    cap
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runinfo::{with_run_info, RunInfo};
    use apex_support::llm::{
        assistant_text, CompletionRequest, Context, LlmError, Message, Provider, StreamResult,
        Usage,
    };
    use async_trait::async_trait;
    use parking_lot::Mutex;

    struct DummyProvider;

    #[async_trait]
    impl Provider for DummyProvider {
        async fn stream(&self, _ctx: &Context, _req: CompletionRequest) -> StreamResult {
            Box::pin(futures::stream::empty())
        }

        async fn complete(
            &self,
            _ctx: &Context,
            _req: CompletionRequest,
        ) -> Result<(Message, String, Usage), LlmError> {
            Ok((assistant_text("ok"), "end_turn".to_string(), Usage::default()))
        }
    }

    #[test]
    fn attach_side_capture_skips_when_no_parent_ids() {
        let ctx = AgentContext::background();
        let mut opts = SessionOptions {
            provider: Some(Arc::new(DummyProvider)),
            ..Default::default()
        };
        let cap = attach_side_capture(&ctx, &mut opts, None);
        assert!(cap.is_none());
    }

    #[test]
    fn attach_side_capture_parses_conv_id_and_wires_deps() {
        let ctx = with_run_info(
            &AgentContext::background(),
            RunInfo {
                session_id: "conv-987654".to_string(),
                ..Default::default()
            },
        );
        let mut opts = SessionOptions {
            provider: Some(Arc::new(DummyProvider)),
            ..Default::default()
        };
        let snapshots = Arc::new(Mutex::new(Vec::new()));
        let snaps_clone = snapshots.clone();
        let pub_fn: Publisher = Arc::new(move |snap| {
            snaps_clone.lock().push(snap);
        });
        let cap = attach_side_capture(&ctx, &mut opts, Some(pub_fn));
        assert!(cap.is_some());
        assert!(opts.deps.is_some());
        assert!(opts.deps.as_ref().unwrap().call_model.is_some());
    }
}
