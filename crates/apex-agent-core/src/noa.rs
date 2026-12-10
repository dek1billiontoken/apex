use std::path::PathBuf;
use std::sync::Arc;

use apex_support::harness::SessionOptions;

use crate::noa_budget::NoaBudgetProvider;
use crate::provider::DEFAULT_WINDOW_K;

#[derive(Debug, Clone, Default)]
pub struct NoaOptions {
    pub archive_base_dir: PathBuf,
    pub session_id: String,
    pub model_context_limit: usize,
}

pub fn noa_warn(session: &str) -> Arc<dyn Fn(&str) + Send + Sync> {
    let sess = session.to_string();
    Arc::new(move |msg: &str| {
        tracing::warn!(session = %sess, msg = %msg, "[noa] diagnostics");
    })
}

pub type NoaEnableFn = fn(&mut SessionOptions, NoaOptions) -> Result<(), String>;

pub fn default_noa_enable(opts: &mut SessionOptions, _noa_opts: NoaOptions) -> Result<(), String> {
    opts.compaction = None;
    Ok(())
}

/// Wires NOA into `opts` when `enabled()` is true, replacing built-in compaction
/// and wrapping `opts.provider` in `NoaBudgetProvider`.
pub fn enable_noa(
    opts: &mut SessionOptions,
    enabled: Option<&dyn Fn() -> bool>,
    archive_root: &str,
    session_id: &str,
    on_warn: Option<&dyn Fn(&str)>,
    noa_enable_fn: Option<NoaEnableFn>,
) {
    let Some(is_enabled) = enabled else {
        return;
    };
    if !is_enabled() {
        return;
    }

    let mut window = (DEFAULT_WINDOW_K as usize) * 1000;
    if let Some(ref comp) = opts.compaction {
        if comp.context_window > 0 {
            window = comp.context_window;
        }
    }

    let enable_fn = noa_enable_fn.unwrap_or(default_noa_enable);
    let noa_opts = NoaOptions {
        archive_base_dir: PathBuf::from(archive_root).join("noa"),
        session_id: session_id.to_string(),
        model_context_limit: window,
    };

    if let Err(err) = enable_fn(opts, noa_opts) {
        if let Some(warn) = on_warn {
            warn(&format!(
                "failed to enable noa compression, falling back to built-in compaction: {}",
                err
            ));
        }
        return;
    }

    opts.compaction = None;
    if let Some(prov) = opts.provider.take() {
        opts.provider = Some(Arc::new(NoaBudgetProvider {
            inner: prov,
            window,
        }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use apex_support::compaction::Config as CompactionConfig;
    use apex_support::llm::{assistant_text, CompletionRequest, Context, LlmError, Message, Provider, StreamResult, Usage};
    use async_trait::async_trait;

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
    fn enable_noa_clears_compaction_and_wraps_provider() {
        let mut opts = SessionOptions {
            provider: Some(Arc::new(DummyProvider)),
            compaction: Some(CompactionConfig {
                context_window: 32_000,
            }),
            ..Default::default()
        };
        enable_noa(&mut opts, Some(&|| true), "/tmp", "noa-window", None, None);
        assert!(opts.compaction.is_none());
        assert!(opts.provider.is_some());
    }
}
