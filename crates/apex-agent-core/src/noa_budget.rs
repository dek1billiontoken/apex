use std::sync::Arc;

use apex_sidequestion::estimate_input_tokens;
use apex_support::llm::{CompletionRequest, Context, LlmError, Message, Provider, StreamEvent, StreamResult, Usage};
use async_trait::async_trait;

pub const NOA_REQUEST_OVERHEAD: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoaBudgetError {
    pub estimate: usize,
    pub window: usize,
}

impl std::fmt::Display for NoaBudgetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "noa request budget exceeded: estimate {} exceeds configured budget {}; protected context cannot fit, increase the configured window or start a new session",
            self.estimate, self.window
        )
    }
}

impl std::error::Error for NoaBudgetError {}

pub struct NoaBudgetProvider {
    pub inner: Arc<dyn Provider>,
    pub window: usize,
}

impl NoaBudgetProvider {
    pub fn check(&self, req: &CompletionRequest) -> Result<(), NoaBudgetError> {
        let max_tok = req.max_tokens.max(0) as usize;
        let estimate = estimate_input_tokens(req) + max_tok + NOA_REQUEST_OVERHEAD;
        if estimate > self.window {
            return Err(NoaBudgetError {
                estimate,
                window: self.window,
            });
        }
        Ok(())
    }
}

#[async_trait]
impl Provider for NoaBudgetProvider {
    async fn stream(&self, ctx: &Context, req: CompletionRequest) -> StreamResult {
        if let Err(e) = self.check(&req) {
            return Box::pin(futures::stream::iter(vec![Err(LlmError::Other(e.to_string()))]));
        }
        self.inner.stream(ctx, req).await
    }

    async fn complete(
        &self,
        ctx: &Context,
        req: CompletionRequest,
    ) -> Result<(Message, String, Usage), LlmError> {
        if let Err(e) = self.check(&req) {
            return Err(LlmError::Other(e.to_string()));
        }
        self.inner.complete(ctx, req).await
    }
}

pub fn check_noa_stream_event(ev: Result<StreamEvent, LlmError>) -> Result<StreamEvent, LlmError> {
    ev
}

#[cfg(test)]
mod tests {
    use super::*;
    use apex_support::llm::assistant_text;
    use futures::stream::StreamExt;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingProvider {
        calls: AtomicUsize,
    }

    #[async_trait]
    impl Provider for CountingProvider {
        async fn stream(&self, _ctx: &Context, _req: CompletionRequest) -> StreamResult {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(futures::stream::empty())
        }

        async fn complete(
            &self,
            _ctx: &Context,
            _req: CompletionRequest,
        ) -> Result<(Message, String, Usage), LlmError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok((assistant_text("ok"), "end_turn".to_string(), Usage::default()))
        }
    }

    fn irreducible_request() -> CompletionRequest {
        CompletionRequest {
            system: vec!["protected system prompt ".repeat(8000)],
            max_tokens: 8000,
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn noa_budget_refuses_irreducible_request_before_transport() {
        let inner = Arc::new(CountingProvider {
            calls: AtomicUsize::new(0),
        });
        let p = NoaBudgetProvider {
            inner: inner.clone(),
            window: 32000,
        };
        let err = p
            .complete(&Context::background(), irreducible_request())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("exceeds configured budget 32000"));
        assert_eq!(inner.calls.load(Ordering::SeqCst), 0);

        let mut s = p.stream(&Context::background(), irreducible_request()).await;
        let first = s.next().await.unwrap();
        assert!(first.is_err());
        assert_eq!(inner.calls.load(Ordering::SeqCst), 0);
    }
}
