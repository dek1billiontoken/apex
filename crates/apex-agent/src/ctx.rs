use std::any::Any;
use std::collections::HashMap;
use std::ops::Deref;
use std::sync::Arc;

use apex_support::llm::Context;
use tokio_util::sync::CancellationToken;

/// AgentContext wraps `apex_support::llm::Context` with typed key-value
/// propagation analogous to Go's `context.Context`.
#[derive(Clone, Default)]
pub struct AgentContext {
    pub inner: Context,
    values: Arc<HashMap<&'static str, Arc<dyn Any + Send + Sync>>>,
}

impl std::fmt::Debug for AgentContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentContext")
            .field("is_cancelled", &self.inner.is_cancelled())
            .field("keys", &self.values.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl Deref for AgentContext {
    type Target = Context;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl From<Context> for AgentContext {
    fn from(inner: Context) -> Self {
        Self {
            inner,
            values: Arc::new(HashMap::new()),
        }
    }
}

impl From<&Context> for AgentContext {
    fn from(inner: &Context) -> Self {
        Self::from(inner.clone())
    }
}

impl AgentContext {
    pub fn background() -> Self {
        Self::from(Context::background())
    }

    pub fn with_cancel(token: CancellationToken) -> Self {
        Self::from(Context::with_cancel(token))
    }

    pub fn with_value<T: Send + Sync + 'static>(&self, key: &'static str, val: T) -> Self {
        let mut next = (*self.values).clone();
        next.insert(key, Arc::new(val));
        Self {
            inner: self.inner.clone(),
            values: Arc::new(next),
        }
    }

    pub fn get_value<T: Clone + Send + Sync + 'static>(&self, key: &'static str) -> Option<T> {
        self.values
            .get(key)
            .and_then(|v| v.downcast_ref::<T>())
            .cloned()
    }

    pub fn llm_context(&self) -> &Context {
        &self.inner
    }
}
