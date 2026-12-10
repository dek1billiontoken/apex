use std::collections::HashSet;
use std::sync::Arc;

use apex_support::harness::CoreTool;
use async_trait::async_trait;
use parking_lot::RwLock;
use serde_json::Value;

use crate::ctx::AgentContext;

/// Shared call-gate for deferred MCP tools.
#[derive(Debug, Default)]
pub struct UnlockSet {
    unlocked: RwLock<HashSet<String>>,
}

impl UnlockSet {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn unlock(&self, name: &str) {
        self.unlocked.write().insert(name.to_string());
    }

    pub fn is_unlocked(&self, name: &str) -> bool {
        self.unlocked.read().contains(name)
    }
}

/// DeferredInfo carries the deferred-tools wiring an agent needs to build its
/// Options: the MCP tool names whose schemas are withheld, the subset listed in the
/// global system-prompt block (non-skill-gated), and the shared session unlock set.
#[derive(Clone, Default)]
pub struct DeferredInfo {
    pub finding_guidance: String,
    pub skill_index: String,
    pub deferred: Vec<String>,
    pub global_names: Vec<String>,
    pub unlock: Option<Arc<UnlockSet>>,
    pub unlock_skill: Option<Arc<dyn Fn(&str) + Send + Sync>>,
}

pub type CleanupFn = Box<dyn FnOnce() + Send>;
pub type ToolAugmentFn =
    Arc<dyn Fn(&AgentContext, &str) -> (Vec<Arc<dyn CoreTool>>, DeferredInfo, Option<CleanupFn>) + Send + Sync>;
pub type ToolResolveFn =
    Arc<dyn Fn(&AgentContext, &str, Vec<Arc<dyn CoreTool>>) -> Vec<Arc<dyn CoreTool>> + Send + Sync>;

static TOOL_AUGMENT: RwLock<Option<ToolAugmentFn>> = RwLock::new(None);
static TOOL_RESOLVE: RwLock<Option<ToolResolveFn>> = RwLock::new(None);

/// SetToolAugment installs (or, with None, removes) the ToolAugment hook.
pub fn set_tool_augment(f: Option<ToolAugmentFn>) {
    *TOOL_AUGMENT.write() = f;
}

/// ToolAugment returns the current ToolAugment hook, or None when none is set.
pub fn tool_augment() -> Option<ToolAugmentFn> {
    TOOL_AUGMENT.read().clone()
}

/// SetToolResolve installs (or, with None, removes) the ToolResolve hook.
pub fn set_tool_resolve(f: Option<ToolResolveFn>) {
    *TOOL_RESOLVE.write() = f;
}

/// ToolResolve returns the current ToolResolve hook, or None when none is set.
pub fn tool_resolve() -> Option<ToolResolveFn> {
    TOOL_RESOLVE.read().clone()
}

/// AugmentTools returns base plus the agent's visible skill/MCP tools, the
/// DeferredInfo, and a cleanup func the caller must run (closes MCP clients).
pub fn augment_tools(
    ctx: &AgentContext,
    agent_key: &str,
    base: Vec<Arc<dyn CoreTool>>,
) -> (Vec<Arc<dyn CoreTool>>, DeferredInfo, CleanupFn) {
    let mut def = DeferredInfo::default();
    let mut cleanup: CleanupFn = Box::new(|| {});
    let mut out = base;

    if let Some(augment) = tool_augment() {
        let (extra, d, cl) = augment(ctx, agent_key);
        def = d;
        if let Some(c) = cl {
            cleanup = c;
        }
        if !extra.is_empty() {
            out.extend(extra);
        }
    }

    if let Some(resolve) = tool_resolve() {
        out = resolve(ctx, agent_key, out);
    }

    let guarded = out.into_iter().map(guard_panic).collect();
    (guarded, def, cleanup)
}

/// guard_panic wraps a CoreTool to catch panics inside tool execution and convert
/// them into ordinary tool error results.
pub fn guard_panic(t: Arc<dyn CoreTool>) -> Arc<dyn CoreTool> {
    Arc::new(GuardedTool { inner: t })
}

struct GuardedTool {
    inner: Arc<dyn CoreTool>,
}

#[async_trait]
impl CoreTool for GuardedTool {
    fn name(&self) -> &str {
        self.inner.name()
    }

    fn description(&self) -> &str {
        self.inner.description()
    }

    fn input_schema(&self) -> Value {
        self.inner.input_schema()
    }

    async fn execute(&self, ctx: &apex_support::llm::Context, input: Value) -> Result<String, String> {
        use futures::FutureExt;
        let fut = std::panic::AssertUnwindSafe(self.inner.execute(ctx, input));
        match fut.catch_unwind().await {
            Ok(res) => res,
            Err(panic_payload) => {
                let msg = if let Some(s) = panic_payload.downcast_ref::<&str>() {
                    (*s).to_string()
                } else if let Some(s) = panic_payload.downcast_ref::<String>() {
                    s.clone()
                } else {
                    "unknown panic".to_string()
                };
                tracing::error!("[tools] {} panic: {}", self.inner.name(), msg);
                Err(format!(
                    "internal error in tool {}: {} (this call has failed; try different arguments or another tool)",
                    self.inner.name(),
                    msg
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct PanickingTool;

    #[async_trait]
    impl CoreTool for PanickingTool {
        fn name(&self) -> &str {
            "boom"
        }
        fn description(&self) -> &str {
            "panics"
        }
        fn input_schema(&self) -> Value {
            serde_json::json!({"type": "object"})
        }
        async fn execute(&self, _ctx: &apex_support::llm::Context, _input: Value) -> Result<String, String> {
            panic!("kaboom");
        }
    }

    #[tokio::test]
    async fn guard_panic_catches_tool_panic() {
        let guarded = guard_panic(Arc::new(PanickingTool));
        let ctx = apex_support::llm::Context::background();
        let res = guarded.execute(&ctx, Value::Null).await;
        let err = res.unwrap_err();
        assert!(err.contains("internal error in tool boom: kaboom"));
    }

    #[test]
    fn agent_hooks_concurrent_swap() {
        let old_aug = tool_augment();
        let old_res = tool_resolve();

        let augment: ToolAugmentFn = Arc::new(|_, _| (vec![], DeferredInfo::default(), None));
        let resolve: ToolResolveFn = Arc::new(|_, _, tools| tools);

        let done = Arc::new(AtomicBool::new(false));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let d = done.clone();
            handles.push(std::thread::spawn(move || {
                for _ in 0..200 {
                    let (out, _, cleanup) = augment_tools(&AgentContext::background(), "worker", vec![]);
                    cleanup();
                    assert!(out.is_empty());
                    if d.load(Ordering::Relaxed) {
                        break;
                    }
                }
            }));
        }

        for _ in 0..200 {
            set_tool_augment(Some(augment.clone()));
            set_tool_resolve(Some(resolve.clone()));
            set_tool_augment(None);
            set_tool_resolve(None);
        }
        done.store(true, Ordering::Relaxed);
        for h in handles {
            h.join().unwrap();
        }

        set_tool_augment(old_aug);
        set_tool_resolve(old_res);
    }
}
