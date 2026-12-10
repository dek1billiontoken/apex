use std::path::PathBuf;
use std::sync::Arc;

use apex_support::harness::HookRunner;
use apex_support::llm::{Context, Message};
use async_trait::async_trait;
use parking_lot::RwLock;

pub type SpillDirMaker = Arc<dyn Fn(&str, &str) -> Result<(), String> + Send + Sync>;
pub type SpillFileSharer = Arc<dyn Fn(&str) -> Result<(), String> + Send + Sync>;

static SPILL_DIR_MAKER: RwLock<Option<SpillDirMaker>> = RwLock::new(None);
static SPILL_FILE_SHARER: RwLock<Option<SpillFileSharer>> = RwLock::new(None);

pub fn set_spill_dir_maker(mkdir: Option<SpillDirMaker>, share: Option<SpillFileSharer>) {
    *SPILL_DIR_MAKER.write() = mkdir;
    *SPILL_FILE_SHARER.write() = share;
}

pub fn task_spill_dir(base: &str, task_id: &str) -> String {
    PathBuf::from(base)
        .join("spill")
        .join("tasks")
        .join(task_id)
        .to_string_lossy()
        .into_owned()
}

pub fn session_spill_dir(base: &str, session_id: &str) -> String {
    PathBuf::from(base)
        .join("spill")
        .join("sessions")
        .join(session_id)
        .to_string_lossy()
        .into_owned()
}

fn tool_output_dir(base: &str, run_dir: &str, spill_dir: &str) -> String {
    let maker = SPILL_DIR_MAKER.read().clone();
    let Some(maker) = maker else {
        return PathBuf::from(run_dir)
            .join("cmd-output")
            .to_string_lossy()
            .into_owned();
    };
    if let Err(err) = maker(base, spill_dir) {
        tracing::warn!(dir = spill_dir, err = %err, "[agent] spill directory creation failed");
        return String::new();
    }
    spill_dir.to_string()
}

pub fn task_tool_output_dir(base: &str, task_id: i64, run_dir: &str) -> String {
    tool_output_dir(base, run_dir, &task_spill_dir(base, &task_id.to_string()))
}

pub fn session_tool_output_dir(base: &str, session_id: &str, run_dir: &str) -> String {
    tool_output_dir(base, run_dir, &session_spill_dir(base, session_id))
}

const SPILL_MARKER: &[u8] = b"persisted-output";

pub struct SpillHooks {
    pub inner: Option<Arc<dyn HookRunner>>,
    pub share: SpillFileSharer,
    pub dir: String,
}

pub fn spill_hooks(
    hooks: Option<Arc<dyn HookRunner>>,
    dir: &str,
) -> Option<Arc<dyn HookRunner>> {
    let sharer = SPILL_FILE_SHARER.read().clone();
    let Some(share) = sharer else {
        return hooks;
    };
    if dir.is_empty() {
        return hooks;
    }
    Some(Arc::new(SpillHooks {
        inner: hooks,
        share,
        dir: dir.to_string(),
    }))
}

#[async_trait]
impl HookRunner for SpillHooks {
    async fn pre_tool_use(&self, ctx: &Context, name: &str, input: &[u8]) -> (bool, String, Vec<u8>) {
        if let Some(inner) = &self.inner {
            return inner.pre_tool_use(ctx, name, input).await;
        }
        (false, String::new(), Vec::new())
    }

    async fn post_tool_use(
        &self,
        ctx: &Context,
        name: &str,
        input: &[u8],
        result: &[u8],
        is_err: bool,
    ) {
        if result
            .windows(SPILL_MARKER.len())
            .any(|w| w == SPILL_MARKER)
        {
            if let Err(err) = (self.share)(&self.dir) {
                tracing::warn!(dir = %self.dir, err = %err, "[agent] failed to share spill files");
            }
        }
        if let Some(inner) = &self.inner {
            inner.post_tool_use(ctx, name, input, result, is_err).await;
        }
    }

    async fn stop(&self, ctx: &Context, messages: &[Message]) -> (bool, Vec<String>, String) {
        if let Some(inner) = &self.inner {
            return inner.stop(ctx, messages).await;
        }
        (false, Vec::new(), String::new())
    }
}
