use std::sync::{Arc, RwLock};
use std::collections::HashMap;

/// Trait abstracting coverage flag persistence on an asset store.
pub trait CoverageFlagStore: Send + Sync {
    fn coverage_enabled(&self, task_id: i64) -> Result<bool, String>;
}

/// In-memory coverage flag store for tests and embedded execution.
#[derive(Debug, Default)]
pub struct MemoryCoverageFlagStore {
    flags: RwLock<HashMap<i64, bool>>,
    fail_reads: RwLock<bool>,
}

impl MemoryCoverageFlagStore {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn set_enabled(&self, task_id: i64, enabled: bool) {
        self.flags.write().unwrap().insert(task_id, enabled);
    }

    pub fn set_fail_reads(&self, fail: bool) {
        *self.fail_reads.write().unwrap() = fail;
    }
}

impl CoverageFlagStore for MemoryCoverageFlagStore {
    fn coverage_enabled(&self, task_id: i64) -> Result<bool, String> {
        if *self.fail_reads.read().unwrap() {
            return Err("database connection closed".to_string());
        }
        Ok(*self.flags.read().unwrap().get(&task_id).unwrap_or(&true))
    }
}

/// Reports whether asset-coverage tools stay available for this task.
/// A `None` store is the historical default (enabled). A store error is logged
/// and treated as enabled so a transient read failure does not drop the tools mid-run.
pub fn coverage_on(store: Option<&dyn CoverageFlagStore>, task_id: i64) -> bool {
    let Some(s) = store else {
        return true;
    };
    match s.coverage_enabled(task_id) {
        Ok(enabled) => enabled,
        Err(err) => {
            tracing::warn!(
                task_id,
                err = %err,
                "[coverage] reading the coverage flag failed; leaving coverage on"
            );
            true
        }
    }
}

/// Coverage-only tool names that must be omitted from task-less registries and
/// dropped when `coverage_enabled = false`.
pub const COVERAGE_ONLY_TOOLS: &[&str] = &["record_coverage", "list_untested_assets"];

pub fn is_coverage_only_tool(name: &str) -> bool {
    COVERAGE_ONLY_TOOLS.contains(&name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_coverage_read_failure_keeps_tools_enabled() {
        assert!(coverage_on(None, 1));

        let store = MemoryCoverageFlagStore::new();
        store.set_enabled(1, false);
        assert!(!coverage_on(Some(store.as_ref()), 1));

        store.set_fail_reads(true);
        assert!(coverage_on(Some(store.as_ref()), 1));
    }

    #[test]
    fn test_coverage_only_tool_list() {
        assert!(is_coverage_only_tool("record_coverage"));
        assert!(is_coverage_only_tool("list_untested_assets"));
        assert!(!is_coverage_only_tool("insert_assets"));
        assert!(!is_coverage_only_tool("report_finding"));
    }
}
