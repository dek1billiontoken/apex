use std::sync::Arc;

use apex_support::harness::{CoreTool, Session, SessionOptions};
use apex_support::sandbox;

pub fn new_session(mut opts: SessionOptions) -> Session {
    if sandbox::mode_required() || !has_shell_tool(&opts.tools) {
        opts.disable_background_tasks = true;
    }
    Session::new(opts)
}

pub fn has_shell_tool(tools: &[Arc<dyn CoreTool>]) -> bool {
    tools.iter().any(|t| {
        let name = t.name();
        name == "Bash" || name.starts_with("shell_")
    })
}

pub fn resume_session(s: &mut Session, id: &str) -> Result<(), String> {
    s.resume(id)
        .map_err(|e| format!("restore session {:?}: {}", id, e))
}
