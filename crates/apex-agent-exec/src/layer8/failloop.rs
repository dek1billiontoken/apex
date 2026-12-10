use std::collections::HashMap;
use std::fmt;

use serde_json::Value;

use crate::core::{hex_encode, sha256_bytes, WORKER_BUDGET_WRAPUP};
use crate::layer8::antipoll::strip_untrusted_fences;

pub const FAIL_LOOP_REPEAT_THRESHOLD: usize = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApexFailLoopError {
    pub tool: String,
    pub count: usize,
}

impl fmt::Display for ApexFailLoopError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "failure loop detected: {} returned the same error {} times for identical input; stop retrying that call, change approach, or escalate via ask_operator",
            self.tool, self.count
        )
    }
}

impl std::error::Error for ApexFailLoopError {}

#[derive(Debug, Clone)]
struct FailCall {
    tool: String,
    input: String,
}

pub fn canonical_tool_input(input_json: &str) -> String {
    if let Ok(v) = serde_json::from_str::<Value>(input_json) {
        if let Ok(s) = serde_json::to_string(&v) {
            return s;
        }
    }
    input_json.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[derive(Debug, Default)]
pub struct ApexFailLoopDetector {
    pending: HashMap<String, FailCall>,
    fails: HashMap<String, usize>,
}

impl ApexFailLoopDetector {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn on_tool_use(&mut self, tool_use_id: &str, tool_name: &str, input_json: &str) {
        self.pending.insert(
            tool_use_id.to_string(),
            FailCall {
                tool: tool_name.to_string(),
                input: canonical_tool_input(input_json),
            },
        );
    }

    pub fn on_tool_result(
        &mut self,
        tool_use_id: &str,
        output: &str,
        is_error: bool,
    ) -> Option<ApexFailLoopError> {
        let call = self.pending.remove(tool_use_id)?;
        if is_error && output.contains(WORKER_BUDGET_WRAPUP) {
            return None;
        }
        if !is_error {
            let prefix = format!("{}\x00{}\x00", call.tool, call.input);
            self.fails.retain(|k, _| !k.starts_with(&prefix));
            return None;
        }
        let stripped = strip_untrusted_fences(output);
        let h = hex_encode(&sha256_bytes(stripped.trim().as_bytes()));
        let key = format!("{}\x00{}\x00{}", call.tool, call.input, h);
        let cnt = self.fails.entry(key).or_insert(0);
        *cnt += 1;
        if *cnt >= FAIL_LOOP_REPEAT_THRESHOLD {
            Some(ApexFailLoopError {
                tool: call.tool,
                count: *cnt,
            })
        } else {
            None
        }
    }
}
