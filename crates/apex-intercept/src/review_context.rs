use crate::context::InterceptContext;
use crate::db::InterceptContextEntry;
use crate::prompt::ReviewInput;
use serde_json::Value;

pub const MAX_REVIEW_ARGUMENT_BYTES: usize = 64 * 1024;
pub const MAX_REVIEW_CONTEXT_ENTRIES: usize = 8;

pub fn build_review_input(
    _ctx: &InterceptContext,
    tool: &str,
    arguments: &[u8],
) -> Result<ReviewInput, String> {
    if arguments.len() > MAX_REVIEW_ARGUMENT_BYTES {
        return Err(format!(
            "tool arguments exceed review limit ({} > {} bytes)",
            arguments.len(),
            MAX_REVIEW_ARGUMENT_BYTES
        ));
    }
    let args_val: Value = if arguments.is_empty() {
        Value::Object(Default::default())
    } else {
        serde_json::from_slice(arguments)
            .map_err(|e| format!("invalid JSON arguments: {}", e))?
    };
    Ok(ReviewInput {
        tool: tool.to_string(),
        arguments: args_val,
        user_message: None,
        recent_context: Vec::<InterceptContextEntry>::new(),
    })
}
