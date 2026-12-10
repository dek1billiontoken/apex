#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Config {
    pub context_window: usize,
}

use crate::llm::{ContentBlock, Message};

pub fn estimate_tokens(messages: &[Message]) -> usize {
    let mut bytes = 0usize;
    for m in messages {
        bytes += blocks_bytes(&m.content);
    }
    (bytes + 2) / 3
}

fn blocks_bytes(blocks: &[ContentBlock]) -> usize {
    let mut n = 0usize;
    for b in blocks {
        n += b.text.len() + b.thinking.len() + b.input.len() + b.name.len() + b.id.len() + b.tool_use_id.len();
        if !b.content.is_empty() {
            n += blocks_bytes(&b.content);
        }
    }
    n
}
