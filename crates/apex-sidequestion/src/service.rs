use crate::request::SideQuestionError;
use apex_support::llm::{CompletionRequest, Context, Provider, StreamEventType, Usage};
use futures::stream::StreamExt;
use std::sync::Arc;

#[derive(Clone)]
pub struct SideQuestionService {
    pub provider: Arc<dyn Provider>,
}

#[derive(Debug, Clone, Default)]
pub struct Answer {
    pub text: String,
    pub usage: Usage,
    pub tool_use: bool,
}

impl SideQuestionService {
    pub fn new(provider: Arc<dyn Provider>) -> Self {
        Self { provider }
    }

    pub async fn answer<F>(
        &self,
        ctx: &Context,
        req: CompletionRequest,
        streaming: bool,
        mut update: Option<F>,
    ) -> Result<Answer, SideQuestionError>
    where
        F: FnMut(Answer),
    {
        let mut out = Answer::default();
        if streaming {
            let mut complete = false;
            let mut s = self.provider.stream(ctx, req).await;
            while let Some(item) = s.next().await {
                if ctx.is_cancelled() {
                    return Err(SideQuestionError::Canceled);
                }
                match item {
                    Err(e) => return Err(SideQuestionError::Other(e.to_string())),
                    Ok(ev) => {
                        match ev.event_type {
                            StreamEventType::TextDelta => out.text.push_str(&ev.text),
                            StreamEventType::ToolUseStart => out.tool_use = true,
                            StreamEventType::MessageStart => {
                                if let Some(u) = ev.usage {
                                    out.usage.add(u);
                                }
                            }
                            StreamEventType::MessageDelta => {
                                if let Some(u) = ev.usage {
                                    out.usage.merge_echo(u);
                                }
                            }
                            StreamEventType::MessageStop => complete = true,
                            _ => {}
                        }
                        if let Some(ref mut cb) = update {
                            cb(out.clone());
                        }
                    }
                }
            }
            if ctx.is_cancelled() {
                return Err(SideQuestionError::Canceled);
            }
            if !complete {
                return Err(SideQuestionError::Interrupted);
            }
        } else {
            let (msg, _, usage) = self
                .provider
                .complete(ctx, req)
                .await
                .map_err(|e| SideQuestionError::Other(e.to_string()))?;
            out.usage = usage;
            out.text = msg.text();
            out.tool_use = !msg.tool_uses().is_empty();
        }
        if ctx.is_cancelled() {
            return Err(SideQuestionError::Canceled);
        }
        if out.text.trim().is_empty() {
            if out.tool_use {
                out.text = "Side questions cannot execute tool operations; please send operation requests in the main session.".to_string();
            } else {
                return Err(SideQuestionError::EmptyAnswer);
            }
        }
        Ok(out)
    }
}
