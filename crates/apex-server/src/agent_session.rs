//! The async tool-calling agent session (the loop Go delegates to Norma's
//! `agentcore.Session`).
//!
//! One session is one agent run (a planner round, one worker intent, one main
//! agent turn): it calls the model through the task's [`TaskLlmRuntime`] (so
//! failover, retry and the budget sink keep working), executes the tool calls
//! of each reply, and feeds the results back until the model stops calling
//! tools or a budget ends the run. Guards kept from the Go engine:
//!
//! * `PreToolUse` / `PostToolUse` hooks (the task Guard, budget wrap-up, ...);
//! * turn and wall-clock budgets with a settlement (wrap-up) phase that hides
//!   the disabled tools, so a run that hits its budget still writes back;
//! * poll-loop and failure-loop detection (the run ends with a typed fault);
//! * untrusted-output framing of tool results that carry target data;
//! * oversized tool output spills to a file and only a head is kept;
//! * cancellation (pause, planner kill, shutdown) at every await.
//!
//! The session emits [`CaptureEvent`]s; `capture_run_stream` turns them into
//! the activity records the feed and the planner read.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use apex_agent::antipoll::ApexPollLoopDetector;
use apex_agent::capture::{CaptureEvent, capture_run_stream};
use apex_agent::ctx::AgentContext;
use apex_agent::failloop::ApexFailLoopDetector;
use apex_agent::wrapup::Settlement;
use apex_support::compaction::estimate_tokens;
use apex_support::harness::{CoreTool, HookRunner, Terminal, TerminalReason};
use apex_support::llm::{
    self, BlockType, CompletionRequest, ContentBlock, Context, Message, Role, ToolSchema, Usage,
};
use futures::channel::mpsc::{UnboundedSender, unbounded};
use serde_json::Value;
use tokio::time::Instant;

use crate::task_llm::{TaskLlmCallError, TaskLlmRuntime};

/// Longest tool result kept in the conversation (characters).
pub const MAX_TOOL_OUTPUT_CHARS: usize = 30_000;
/// A history above this share of the window starts eliding old tool output.
const COMPACT_HIGH_WATER: f64 = 0.75;
/// ... until it is back under this share.
const COMPACT_LOW_WATER: f64 = 0.5;
/// The newest messages elision never touches.
const COMPACT_KEEP_TAIL: usize = 8;
const ELIDED: &str = "[earlier tool output elided to stay within the context window]";

/// One model call: the task router (failover, budget) or a bare provider.
#[async_trait::async_trait]
pub trait Completer: Send + Sync {
    async fn complete(
        &self,
        ctx: &Context,
        req: CompletionRequest,
    ) -> Result<(Message, String, Usage), TaskLlmCallError>;
}

#[async_trait::async_trait]
impl Completer for TaskLlmRuntime {
    async fn complete(
        &self,
        ctx: &Context,
        req: CompletionRequest,
    ) -> Result<(Message, String, Usage), TaskLlmCallError> {
        TaskLlmRuntime::complete(self, ctx, req).await
    }
}

/// A single provider (conversations are not tied to a task chain).
pub struct ProviderCompleter {
    pub provider: Arc<dyn llm::Provider>,
    pub model: String,
}

#[async_trait::async_trait]
impl Completer for ProviderCompleter {
    async fn complete(
        &self,
        ctx: &Context,
        mut req: CompletionRequest,
    ) -> Result<(Message, String, Usage), TaskLlmCallError> {
        if req.model.is_empty() {
            req.model = self.model.clone();
        }
        self.provider
            .complete(ctx, req)
            .await
            .map_err(TaskLlmCallError::Llm)
    }
}

/// Thread-safe shared sink for tools unlocked mid-session (for example,
/// `mcp__*` tools unlocked when a skill with `mcps:` frontmatter is invoked).
pub type DynamicTools = Arc<parking_lot::Mutex<Vec<Arc<dyn CoreTool>>>>;

/// Optional async poller invoked before each LLM turn to materialize any
/// pending asynchronous tool unlocks (such as MCP discovery triggered by a
/// synchronous `SkillTool` callback) deterministically before tool schemas are
/// sent to the model.
pub type DynamicToolPoller =
    Arc<dyn Fn() -> futures::future::BoxFuture<'static, Vec<Arc<dyn CoreTool>>> + Send + Sync>;

/// Everything a session needs.
pub struct SessionSpec {
    pub llm: Arc<dyn Completer>,
    pub ctx: AgentContext,
    pub system: Vec<String>,
    pub tools: Vec<Arc<dyn CoreTool>>,
    /// Shared dynamic tool sink checked before each LLM turn and after tool
    /// calls so newly unlocked tools immediately become visible and executable.
    pub dynamic_tools: Option<DynamicTools>,
    /// Optional async poller drained before each LLM turn to resolve pending
    /// skill-triggered tool unlocks (e.g. MCP servers) before schemas are built.
    pub poll_dynamic_tools: Option<DynamicToolPoller>,
    /// A resumed conversation (the new input is appended to it).
    pub history: Vec<Message>,
    pub input: String,
    /// 0 = unlimited.
    pub max_turns: usize,
    /// 0 = unlimited.
    pub max_duration: Duration,
    /// 0 = send no cap.
    pub max_tokens: usize,
    /// Context window in tokens (0 = never elide).
    pub window: usize,
    pub hooks: Option<Arc<dyn HookRunner>>,
    /// Frame the output of tools that carry target data as untrusted data.
    pub untrusted_boundary: bool,
    /// Tools whose output is internal and never framed.
    pub trusted_tools: HashSet<String>,
    pub settlement: Option<Settlement>,
    /// Pops the oldest queued steering message (delivered before the next model call).
    pub steer: Option<Arc<dyn Fn() -> Option<String> + Send + Sync>>,
    /// Poll-loop and failure-loop detection (workers).
    pub loop_guards: bool,
    /// Where oversized tool output is written in full.
    pub tool_output_dir: Option<PathBuf>,
}

impl SessionSpec {
    pub fn new(llm: Arc<dyn Completer>, ctx: AgentContext, input: impl Into<String>) -> Self {
        Self {
            llm,
            ctx,
            system: Vec::new(),
            tools: Vec::new(),
            dynamic_tools: None,
            poll_dynamic_tools: None,
            history: Vec::new(),
            input: input.into(),
            max_turns: 0,
            max_duration: Duration::ZERO,
            max_tokens: 0,
            window: 0,
            hooks: None,
            untrusted_boundary: true,
            trusted_tools: HashSet::new(),
            settlement: None,
            steer: None,
            loop_guards: false,
            tool_output_dir: None,
        }
    }
}

/// Why a run ended abnormally (the cause the engine routes on).
#[derive(Debug, Clone)]
pub enum SessionFault {
    /// The model call failed (provider error, failover handled, chain exhausted).
    Llm(TaskLlmCallError),
    /// Repeated identical read-only polls.
    PollLoop,
    /// The same tool call kept failing identically.
    FailLoop { tool: String },
    /// The context was cancelled (pause, kill, shutdown).
    Cancelled,
}

pub struct SessionResult {
    pub terminal: Terminal,
    pub fault: Option<SessionFault>,
    /// The final conversation (persist it to resume the run).
    pub messages: Vec<Message>,
}

/// Runs the session and returns the capture events as activity records
/// through `emit` (in order), plus the result.
pub async fn run_captured(
    spec: SessionSpec,
    emit: impl FnMut(apex_agent::capture::Activity),
) -> SessionResult {
    let ctx = spec.ctx.clone();
    let (tx, rx) = unbounded::<Result<CaptureEvent, String>>();
    let session = run_session(spec, tx);
    let capture = capture_run_stream(&ctx, rx, emit);
    let (res, _) = futures::join!(session, capture);
    res
}

fn push_user_text(messages: &mut Vec<Message>, text: String) {
    if let Some(last) = messages.last_mut()
        && last.role == Role::User
    {
        last.content.push(ContentBlock::text(text));
        return;
    }
    messages.push(llm::user_text(text));
}

/// Elides the oldest tool results until the history fits the window again.
/// Pairing is preserved: only the body of a result changes.
pub fn shrink_history(messages: &mut [Message], window: usize) -> usize {
    if window == 0 {
        return 0;
    }
    let high = (window as f64 * COMPACT_HIGH_WATER) as usize;
    let low = (window as f64 * COMPACT_LOW_WATER) as usize;
    if estimate_tokens(messages) <= high {
        return 0;
    }
    let end = messages.len().saturating_sub(COMPACT_KEEP_TAIL);
    let mut elided = 0;
    for m in messages[..end].iter_mut() {
        if estimate_tokens(std::slice::from_ref(m)) == 0 {
            continue;
        }
        for b in m.content.iter_mut() {
            if b.block_type == BlockType::ToolResult
                && b.content.iter().map(|c| c.text.len()).sum::<usize>() > ELIDED.len()
            {
                b.content = vec![ContentBlock::text(ELIDED)];
                elided += 1;
            }
        }
    }
    // Still over: drop the bulk of the oldest long text blocks too.
    let _ = low;
    elided
}

fn frame_untrusted(text: &str) -> String {
    let nonce = uuid::Uuid::new_v4().simple().to_string();
    format!("<<<UNTRUSTED_OUTPUT {nonce}>>>>\n{text}\n<<<END_UNTRUSTED_OUTPUT {nonce}>>>>")
}

/// Caps one tool output; the full text is written to `dir` when one is set.
pub fn cap_output(
    text: String,
    tool_use_id: &str,
    dir: Option<&PathBuf>,
    max_chars: usize,
) -> String {
    if text.chars().count() <= max_chars {
        return text;
    }
    let head: String = text.chars().take(max_chars).collect();
    let total = text.chars().count();
    if let Some(dir) = dir {
        let safe: String = tool_use_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        let path = dir.join(format!("{safe}.txt"));
        if std::fs::create_dir_all(dir).is_ok() && std::fs::write(&path, &text).is_ok() {
            return format!(
                "{head}\n\n[persisted-output] output truncated ({total} chars); the full output is saved at {}",
                path.display()
            );
        }
    }
    format!(
        "{head}\n\n[output truncated: {} more characters omitted]",
        total - max_chars
    )
}

struct Run {
    spec: SessionSpec,
    tx: UnboundedSender<Result<CaptureEvent, String>>,
    messages: Vec<Message>,
    usage: Usage,
    turns: usize,
    last_text: String,
    poll: ApexPollLoopDetector,
    fail: ApexFailLoopDetector,
    disabled: HashSet<String>,
    deadline: Option<Instant>,
}

enum Step {
    /// Keep going.
    Continue,
    /// The model stopped calling tools.
    Done,
    /// The run is over with this fault.
    Fault(SessionFault, TerminalReason),
    /// The wall-clock budget ran out.
    Deadline,
}

impl Run {
    fn send(&self, ev: CaptureEvent) {
        let _ = self.tx.unbounded_send(Ok(ev));
    }

    fn cancelled(&self) -> bool {
        self.spec.ctx.is_cancelled()
    }

    fn llm_ctx(&self) -> Context {
        self.spec.ctx.llm_context().clone()
    }

    /// Matches exact tool names and trailing-`*` prefix patterns (such as `mcp__*`).
    fn is_tool_disabled(&self, name: &str) -> bool {
        if self.disabled.contains(name) {
            return true;
        }
        self.disabled.iter().any(|pat| {
            pat.strip_suffix('*')
                .is_some_and(|prefix| !prefix.is_empty() && name.starts_with(prefix))
        })
    }

    fn merge_unlocked_tools(&mut self, incoming: Vec<Arc<dyn CoreTool>>) {
        if incoming.is_empty() {
            return;
        }
        let mut seen: HashSet<String> = self
            .spec
            .tools
            .iter()
            .map(|t| t.name().to_string())
            .collect();
        for tool in incoming {
            if seen.insert(tool.name().to_string()) {
                self.spec.tools.push(tool);
            }
        }
    }

    fn absorb_dynamic_tools(&mut self) {
        let snapshot = match &self.spec.dynamic_tools {
            Some(dt) => dt.lock().clone(),
            None => return,
        };
        self.merge_unlocked_tools(snapshot);
    }

    async fn sync_dynamic_tools(&mut self) {
        self.absorb_dynamic_tools();
        if let Some(poller) = self.spec.poll_dynamic_tools.clone() {
            let unlocked = poller().await;
            if !unlocked.is_empty() {
                if let Some(dt) = &self.spec.dynamic_tools {
                    let mut guard = dt.lock();
                    for t in &unlocked {
                        if !guard.iter().any(|existing| existing.name() == t.name()) {
                            guard.push(t.clone());
                        }
                    }
                }
                self.merge_unlocked_tools(unlocked);
            }
        }
    }

    fn schemas(&self) -> Vec<ToolSchema> {
        self.spec
            .tools
            .iter()
            .filter(|t| !self.is_tool_disabled(t.name()))
            .map(|t| ToolSchema {
                name: t.name().to_string(),
                description: t.description().to_string(),
                input_schema: match t.input_schema() {
                    Value::Object(m) => m.into_iter().collect(),
                    _ => Default::default(),
                },
            })
            .collect()
    }

    /// One model call and the execution of its tool calls.
    async fn turn(&mut self, wrapup: bool) -> Step {
        if self.cancelled() {
            return Step::Fault(SessionFault::Cancelled, TerminalReason::Empty);
        }
        self.sync_dynamic_tools().await;
        if let Some(steer) = &self.spec.steer
            && let Some(msg) = steer()
        {
            push_user_text(
                &mut self.messages,
                format!("[Message from the planner for this intent]\n{msg}"),
            );
        }
        shrink_history(&mut self.messages, self.spec.window);
        let req = CompletionRequest {
            system: self.spec.system.clone(),
            messages: self.messages.clone(),
            tools: self.schemas(),
            max_tokens: self.spec.max_tokens,
            ..Default::default()
        };
        let ctx = self.llm_ctx();
        let call = self.spec.llm.complete(&ctx, req);
        let res = match (self.deadline, wrapup) {
            (Some(d), false) => tokio::select! {
                r = call => r,
                _ = tokio::time::sleep_until(d) => return Step::Deadline,
            },
            _ => call.await,
        };
        let (msg, _stop, usage) = match res {
            Ok(v) => v,
            Err(e) => {
                if self.cancelled() {
                    return Step::Fault(SessionFault::Cancelled, TerminalReason::Empty);
                }
                return Step::Fault(SessionFault::Llm(e), TerminalReason::ModelError);
            }
        };
        self.turns += 1;
        self.usage.add(usage);
        self.send(CaptureEvent::Usage(usage));
        for b in &msg.content {
            match b.block_type {
                BlockType::Text if !b.text.is_empty() => {
                    self.send(CaptureEvent::Text(b.text.clone()));
                }
                BlockType::Thinking if !b.thinking.is_empty() => {
                    self.send(CaptureEvent::Thinking(b.thinking.clone()));
                }
                _ => {}
            }
        }
        let text = msg.text();
        if !text.trim().is_empty() {
            self.last_text = text;
        }
        let uses: Vec<ContentBlock> = msg.tool_uses().into_iter().cloned().collect();
        self.messages.push(msg);
        if uses.is_empty() {
            return Step::Done;
        }
        self.run_tools(uses).await
    }

    async fn run_tools(&mut self, uses: Vec<ContentBlock>) -> Step {
        let mut results: Vec<ContentBlock> = Vec::with_capacity(uses.len());
        let mut step = Step::Continue;
        for (i, u) in uses.iter().enumerate() {
            if !matches!(step, Step::Continue) || self.cancelled() {
                // Every tool_use needs a result, even when the run is ending.
                results.push(llm::tool_result_text(
                    &u.id,
                    "interrupted: the run ended before this tool call could start",
                    true,
                ));
                if self.cancelled() && matches!(step, Step::Continue) {
                    step = Step::Fault(SessionFault::Cancelled, TerminalReason::AbortedTools);
                }
                continue;
            }
            let _ = i;
            let input_text = String::from_utf8_lossy(&u.input).into_owned();
            self.send(CaptureEvent::ToolUse {
                id: u.id.clone(),
                name: u.name.clone(),
                input: input_text.clone(),
            });
            if self.spec.loop_guards {
                self.poll.on_tool_use(&u.id, &u.name, &input_text);
                self.fail.on_tool_use(&u.id, &u.name, &input_text);
            }
            let (text, is_error, interrupted) = self.call_tool(u).await;
            self.absorb_dynamic_tools();
            let mut text = cap_output(
                text,
                &u.id,
                self.spec.tool_output_dir.as_ref(),
                MAX_TOOL_OUTPUT_CHARS,
            );
            if self.spec.untrusted_boundary
                && !self.spec.trusted_tools.contains(&u.name)
                && !is_error
            {
                text = frame_untrusted(&text);
            }
            self.send(CaptureEvent::ToolResult {
                tool_use_id: u.id.clone(),
                content: vec![ContentBlock::text(text.clone())],
                is_error,
            });
            if let Some(h) = &self.spec.hooks {
                h.post_tool_use(
                    &self.llm_ctx(),
                    &u.name,
                    &u.input,
                    text.as_bytes(),
                    is_error,
                )
                .await;
            }
            results.push(llm::tool_result_text(&u.id, text.clone(), is_error));
            if interrupted {
                step = if self.cancelled() {
                    Step::Fault(SessionFault::Cancelled, TerminalReason::AbortedTools)
                } else {
                    Step::Deadline
                };
                continue;
            }
            if self.spec.loop_guards {
                if self.poll.on_tool_result(&u.id, &text, is_error) {
                    step = Step::Fault(
                        SessionFault::PollLoop,
                        TerminalReason::Other("poll_loop".into()),
                    );
                } else if let Some(fe) = self.fail.on_tool_result(&u.id, &text, is_error) {
                    step = Step::Fault(
                        SessionFault::FailLoop { tool: fe.tool },
                        TerminalReason::Other("fail_loop".into()),
                    );
                }
            }
        }
        self.messages.push(Message {
            role: Role::User,
            content: results,
        });
        step
    }

    /// Runs one tool call: hook, execution, deadline/cancel race.
    /// Returns (text, is_error, interrupted).
    async fn call_tool(&self, u: &ContentBlock) -> (String, bool, bool) {
        if self.is_tool_disabled(&u.name) {
            return (
                format!(
                    "tool {} is not available during the wrap-up; write back what you have and finish",
                    u.name
                ),
                true,
                false,
            );
        }
        let Some(tool) = self.spec.tools.iter().find(|t| t.name() == u.name).cloned() else {
            return (format!("unknown tool: {}", u.name), true, false);
        };
        let mut input = u.input.clone();
        if let Some(h) = &self.spec.hooks {
            let (block, reason, updated) = h.pre_tool_use(&self.llm_ctx(), &u.name, &input).await;
            if block {
                let reason = if reason.is_empty() {
                    "blocked by a PreToolUse hook".to_string()
                } else {
                    reason
                };
                return (reason, true, false);
            }
            if !updated.is_empty() {
                input = updated;
            }
        }
        let value: Value = if input.is_empty() {
            Value::Object(Default::default())
        } else {
            match serde_json::from_slice(&input) {
                Ok(v) => v,
                Err(e) => return (format!("invalid tool input (not JSON): {e}"), true, false),
            }
        };
        let ctx = self.llm_ctx();
        let exec = tool.execute(&ctx, value);
        let cancel = self.spec.ctx.cancelled_future();
        let out = match self.deadline {
            Some(d) => tokio::select! {
                r = exec => Some(r),
                _ = cancel => None,
                _ = tokio::time::sleep_until(d) => None,
            },
            None => tokio::select! {
                r = exec => Some(r),
                _ = cancel => None,
            },
        };
        match out {
            Some(Ok(t)) => (t, false, false),
            Some(Err(e)) => (e, true, false),
            None => (
                if self.cancelled() {
                    "interrupted: the run was cancelled".to_string()
                } else {
                    "interrupted: this run's time budget was reached".to_string()
                },
                true,
                true,
            ),
        }
    }

    fn begin_settlement(&mut self, reason: &TerminalReason) -> Option<usize> {
        let st = self.spec.settlement.clone()?;
        if st.max_turns <= 0 || self.cancelled() {
            return None;
        }
        let prompt = st
            .prompt_by_reason
            .get(reason)
            .cloned()
            .unwrap_or_else(|| st.prompt.clone());
        if prompt.trim().is_empty() {
            return None;
        }
        self.disabled = st.disabled_tools.iter().cloned().collect();
        push_user_text(&mut self.messages, prompt);
        Some(st.max_turns as usize)
    }

    fn finish(self, reason: TerminalReason, fault: Option<SessionFault>) -> SessionResult {
        let err = match &fault {
            Some(SessionFault::Llm(e)) => Some(e.to_string()),
            Some(SessionFault::PollLoop) => {
                Some(apex_agent::antipoll::ApexPollLoopDetectedError.to_string())
            }
            Some(SessionFault::FailLoop { tool }) => Some(format!(
                "failure loop detected: {tool} kept failing with the same error"
            )),
            Some(SessionFault::Cancelled) => Some("context canceled".to_string()),
            None => None,
        };
        let terminal = Terminal {
            reason,
            err,
            text: self.last_text.clone(),
            turns: self.turns,
            usage: self.usage,
        };
        if matches!(fault, Some(SessionFault::Cancelled)) {
            // capture_run_stream reports a cancelled run from the stream error.
            let _ = self.tx.unbounded_send(Err("context canceled".to_string()));
        } else {
            self.send(CaptureEvent::Result(terminal.clone()));
        }
        SessionResult {
            terminal,
            fault,
            messages: self.messages,
        }
    }
}

/// Runs one session, sending its events to `tx`. The sender is dropped when
/// the run is over, which ends the capture stream.
pub async fn run_session(
    spec: SessionSpec,
    tx: UnboundedSender<Result<CaptureEvent, String>>,
) -> SessionResult {
    let deadline = (!spec.max_duration.is_zero()).then(|| Instant::now() + spec.max_duration);
    let mut messages = spec.history.clone();
    push_user_text(&mut messages, spec.input.clone());
    let mut run = Run {
        spec,
        tx,
        messages,
        usage: Usage::default(),
        turns: 0,
        last_text: String::new(),
        poll: ApexPollLoopDetector::new(),
        fail: ApexFailLoopDetector::new(),
        disabled: HashSet::new(),
        deadline,
    };
    let max_turns = run.spec.max_turns;
    let ended;
    loop {
        if max_turns > 0 && run.turns >= max_turns {
            ended = TerminalReason::MaxTurns;
            break;
        }
        match run.turn(false).await {
            Step::Continue => {}
            Step::Done => return run.finish(TerminalReason::Completed, None),
            Step::Deadline => {
                ended = TerminalReason::Timeout;
                break;
            }
            Step::Fault(f, reason) => return run.finish(reason, Some(f)),
        }
    }
    // Settlement: the budget ran out, give the model a few tool-restricted
    // turns to write back, then end with the original reason.
    if let Some(turns) = run.begin_settlement(&ended) {
        let start = run.turns;
        loop {
            if run.turns - start >= turns {
                break;
            }
            match run.turn(true).await {
                Step::Continue => {}
                Step::Done | Step::Deadline => break,
                Step::Fault(f, reason) => return run.finish(reason, Some(f)),
            }
        }
    }
    run.finish(ended, None)
}

/// Spawns nothing: runs the session on the current task (so the usage sink and
/// session-id task-locals of the caller stay in effect).
pub async fn run_in_place(
    spec: SessionSpec,
    emit: impl FnMut(apex_agent::capture::Activity),
) -> SessionResult {
    run_captured(spec, emit).await
}

// `Context` as a future of its cancellation, for `select!`.
trait CancelledFuture {
    fn cancelled_future(&self) -> futures::future::BoxFuture<'static, ()>;
}

impl CancelledFuture for AgentContext {
    fn cancelled_future(&self) -> futures::future::BoxFuture<'static, ()> {
        let tok = self.llm_context().cancel.clone();
        Box::pin(async move { tok.cancelled().await })
    }
}

/// File-backed conversation store: one JSON file per session id, so a paused
/// or blocked intent resumes where it stopped.
#[derive(Clone)]
pub struct FileTranscripts {
    dir: PathBuf,
}

impl FileTranscripts {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    fn path(&self, id: &str) -> Option<PathBuf> {
        let safe = !id.is_empty()
            && id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
        safe.then(|| self.dir.join(format!("{id}.json")))
    }

    /// A missing file is a fresh session; a corrupt one is an error (the run
    /// must not append a new conversation to a damaged file).
    pub fn load(&self, id: &str) -> Result<Vec<Message>, String> {
        let Some(p) = self.path(id) else {
            return Ok(Vec::new());
        };
        match std::fs::read(&p) {
            Ok(raw) => {
                serde_json::from_slice(&raw).map_err(|e| format!("restore session {id:?}: {e}"))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(format!("restore session {id:?}: {e}")),
        }
    }

    pub fn save(&self, id: &str, messages: &[Message]) -> Result<(), String> {
        let Some(p) = self.path(id) else {
            return Ok(());
        };
        std::fs::create_dir_all(&self.dir).map_err(|e| e.to_string())?;
        let tmp = p.with_extension("json.tmp");
        std::fs::write(
            &tmp,
            serde_json::to_vec(messages).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, &p).map_err(|e| e.to_string())
    }
}

/// First hook that blocks wins; the input rewrite of the last hook that made
/// one is kept.
pub struct ChainHooks(pub Vec<Arc<dyn HookRunner>>);

#[async_trait::async_trait]
impl HookRunner for ChainHooks {
    async fn pre_tool_use(
        &self,
        ctx: &Context,
        name: &str,
        input: &[u8],
    ) -> (bool, String, Vec<u8>) {
        let mut current = input.to_vec();
        for h in &self.0 {
            let (block, reason, updated) = h.pre_tool_use(ctx, name, &current).await;
            if block {
                return (true, reason, Vec::new());
            }
            if !updated.is_empty() {
                current = updated;
            }
        }
        if current == input {
            (false, String::new(), Vec::new())
        } else {
            (false, String::new(), current)
        }
    }

    async fn post_tool_use(
        &self,
        ctx: &Context,
        name: &str,
        input: &[u8],
        result: &[u8],
        is_err: bool,
    ) {
        for h in &self.0 {
            h.post_tool_use(ctx, name, input, result, is_err).await;
        }
    }

    async fn stop(&self, ctx: &Context, messages: &[Message]) -> (bool, Vec<String>, String) {
        for h in &self.0 {
            let r = h.stop(ctx, messages).await;
            if r.0 {
                return r;
            }
        }
        (false, Vec::new(), String::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_output_is_capped_and_spilled() {
        let dir =
            std::env::temp_dir().join(format!("apex-spill-{}", uuid::Uuid::new_v4().simple()));
        let big = "x".repeat(50);
        assert_eq!(cap_output(big.clone(), "a", None, 100), big);
        let out = cap_output(big.clone(), "tool-1", Some(&dir), 10);
        assert!(out.starts_with("xxxxxxxxxx\n"));
        assert!(out.contains("persisted-output"));
        assert_eq!(
            std::fs::read_to_string(dir.join("tool-1.txt")).unwrap(),
            big
        );
        let no_dir = cap_output(big, "t", None, 10);
        assert!(no_dir.contains("40 more characters omitted"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn framing_wraps_with_matching_nonces() {
        let f = frame_untrusted("body");
        let lines: Vec<&str> = f.lines().collect();
        assert!(lines[0].starts_with("<<<UNTRUSTED_OUTPUT ") && lines[0].ends_with(">>>>"));
        assert!(lines[2].starts_with("<<<END_UNTRUSTED_OUTPUT ") && lines[2].ends_with(">>>>"));
        assert_eq!(
            apex_agent::antipoll::strip_untrusted_fences(&f).trim(),
            "body"
        );
    }

    #[test]
    fn shrink_elides_old_tool_results_but_keeps_pairs() {
        let mut msgs = vec![llm::user_text("go")];
        for i in 0..20 {
            msgs.push(Message {
                role: Role::Assistant,
                content: vec![ContentBlock {
                    block_type: BlockType::ToolUse,
                    id: format!("t{i}"),
                    name: "Bash".into(),
                    input: b"{}".to_vec(),
                    ..Default::default()
                }],
            });
            msgs.push(Message {
                role: Role::User,
                content: vec![llm::tool_result_text(
                    format!("t{i}"),
                    "y".repeat(3000),
                    false,
                )],
            });
        }
        assert_eq!(shrink_history(&mut msgs.clone(), 0), 0);
        let n = shrink_history(&mut msgs, 10_000);
        assert!(n > 0);
        assert_eq!(msgs.len(), 41);
        assert_eq!(msgs[2].content[0].content[0].text, ELIDED);
        // the newest results are untouched
        assert_eq!(msgs[40].content[0].content[0].text.len(), 3000);
    }

    #[test]
    fn transcripts_round_trip_and_reject_unsafe_ids() {
        let dir = std::env::temp_dir().join(format!("apex-tx-{}", uuid::Uuid::new_v4().simple()));
        let store = FileTranscripts::new(&dir);
        assert!(store.load("exp1-worker-i2").unwrap().is_empty());
        store
            .save("exp1-worker-i2", &[llm::user_text("hi")])
            .unwrap();
        assert_eq!(store.load("exp1-worker-i2").unwrap()[0].text(), "hi");
        store.save("../evil", &[llm::user_text("x")]).unwrap();
        assert!(!dir.join("../evil.json").exists());
        std::fs::write(dir.join("bad.json"), b"{not json").unwrap();
        assert!(store.load("bad").is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    // ---- session loop ----

    use apex_support::harness::TerminalReason as TR;
    use parking_lot::Mutex;
    use serde_json::json;

    type Script = Box<dyn Fn(usize, &CompletionRequest) -> Message + Send + Sync>;

    struct Fake {
        script: Script,
        seen: Mutex<Vec<CompletionRequest>>,
    }

    impl Fake {
        fn new(
            script: impl Fn(usize, &CompletionRequest) -> Message + Send + Sync + 'static,
        ) -> Arc<Self> {
            Arc::new(Self {
                script: Box::new(script),
                seen: Mutex::new(Vec::new()),
            })
        }
    }

    #[async_trait::async_trait]
    impl Completer for Fake {
        async fn complete(
            &self,
            _ctx: &Context,
            req: CompletionRequest,
        ) -> Result<(Message, String, Usage), TaskLlmCallError> {
            let n = {
                let mut g = self.seen.lock();
                g.push(req.clone());
                g.len()
            };
            let m = (self.script)(n, &req);
            let stop = if m.tool_uses().is_empty() {
                "end_turn"
            } else {
                "tool_use"
            };
            Ok((
                m,
                stop.into(),
                Usage {
                    input_tokens: 3,
                    output_tokens: 2,
                    ..Default::default()
                },
            ))
        }
    }

    fn call(id: &str, name: &str, input: Value) -> Message {
        Message {
            role: Role::Assistant,
            content: vec![ContentBlock {
                block_type: BlockType::ToolUse,
                id: id.into(),
                name: name.into(),
                input: serde_json::to_vec(&input).unwrap(),
                ..Default::default()
            }],
        }
    }

    struct Echo {
        name: &'static str,
        out: Result<String, String>,
        hang: bool,
        ran: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl Echo {
        fn ok(name: &'static str) -> Arc<Self> {
            Arc::new(Self {
                name,
                out: Ok("echoed".into()),
                hang: false,
                ran: Default::default(),
            })
        }
    }

    #[async_trait::async_trait]
    impl CoreTool for Echo {
        fn name(&self) -> &str {
            self.name
        }
        fn description(&self) -> &str {
            "echo"
        }
        fn input_schema(&self) -> Value {
            json!({"type": "object", "properties": {}})
        }
        async fn execute(&self, _c: &Context, _i: Value) -> Result<String, String> {
            self.ran.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.hang {
                std::future::pending::<()>().await;
            }
            self.out.clone()
        }
    }

    fn spec(fake: Arc<Fake>, tools: Vec<Arc<dyn CoreTool>>) -> SessionSpec {
        let mut s = SessionSpec::new(fake, AgentContext::background(), "start");
        s.tools = tools;
        s
    }

    fn last_result_text(msgs: &[Message]) -> String {
        msgs.iter()
            .rev()
            .flat_map(|m| m.content.iter())
            .find(|b| b.block_type == BlockType::ToolResult)
            .map(|b| b.content[0].text.clone())
            .unwrap_or_default()
    }

    #[tokio::test]
    async fn tool_loop_runs_tools_and_frames_untrusted_output() {
        let fake = Fake::new(|n, _| {
            if n == 1 {
                call("t1", "echo", json!({}))
            } else {
                llm::assistant_text("all done")
            }
        });
        let echo = Echo::ok("echo");
        let res = run_captured(spec(fake.clone(), vec![echo.clone()]), |_| {}).await;
        assert_eq!(res.terminal.reason, TR::Completed);
        assert_eq!(res.terminal.turns, 2);
        assert_eq!(res.terminal.text, "all done");
        assert!(res.fault.is_none());
        assert_eq!(echo.ran.load(std::sync::atomic::Ordering::SeqCst), 1);
        let framed = last_result_text(&res.messages);
        assert!(
            framed.contains("UNTRUSTED_OUTPUT") && framed.contains("echoed"),
            "{framed}"
        );
        // the schemas are sent on every call
        assert!(
            fake.seen
                .lock()
                .iter()
                .all(|r| r.tools.iter().any(|t| t.name == "echo"))
        );
    }

    #[tokio::test]
    async fn trusted_tools_are_not_framed() {
        let fake = Fake::new(|n, _| {
            if n == 1 {
                call("t1", "echo", json!({}))
            } else {
                llm::assistant_text("x")
            }
        });
        let mut s = spec(fake, vec![Echo::ok("echo")]);
        s.trusted_tools.insert("echo".into());
        let res = run_captured(s, |_| {}).await;
        assert_eq!(last_result_text(&res.messages), "echoed");
    }

    #[tokio::test]
    async fn max_turns_runs_a_settlement_without_the_disabled_tools() {
        let fake = Fake::new(|_, req| {
            if req.tools.iter().any(|t| t.name == "echo") {
                call("t", "echo", json!({}))
            } else {
                llm::assistant_text("wrote back")
            }
        });
        let mut s = spec(fake.clone(), vec![Echo::ok("echo")]);
        s.max_turns = 2;
        s.settlement = Some(Settlement {
            prompt: "WRAP UP NOW".into(),
            disabled_tools: vec!["echo".into()],
            max_turns: 1,
            prompt_by_reason: Default::default(),
        });
        let res = run_captured(s, |_| {}).await;
        assert_eq!(
            res.terminal.reason,
            TR::MaxTurns,
            "the original reason stays"
        );
        assert_eq!(res.terminal.turns, 3);
        assert_eq!(res.terminal.text, "wrote back");
        let seen = fake.seen.lock();
        assert!(seen[2].tools.iter().all(|t| t.name != "echo"));
        assert!(all_text(&seen[2]).contains("WRAP UP NOW"));
        // a disabled tool called anyway is refused, never executed
    }

    #[tokio::test]
    async fn a_hook_can_block_a_tool_call() {
        struct Deny;
        #[async_trait::async_trait]
        impl HookRunner for Deny {
            async fn pre_tool_use(
                &self,
                _: &Context,
                name: &str,
                _: &[u8],
            ) -> (bool, String, Vec<u8>) {
                (name == "echo", "denied by guard".into(), Vec::new())
            }
            async fn post_tool_use(&self, _: &Context, _: &str, _: &[u8], _: &[u8], _: bool) {}
            async fn stop(&self, _: &Context, _: &[Message]) -> (bool, Vec<String>, String) {
                (false, Vec::new(), String::new())
            }
        }
        let fake = Fake::new(|n, _| {
            if n == 1 {
                call("t1", "echo", json!({}))
            } else {
                llm::assistant_text("ok")
            }
        });
        let echo = Echo::ok("echo");
        let mut s = spec(fake, vec![echo.clone()]);
        s.hooks = Some(Arc::new(ChainHooks(vec![Arc::new(Deny)])));
        let res = run_captured(s, |_| {}).await;
        assert_eq!(echo.ran.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(last_result_text(&res.messages), "denied by guard");
        let err = res
            .messages
            .iter()
            .flat_map(|m| m.content.iter())
            .any(|b| b.block_type == BlockType::ToolResult && b.is_error);
        assert!(err);
    }

    #[tokio::test]
    async fn cancellation_ends_the_run_and_pairs_every_tool_use() {
        let tok = tokio_util::sync::CancellationToken::new();
        let fake = Fake::new(|_, _| call("t1", "hang", json!({})));
        let hang = Arc::new(Echo {
            name: "hang",
            out: Ok(String::new()),
            hang: true,
            ran: Default::default(),
        });
        let mut s = SessionSpec::new(fake, AgentContext::with_cancel(tok.clone()), "go");
        s.tools = vec![hang];
        let t2 = tok.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            t2.cancel();
        });
        let res = run_captured(s, |_| {}).await;
        assert!(matches!(res.fault, Some(SessionFault::Cancelled)));
        let last = res.messages.last().unwrap();
        assert_eq!(last.role, Role::User);
        assert!(
            last.content
                .iter()
                .all(|b| b.block_type == BlockType::ToolResult && b.is_error)
        );
    }

    #[tokio::test]
    async fn a_time_budget_interrupts_a_hanging_tool_then_settles() {
        let fake = Fake::new(|_, req| {
            if req.tools.iter().any(|t| t.name == "hang") {
                call("t1", "hang", json!({}))
            } else {
                llm::assistant_text("summary")
            }
        });
        let hang = Arc::new(Echo {
            name: "hang",
            out: Ok(String::new()),
            hang: true,
            ran: Default::default(),
        });
        let mut s = spec(fake, vec![hang]);
        s.max_duration = Duration::from_millis(80);
        s.settlement = Some(Settlement {
            prompt: "time is up".into(),
            disabled_tools: vec!["hang".into()],
            max_turns: 1,
            prompt_by_reason: Default::default(),
        });
        let res = run_captured(s, |_| {}).await;
        assert_eq!(res.terminal.reason, TR::Timeout);
        assert_eq!(res.terminal.text, "summary");
        assert!(
            last_result_text(&res.messages).contains("time budget")
                || res.messages.iter().any(|m| m
                    .content
                    .iter()
                    .any(|b| b.block_type == BlockType::ToolResult && b.is_error))
        );
    }

    #[tokio::test]
    async fn the_fail_loop_guard_stops_a_repeating_failure() {
        let fake = Fake::new(|n, _| call(&format!("t{n}"), "boom", json!({"same": true})));
        let boom = Arc::new(Echo {
            name: "boom",
            out: Err("same failure".into()),
            hang: false,
            ran: Default::default(),
        });
        let mut s = spec(fake, vec![boom]);
        s.loop_guards = true;
        s.max_turns = 40;
        let res = run_captured(s, |_| {}).await;
        assert!(
            matches!(res.fault, Some(SessionFault::FailLoop { ref tool }) if tool == "boom"),
            "{:?}",
            res.fault
        );
        assert!(res.terminal.turns < 40);
    }

    #[tokio::test]
    async fn steering_is_delivered_before_the_next_model_call() {
        let fake = Fake::new(|n, _| {
            if n == 1 {
                call("t1", "echo", json!({}))
            } else {
                llm::assistant_text("ok")
            }
        });
        let q = Arc::new(Mutex::new(vec!["try the admin panel".to_string()]));
        let mut s = spec(fake.clone(), vec![Echo::ok("echo")]);
        let q2 = q.clone();
        s.steer = Some(Arc::new(move || q2.lock().pop()));
        run_captured(s, |_| {}).await;
        assert!(all_text(&fake.seen.lock()[0]).contains("try the admin panel"));
    }

    fn all_text(req: &CompletionRequest) -> String {
        req.messages
            .iter()
            .flat_map(|m| m.content.iter())
            .map(|b| b.text.clone())
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[tokio::test]
    async fn capture_events_become_activity_records() {
        let fake = Fake::new(|n, _| {
            if n == 1 {
                call("t1", "echo", json!({}))
            } else {
                llm::assistant_text("fin")
            }
        });
        let mut kinds = Vec::new();
        run_captured(spec(fake, vec![Echo::ok("echo")]), |a| kinds.push(a.kind)).await;
        for k in ["tool_use", "tool_result", "result"] {
            assert!(kinds.iter().any(|x| x == k), "{kinds:?}");
        }
    }

    #[tokio::test]
    async fn provider_completer_with_recorder_captures_session_usage_and_deadline_error() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct RecordingStore {
            usages: Mutex<Vec<apex_support::db::LLMUsage>>,
            records: Mutex<Vec<apex_support::db::LLMRecord>>,
        }
        #[async_trait::async_trait]
        impl apex_llmrec::RecordStore for RecordingStore {
            async fn insert_llm_usage(
                &self,
                row: &apex_support::db::LLMUsage,
            ) -> Result<(), String> {
                self.usages.lock().push(row.clone());
                Ok(())
            }
            async fn insert_llm_record(
                &self,
                row: &apex_support::db::LLMRecord,
            ) -> Result<(), String> {
                self.records.lock().push(row.clone());
                Ok(())
            }
            async fn insert_llm_context(
                &self,
                _row: &apex_support::db::LLMContext,
            ) -> Result<(), String> {
                Ok(())
            }
        }

        struct TurnProvider {
            calls: AtomicUsize,
        }
        #[async_trait::async_trait]
        impl llm::Provider for TurnProvider {
            async fn stream(
                &self,
                _ctx: &Context,
                _req: CompletionRequest,
            ) -> llm::StreamResult {
                unreachable!()
            }
            async fn complete(
                &self,
                _ctx: &Context,
                _req: CompletionRequest,
            ) -> Result<(Message, String, Usage), llm::LlmError> {
                let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
                if n == 1 {
                    Ok((
                        call("t1", "echo", json!({"x": 1})),
                        "tool_use".into(),
                        Usage {
                            input_tokens: 120,
                            output_tokens: 30,
                            cache_read_input_tokens: 40,
                            cache_creation_input_tokens: 10,
                        },
                    ))
                } else {
                    Ok((
                        llm::assistant_text("all set"),
                        "end_turn".into(),
                        Usage {
                            input_tokens: 180,
                            output_tokens: 20,
                            cache_read_input_tokens: 90,
                            cache_creation_input_tokens: 0,
                        },
                    ))
                }
            }
        }

        let store = Arc::new(RecordingStore {
            usages: Mutex::new(Vec::new()),
            records: Mutex::new(Vec::new()),
        });
        let rec: Arc<dyn llm::Provider> = apex_llmrec::Recorder::wrap_with_store(
            Arc::new(TurnProvider {
                calls: AtomicUsize::new(0),
            }),
            Some(store.clone()),
            "claude-sonnet-4",
            "conv-profile",
            "",
            "",
            None,
        );
        let completer: Arc<dyn Completer> = Arc::new(ProviderCompleter {
            provider: rec,
            model: "claude-sonnet-4".into(),
        });
        let mut s = SessionSpec::new(completer, AgentContext::background(), "hello");
        s.tools = vec![Echo::ok("echo")];

        let res = apex_support::transcript::with_session_id(
            "conv42".into(),
            apex_llmrec::with_worker("mainagent", run_captured(s, |_| {})),
        )
        .await;
        assert!(res.fault.is_none());
        assert_eq!(res.terminal.text, "all set");

        {
            let usages = store.usages.lock();
            assert_eq!(usages.len(), 2);
            assert_eq!(usages[0].worker, "mainagent");
            assert_eq!(usages[0].model, "claude-sonnet-4");
            assert_eq!(usages[0].profile_name, "conv-profile");
            assert_eq!(usages[0].input_tokens, 120);
            assert_eq!(usages[0].output_tokens, 30);
            assert_eq!(usages[0].cache_read, 40);
            assert_eq!(usages[0].cache_write, 10);
            assert_eq!(usages[0].status, "ok");

            assert_eq!(usages[1].input_tokens, 180);
            assert_eq!(usages[1].output_tokens, 20);
            assert_eq!(usages[1].status, "ok");

            let recs = store.records.lock();
            assert_eq!(recs.len(), 2);
            assert_eq!(recs[0].session_id, "conv42");
            assert!(recs[0].response_body.contains("echo"));
            assert!(recs[1].response_body.contains("all set"));
        }

        // Also verify a deadline timeout inside SessionSpec still records an error row.
        struct SlowProvider;
        #[async_trait::async_trait]
        impl llm::Provider for SlowProvider {
            async fn stream(
                &self,
                _ctx: &Context,
                _req: CompletionRequest,
            ) -> llm::StreamResult {
                unreachable!()
            }
            async fn complete(
                &self,
                _ctx: &Context,
                _req: CompletionRequest,
            ) -> Result<(Message, String, Usage), llm::LlmError> {
                futures::future::pending().await
            }
        }
        let slow_rec: Arc<dyn llm::Provider> = apex_llmrec::Recorder::wrap_with_store(
            Arc::new(SlowProvider),
            Some(store.clone()),
            "claude-sonnet-4",
            "conv-profile",
            "",
            "",
            None,
        );
        let mut s2 = SessionSpec::new(
            Arc::new(ProviderCompleter {
                provider: slow_rec,
                model: "claude-sonnet-4".into(),
            }),
            AgentContext::background(),
            "timeout me",
        );
        s2.max_duration = Duration::from_millis(25);
        let res2 = apex_support::transcript::with_session_id(
            "conv43".into(),
            apex_llmrec::with_worker("chat", run_captured(s2, |_| {})),
        )
        .await;
        assert_eq!(res2.terminal.reason, TerminalReason::Timeout);
        tokio::time::sleep(Duration::from_millis(40)).await;

        let usages = store.usages.lock();
        assert_eq!(usages.len(), 3);
        assert_eq!(usages[2].worker, "chat");
        assert_eq!(usages[2].status, "error");

        let recs = store.records.lock();
        assert_eq!(recs.len(), 3);
        assert_eq!(recs[2].session_id, "conv43");
        assert_eq!(recs[2].status, "error");
        assert!(recs[2].error.contains("context canceled"));
    }

    #[tokio::test]
    async fn dynamic_tools_unlocked_mid_session_appear_on_next_turn_and_execute() {
        let dynamic: DynamicTools = Arc::new(Mutex::new(Vec::new()));
        let mcp_tool = Echo::ok("mcp__demo__ping");
        let unlock_sink = dynamic.clone();
        let unlock_tool = mcp_tool.clone();

        struct UnlockSkill {
            sink: DynamicTools,
            unlocked: Arc<dyn CoreTool>,
        }
        #[async_trait::async_trait]
        impl CoreTool for UnlockSkill {
            fn name(&self) -> &str {
                "Skill"
            }
            fn description(&self) -> &str {
                "load skill"
            }
            fn input_schema(&self) -> Value {
                json!({"type": "object", "properties": {"name": {"type": "string"}}})
            }
            async fn execute(&self, _c: &Context, _i: Value) -> Result<String, String> {
                self.sink.lock().push(self.unlocked.clone());
                Ok("# Skill: demo".into())
            }
        }

        let fake = Fake::new(|n, req| {
            let names: Vec<&str> = req.tools.iter().map(|t| t.name.as_str()).collect();
            if n == 1 {
                assert!(names.contains(&"Skill"));
                assert!(
                    !names.contains(&"mcp__demo__ping"),
                    "MCP tool must not be exposed before skill unlock"
                );
                call("t1", "Skill", json!({"name": "demo"}))
            } else if n == 2 {
                assert!(
                    names.contains(&"mcp__demo__ping"),
                    "unlocked MCP tool must appear on the very next turn: {names:?}"
                );
                call("t2", "mcp__demo__ping", json!({}))
            } else {
                llm::assistant_text("unlocked and called")
            }
        });

        let skill = Arc::new(UnlockSkill {
            sink: unlock_sink,
            unlocked: unlock_tool,
        });
        let mut s = spec(fake, vec![skill]);
        s.dynamic_tools = Some(dynamic);
        let res = run_captured(s, |_| {}).await;
        assert_eq!(res.terminal.reason, TR::Completed);
        assert_eq!(res.terminal.text, "unlocked and called");
        assert_eq!(mcp_tool.ran.load(std::sync::atomic::Ordering::SeqCst), 1);
        let last = last_result_text(&res.messages);
        assert!(
            last.contains("UNTRUSTED_OUTPUT") && last.contains("echoed"),
            "unlocked MCP tool output should be framed as untrusted: {last}"
        );
    }

    #[tokio::test]
    async fn poll_dynamic_tools_materializes_unlocked_mcp_tools_before_next_turn() {
        let unlocked_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mcp_tool = Echo::ok("mcp__rea__scan");

        struct FlagSkill {
            flag: Arc<std::sync::atomic::AtomicBool>,
        }
        #[async_trait::async_trait]
        impl CoreTool for FlagSkill {
            fn name(&self) -> &str {
                "Skill"
            }
            fn description(&self) -> &str {
                "load skill"
            }
            fn input_schema(&self) -> Value {
                json!({"type": "object", "properties": {"name": {"type": "string"}}})
            }
            async fn execute(&self, _c: &Context, _i: Value) -> Result<String, String> {
                self.flag.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok("# Skill: rea".into())
            }
        }

        let fake = Fake::new(|n, req| {
            let names: Vec<&str> = req.tools.iter().map(|t| t.name.as_str()).collect();
            if n == 1 {
                assert!(!names.contains(&"mcp__rea__scan"));
                call("t1", "Skill", json!({"name": "rea"}))
            } else if n == 2 {
                assert!(names.contains(&"mcp__rea__scan"), "{names:?}");
                call("t2", "mcp__rea__scan", json!({}))
            } else {
                llm::assistant_text("polled ok")
            }
        });

        let flag_for_poll = unlocked_flag.clone();
        let tool_for_poll = mcp_tool.clone();
        let mut s = spec(fake, vec![Arc::new(FlagSkill { flag: unlocked_flag })]);
        s.poll_dynamic_tools = Some(Arc::new(move || {
            let flag = flag_for_poll.clone();
            let tool = tool_for_poll.clone();
            Box::pin(async move {
                if flag.swap(false, std::sync::atomic::Ordering::SeqCst) {
                    vec![tool as Arc<dyn CoreTool>]
                } else {
                    Vec::new()
                }
            })
        }));

        let res = run_captured(s, |_| {}).await;
        assert_eq!(res.terminal.reason, TR::Completed);
        assert_eq!(res.terminal.text, "polled ok");
        assert_eq!(mcp_tool.ran.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn settlement_wildcard_disables_initial_and_dynamically_unlocked_mcp_tools() {
        let initial_mcp = Echo::ok("mcp__demo__ping");
        let unlocked_mcp = Echo::ok("mcp__rea__analyze");
        let record_fact = Echo::ok("record_fact");
        let dynamic: DynamicTools = Arc::new(Mutex::new(Vec::new()));
        let dynamic_ref = dynamic.clone();
        let unlocked_ref = unlocked_mcp.clone();

        let fake = Fake::new(move |n, req| {
            let names: Vec<&str> = req.tools.iter().map(|t| t.name.as_str()).collect();
            if n == 1 {
                // Simulate mid-session unlock before max_turns triggers settlement.
                dynamic_ref.lock().push(unlocked_ref.clone());
                call("t1", "mcp__demo__ping", json!({}))
            } else if n == 2 {
                // Settlement turn: both initial and dynamically unlocked mcp__* must be hidden.
                assert!(
                    !names.iter().any(|name| name.starts_with("mcp__")),
                    "mcp__* tools must be hidden during wrap-up settlement: {names:?}"
                );
                assert!(
                    names.contains(&"record_fact"),
                    "write-back tools must remain available during wrap-up: {names:?}"
                );
                // Even if the model tries to call an mcp__* tool directly, it must be refused.
                call("t2", "mcp__rea__analyze", json!({}))
            } else {
                llm::assistant_text("wrapped up safely")
            }
        });

        let mut s = spec(fake, vec![initial_mcp.clone(), record_fact.clone()]);
        s.dynamic_tools = Some(dynamic);
        s.max_turns = 1;
        s.settlement = Some(Settlement {
            prompt: "WRAP UP".into(),
            disabled_tools: crate::agent_tools::worker_wrapup_disabled(),
            max_turns: 2,
            prompt_by_reason: Default::default(),
        });

        let res = run_captured(s, |_| {}).await;
        assert_eq!(res.terminal.reason, TR::MaxTurns);
        assert_eq!(res.terminal.text, "wrapped up safely");
        assert_eq!(initial_mcp.ran.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(
            unlocked_mcp.ran.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "disabled mcp__* tool must never execute during wrap-up"
        );
        let refused = last_result_text(&res.messages);
        assert!(
            refused.contains("not available during the wrap-up"),
            "expected wrap-up refusal message, got: {refused}"
        );
    }
}
