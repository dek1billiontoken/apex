//! Per-task LLM routing: profile-chain failover, same-provider retries and
//! breaker-health reporting (Go `server/task_llm.go`).
//!
//! A task may carry an ordered chain of LLM profiles. Calls go to the active
//! head; a quota-exhausted answer (or a streak of plain failures) advances the
//! chain in the database and the logical call is replayed on the next profile
//! unless output already reached the caller.
//!
//! The pieces that depend on the server's live LLM configuration (agent
//! bindings, the global provider, provider construction) sit behind
//! [`TaskLlmSource`]; the rest (stream/complete routing, retry policy, failure
//! streaks, audit records) is self-contained.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use apex_agent::provider::{ProviderConfig, RetryConfig, is_quota_exhausted_message};
use apex_db::DB;
use apex_db::exploration::Activity;
use apex_db::task_context::TaskLLMTransition;
use apex_llmpool::health::Registry;
use apex_support::llm::{
    CompletionRequest, Context, LlmError, Message, Provider, StreamEvent, StreamEventType,
    StreamResult, Usage,
};
use async_trait::async_trait;
use futures::stream::StreamExt;
use parking_lot::Mutex;
use serde::Serialize;
use serde_json::json;
use tracing::{info, warn};

use crate::engine_timeout::sleep_ctx;

// ---------------------------------------------------------------------------
// errors
// ---------------------------------------------------------------------------

/// An error the task router already handled (failover state persisted, or the
/// chain exhausted). Workers must not replay an intent on one of these.
#[derive(Debug, Clone)]
pub struct TaskLlmError {
    pub task_id: String,
    pub chain_exhausted: bool,
    pub cause: String,
}

impl fmt::Display for TaskLlmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.chain_exhausted {
            write!(
                f,
                "task {} LLM profile chain exhausted: {}",
                self.task_id, self.cause
            )
        } else {
            f.write_str(&self.cause)
        }
    }
}

impl std::error::Error for TaskLlmError {}

/// What a routed call can fail with.
#[derive(Debug, Clone)]
pub enum TaskLlmCallError {
    /// Handled by the task router (see [`TaskLlmError`]).
    Runtime(TaskLlmError),
    /// A provider error passed through unchanged.
    Llm(LlmError),
    /// Any other failure (selection, persistence).
    Other(String),
}

impl fmt::Display for TaskLlmCallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Runtime(e) => e.fmt(f),
            Self::Llm(e) => e.fmt(f),
            Self::Other(s) => f.write_str(s),
        }
    }
}

impl std::error::Error for TaskLlmCallError {}

impl From<LlmError> for TaskLlmCallError {
    fn from(e: LlmError) -> Self {
        Self::Llm(e)
    }
}

impl From<TaskLlmCallError> for LlmError {
    fn from(e: TaskLlmCallError) -> Self {
        match e {
            TaskLlmCallError::Llm(e) => e,
            other => LlmError::Other(other.to_string()),
        }
    }
}

pub fn is_task_llm_runtime_error(err: &TaskLlmCallError) -> bool {
    matches!(err, TaskLlmCallError::Runtime(_))
}

pub fn is_task_llm_chain_exhausted(err: &TaskLlmCallError) -> bool {
    matches!(err, TaskLlmCallError::Runtime(e) if e.chain_exhausted)
}

/// Intentionally strict. A generic 429, auth error, network failure, or 5xx
/// does not rotate providers; the response must explicitly identify quota,
/// credits, billing balance, or payment exhaustion.
pub fn is_quota_exhausted_error(err: &dyn fmt::Display) -> bool {
    is_quota_exhausted_message(&err.to_string())
}

// ---------------------------------------------------------------------------
// consecutive-failure escalation
// ---------------------------------------------------------------------------

/// Quota exhaustion already advances the chain, but a profile that keeps
/// failing with plain runtime errors (bad key, persistent 5xx, broken model
/// output) would otherwise burn the whole same-provider retry budget on every
/// call. After this many consecutive failed calls on the same chain profile
/// the chain advances exactly like a quota exhaust, carrying the true reason.
/// Deliberately escalation-only: no auto-downgrade.
pub const LLM_FAIL_STREAK_THRESHOLD: i32 = 3;

static LLM_FAIL_STREAKS: LazyLock<Mutex<HashMap<String, i32>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn llm_fail_key(task_id: &str, profile_id: i64) -> String {
    format!("{task_id}:{profile_id}")
}

/// Records one failed call on (task, profile) and reports whether the
/// escalation threshold was just reached. The streak resets when it fires and
/// on every success, so the counter tracks consecutive failures only.
pub fn note_llm_call_failure(task_id: &str, profile_id: i64) -> bool {
    let mut m = LLM_FAIL_STREAKS.lock();
    let k = llm_fail_key(task_id, profile_id);
    let n = m.entry(k.clone()).or_insert(0);
    *n += 1;
    if *n >= LLM_FAIL_STREAK_THRESHOLD {
        m.remove(&k); // armed and consumed - the next failure starts a fresh streak
        return true;
    }
    false
}

/// Clears every streak (the counter is process-global in-memory state).
pub fn reset_llm_fail_streaks_for_test() {
    LLM_FAIL_STREAKS.lock().clear();
}

pub fn reset_llm_fail_streak(task_id: &str, profile_id: i64) {
    LLM_FAIL_STREAKS
        .lock()
        .remove(&llm_fail_key(task_id, profile_id));
}

// ---------------------------------------------------------------------------
// per-run profile pin (#85 per-intent rotation)
// ---------------------------------------------------------------------------

const LLM_PROFILE_PIN_KEY: &str = "apex.server.llm_profile_pin";

/// Carries a per-run chain-head override through the call stack. The engine
/// sets it when launching a worker run; resolution stays within the task's
/// chain and never bypasses failover state.
pub fn with_llm_profile_pin(ctx: &Context, profile_id: i64) -> Context {
    ctx.with_value(LLM_PROFILE_PIN_KEY, profile_id)
}

pub fn llm_profile_pin_from(ctx: &Context) -> Option<i64> {
    ctx.get_value::<i64>(LLM_PROFILE_PIN_KEY)
}

pub fn parse_task_id(id: &str) -> Result<i64, String> {
    match id.parse::<i64>() {
        Ok(n) if n > 0 => Ok(n),
        _ => Err(format!("invalid task id {id:?}")),
    }
}

// ---------------------------------------------------------------------------
// selection and hooks
// ---------------------------------------------------------------------------

/// The provider one call runs on, and the chain position it came from.
#[derive(Clone)]
pub struct TaskLlmSelection {
    /// Non-zero only on the task-chain path: it decides whether a failure may
    /// advance the task's failover state (binding/global paths leave the chain
    /// untouched).
    pub profile_id: i64,
    /// The llm_profiles row whose breaker state the calls on this selection
    /// update. It equals `profile_id` on the task-chain path; a bound agent or
    /// the global provider carries its own id here while `profile_id` stays 0.
    /// 0 means "do not report": either there is no profile
    /// (environment-only configuration) or the provider is already the
    /// failover Pool, which updates the registry itself.
    pub health_profile_id: i64,
    /// Exploration graph id associated with the task (0 when none/unrelated).
    pub exploration_id: i64,
    pub revision: i64,
    pub provider: Arc<dyn Provider>,
    /// Retry parameters resolved for the profile selected this time (profile
    /// override -> global policy -> built-in default).
    pub retry: RetryConfig,
}

impl TaskLlmSelection {
    pub fn new(provider: Arc<dyn Provider>) -> Self {
        Self {
            profile_id: 0,
            health_profile_id: 0,
            exploration_id: 0,
            revision: 0,
            provider,
            retry: RetryConfig::default(),
        }
    }
}

/// The failover/exhaustion callbacks shared by stream and complete: how to
/// read the current profile selection, how to mark it quota exhausted, how to
/// emit a failover transition, and how to report breaker health for providers
/// that are not the failover Pool.
#[async_trait]
pub trait TaskLlmHooks: Send + Sync {
    async fn current(&self, ctx: &Context) -> Result<TaskLlmSelection, TaskLlmCallError>;

    /// Marks the selection's profile exhausted; `cause` is the reason text.
    async fn exhaust(
        &self,
        selection: &TaskLlmSelection,
        cause: &str,
    ) -> Result<TaskLLMTransition, String>;

    /// Called when `exhaust` advanced the chain; `cause` is the original error.
    async fn transition(
        &self,
        _selection: &TaskLlmSelection,
        _transition: &TaskLLMTransition,
        _cause: &str,
    ) {
    }

    /// Reports one physical provider attempt to the process-wide breaker.
    fn record_health(
        &self,
        _ctx: &Context,
        _profile_id: i64,
        _stream: bool,
        _committed: bool,
        _err: Option<&LlmError>,
    ) {
    }
}

/// The profile whose breaker state a call on this provider should update. It
/// is 0 when there is no profile, or when the provider is the failover Pool
/// (`pooled`), which records every member attempt itself.
pub fn health_id_for(pooled: bool, profile_id: i64) -> i64 {
    if profile_id == 0 || pooled {
        return 0;
    }
    profile_id
}

// ---------------------------------------------------------------------------
// retry policy
// ---------------------------------------------------------------------------

/// The default retry count against the same provider within the pre-commit
/// safe window. The SDK retries only the connection phase (before the 200);
/// once the stream starts, mid-stream drops / overloaded / in-stream 429 and
/// other transient faults bubble straight up with zero retries. As long as not
/// one token has been handed to the caller, replaying the exact same request
/// duplicates no model output or tool side effects, so this adds a
/// same-provider backoff retry layer to absorb such jitter before the whole
/// intent re-runs. Overridable by an LLM profile's retry overrides / the
/// global retry policy.
pub const SAME_PROVIDER_STREAM_RETRIES: i32 = 2;

/// Test switch: while non-zero the retry backoff is zero (a counter, so
/// overlapping tests do not turn it off under each other).
#[cfg(test)]
pub(crate) static ZERO_RETRY_BACKOFF: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// The default backoff before retry attempt `attempt` (0.5s, 1s..., capped at
/// 4s): the SDK's exponential ladder with a smaller cap so worker
/// wrap-up/cancellation responsiveness is not dragged out.
pub fn same_provider_retry_backoff(attempt: u32) -> Duration {
    #[cfg(test)]
    if ZERO_RETRY_BACKOFF.load(std::sync::atomic::Ordering::SeqCst) > 0 {
        return Duration::ZERO;
    }
    default_retry_backoff(attempt)
}

fn default_retry_backoff(attempt: u32) -> Duration {
    let factor = 1u32.checked_shl(attempt).unwrap_or(u32::MAX);
    Duration::from_millis(500)
        .saturating_mul(factor)
        .min(Duration::from_secs(4))
}

/// How long to wait before retry attempt N.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryBackoff {
    /// The built-in exponential ladder.
    Default,
    /// A configured fixed interval.
    Fixed(Duration),
}

impl RetryBackoff {
    pub fn wait(self, attempt: u32) -> Duration {
        match self {
            Self::Default => same_provider_retry_backoff(attempt),
            Self::Fixed(d) => d,
        }
    }
}

/// Resolves which same-provider retry parameters a call uses: a configured
/// count wins (negative = turn this retry layer off), a configured interval
/// swaps exponential backoff for a fixed interval, and with neither set it
/// stays identical to the built-in behavior.
pub fn same_provider_retry_policy(r: &RetryConfig) -> (u32, RetryBackoff) {
    let mut retries = SAME_PROVIDER_STREAM_RETRIES;
    let mut backoff = RetryBackoff::Default;
    if r.stream_attempts != 0 {
        retries = r.stream_attempts.max(0);
    }
    if r.stream_interval > Duration::ZERO {
        backoff = RetryBackoff::Fixed(r.stream_interval);
    }
    (retries as u32, backoff)
}

/// Decides whether a pre-commit failure is worth replaying on the same
/// provider. Transient transport breaks / provider overload / rate limiting
/// recover on their own and are safe to retry; these three are not:
/// - quota exhausted: left to profile failover, don't burn retries here
/// - context too long: replaying the same request is useless; the harness's
///   reactive compaction is the backstop
/// - deterministic 4xx rejection (400/401/403/404/422): every provider would
///   fail the same way
pub fn is_retryable_stream_error(err: &dyn fmt::Display) -> bool {
    if is_quota_exhausted_error(err) {
        return false;
    }
    let s = err.to_string().to_lowercase();
    if s.contains("too long")
        || s.contains("context length")
        || s.contains("context_length")
        || s.contains("maximum context")
        || s.contains("status 413")
    {
        return false;
    }
    for code in [
        "status 400",
        "status 401",
        "status 403",
        "status 404",
        "status 422",
    ] {
        if s.contains(code) {
            return false;
        }
    }
    // Everything else (transport reset/EOF/timeout, 408/429/5xx, in-stream
    // error events such as anthropic overloaded_error, etc.) is transient.
    true
}

/// Whether delivering `event` makes the attempt unreplayable. Signed
/// thinking is opaque output the model bound to this exact response, so a
/// thinking delta carrying a signature commits like text.
pub fn stream_event_commits_output(event: &StreamEvent) -> bool {
    match event.event_type {
        StreamEventType::TextDelta => !event.text.is_empty(),
        StreamEventType::ThinkingDelta => !event.thinking.is_empty() || !event.signature.is_empty(),
        StreamEventType::ToolInputJSON => !event.input_json.is_empty(),
        StreamEventType::ToolUseStart
        | StreamEventType::MessageDelta
        | StreamEventType::MessageStop => true,
        StreamEventType::MessageStart => false,
    }
}

/// The usage the buffered (uncommitted) events of one attempt reported. Only
/// message_start can be buffered: message_delta commits.
pub fn pending_usage(pending: &[StreamEvent]) -> Usage {
    let mut u = Usage::default();
    for ev in pending {
        if ev.event_type == StreamEventType::MessageStart
            && let Some(x) = ev.usage
        {
            u.add(x);
        }
    }
    u
}

// ---------------------------------------------------------------------------
// complete (non-streaming)
// ---------------------------------------------------------------------------

fn advanced_transition(t: &TaskLLMTransition) -> bool {
    t.advanced && !t.stale
}

fn chain_ended(t: &TaskLLMTransition) -> bool {
    !t.stale && t.next_profile_id.is_none()
}

fn escalation_cause(profile_id: i64, last: &dyn fmt::Display) -> String {
    format!(
        "profile #{profile_id} failed {LLM_FAIL_STREAK_THRESHOLD} consecutive calls (last: {last})"
    )
}

/// The non-streaming counterpart of [`stream_task_llm`]. A non-streaming call
/// is atomic - it never delivers partial output - so every failure is safe to
/// retry on the same provider or fail over to the next profile without risking
/// duplicated model output or tool execution.
///
/// The returned usage sums every successful physical attempt (a failed
/// `Provider::complete` carries no usage in Rust).
pub async fn complete_task_llm(
    ctx: &Context,
    task_id: &str,
    req: CompletionRequest,
    hooks: &dyn TaskLlmHooks,
) -> Result<(Message, String, Usage), TaskLlmCallError> {
    let mut total = Usage::default();
    loop {
        let selection = hooks.current(ctx).await?;
        // Same-provider safe-window retry: a non-streaming call either
        // succeeds or fails as a whole, so any transient failure can be
        // retried verbatim.
        let (retries, backoff) = same_provider_retry_policy(&selection.retry);
        let mut attempt = 0u32;
        let outcome = loop {
            match apex_llmrec::with_exploration_id_if_unset(
                selection.exploration_id,
                selection.provider.complete(ctx, req.clone()),
            )
            .await
            {
                Ok((msg, sr, usage)) => {
                    total.add(usage);
                    hooks.record_health(ctx, selection.health_profile_id, false, false, None);
                    break Ok((msg, sr));
                }
                Err(e) => {
                    hooks.record_health(ctx, selection.health_profile_id, false, false, Some(&e));
                    if !ctx.is_cancelled() && attempt < retries && is_retryable_stream_error(&e) {
                        let wait = backoff.wait(attempt);
                        warn!(
                            task_id,
                            ?wait,
                            attempt = attempt + 1,
                            retries,
                            err = %e,
                            "[task-llm] non-streaming call failed, retrying on the same provider"
                        );
                        if sleep_ctx(ctx, wait).await {
                            return Err(LlmError::Canceled.into()); // cancelled during backoff -> stop
                        }
                        attempt += 1;
                        continue;
                    }
                    break Err(e);
                }
            }
        };
        let call_err = match outcome {
            Ok((msg, sr)) => {
                reset_llm_fail_streak(task_id, selection.profile_id);
                return Ok((msg, sr, total));
            }
            Err(e) => e,
        };
        let call_msg = call_err.to_string();
        // Non-quota failures on a chain profile escalate after a consecutive
        // streak (#99): same advance path as quota exhaust, truthful reason.
        if selection.profile_id != 0 && !is_quota_exhausted_error(&call_err) && !ctx.is_cancelled()
        {
            if note_llm_call_failure(task_id, selection.profile_id) {
                let cause = escalation_cause(selection.profile_id, &call_err);
                let transition = hooks.exhaust(&selection, &cause).await.map_err(|mark| {
                    TaskLlmCallError::Other(format!(
                        "mark profile exhausted after {call_msg}: {mark}"
                    ))
                })?;
                if advanced_transition(&transition) {
                    hooks.transition(&selection, &transition, &call_msg).await;
                }
                if chain_ended(&transition) {
                    return Err(TaskLlmCallError::Runtime(TaskLlmError {
                        task_id: task_id.to_string(),
                        chain_exhausted: transition.chain_exhausted,
                        cause: call_msg,
                    }));
                }
                continue; // replay the same logical request on the next profile
            }
            return Err(call_err.into());
        }
        // profile_id == 0: the explicit chain was cleared; non-quota error:
        // pass through. Neither changes the task failover state.
        if selection.profile_id == 0 || !is_quota_exhausted_error(&call_err) {
            return Err(call_err.into());
        }
        let transition = hooks.exhaust(&selection, &call_msg).await.map_err(|mark| {
            TaskLlmCallError::Other(format!(
                "mark profile quota exhausted after {call_msg}: {mark}"
            ))
        })?;
        if advanced_transition(&transition) {
            hooks.transition(&selection, &transition, &call_msg).await;
        }
        if chain_ended(&transition) {
            return Err(TaskLlmCallError::Runtime(TaskLlmError {
                task_id: task_id.to_string(),
                chain_exhausted: transition.chain_exhausted,
                cause: call_msg,
            }));
        }
        // No output has been delivered to the caller, so replaying the same
        // logical request on the next profile is safe.
    }
}

// ---------------------------------------------------------------------------
// stream
// ---------------------------------------------------------------------------

type CallItem = Result<StreamEvent, TaskLlmCallError>;

enum Phase {
    Select,
    StartAttempt,
    Pump,
    AttemptEnd,
    Resolve,
    Done,
}

/// The state machine behind [`stream_task_llm`]. It is driven by the
/// consumer's polls (no spawned task), so task-local context such as the
/// budget usage sink stays visible to the provider underneath.
struct StreamState {
    ctx: Context,
    task_id: String,
    req: CompletionRequest,
    hooks: Arc<dyn TaskLlmHooks>,
    phase: Phase,
    out: VecDeque<CallItem>,
    selection: Option<TaskLlmSelection>,
    retries: u32,
    backoff: RetryBackoff,
    attempt: u32,
    provider_stream: Option<StreamResult>,
    committed: bool,
    pending: Vec<StreamEvent>,
    stream_err: Option<LlmError>,
    // The caller's accumulator sums usage across the whole logical call
    // (every attempt and profile): message_start is added, message_delta is
    // folded with merge_echo. Folding one attempt's echo against the sum of
    // earlier attempts would lose input/cache tokens, so each attempt's echoes
    // are normalized here against that attempt alone and only the increment is
    // passed on, as a message_start.
    attempt_usage: Usage,
}

impl StreamState {
    fn forward(&mut self, mut event: StreamEvent) {
        match event.event_type {
            StreamEventType::MessageStart => {
                if let Some(u) = event.usage {
                    self.attempt_usage.add(u);
                }
            }
            StreamEventType::MessageDelta => {
                let mut next = self.attempt_usage;
                if let Some(u) = event.usage {
                    next.merge_echo(u);
                }
                let inc = Usage {
                    input_tokens: next.input_tokens - self.attempt_usage.input_tokens,
                    output_tokens: next.output_tokens - self.attempt_usage.output_tokens,
                    cache_read_input_tokens: next.cache_read_input_tokens
                        - self.attempt_usage.cache_read_input_tokens,
                    cache_creation_input_tokens: next.cache_creation_input_tokens
                        - self.attempt_usage.cache_creation_input_tokens,
                };
                self.attempt_usage = next;
                if inc != Usage::default() {
                    self.out.push_back(Ok(StreamEvent {
                        event_type: StreamEventType::MessageStart,
                        usage: Some(inc),
                        ..Default::default()
                    }));
                }
                event.usage = None;
            }
            _ => {}
        }
        self.out.push_back(Ok(event));
    }

    fn fail(&mut self, err: TaskLlmCallError) {
        self.out.push_back(Err(err));
        self.phase = Phase::Done;
    }

    fn runtime_error(&self, chain_exhausted: bool, cause: String) -> TaskLlmCallError {
        TaskLlmCallError::Runtime(TaskLlmError {
            task_id: self.task_id.clone(),
            chain_exhausted,
            cause,
        })
    }

    async fn next(&mut self) -> Option<CallItem> {
        loop {
            if let Some(item) = self.out.pop_front() {
                return Some(item);
            }
            if matches!(self.phase, Phase::Done) {
                return None;
            }
            self.advance().await;
        }
    }

    async fn advance(&mut self) {
        match self.phase {
            Phase::Done => {}
            Phase::Select => match self.hooks.current(&self.ctx).await {
                Err(e) => self.fail(e),
                Ok(sel) => {
                    let (retries, backoff) = same_provider_retry_policy(&sel.retry);
                    self.retries = retries;
                    self.backoff = backoff;
                    self.attempt = 0;
                    self.selection = Some(sel);
                    self.phase = Phase::StartAttempt;
                }
            },
            Phase::StartAttempt => {
                // Same-provider safe-window retry: a transient failure before
                // committed (nothing delivered to the caller yet) can be
                // replayed verbatim without duplicating model output or tool
                // executions.
                self.committed = false;
                self.pending.clear();
                self.stream_err = None;
                self.attempt_usage = Usage::default();
                let sel = self.selection.as_ref().expect("selection");
                let provider = sel.provider.clone();
                let exp_id = sel.exploration_id;
                self.provider_stream = Some(
                    apex_llmrec::with_exploration_id_if_unset(
                        exp_id,
                        provider.stream(&self.ctx, self.req.clone()),
                    )
                    .await,
                );
                self.phase = Phase::Pump;
            }
            Phase::Pump => {
                let item = match self.provider_stream.as_mut() {
                    Some(s) => s.next().await,
                    None => None,
                };
                match item {
                    None => self.phase = Phase::AttemptEnd,
                    Some(Err(e)) => {
                        self.stream_err = Some(e);
                        self.phase = Phase::AttemptEnd;
                    }
                    Some(Ok(event)) => {
                        if !self.committed && !stream_event_commits_output(&event) {
                            self.pending.push(event);
                            return;
                        }
                        if !self.committed {
                            let buffered = std::mem::take(&mut self.pending);
                            for b in buffered {
                                self.forward(b);
                            }
                            self.committed = true;
                        }
                        self.forward(event);
                    }
                }
            }
            Phase::AttemptEnd => {
                self.provider_stream = None;
                let sel = self.selection.clone().expect("selection");
                self.hooks.record_health(
                    &self.ctx,
                    sel.health_profile_id,
                    true,
                    self.committed,
                    self.stream_err.as_ref(),
                );
                if self.stream_err.is_some() && !self.committed {
                    // A failed uncommitted attempt delivers none of its events
                    // (they are never replayed), but the usage it reported
                    // survives as one message_start so the logical call still
                    // counts it.
                    let u = pending_usage(&self.pending);
                    if u != Usage::default() {
                        self.out.push_back(Ok(StreamEvent {
                            event_type: StreamEventType::MessageStart,
                            usage: Some(u),
                            ..Default::default()
                        }));
                    }
                    self.pending.clear();
                }
                if let Some(err) = &self.stream_err
                    && !self.committed
                    && !self.ctx.is_cancelled()
                    && self.attempt < self.retries
                    && is_retryable_stream_error(err)
                {
                    let wait = self.backoff.wait(self.attempt);
                    warn!(
                        task_id = %self.task_id,
                        ?wait,
                        attempt = self.attempt + 1,
                        retries = self.retries,
                        err = %err,
                        "[task-llm] pre-commit stream failure, retrying on the same provider"
                    );
                    if sleep_ctx(&self.ctx, wait).await {
                        // cancelled during backoff -> stop
                        self.fail(LlmError::Canceled.into());
                        return;
                    }
                    self.attempt += 1;
                    self.phase = Phase::StartAttempt;
                    return;
                }
                self.phase = Phase::Resolve;
            }
            Phase::Resolve => self.resolve().await,
        }
    }

    async fn resolve(&mut self) {
        let sel = self.selection.clone().expect("selection");
        let Some(stream_err) = self.stream_err.take() else {
            reset_llm_fail_streak(&self.task_id, sel.profile_id);
            let buffered = std::mem::take(&mut self.pending);
            for b in buffered {
                self.forward(b);
            }
            self.phase = Phase::Done;
            return;
        };
        let err_msg = stream_err.to_string();
        // Non-quota failures on a chain profile escalate after a consecutive
        // streak (#99), mirroring complete_task_llm. Escalation only applies to
        // uncommitted streams: once events reached the caller, replaying on a
        // new profile could duplicate delivered output, so the error surfaces.
        if sel.profile_id != 0
            && !self.committed
            && !is_quota_exhausted_error(&stream_err)
            && !self.ctx.is_cancelled()
            && note_llm_call_failure(&self.task_id, sel.profile_id)
        {
            let cause = escalation_cause(sel.profile_id, &stream_err);
            match self.hooks.exhaust(&sel, &cause).await {
                Err(mark) => {
                    self.fail(TaskLlmCallError::Other(format!(
                        "mark profile exhausted after {err_msg}: {mark}"
                    )));
                }
                Ok(transition) => {
                    if advanced_transition(&transition) {
                        self.hooks.transition(&sel, &transition, &err_msg).await;
                    }
                    if chain_ended(&transition) {
                        let e = self.runtime_error(transition.chain_exhausted, err_msg);
                        self.fail(e);
                    } else {
                        // nothing delivered - safe to replay on the next profile
                        self.phase = Phase::Select;
                    }
                }
            }
            return;
        }
        // profile_id == 0 means the explicit chain was cleared while this
        // stable task bundle was still in use. Agent/global fallback errors
        // follow the legacy behavior and never mutate task failover state.
        if sel.profile_id == 0 || !is_quota_exhausted_error(&stream_err) {
            self.fail(stream_err.into());
            return;
        }
        match self.hooks.exhaust(&sel, &err_msg).await {
            Err(mark) => {
                let cause = format!("mark profile quota exhausted after {err_msg}: {mark}");
                if self.committed {
                    // Output may already have driven tool execution. Report the
                    // persistence failure, but classify it as router-handled so
                    // the worker does not replay the entire intent and
                    // duplicate those side effects.
                    let e = self.runtime_error(false, cause);
                    self.fail(e);
                } else {
                    self.fail(TaskLlmCallError::Other(cause));
                }
            }
            Ok(transition) => {
                if advanced_transition(&transition) {
                    self.hooks.transition(&sel, &transition, &err_msg).await;
                }
                if self.committed || chain_ended(&transition) {
                    let e = self.runtime_error(transition.chain_exhausted, err_msg);
                    self.fail(e);
                } else {
                    // No event reached the caller, so replaying the same
                    // logical request on the next profile cannot duplicate
                    // model output or tool execution.
                    self.phase = Phase::Select;
                }
            }
        }
    }
}

/// Streams `req` through the task's profile chain. Pre-commit failures are
/// retried on the same provider and, on quota exhaustion (or a failure streak),
/// replayed on the next profile; once output reached the caller the error is
/// surfaced instead of replaying.
pub fn stream_task_llm(
    ctx: Context,
    task_id: &str,
    req: CompletionRequest,
    hooks: Arc<dyn TaskLlmHooks>,
) -> futures::stream::BoxStream<'static, CallItem> {
    stream_task_llm_with_worker(ctx, task_id, "", req, hooks)
}

fn stream_task_llm_with_worker(
    ctx: Context,
    task_id: &str,
    worker: &str,
    req: CompletionRequest,
    hooks: Arc<dyn TaskLlmHooks>,
) -> futures::stream::BoxStream<'static, CallItem> {
    let state = StreamState {
        ctx,
        task_id: task_id.to_string(),
        req,
        hooks,
        phase: Phase::Select,
        out: VecDeque::new(),
        selection: None,
        retries: 0,
        backoff: RetryBackoff::Default,
        attempt: 0,
        provider_stream: None,
        committed: false,
        pending: Vec::new(),
        stream_err: None,
        attempt_usage: Usage::default(),
    };
    let tid = task_id.to_string();
    let worker = worker.to_string();
    futures::stream::unfold(state, move |mut st| {
        let tid = tid.clone();
        let worker = worker.clone();
        async move {
            let item = apex_llmrec::with_task_id(
                &tid,
                apex_llmrec::with_worker_if_unset(&worker, st.next()),
            )
            .await?;
            Some((item, st))
        }
    })
    .boxed()
}

// ---------------------------------------------------------------------------
// runtime: resolves the provider for one agent role of one task
// ---------------------------------------------------------------------------

/// A provider resolved from the server's live LLM configuration.
#[derive(Clone)]
pub struct ResolvedProvider {
    pub provider: Arc<dyn Provider>,
    pub cfg: ProviderConfig,
    /// The llm_profiles row the provider was built from (0 for an
    /// environment-only configuration).
    pub profile_id: i64,
    /// True when the provider is the failover Pool.
    pub pooled: bool,
}

/// The server's live LLM configuration, as the task router needs it.
#[async_trait]
pub trait TaskLlmSource: Send + Sync {
    /// The profile a role is explicitly bound to (agents.llm_profile_id) -
    /// the highest-precedence level for task agents. `None` when the role has
    /// no binding or the bound profile no longer builds. A bound profile stays
    /// exclusive unless the pool-bind fallback is on.
    async fn agent_binding_provider(&self, agent_key: &str) -> Option<ResolvedProvider>;

    /// The provider built from one profile.
    async fn provider_for_profile(
        &self,
        profile_id: i64,
    ) -> Option<(Arc<dyn Provider>, ProviderConfig)>;

    /// The profile's config alone (no provider construction).
    async fn load_profile_config(&self, profile_id: i64) -> Option<ProviderConfig>;

    /// The process-wide provider (persisted active profile or environment
    /// config) - the last resort once a role has neither a binding nor a task
    /// chain.
    async fn global_provider(&self) -> Option<ResolvedProvider>;

    /// Mirrors the persisted chain state onto the live task handle.
    async fn sync_task_llm_state(&self, _task: &apex_db::tasks::Task) {}

    /// Reports a failover transition to the task's activity feed.
    async fn emit_task_llm_transition(
        &self,
        _task_id: i64,
        _transition: &TaskLLMTransition,
        _cause: &str,
    ) {
    }
}

/// Resolves and runs the LLM calls of one agent role of one task.
#[derive(Clone)]
pub struct TaskLlmRuntime {
    pub db: Arc<DB>,
    pub source: Arc<dyn TaskLlmSource>,
    /// The process-wide breaker registry (`None` = report nothing).
    pub health: Option<Arc<Registry>>,
    pub task_id: String,
    pub agent_key: String,
}

impl TaskLlmRuntime {
    pub fn new(
        db: Arc<DB>,
        source: Arc<dyn TaskLlmSource>,
        health: Option<Arc<Registry>>,
        task_id: impl Into<String>,
        agent_key: impl Into<String>,
    ) -> Self {
        Self {
            db,
            source,
            health,
            task_id: task_id.into(),
            agent_key: agent_key.into(),
        }
    }

    /// Resolves the provider this role runs on, by precedence: agent binding
    /// -> task LLM profile chain -> global/environment configuration, honoring
    /// a per-run profile pin set by the engine for per-intent rotation (#85).
    /// Binding wins over the task chain: a role explicitly assigned a model
    /// keeps running on that model; only when the binding is missing or fails
    /// to build does it fall back to the task chain, and to the global
    /// configuration when the chain is empty. A pin is only a dispatch
    /// preference: the chain must still be in a ready state (an exhausted
    /// chain with no active head stays exhausted) and the pinned id must
    /// belong to the task's chain. The returned profile id is non-zero only on
    /// the task-chain path.
    pub async fn current_for(&self, ctx: &Context) -> Result<TaskLlmSelection, TaskLlmCallError> {
        let task_num = parse_task_id(&self.task_id).map_err(TaskLlmCallError::Other)?;
        let pt = self
            .db
            .get_task(task_num)
            .await
            .map_err(|e| TaskLlmCallError::Other(e.to_string()))?
            .ok_or_else(|| TaskLlmCallError::Other(format!("task {} not found", self.task_id)))?;
        self.source.sync_task_llm_state(&pt).await;
        let revision = pt.llm_chain_revision;
        if let Some(b) = self.source.agent_binding_provider(&self.agent_key).await {
            return Ok(TaskLlmSelection {
                profile_id: 0,
                health_profile_id: health_id_for(b.pooled, b.profile_id),
                exploration_id: pt.exploration_id,
                revision,
                provider: b.provider,
                retry: b.cfg.retry,
            });
        }
        if !pt.llm_profile_ids.is_empty() {
            let Some(active) = pt.active_llm_profile_id else {
                return Err(TaskLlmCallError::Runtime(TaskLlmError {
                    task_id: self.task_id.clone(),
                    chain_exhausted: true,
                    cause: "all selected profiles are quota exhausted".into(),
                }));
            };
            let mut profile_id = active;
            if let Some(pin) = llm_profile_pin_from(ctx)
                && pin != profile_id
                && pt.ready_llm_profile_ids.contains(&pin)
            {
                profile_id = pin;
            }
            let Some((provider, cfg)) = self.source.provider_for_profile(profile_id).await else {
                return Err(TaskLlmCallError::Other(format!(
                    "LLM profile #{profile_id} is missing or invalid"
                )));
            };
            return Ok(TaskLlmSelection {
                profile_id,
                health_profile_id: profile_id, // chain selections never go through the Pool
                exploration_id: pt.exploration_id,
                revision,
                provider,
                retry: cfg.retry,
            });
        }
        match self.source.global_provider().await {
            Some(g) => Ok(TaskLlmSelection {
                profile_id: 0,
                health_profile_id: health_id_for(g.pooled, g.profile_id),
                exploration_id: pt.exploration_id,
                revision,
                provider: g.provider,
                retry: g.cfg.retry,
            }),
            None => Err(TaskLlmCallError::Other(format!(
                "task {} has no available fallback LLM provider: goal decomposition has no provider",
                self.task_id
            ))),
        }
    }

    /// The task's currently-active LLM config, mirroring `current_for`'s
    /// source precedence (agent binding -> active chain profile -> global).
    /// Read-only and best-effort: `None` when nothing resolves, leaving the
    /// per-setting fallback to the caller. If failover switches profiles, the
    /// change takes effect on the next agent run.
    pub async fn active_cfg(&self) -> Option<ProviderConfig> {
        let task_num = parse_task_id(&self.task_id).ok()?;
        let pt = self.db.get_task(task_num).await.ok()??;
        if let Some(b) = self.source.agent_binding_provider(&self.agent_key).await {
            return Some(b.cfg);
        }
        if !pt.llm_profile_ids.is_empty()
            && let Some(active) = pt.active_llm_profile_id
            && let Some((_, cfg)) = self.source.provider_for_profile(active).await
        {
            return Some(cfg);
        }
        self.source.global_provider().await.map(|g| g.cfg)
    }

    /// Whether the task's currently-active LLM source is set to
    /// non-streaming. Unresolvable -> streaming (false), the safe default.
    pub async fn non_streaming(&self) -> bool {
        matches!(self.active_cfg().await, Some(cfg) if !cfg.stream)
    }

    /// The currently-active source's per-reply output cap. Unresolvable -> 0,
    /// i.e. send no cap.
    pub async fn max_tokens(&self) -> i32 {
        self.active_cfg().await.map(|c| c.max_tokens).unwrap_or(0)
    }

    /// Mirrors `current_for`'s precedence so the context window always matches
    /// the provider the role will actually stream on. With a profile chain it
    /// is the smallest window of the chain's profiles.
    pub async fn compaction_window(&self) -> usize {
        let default_window = ProviderConfig::default().compaction_window();
        if let Some(b) = self.source.agent_binding_provider(&self.agent_key).await {
            return b.cfg.compaction_window();
        }
        let Ok(task_num) = parse_task_id(&self.task_id) else {
            return default_window;
        };
        let Ok(chain) = self.db.task_llm_profiles(task_num).await else {
            return default_window;
        };
        if chain.is_empty() {
            return match self.source.global_provider().await {
                Some(g) => g.cfg.compaction_window(),
                None => default_window,
            };
        }
        let mut windows = Vec::with_capacity(chain.len());
        for entry in &chain {
            if let Some(cfg) = self.source.load_profile_config(entry.profile_id).await {
                windows.push(cfg.compaction_window());
            }
        }
        min_positive_window(&windows).unwrap_or(default_window)
    }

    pub fn stream(
        &self,
        ctx: &Context,
        req: CompletionRequest,
    ) -> futures::stream::BoxStream<'static, CallItem> {
        stream_task_llm_with_worker(
            ctx.clone(),
            &self.task_id,
            &self.agent_key,
            req,
            Arc::new(self.clone()),
        )
    }

    pub async fn complete(
        &self,
        ctx: &Context,
        req: CompletionRequest,
    ) -> Result<(Message, String, Usage), TaskLlmCallError> {
        apex_llmrec::with_task_id(
            &self.task_id,
            apex_llmrec::with_worker_if_unset(
                &self.agent_key,
                complete_task_llm(ctx, &self.task_id, req, self),
            ),
        )
        .await
    }
}

/// The smallest window of a chain (0 entries are ignored).
pub fn min_positive_window(windows: &[usize]) -> Option<usize> {
    windows.iter().copied().filter(|w| *w > 0).min()
}

#[async_trait]
impl TaskLlmHooks for TaskLlmRuntime {
    async fn current(&self, ctx: &Context) -> Result<TaskLlmSelection, TaskLlmCallError> {
        self.current_for(ctx).await
    }

    async fn exhaust(
        &self,
        selection: &TaskLlmSelection,
        cause: &str,
    ) -> Result<TaskLLMTransition, String> {
        let task_num = parse_task_id(&self.task_id)?;
        let transition = self
            .db
            .mark_task_llm_profile_quota_exhausted_at_revision(
                task_num,
                selection.profile_id,
                selection.revision,
                cause,
            )
            .await
            .map_err(|e| e.to_string())?;
        if let Ok(Some(pt)) = self.db.get_task(task_num).await {
            self.source.sync_task_llm_state(&pt).await;
        }
        Ok(transition)
    }

    async fn transition(
        &self,
        _selection: &TaskLlmSelection,
        transition: &TaskLLMTransition,
        cause: &str,
    ) {
        if let Ok(task_num) = parse_task_id(&self.task_id) {
            self.source
                .emit_task_llm_transition(task_num, transition, cause)
                .await;
        }
    }

    fn record_health(
        &self,
        ctx: &Context,
        profile_id: i64,
        stream: bool,
        committed: bool,
        err: Option<&LlmError>,
    ) {
        if profile_id == 0 {
            return;
        }
        let Some(reg) = &self.health else {
            return;
        };
        let (tripped, msg) = reg.record_call(ctx, profile_id, stream, committed, err);
        if tripped {
            warn!(profile_id, reason = %msg, "[task-llm] profile breaker tripped");
        }
    }
}

#[async_trait]
impl Provider for TaskLlmRuntime {
    async fn stream(&self, ctx: &Context, req: CompletionRequest) -> StreamResult {
        TaskLlmRuntime::stream(self, ctx, req)
            .map(|r| r.map_err(LlmError::from))
            .boxed()
    }

    async fn complete(
        &self,
        ctx: &Context,
        req: CompletionRequest,
    ) -> Result<(Message, String, Usage), LlmError> {
        TaskLlmRuntime::complete(self, ctx, req)
            .await
            .map_err(LlmError::from)
    }
}

// ---------------------------------------------------------------------------
// audit records for failover transitions
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LlmAuditProfile {
    pub id: i64,
    pub name: String,
    pub format: String,
    pub model: String,
}

/// The profile as the audit trail shows it: the stored row, or a placeholder
/// name when it was deleted. `None` for a non-positive id.
pub async fn llm_audit_profile(db: &DB, id: i64) -> Option<LlmAuditProfile> {
    if id <= 0 {
        return None;
    }
    match db.profile_by_id(id).await {
        Ok(Some(p)) => Some(LlmAuditProfile {
            id: p.id,
            name: p.name,
            format: p.format,
            model: p.model,
        }),
        _ => Some(LlmAuditProfile {
            id,
            name: format!("profile #{id}"),
            format: String::new(),
            model: String::new(),
        }),
    }
}

pub fn llm_audit_profile_label(profile: Option<&LlmAuditProfile>) -> String {
    let Some(profile) = profile else {
        return "default profile".to_string();
    };
    let name = if profile.name.is_empty() {
        format!("profile #{}", profile.id)
    } else {
        profile.name.clone()
    };
    let mut detail = Vec::new();
    if !profile.format.is_empty() {
        detail.push(profile.format.as_str());
    }
    if !profile.model.is_empty() {
        detail.push(profile.model.as_str());
    }
    if detail.is_empty() {
        return name;
    }
    format!("{name} ({})", detail.join(" / "))
}

pub fn same_optional_id(a: Option<i64>, b: Option<i64>) -> bool {
    a == b
}

fn transition_metadata(
    mode: &str,
    reason: &str,
    previous: Option<&LlmAuditProfile>,
    next: Option<&LlmAuditProfile>,
) -> serde_json::Value {
    let mut t = json!({ "mode": mode, "reason": reason });
    if let Some(p) = previous {
        t["previous"] = serde_json::to_value(p).unwrap_or_default();
    }
    if let Some(n) = next {
        t["next"] = serde_json::to_value(n).unwrap_or_default();
    }
    json!({ "llm_transition": t })
}

/// The activity record for an automatic failover transition. `cause` is the
/// original error text.
pub fn build_task_llm_transition_activity(
    previous: Option<&LlmAuditProfile>,
    next: Option<&LlmAuditProfile>,
    transition: &TaskLLMTransition,
    cause: &str,
) -> Activity {
    let mut mode = "automatic";
    let mut kind = "llm_switch";
    let reason_label = if is_quota_exhausted_message(cause) {
        "quota exhausted"
    } else {
        "failed consecutive calls"
    };
    let mut summary = format!("{} {}", llm_audit_profile_label(previous), reason_label);
    if transition.next_profile_id.is_some() {
        summary.push_str(&format!(
            ", subsequent calls switched to {}",
            llm_audit_profile_label(next)
        ));
    } else {
        mode = "exhausted";
        kind = "llm_failover";
        summary.push_str(", profile chain exhausted");
    }
    Activity {
        worker: "system".into(),
        kind: kind.into(),
        is_error: transition.chain_exhausted,
        summary,
        detail: cause.to_string(),
        metadata: transition_metadata(mode, cause, previous, next),
        ..Default::default()
    }
}

/// The activity record for an operator's manual switch of the task LLM.
pub fn build_manual_llm_switch_activity(
    previous: Option<&LlmAuditProfile>,
    next: Option<&LlmAuditProfile>,
) -> Activity {
    let summary = format!(
        "user manually switched the task LLM from {} to {}",
        llm_audit_profile_label(previous),
        llm_audit_profile_label(next)
    );
    Activity {
        worker: "system".into(),
        kind: "llm_switch".into(),
        detail: summary.clone(),
        metadata: transition_metadata(
            "manual",
            "user manually switched the task LLM",
            previous,
            next,
        ),
        summary,
        ..Default::default()
    }
}

async fn append_task_activity(db: &DB, task_id: i64, activity: Activity) -> Option<Activity> {
    let exp_id = match db.get_task(task_id).await {
        Ok(Some(t)) if t.exploration_id > 0 => t.exploration_id,
        _ => return Some(activity),
    };
    match db.exploration(exp_id).append_activity(&activity).await {
        Ok(id) => Some(Activity { id, ..activity }),
        Err(e) => {
            warn!(task_id, err = %e, "[llm-failover] could not append activity");
            Some(activity)
        }
    }
}

/// Writes the failover transition to the task's activity feed and the log.
pub async fn emit_task_llm_transition(
    db: &DB,
    task_id: i64,
    transition: &TaskLLMTransition,
    cause: &str,
) {
    let previous = llm_audit_profile(db, transition.previous_profile_id).await;
    let next = match transition.next_profile_id {
        Some(id) => llm_audit_profile(db, id).await,
        None => None,
    };
    let activity =
        build_task_llm_transition_activity(previous.as_ref(), next.as_ref(), transition, cause);
    info!(task_id, summary = %activity.summary, "[llm-failover]");
    append_task_activity(db, task_id, activity).await;
}

/// Writes the operator's manual LLM switch to the task's activity feed.
pub async fn emit_manual_task_llm_switch(
    db: &DB,
    task_id: i64,
    previous_id: Option<i64>,
    next_id: Option<i64>,
) -> Option<Activity> {
    let previous = match previous_id {
        Some(id) => llm_audit_profile(db, id).await,
        None => None,
    };
    let next = match next_id {
        Some(id) => llm_audit_profile(db, id).await,
        None => None,
    };
    let activity = build_manual_llm_switch_activity(previous.as_ref(), next.as_ref());
    append_task_activity(db, task_id, activity).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;
    use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};

    // -- fixtures -----------------------------------------------------------

    /// Replays `events`, then fails with `err` (when set). `complete` drains
    /// the same script.
    struct ScriptedProvider {
        events: Vec<StreamEvent>,
        err: Option<String>,
        calls: AtomicUsize,
    }

    impl ScriptedProvider {
        fn new(events: Vec<StreamEvent>, err: Option<&str>) -> Arc<Self> {
            Arc::new(Self {
                events,
                err: err.map(str::to_string),
                calls: AtomicUsize::new(0),
            })
        }
        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl Provider for ScriptedProvider {
        async fn stream(&self, _ctx: &Context, _req: CompletionRequest) -> StreamResult {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let mut items: Vec<Result<StreamEvent, LlmError>> =
                self.events.iter().cloned().map(Ok).collect();
            if let Some(e) = &self.err {
                items.push(Err(LlmError::Other(e.clone())));
            }
            futures::stream::iter(items).boxed()
        }

        async fn complete(
            &self,
            _ctx: &Context,
            _req: CompletionRequest,
        ) -> Result<(Message, String, Usage), LlmError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            match &self.err {
                Some(e) => Err(LlmError::Other(e.clone())),
                None => Ok((
                    apex_support::llm::assistant_text("done"),
                    "end_turn".into(),
                    Usage::default(),
                )),
            }
        }
    }

    /// Fails its first `fail` attempts pre-commit (a non-committing
    /// message_start, then the error), then serves `ok_events`.
    struct FlakyThenOk {
        fail: usize,
        fail_err: String,
        ok_events: Vec<StreamEvent>,
        calls: AtomicUsize,
    }

    #[async_trait]
    impl Provider for FlakyThenOk {
        async fn stream(&self, _ctx: &Context, _req: CompletionRequest) -> StreamResult {
            let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            let items: Vec<Result<StreamEvent, LlmError>> = if n <= self.fail {
                vec![
                    Ok(StreamEvent::default()),
                    Err(LlmError::Other(self.fail_err.clone())),
                ]
            } else {
                self.ok_events.iter().cloned().map(Ok).collect()
            };
            futures::stream::iter(items).boxed()
        }

        async fn complete(
            &self,
            _ctx: &Context,
            _req: CompletionRequest,
        ) -> Result<(Message, String, Usage), LlmError> {
            unreachable!("stream-only fixture")
        }
    }

    const FAILED_USAGE: Usage = Usage {
        input_tokens: 11,
        output_tokens: 2,
        cache_read_input_tokens: 3,
        cache_creation_input_tokens: 2,
    };
    const OK_START_USAGE: Usage = Usage {
        input_tokens: 13,
        output_tokens: 0,
        cache_read_input_tokens: 3,
        cache_creation_input_tokens: 2,
    };
    const OK_DELTA_USAGE: Usage = Usage {
        input_tokens: 17,
        output_tokens: 5,
        cache_read_input_tokens: 4,
        cache_creation_input_tokens: 2,
    };
    const OK_ATTEMPT_USAGE: Usage = OK_DELTA_USAGE;

    /// Fails its first `fail` attempts (all when negative) after reporting
    /// `FAILED_USAGE`, then answers "done".
    struct UsageAttemptProvider {
        fail: i32,
        fail_err: String,
        fail_events: Vec<StreamEvent>,
        calls: AtomicUsize,
        on_fail: Option<Box<dyn Fn() + Send + Sync>>,
    }

    impl UsageAttemptProvider {
        fn new(fail: i32, fail_err: &str) -> Self {
            Self {
                fail,
                fail_err: fail_err.to_string(),
                fail_events: Vec::new(),
                calls: AtomicUsize::new(0),
                on_fail: None,
            }
        }
        fn failing(&self) -> bool {
            let n = self.calls.fetch_add(1, Ordering::SeqCst) as i32 + 1;
            let failed = self.fail < 0 || n <= self.fail;
            if failed && let Some(f) = &self.on_fail {
                f();
            }
            failed
        }
        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    fn ev(t: StreamEventType) -> StreamEvent {
        StreamEvent {
            event_type: t,
            ..Default::default()
        }
    }
    fn text(s: &str) -> StreamEvent {
        StreamEvent {
            event_type: StreamEventType::TextDelta,
            text: s.into(),
            ..Default::default()
        }
    }
    fn with_usage(t: StreamEventType, u: Usage) -> StreamEvent {
        StreamEvent {
            event_type: t,
            usage: Some(u),
            ..Default::default()
        }
    }

    #[async_trait]
    impl Provider for UsageAttemptProvider {
        async fn stream(&self, _ctx: &Context, _req: CompletionRequest) -> StreamResult {
            let items: Vec<Result<StreamEvent, LlmError>> = if self.failing() {
                let mut v = vec![Ok(with_usage(StreamEventType::MessageStart, FAILED_USAGE))];
                v.extend(self.fail_events.iter().cloned().map(Ok));
                v.push(Err(LlmError::Other(self.fail_err.clone())));
                v
            } else {
                vec![
                    Ok(with_usage(StreamEventType::MessageStart, OK_START_USAGE)),
                    Ok(text("done")),
                    Ok(StreamEvent {
                        event_type: StreamEventType::MessageDelta,
                        stop_reason: "end_turn".into(),
                        usage: Some(OK_DELTA_USAGE),
                        ..Default::default()
                    }),
                    Ok(ev(StreamEventType::MessageStop)),
                ]
            };
            futures::stream::iter(items).boxed()
        }

        async fn complete(
            &self,
            _ctx: &Context,
            _req: CompletionRequest,
        ) -> Result<(Message, String, Usage), LlmError> {
            if self.failing() {
                return Err(LlmError::Other(self.fail_err.clone()));
            }
            Ok((
                apex_support::llm::assistant_text("done"),
                "end_turn".into(),
                OK_ATTEMPT_USAGE,
            ))
        }
    }

    type ExhaustFn =
        Box<dyn Fn(&TaskLlmSelection, &str) -> Result<TaskLLMTransition, String> + Send + Sync>;
    type CurrentFn = Box<dyn Fn() -> TaskLlmSelection + Send + Sync>;

    struct TestHooks {
        current: CurrentFn,
        exhaust: ExhaustFn,
        transitions: AtomicUsize,
        exhausts: AtomicUsize,
        health: Option<Arc<Registry>>,
        causes: StdMutex<Vec<String>>,
    }

    impl TestHooks {
        fn new(current: CurrentFn, exhaust: ExhaustFn) -> Arc<Self> {
            Arc::new(Self {
                current,
                exhaust,
                transitions: AtomicUsize::new(0),
                exhausts: AtomicUsize::new(0),
                health: None,
                causes: StdMutex::new(Vec::new()),
            })
        }
        fn transitions(&self) -> usize {
            self.transitions.load(Ordering::SeqCst)
        }
        fn exhausts(&self) -> usize {
            self.exhausts.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl TaskLlmHooks for TestHooks {
        async fn current(&self, _ctx: &Context) -> Result<TaskLlmSelection, TaskLlmCallError> {
            Ok((self.current)())
        }
        async fn exhaust(
            &self,
            sel: &TaskLlmSelection,
            cause: &str,
        ) -> Result<TaskLLMTransition, String> {
            self.exhausts.fetch_add(1, Ordering::SeqCst);
            self.causes.lock().unwrap().push(cause.to_string());
            (self.exhaust)(sel, cause)
        }
        async fn transition(&self, _s: &TaskLlmSelection, _t: &TaskLLMTransition, _c: &str) {
            self.transitions.fetch_add(1, Ordering::SeqCst);
        }
        fn record_health(
            &self,
            ctx: &Context,
            profile_id: i64,
            stream: bool,
            committed: bool,
            err: Option<&LlmError>,
        ) {
            if profile_id == 0 {
                return;
            }
            if let Some(reg) = &self.health {
                reg.record_call(ctx, profile_id, stream, committed, err);
            }
        }
    }

    fn selection(profile_id: i64, provider: Arc<dyn Provider>) -> TaskLlmSelection {
        TaskLlmSelection {
            profile_id,
            ..TaskLlmSelection::new(provider)
        }
    }

    fn fixed_hooks(
        profile_id: i64,
        provider: Arc<dyn Provider>,
        exhaust: ExhaustFn,
    ) -> Arc<TestHooks> {
        TestHooks::new(
            Box::new(move || selection(profile_id, provider.clone())),
            exhaust,
        )
    }

    fn no_transition() -> ExhaustFn {
        Box::new(|_, _| Ok(TaskLLMTransition::default()))
    }

    /// First provider on profile 11 until the exhaust hook advances to the
    /// second one on profile 22.
    fn two_profile_hooks(first: Arc<dyn Provider>, second: Arc<dyn Provider>) -> Arc<TestHooks> {
        let active = Arc::new(AtomicI64::new(11));
        let a2 = active.clone();
        TestHooks::new(
            Box::new(move || {
                if active.load(Ordering::SeqCst) == 11 {
                    selection(11, first.clone())
                } else {
                    selection(22, second.clone())
                }
            }),
            Box::new(move |_, _| {
                a2.store(22, Ordering::SeqCst);
                Ok(TaskLLMTransition {
                    previous_profile_id: 11,
                    next_profile_id: Some(22),
                    advanced: true,
                    ..Default::default()
                })
            }),
        )
    }

    async fn collect(
        ctx: Context,
        task_id: &str,
        hooks: Arc<TestHooks>,
    ) -> (Vec<StreamEvent>, Option<TaskLlmCallError>) {
        let mut stream = stream_task_llm(ctx, task_id, CompletionRequest::default(), hooks);
        let mut events = Vec::new();
        while let Some(item) = stream.next().await {
            match item {
                Ok(e) => events.push(e),
                Err(e) => return (events, Some(e)),
            }
        }
        (events, None)
    }

    /// Sums usage the way the Go accumulator does: message_start adds,
    /// message_delta folds with merge_echo.
    fn sum_stream_usage(events: &[StreamEvent]) -> Usage {
        let mut u = Usage::default();
        for e in events {
            match e.event_type {
                StreamEventType::MessageStart => {
                    if let Some(x) = e.usage {
                        u.add(x);
                    }
                }
                StreamEventType::MessageDelta => {
                    if let Some(x) = e.usage {
                        u.merge_echo(x);
                    }
                }
                _ => {}
            }
        }
        u
    }

    fn sum_usage(us: &[Usage]) -> Usage {
        let mut t = Usage::default();
        for u in us {
            t.add(*u);
        }
        t
    }

    fn ctx() -> Context {
        Context::background()
    }

    fn zero_backoff() -> impl Drop {
        struct Guard;
        impl Drop for Guard {
            fn drop(&mut self) {
                ZERO_RETRY_BACKOFF.fetch_sub(1, Ordering::SeqCst);
            }
        }
        ZERO_RETRY_BACKOFF.fetch_add(1, Ordering::SeqCst);
        Guard
    }

    fn retry(attempts: i32, interval: Duration) -> RetryConfig {
        RetryConfig {
            stream_attempts: attempts,
            stream_interval: interval,
            ..Default::default()
        }
    }

    // -- classification -----------------------------------------------------

    #[test]
    fn is_quota_exhausted_error_classification() {
        let positive = [
            "openai: code=insufficient_quota status=429",
            "provider error: quota_exceeded",
            "grpc code=RESOURCE_EXHAUSTED",
            "You exceeded your current quota, please check your plan and billing details.",
            "billing_hard_limit_reached",
            "billing_not_active",
            "HTTP status 402 Payment Required",
            "insufficient balance, please top up",
            "credit balance is too low",
        ];
        for m in positive {
            assert!(
                is_quota_exhausted_error(&m),
                "expected quota classification for {m:?}"
            );
        }
        let negative = [
            "HTTP status 429: rate limit exceeded",
            "RESOURCE_EXHAUSTED: rate limit exceeded",
            "HTTP status 429: quota exceeded for quota metric GenerateRequestsPerMinutePerProjectPerBaseModel",
            "RESOURCE_EXHAUSTED: TPM quota exceeded",
            "HTTP status 401: invalid api key",
            "HTTP status 401: insufficient_quota",
            "HTTP status 403: forbidden",
            "HTTP status 403: billing_hard_limit_reached",
            "HTTP status 500: internal server error",
            "HTTP status 503: quota_exceeded",
            "dial tcp: network is unreachable",
            "context length exceeded",
            "invalid request parameter",
        ];
        for m in negative {
            assert!(
                !is_quota_exhausted_error(&m),
                "unexpected quota classification for {m:?}"
            );
        }
        assert!(
            !is_quota_exhausted_error(&""),
            "an empty error must not be quota exhaustion"
        );
    }

    #[test]
    fn task_llm_error_classification_and_display() {
        let partial = TaskLlmCallError::Runtime(TaskLlmError {
            task_id: "7".into(),
            chain_exhausted: false,
            cause: "insufficient_quota after partial output".into(),
        });
        assert!(is_task_llm_runtime_error(&partial));
        assert!(!is_task_llm_chain_exhausted(&partial));
        assert_eq!(
            partial.to_string(),
            "insufficient_quota after partial output"
        );

        let exhausted = TaskLlmCallError::Runtime(TaskLlmError {
            task_id: "7".into(),
            chain_exhausted: true,
            cause: "billing_not_active".into(),
        });
        assert!(is_task_llm_chain_exhausted(&exhausted));
        assert_eq!(
            exhausted.to_string(),
            "task 7 LLM profile chain exhausted: billing_not_active"
        );

        let plain = TaskLlmCallError::Llm(LlmError::Other("temporary network error".into()));
        assert!(!is_task_llm_runtime_error(&plain));
        assert!(!is_task_llm_chain_exhausted(&plain));
    }

    #[test]
    fn retryable_stream_error_rules() {
        for ok in [
            "anthropic: overloaded_error",
            "dial tcp: connection reset by peer",
            "openai: status 429: rate limit exceeded",
            "openai: status 500: internal server error",
            "unexpected EOF",
        ] {
            assert!(is_retryable_stream_error(&ok), "{ok:?} should be retryable");
        }
        for no in [
            "openai: status 402: insufficient_quota",
            "prompt is too long: 250000 tokens",
            "context length exceeded",
            "context_length_exceeded",
            "maximum context window",
            "status 413: payload too large",
            "anthropic: status 400: messages.1: invalid request",
            "status 401: invalid api key",
            "status 403: forbidden",
            "status 404: no such model",
            "status 422: unprocessable",
        ] {
            assert!(
                !is_retryable_stream_error(&no),
                "{no:?} must not be retried"
            );
        }
    }

    #[test]
    fn stream_event_commit_rules() {
        assert!(!stream_event_commits_output(&ev(
            StreamEventType::MessageStart
        )));
        assert!(!stream_event_commits_output(&ev(
            StreamEventType::TextDelta
        )));
        assert!(!stream_event_commits_output(&ev(
            StreamEventType::ThinkingDelta
        )));
        assert!(!stream_event_commits_output(&ev(
            StreamEventType::ToolInputJSON
        )));
        assert!(stream_event_commits_output(&text("hi")));
        assert!(stream_event_commits_output(&ev(
            StreamEventType::ToolUseStart
        )));
        assert!(stream_event_commits_output(&ev(
            StreamEventType::MessageDelta
        )));
        assert!(stream_event_commits_output(&ev(
            StreamEventType::MessageStop
        )));
        assert!(stream_event_commits_output(&StreamEvent {
            event_type: StreamEventType::ThinkingDelta,
            thinking: "hmm".into(),
            ..Default::default()
        }));
        // A signature is opaque output bound to this exact response.
        assert!(stream_event_commits_output(&StreamEvent {
            event_type: StreamEventType::ThinkingDelta,
            signature: "opaque".into(),
            ..Default::default()
        }));
        assert!(stream_event_commits_output(&StreamEvent {
            event_type: StreamEventType::ToolInputJSON,
            input_json: "{}".into(),
            ..Default::default()
        }));
    }

    #[test]
    fn pending_usage_sums_message_starts_only() {
        let pending = vec![
            with_usage(StreamEventType::MessageStart, FAILED_USAGE),
            ev(StreamEventType::ThinkingDelta),
            with_usage(StreamEventType::MessageStart, FAILED_USAGE),
        ];
        assert_eq!(
            pending_usage(&pending),
            sum_usage(&[FAILED_USAGE, FAILED_USAGE])
        );
        assert_eq!(pending_usage(&[]), Usage::default());
    }

    #[test]
    fn retry_policy_resolution() {
        let (n, b) = same_provider_retry_policy(&RetryConfig::default());
        assert_eq!((n, b), (2, RetryBackoff::Default));
        let (n, b) = same_provider_retry_policy(&retry(5, Duration::from_millis(7)));
        assert_eq!((n, b), (5, RetryBackoff::Fixed(Duration::from_millis(7))));
        // A negative count turns the layer off.
        let (n, _) = same_provider_retry_policy(&retry(-1, Duration::ZERO));
        assert_eq!(n, 0);
        assert_eq!(
            RetryBackoff::Fixed(Duration::from_secs(3)).wait(9),
            Duration::from_secs(3)
        );
    }

    #[test]
    fn default_backoff_ladder_is_capped() {
        assert_eq!(default_retry_backoff(0), Duration::from_millis(500));
        assert_eq!(default_retry_backoff(1), Duration::from_secs(1));
        assert_eq!(default_retry_backoff(2), Duration::from_secs(2));
        assert_eq!(default_retry_backoff(3), Duration::from_secs(4));
        assert_eq!(default_retry_backoff(40), Duration::from_secs(4));
    }

    #[test]
    fn fail_streak_escalates_on_the_third_consecutive_failure() {
        let task = "streak-unit";
        assert!(!note_llm_call_failure(task, 5));
        assert!(!note_llm_call_failure(task, 5));
        assert!(
            note_llm_call_failure(task, 5),
            "third failure arms escalation"
        );
        // consumed: the next failure starts a fresh streak
        assert!(!note_llm_call_failure(task, 5));
        // a success resets
        reset_llm_fail_streak(task, 5);
        assert!(!note_llm_call_failure(task, 5));
        assert!(!note_llm_call_failure(task, 5));
        // other profiles and tasks are independent
        assert!(!note_llm_call_failure(task, 6));
        assert!(!note_llm_call_failure("streak-other", 5));
        reset_llm_fail_streak(task, 5);
        reset_llm_fail_streak(task, 6);
        reset_llm_fail_streak("streak-other", 5);
    }

    #[test]
    fn profile_pin_round_trip() {
        let base = ctx();
        assert!(
            llm_profile_pin_from(&base).is_none(),
            "empty context must carry no pin"
        );
        let pinned = with_llm_profile_pin(&base, 42);
        assert_eq!(llm_profile_pin_from(&pinned), Some(42));
        assert!(
            llm_profile_pin_from(&base).is_none(),
            "the pin must not leak into the parent"
        );
    }

    #[test]
    fn parse_task_id_rejects_non_positive_and_garbage() {
        assert_eq!(parse_task_id("7"), Ok(7));
        assert!(parse_task_id("0").is_err());
        assert!(parse_task_id("-3").is_err());
        assert!(parse_task_id("abc").is_err());
        assert!(parse_task_id("").is_err());
    }

    #[test]
    fn health_id_for_skips_pooled_providers() {
        assert_eq!(health_id_for(false, 7), 7);
        assert_eq!(
            health_id_for(true, 7),
            0,
            "a Pool records every member attempt itself"
        );
        assert_eq!(health_id_for(false, 0), 0);
    }

    #[test]
    fn min_positive_window_ignores_zero() {
        assert_eq!(min_positive_window(&[]), None);
        assert_eq!(min_positive_window(&[0, 0]), None);
        assert_eq!(
            min_positive_window(&[200_000, 64_000, 0, 128_000]),
            Some(64_000)
        );
    }

    // -- stream routing -----------------------------------------------------

    #[tokio::test]
    async fn stream_retries_pre_stream_quota_on_next_profile() {
        let first = ScriptedProvider::new(vec![], Some("openai: status 402: insufficient_quota"));
        let second = ScriptedProvider::new(vec![text("fallback")], None);
        let hooks = two_profile_hooks(first.clone(), second.clone());
        let (events, err) = collect(ctx(), "route-quota-next", hooks.clone()).await;
        assert!(err.is_none(), "{err:?}");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].text, "fallback");
        assert_eq!(
            (first.calls(), second.calls(), hooks.transitions()),
            (1, 1, 1)
        );
    }

    #[tokio::test]
    async fn stream_retries_after_non_content_start_event() {
        let first = ScriptedProvider::new(
            vec![ev(StreamEventType::MessageStart)],
            Some("anthropic: status 402: insufficient credit balance"),
        );
        let second = ScriptedProvider::new(
            vec![ev(StreamEventType::MessageStart), text("fallback")],
            None,
        );
        let hooks = two_profile_hooks(first.clone(), second.clone());
        let (events, err) = collect(ctx(), "route-non-content", hooks).await;
        assert!(err.is_none(), "{err:?}");
        assert_eq!(
            events.len(),
            2,
            "non-content event from failed attempt leaked or fallback missing: {events:?}"
        );
        assert_eq!(events[0].event_type, StreamEventType::MessageStart);
        assert_eq!(events[1].text, "fallback");
        assert_eq!((first.calls(), second.calls()), (1, 1));
    }

    #[tokio::test]
    async fn stream_retries_stale_pre_stream_failure_against_replacement_chain() {
        let first = ScriptedProvider::new(vec![], Some("status 402: insufficient_quota"));
        let second = ScriptedProvider::new(vec![text("replacement")], None);
        let use_second = Arc::new(AtomicUsize::new(0));
        let u2 = use_second.clone();
        let (f, s) = (first.clone(), second.clone());
        let hooks = TestHooks::new(
            Box::new(move || {
                if use_second.load(Ordering::SeqCst) == 0 {
                    selection(11, f.clone())
                } else {
                    selection(22, s.clone())
                }
            }),
            Box::new(move |_, _| {
                u2.store(1, Ordering::SeqCst);
                Ok(TaskLLMTransition {
                    previous_profile_id: 11,
                    stale: true,
                    ..Default::default()
                })
            }),
        );
        let (events, err) = collect(ctx(), "route-stale", hooks).await;
        assert!(err.is_none(), "{err:?}");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].text, "replacement");
    }

    #[tokio::test]
    async fn stream_does_not_switch_for_ordinary_errors() {
        let _g = zero_backoff();
        for (i, message) in [
            "openai: status 429: rate limit exceeded",
            "openai: status 401: invalid api key",
            "openai: status 500: internal server error",
            "dial tcp: network is unreachable",
        ]
        .into_iter()
        .enumerate()
        {
            let provider = ScriptedProvider::new(vec![], Some(message));
            let hooks = fixed_hooks(11, provider, no_transition());
            let task = format!("route-ordinary-{i}");
            let (_, err) = collect(ctx(), &task, hooks.clone()).await;
            let err = err.expect("error");
            assert_eq!(err.to_string(), message);
            assert_eq!(hooks.exhausts(), 0, "ordinary error changed failover state");
            reset_llm_fail_streak(&task, 11);
        }
    }

    #[tokio::test]
    async fn stream_advances_after_mid_stream_quota_without_replay() {
        let first = ScriptedProvider::new(
            vec![text("partial")],
            Some("anthropic: status 402: credit balance is too low"),
        );
        let second = ScriptedProvider::new(vec![text("next-call")], None);
        let hooks = two_profile_hooks(first.clone(), second.clone());
        let (events, err) = collect(ctx(), "route-mid-quota", hooks.clone()).await;
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].text, "partial");
        let err = err.expect("the partial stream must surface its error");
        assert!(
            is_task_llm_runtime_error(&err),
            "committed failover is router-classified: {err:?}"
        );
        assert_eq!(
            (first.calls(), second.calls()),
            (1, 0),
            "mid-stream call was replayed"
        );

        let (next, next_err) = collect(ctx(), "route-mid-quota", hooks).await;
        assert!(next_err.is_none(), "{next_err:?}");
        assert_eq!(next.len(), 1);
        assert_eq!(next[0].text, "next-call");
        assert_eq!(second.calls(), 1, "next call did not use fallback");
    }

    #[tokio::test]
    async fn stream_mark_failure_after_tool_start_skips_worker_replay() {
        let provider = ScriptedProvider::new(
            vec![ev(StreamEventType::ToolUseStart)],
            Some("openai: status 402: insufficient_quota"),
        );
        let hooks = fixed_hooks(
            11,
            provider.clone(),
            Box::new(|_, _| Err("database temporarily unavailable".into())),
        );
        let (events, err) = collect(ctx(), "route-mark-fail", hooks).await;
        let err = err.expect("error");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, StreamEventType::ToolUseStart);
        assert!(
            is_task_llm_runtime_error(&err),
            "committed mark failure must be router-classified: {err:?}"
        );
        assert!(!is_task_llm_chain_exhausted(&err));
        assert!(err.to_string().contains("database temporarily unavailable"));
        assert_eq!(provider.calls(), 1);
    }

    #[tokio::test]
    async fn stream_mark_failure_before_commit_is_not_router_classified() {
        let provider =
            ScriptedProvider::new(vec![], Some("openai: status 402: insufficient_quota"));
        let hooks = fixed_hooks(
            11,
            provider,
            Box::new(|_, _| Err("database temporarily unavailable".into())),
        );
        let (_, err) = collect(ctx(), "route-mark-fail-pre", hooks).await;
        let err = err.expect("error");
        assert!(
            !is_task_llm_runtime_error(&err),
            "an uncommitted stream may still be replayed by the worker"
        );
        assert!(
            err.to_string()
                .starts_with("mark profile quota exhausted after")
        );
    }

    #[tokio::test]
    async fn stream_retries_transient_pre_commit_on_same_provider() {
        let _g = zero_backoff();
        let provider = Arc::new(FlakyThenOk {
            fail: 2,
            fail_err: "anthropic: overloaded_error".into(),
            ok_events: vec![ev(StreamEventType::MessageStart), text("ok")],
            calls: AtomicUsize::new(0),
        });
        let hooks = fixed_hooks(11, provider.clone(), no_transition());
        let (events, err) = collect(ctx(), "route-transient", hooks.clone()).await;
        assert!(
            err.is_none(),
            "transient pre-commit failure should have been retried to success: {err:?}"
        );
        assert_eq!(
            provider.calls.load(Ordering::SeqCst),
            3,
            "1 initial + 2 retries"
        );
        assert_eq!(
            hooks.exhausts(),
            0,
            "same-provider retry must not change failover state"
        );
        assert_eq!(events.last().map(|e| e.text.as_str()), Some("ok"));
    }

    #[tokio::test]
    async fn stream_surfaces_transient_after_retries_exhausted() {
        let _g = zero_backoff();
        let provider = Arc::new(FlakyThenOk {
            fail: 99,
            fail_err: "dial tcp: connection reset by peer".into(),
            ok_events: vec![],
            calls: AtomicUsize::new(0),
        });
        let hooks = fixed_hooks(11, provider.clone(), no_transition());
        let (_, err) = collect(ctx(), "route-transient-exhausted", hooks).await;
        assert!(
            err.is_some(),
            "persistent transient failure must still surface an error"
        );
        assert_eq!(
            provider.calls.load(Ordering::SeqCst),
            SAME_PROVIDER_STREAM_RETRIES as usize + 1
        );
        reset_llm_fail_streak("route-transient-exhausted", 11);
    }

    #[tokio::test]
    async fn stream_does_not_retry_deterministic_rejection() {
        let _g = zero_backoff();
        let provider = Arc::new(FlakyThenOk {
            fail: 99,
            fail_err: "anthropic: status 400: messages.1: invalid request".into(),
            ok_events: vec![],
            calls: AtomicUsize::new(0),
        });
        let hooks = fixed_hooks(11, provider.clone(), no_transition());
        let (_, err) = collect(ctx(), "route-deterministic", hooks).await;
        assert!(
            err.is_some(),
            "expected the deterministic rejection to surface"
        );
        assert_eq!(
            provider.calls.load(Ordering::SeqCst),
            1,
            "deterministic 4xx must not be retried"
        );
        reset_llm_fail_streak("route-deterministic", 11);
    }

    #[tokio::test]
    async fn stream_stops_when_chain_exhausted() {
        let provider = ScriptedProvider::new(vec![], Some("billing_not_active"));
        let hooks = fixed_hooks(
            11,
            provider.clone(),
            Box::new(|_, _| {
                Ok(TaskLLMTransition {
                    previous_profile_id: 11,
                    advanced: true,
                    chain_exhausted: true,
                    ..Default::default()
                })
            }),
        );
        let (_, err) = collect(ctx(), "route-exhausted", hooks.clone()).await;
        let err = err.expect("error");
        assert!(
            is_task_llm_chain_exhausted(&err),
            "expected chain-exhausted error, got {err:?}"
        );
        assert_eq!((provider.calls(), hooks.transitions()), (1, 1));
    }

    #[tokio::test]
    async fn stream_escalation_advances_after_consecutive_failures() {
        let _g = zero_backoff();
        reset_llm_fail_streak("route-escalate", 7);
        let bad = ScriptedProvider::new(vec![], Some("boom: upstream 500"));
        let good = ScriptedProvider::new(vec![text("recovered")], None);
        let hooks = two_profile_hooks_on(7, bad.clone(), 8, good.clone());
        for i in 1..=2 {
            let (_, err) = collect(ctx(), "route-escalate", hooks.clone()).await;
            assert!(err.is_some(), "call {i}: expected the raw failure");
            assert_eq!(hooks.exhausts(), 0, "call {i}: exhaust fired early");
        }
        // Third consecutive failure: escalates, advances to profile 8 and
        // replays the same logical request there.
        let (events, err) = collect(ctx(), "route-escalate", hooks.clone()).await;
        assert!(err.is_none(), "{err:?}");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].text, "recovered");
        assert_eq!((hooks.exhausts(), hooks.transitions()), (1, 1));
        let cause = hooks.causes.lock().unwrap()[0].clone();
        assert!(
            cause.starts_with("profile #7 failed 3 consecutive calls (last: boom: upstream 500"),
            "{cause}"
        );
        reset_llm_fail_streak("route-escalate", 8);
    }

    /// Like `two_profile_hooks` with custom profile ids.
    fn two_profile_hooks_on(
        first_id: i64,
        first: Arc<dyn Provider>,
        second_id: i64,
        second: Arc<dyn Provider>,
    ) -> Arc<TestHooks> {
        let active = Arc::new(AtomicI64::new(first_id));
        let a2 = active.clone();
        TestHooks::new(
            Box::new(move || {
                if active.load(Ordering::SeqCst) == first_id {
                    selection(first_id, first.clone())
                } else {
                    selection(second_id, second.clone())
                }
            }),
            Box::new(move |_, _| {
                a2.store(second_id, Ordering::SeqCst);
                Ok(TaskLLMTransition {
                    previous_profile_id: first_id,
                    next_profile_id: Some(second_id),
                    advanced: true,
                    ..Default::default()
                })
            }),
        )
    }

    // -- complete (escalation, retries, failover) ---------------------------

    #[tokio::test]
    async fn complete_escalates_after_consecutive_failures() {
        let task = "complete-escalate";
        reset_llm_fail_streak(task, 7);
        let prov: Arc<dyn Provider> = ScriptedProvider::new(vec![], Some("boom: upstream 500"));
        let calls = Arc::new(AtomicUsize::new(0));
        let c2 = calls.clone();
        let hooks = fixed_hooks(
            7,
            prov,
            Box::new(move |_, _| {
                if c2.fetch_add(1, Ordering::SeqCst) == 0 {
                    Ok(TaskLLMTransition {
                        advanced: true,
                        next_profile_id: Some(8),
                        ..Default::default()
                    })
                } else {
                    Ok(TaskLLMTransition {
                        chain_exhausted: true,
                        ..Default::default()
                    })
                }
            }),
        );
        let _g = zero_backoff();
        let call = |h: Arc<TestHooks>| async move {
            complete_task_llm(&ctx(), task, CompletionRequest::default(), h.as_ref()).await
        };
        // first two failures: passthrough, chain untouched
        for i in 1..=2 {
            assert!(
                call(hooks.clone()).await.is_err(),
                "call {i}: expected the raw failure"
            );
            assert_eq!(hooks.exhausts(), 0, "call {i}: exhaust fired early");
        }
        // third consecutive failure: escalates, advances to profile 8 (the
        // fake selection keeps reporting profile 7 so the streak key is
        // unchanged and its replay is streak 1)
        assert!(
            call(hooks.clone()).await.is_err(),
            "expected the follow-up failure"
        );
        assert_eq!(hooks.exhausts(), 1);
        assert!(call(hooks.clone()).await.is_err());
        assert_eq!(hooks.exhausts(), 1, "streak 2 must not escalate");
        let err = call(hooks.clone()).await.expect_err("chain exhausted");
        assert!(is_task_llm_chain_exhausted(&err), "{err:?}");
        assert_eq!(hooks.exhausts(), 2);
        reset_llm_fail_streak(task, 7);
    }

    #[tokio::test]
    async fn complete_fails_over_on_quota_and_sums_usage() {
        let first: Arc<dyn Provider> = Arc::new(UsageAttemptProvider::new(
            -1,
            "openai: status 402: insufficient_quota",
        ));
        let second_p = Arc::new(UsageAttemptProvider::new(0, "unused"));
        let second: Arc<dyn Provider> = second_p.clone();
        let hooks = two_profile_hooks(first, second);
        let (msg, _, usage) = complete_task_llm(
            &ctx(),
            "complete-failover",
            CompletionRequest::default(),
            hooks.as_ref(),
        )
        .await
        .expect("failover result");
        assert_eq!(msg.text(), "done");
        assert_eq!(usage, OK_ATTEMPT_USAGE);
        assert_eq!(second_p.calls(), 1);
        assert_eq!(hooks.transitions(), 1);
    }

    #[tokio::test]
    async fn complete_retry_recovers_on_the_same_provider() {
        let _g = zero_backoff();
        let p = Arc::new(UsageAttemptProvider::new(1, "connection reset by peer"));
        let sel_p: Arc<dyn Provider> = p.clone();
        let hooks = TestHooks::new(
            Box::new(move || TaskLlmSelection {
                retry: retry(1, Duration::from_millis(1)),
                ..TaskLlmSelection::new(sel_p.clone())
            }),
            no_transition(),
        );
        let (msg, _, usage) = complete_task_llm(
            &ctx(),
            "complete-retry",
            CompletionRequest::default(),
            hooks.as_ref(),
        )
        .await
        .expect("retried to success");
        assert_eq!(
            (msg.text().as_str(), usage, p.calls()),
            ("done", OK_ATTEMPT_USAGE, 2)
        );
    }

    #[tokio::test]
    async fn complete_exhausted_retries_surface_the_provider_error() {
        let p = Arc::new(UsageAttemptProvider::new(-1, "connection reset by peer"));
        let sel_p: Arc<dyn Provider> = p.clone();
        let hooks = TestHooks::new(
            Box::new(move || TaskLlmSelection {
                retry: retry(1, Duration::from_millis(1)),
                ..TaskLlmSelection::new(sel_p.clone())
            }),
            no_transition(),
        );
        let err = complete_task_llm(
            &ctx(),
            "complete-exhausted",
            CompletionRequest::default(),
            hooks.as_ref(),
        )
        .await
        .expect_err("error");
        assert_eq!(err.to_string(), "connection reset by peer");
        assert_eq!(p.calls(), 2);
    }

    // -- usage accounting (stream) -------------------------------------------

    fn single_profile_hooks(p: Arc<dyn Provider>, retry_cfg: RetryConfig) -> Arc<TestHooks> {
        TestHooks::new(
            Box::new(move || TaskLlmSelection {
                retry: retry_cfg.clone(),
                ..TaskLlmSelection::new(p.clone())
            }),
            no_transition(),
        )
    }

    #[tokio::test]
    async fn stream_retry_sums_attempt_usage() {
        let p = Arc::new(UsageAttemptProvider::new(1, "connection reset by peer"));
        let hooks = single_profile_hooks(p.clone(), retry(1, Duration::from_millis(1)));
        let (events, err) = collect(ctx(), "usage-retry", hooks).await;
        assert!(err.is_none(), "{err:?}");
        let text: String = events.iter().map(|e| e.text.as_str()).collect();
        assert_eq!(
            sum_stream_usage(&events),
            sum_usage(&[FAILED_USAGE, OK_ATTEMPT_USAGE])
        );
        assert_eq!((p.calls(), text.as_str()), (2, "done"));
    }

    #[tokio::test]
    async fn stream_exhausted_retries_return_summed_usage() {
        let p = Arc::new(UsageAttemptProvider::new(-1, "connection reset by peer"));
        let hooks = single_profile_hooks(p.clone(), retry(1, Duration::from_millis(1)));
        let (events, err) = collect(ctx(), "usage-exhausted", hooks).await;
        assert_eq!(err.expect("error").to_string(), "connection reset by peer");
        assert_eq!(
            sum_stream_usage(&events),
            sum_usage(&[FAILED_USAGE, FAILED_USAGE])
        );
        assert_eq!(p.calls(), 2);
    }

    #[tokio::test]
    async fn stream_profile_failover_sums_usage() {
        let first: Arc<dyn Provider> = Arc::new(UsageAttemptProvider::new(
            -1,
            "openai: status 402: insufficient_quota",
        ));
        let second_p = Arc::new(UsageAttemptProvider::new(0, "unused"));
        let hooks = two_profile_hooks(first, second_p.clone());
        let (events, err) = collect(ctx(), "usage-failover", hooks).await;
        assert!(err.is_none(), "{err:?}");
        assert_eq!(
            sum_stream_usage(&events),
            sum_usage(&[FAILED_USAGE, OK_ATTEMPT_USAGE])
        );
        assert_eq!(second_p.calls(), 1);
    }

    #[tokio::test]
    async fn stream_cancel_during_backoff_stops() {
        let token = tokio_util::sync::CancellationToken::new();
        let c = Context::with_cancel(token.clone());
        let mut p = UsageAttemptProvider::new(-1, "connection reset by peer");
        let t2 = token.clone();
        // Cancel once the retry is waiting out its (long) backoff.
        p.on_fail = Some(Box::new(move || {
            let t = t2.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(20)).await;
                t.cancel();
            });
        }));
        let p = Arc::new(p);
        let hooks = single_profile_hooks(p.clone(), retry(2, Duration::from_secs(60)));
        let (events, err) = collect(c, "usage-cancel", hooks).await;
        assert!(
            matches!(err, Some(TaskLlmCallError::Llm(LlmError::Canceled))),
            "{err:?}"
        );
        assert_eq!(p.calls(), 1);
        assert_eq!(sum_stream_usage(&events), FAILED_USAGE);
    }

    #[tokio::test]
    async fn complete_cancel_during_backoff_stops() {
        let token = tokio_util::sync::CancellationToken::new();
        let c = Context::with_cancel(token.clone());
        let mut p = UsageAttemptProvider::new(-1, "connection reset by peer");
        let t2 = token.clone();
        p.on_fail = Some(Box::new(move || {
            let t = t2.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(20)).await;
                t.cancel();
            });
        }));
        let p = Arc::new(p);
        let hooks = single_profile_hooks(p.clone(), retry(2, Duration::from_secs(60)));
        let err = complete_task_llm(
            &c,
            "usage-cancel-complete",
            CompletionRequest::default(),
            hooks.as_ref(),
        )
        .await
        .expect_err("cancelled");
        assert!(
            matches!(err, TaskLlmCallError::Llm(LlmError::Canceled)),
            "{err:?}"
        );
        assert_eq!(p.calls(), 1);
    }

    #[tokio::test]
    async fn stream_uncommitted_attempt_keeps_usage_without_replay() {
        let mut p = UsageAttemptProvider::new(1, "anthropic: overloaded_error");
        // Buffered, non-committing events of the failed attempt.
        p.fail_events = vec![
            ev(StreamEventType::ThinkingDelta),
            ev(StreamEventType::ToolInputJSON),
        ];
        let p = Arc::new(p);
        let hooks = single_profile_hooks(p, retry(1, Duration::from_millis(1)));
        let (events, err) = collect(ctx(), "usage-uncommitted", hooks).await;
        assert!(err.is_none(), "{err:?}");
        assert_eq!(
            sum_stream_usage(&events),
            sum_usage(&[FAILED_USAGE, OK_ATTEMPT_USAGE])
        );
        let text: String = events.iter().map(|e| e.text.as_str()).collect();
        assert_eq!(text, "done", "the second attempt's text only");
        // The failed attempt contributes one usage-only message_start, nothing else.
        assert_eq!(events[0].event_type, StreamEventType::MessageStart);
        assert_eq!(events[0].usage, Some(FAILED_USAGE));
        assert!(
            events.iter().all(|e| !matches!(
                e.event_type,
                StreamEventType::ThinkingDelta | StreamEventType::ToolInputJSON
            )),
            "buffered event of the failed attempt was delivered: {events:?}"
        );
    }

    #[tokio::test]
    async fn stream_opaque_thinking_commits_the_stream() {
        let _g = zero_backoff();
        let opaque = StreamEvent {
            event_type: StreamEventType::ThinkingDelta,
            signature: "opaque".into(),
            ..Default::default()
        };
        assert!(stream_event_commits_output(&opaque));
        // A retryable failure after the opaque block is surfaced, not replayed.
        let p = ScriptedProvider::new(vec![opaque], Some("connection reset by peer"));
        let hooks = single_profile_hooks(p.clone(), RetryConfig::default());
        let (events, err) = collect(ctx(), "usage-opaque", hooks).await;
        assert!(err.is_some());
        assert_eq!(p.calls(), 1);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].signature, "opaque");
    }

    // -- breaker health -------------------------------------------------------

    fn health_hooks(reg: Arc<Registry>, p: Arc<dyn Provider>, health_id: i64) -> Arc<TestHooks> {
        Arc::new(TestHooks {
            current: Box::new(move || TaskLlmSelection {
                health_profile_id: health_id,
                retry: retry(1, Duration::ZERO),
                ..TaskLlmSelection::new(p.clone())
            }),
            exhaust: no_transition(),
            transitions: AtomicUsize::new(0),
            exhausts: AtomicUsize::new(0),
            health: Some(reg),
            causes: StdMutex::new(Vec::new()),
        })
    }

    async fn run_logical(stream: bool, task: &str, hooks: Arc<TestHooks>) {
        if stream {
            let _ = collect(ctx(), task, hooks).await;
        } else {
            let _ =
                complete_task_llm(&ctx(), task, CompletionRequest::default(), hooks.as_ref()).await;
        }
    }

    fn seed_failure(reg: &Registry, id: i64) {
        reg.record_call(
            &ctx(),
            id,
            false,
            false,
            Some(&LlmError::Other("openai: status 500: down".into())),
        );
        assert_eq!(reg.get(id).fails, 1, "seed state must hold one failure");
    }

    #[tokio::test]
    async fn health_records_success_clears_a_degraded_profile() {
        for stream in [false, true] {
            let reg = Registry::new(None, None);
            seed_failure(&reg, 7);
            let p: Arc<dyn Provider> = ScriptedProvider::new(vec![text("ok")], None);
            run_logical(
                stream,
                &format!("health-success-{stream}"),
                health_hooks(reg.clone(), p, 7),
            )
            .await;
            let st = reg.get(7);
            assert_eq!((st.fails, st.trips), (0, 0), "stream={stream}: {st:?}");
        }
    }

    #[tokio::test]
    async fn health_non_failover_error_is_recorded_like_the_pool() {
        let bad = "openai: status 400: bad request";
        // An atomic call clears the streak on a deterministic 400, like Pool.complete.
        let reg = Registry::new(None, None);
        seed_failure(&reg, 7);
        let p: Arc<dyn Provider> = ScriptedProvider::new(vec![], Some(bad));
        run_logical(false, "health-atomic-400", health_hooks(reg.clone(), p, 7)).await;
        let st = reg.get(7);
        assert_eq!((st.fails, st.trips), (0, 0));
        // The same error on a stream leaves it alone, like Pool.stream.
        let reg2 = Registry::new(None, None);
        seed_failure(&reg2, 8);
        let p: Arc<dyn Provider> = ScriptedProvider::new(vec![], Some(bad));
        run_logical(true, "health-stream-400", health_hooks(reg2.clone(), p, 8)).await;
        let st = reg2.get(8);
        assert_eq!((st.fails, st.trips), (1, 0));
    }

    #[tokio::test]
    async fn health_records_every_stream_attempt() {
        let _g = zero_backoff();
        let reg = Registry::new(None, None);
        let p = ScriptedProvider::new(vec![], Some("openai: status 500: down"));
        run_logical(
            true,
            "health-retry",
            health_hooks(reg.clone(), p.clone(), 7),
        )
        .await;
        assert_eq!(p.calls(), 2, "one attempt plus one retry");
        let st = reg.get(7);
        assert_eq!(
            (st.fails, st.trips),
            (2, 0),
            "two soft failures and no trip"
        );
        reset_llm_fail_streak("health-retry", 0);
    }

    #[tokio::test]
    async fn health_committed_failure_is_no_health_event() {
        let reg = Registry::new(None, None);
        let p: Arc<dyn Provider> = ScriptedProvider::new(
            vec![text("partial")],
            Some("openai: status 500: mid-stream drop"),
        );
        run_logical(true, "health-committed", health_hooks(reg.clone(), p, 7)).await;
        let st = reg.get(7);
        assert_eq!((st.fails, st.trips), (0, 0));
    }

    #[tokio::test]
    async fn health_without_a_profile_records_nothing() {
        let _g = zero_backoff();
        let reg = Registry::new(None, None);
        let p: Arc<dyn Provider> = ScriptedProvider::new(vec![], Some("openai: status 500: down"));
        run_logical(true, "health-none", health_hooks(reg.clone(), p, 0)).await;
        assert!(
            reg.snapshot().is_empty(),
            "states recorded with health profile 0"
        );
    }

    // -- audit records ----------------------------------------------------------

    fn audit(id: i64, name: &str, format: &str, model: &str) -> LlmAuditProfile {
        LlmAuditProfile {
            id,
            name: name.into(),
            format: format.into(),
            model: model.into(),
        }
    }

    #[test]
    fn audit_profile_labels() {
        assert_eq!(llm_audit_profile_label(None), "default profile");
        assert_eq!(
            llm_audit_profile_label(Some(&audit(3, "", "", ""))),
            "profile #3"
        );
        assert_eq!(
            llm_audit_profile_label(Some(&audit(3, "main", "", ""))),
            "main"
        );
        assert_eq!(
            llm_audit_profile_label(Some(&audit(3, "main", "openai", "gpt-x"))),
            "main (openai / gpt-x)"
        );
        assert_eq!(
            llm_audit_profile_label(Some(&audit(3, "main", "", "gpt-x"))),
            "main (gpt-x)"
        );
        assert!(same_optional_id(None, None));
        assert!(same_optional_id(Some(2), Some(2)));
        assert!(!same_optional_id(Some(2), None));
        assert!(!same_optional_id(Some(2), Some(3)));
    }

    #[test]
    fn transition_activity_for_quota_and_streak_and_exhaustion() {
        let prev = audit(1, "a", "openai", "m1");
        let next = audit(2, "b", "anthropic", "m2");
        let advanced = TaskLLMTransition {
            previous_profile_id: 1,
            next_profile_id: Some(2),
            advanced: true,
            ..Default::default()
        };
        let a = build_task_llm_transition_activity(
            Some(&prev),
            Some(&next),
            &advanced,
            "openai: status 402: insufficient_quota",
        );
        assert_eq!(a.kind, "llm_switch");
        assert_eq!(a.worker, "system");
        assert!(!a.is_error);
        assert_eq!(
            a.summary,
            "a (openai / m1) quota exhausted, subsequent calls switched to b (anthropic / m2)"
        );
        assert_eq!(a.metadata["llm_transition"]["mode"], "automatic");
        assert_eq!(a.metadata["llm_transition"]["previous"]["id"], 1);
        assert_eq!(a.metadata["llm_transition"]["next"]["model"], "m2");
        assert_eq!(a.detail, "openai: status 402: insufficient_quota");

        let streak = build_task_llm_transition_activity(
            Some(&prev),
            Some(&next),
            &advanced,
            "boom: upstream 500",
        );
        assert!(
            streak.summary.contains("failed consecutive calls"),
            "{}",
            streak.summary
        );

        let exhausted = TaskLLMTransition {
            previous_profile_id: 1,
            chain_exhausted: true,
            advanced: true,
            ..Default::default()
        };
        let e =
            build_task_llm_transition_activity(Some(&prev), None, &exhausted, "billing_not_active");
        assert_eq!(e.kind, "llm_failover");
        assert!(e.is_error);
        assert!(
            e.summary.ends_with(", profile chain exhausted"),
            "{}",
            e.summary
        );
        assert_eq!(e.metadata["llm_transition"]["mode"], "exhausted");
        assert!(e.metadata["llm_transition"].get("next").is_none());
    }

    #[test]
    fn manual_switch_activity() {
        let prev = audit(1, "a", "", "");
        let a = build_manual_llm_switch_activity(Some(&prev), None);
        assert_eq!(a.kind, "llm_switch");
        assert_eq!(
            a.summary,
            "user manually switched the task LLM from a to default profile"
        );
        assert_eq!(a.detail, a.summary);
        assert_eq!(a.metadata["llm_transition"]["mode"], "manual");
        assert_eq!(
            a.metadata["llm_transition"]["reason"],
            "user manually switched the task LLM"
        );
    }

    // -- live recording tests (mock Provider + mock RecordStore) ------------

    struct MockRecordStore {
        bodies_enabled: std::sync::atomic::AtomicBool,
        usages: StdMutex<Vec<apex_support::db::LLMUsage>>,
        records: StdMutex<Vec<apex_support::db::LLMRecord>>,
    }

    impl MockRecordStore {
        fn new(bodies_enabled: bool) -> Arc<Self> {
            Arc::new(Self {
                bodies_enabled: std::sync::atomic::AtomicBool::new(bodies_enabled),
                usages: StdMutex::new(Vec::new()),
                records: StdMutex::new(Vec::new()),
            })
        }
    }

    #[async_trait]
    impl apex_llmrec::RecordStore for MockRecordStore {
        async fn insert_llm_usage(&self, row: &apex_support::db::LLMUsage) -> Result<(), String> {
            self.usages.lock().unwrap().push(row.clone());
            Ok(())
        }
        async fn insert_llm_record(&self, row: &apex_support::db::LLMRecord) -> Result<(), String> {
            self.records.lock().unwrap().push(row.clone());
            Ok(())
        }
        async fn insert_llm_context(
            &self,
            _row: &apex_support::db::LLMContext,
        ) -> Result<(), String> {
            Ok(())
        }
        async fn record_bodies_enabled(&self) -> bool {
            self.bodies_enabled.load(Ordering::SeqCst)
        }
    }

    #[tokio::test]
    async fn recording_complete_tracks_usage_latency_and_attribution() {
        let store = MockRecordStore::new(true);
        let raw = Arc::new(UsageAttemptProvider::new(0, ""));
        let rec: Arc<dyn Provider> = apex_llmrec::Recorder::wrap_with_store(
            raw,
            Some(store.clone()),
            "claude-sonnet-4",
            "primary-anthropic",
            "",
            "",
            None,
        );
        let hooks = TestHooks::new(
            Box::new(move || TaskLlmSelection {
                profile_id: 10,
                exploration_id: 77,
                ..TaskLlmSelection::new(rec.clone())
            }),
            Box::new(|_, _| unreachable!()),
        );

        let (msg, stop, usage) = apex_llmrec::with_task_id(
            "42",
            apex_llmrec::with_worker(
                "planner",
                complete_task_llm(
                    &Context::background(),
                    "42",
                    CompletionRequest {
                        messages: vec![apex_support::llm::user_text("plan next step")],
                        ..Default::default()
                    },
                    hooks.as_ref(),
                ),
            ),
        )
        .await
        .expect("complete should succeed");

        assert_eq!(msg.text(), "done");
        assert_eq!(stop, "end_turn");
        assert_eq!(usage, OK_ATTEMPT_USAGE);

        let usages = store.usages.lock().unwrap();
        assert_eq!(usages.len(), 1);
        assert_eq!(usages[0].task_id, "42");
        assert_eq!(usages[0].exploration_id, 77);
        assert_eq!(usages[0].worker, "planner");
        assert_eq!(usages[0].model, "claude-sonnet-4");
        assert_eq!(usages[0].profile_name, "primary-anthropic");
        assert_eq!(usages[0].input_tokens, OK_ATTEMPT_USAGE.input_tokens);
        assert_eq!(usages[0].output_tokens, OK_ATTEMPT_USAGE.output_tokens);
        assert_eq!(usages[0].cache_read, OK_ATTEMPT_USAGE.cache_read_input_tokens);
        assert_eq!(
            usages[0].cache_write,
            OK_ATTEMPT_USAGE.cache_creation_input_tokens
        );
        assert!(usages[0].latency_ms >= 0);
        assert_eq!(usages[0].status, "ok");

        let recs = store.records.lock().unwrap();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].task_id, "42");
        assert_eq!(recs[0].worker, "planner");
        assert_eq!(recs[0].model, "claude-sonnet-4");
        assert_eq!(recs[0].profile_name, "primary-anthropic");
        assert_eq!(recs[0].status, "ok");
        assert!(recs[0].error.is_empty());
        assert!(recs[0].request_body.contains("plan next step"));
        assert!(recs[0].response_body.contains("done"));
    }

    #[tokio::test]
    async fn recording_complete_retry_and_quota_failover_records_each_attempt() {
        let _fast = zero_backoff();
        let store = MockRecordStore::new(true);

        // Profile 1 fails once with transient 503 (retried), then fails with quota exhausted.
        struct TransientThenQuota {
            calls: AtomicUsize,
        }
        #[async_trait]
        impl Provider for TransientThenQuota {
            async fn stream(&self, _ctx: &Context, _req: CompletionRequest) -> StreamResult {
                unreachable!()
            }
            async fn complete(
                &self,
                _ctx: &Context,
                _req: CompletionRequest,
            ) -> Result<(Message, String, Usage), LlmError> {
                let n = self.calls.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    Err(LlmError::HttpStatus {
                        provider: "openai".into(),
                        status: 503,
                        body: "overloaded".into(),
                    })
                } else {
                    Err(LlmError::HttpStatus {
                        provider: "openai".into(),
                        status: 402,
                        body: "insufficient_quota".into(),
                    })
                }
            }
        }

        let p1: Arc<dyn Provider> = apex_llmrec::Recorder::wrap_with_store(
            Arc::new(TransientThenQuota {
                calls: AtomicUsize::new(0),
            }),
            Some(store.clone()),
            "gpt-5",
            "primary-openai",
            "",
            "",
            None,
        );
        let p2: Arc<dyn Provider> = apex_llmrec::Recorder::wrap_with_store(
            Arc::new(UsageAttemptProvider::new(0, "")),
            Some(store.clone()),
            "claude-opus-4",
            "backup-anthropic",
            "",
            "",
            None,
        );

        let active = Arc::new(AtomicI64::new(1));
        let active_cur = active.clone();
        let active_ex = active.clone();
        let hooks = TestHooks::new(
            Box::new(move || {
                let pid = active_cur.load(Ordering::SeqCst);
                let prov = if pid == 1 { p1.clone() } else { p2.clone() };
                TaskLlmSelection {
                    profile_id: pid,
                    exploration_id: 88,
                    ..TaskLlmSelection::new(prov)
                }
            }),
            Box::new(move |sel, _| {
                active_ex.store(2, Ordering::SeqCst);
                Ok(TaskLLMTransition {
                    previous_profile_id: sel.profile_id,
                    next_profile_id: Some(2),
                    advanced: true,
                    ..Default::default()
                })
            }),
        );

        let (_msg, _sr, usage) = apex_llmrec::with_task_id(
            "101",
            apex_llmrec::with_worker(
                "worker",
                complete_task_llm(
                    &Context::background(),
                    "101",
                    CompletionRequest::default(),
                    hooks.as_ref(),
                ),
            ),
        )
        .await
        .expect("failover to profile 2 should succeed");

        assert_eq!(usage, OK_ATTEMPT_USAGE);
        assert_eq!(hooks.exhausts.load(Ordering::SeqCst), 1);

        let usages = store.usages.lock().unwrap();
        assert_eq!(usages.len(), 3, "expected 2 failed attempts + 1 ok attempt");
        assert_eq!(usages[0].profile_name, "primary-openai");
        assert_eq!(usages[0].model, "gpt-5");
        assert_eq!(usages[0].status, "error");
        assert_eq!(usages[0].exploration_id, 88);
        assert_eq!(usages[0].worker, "worker");

        assert_eq!(usages[1].profile_name, "primary-openai");
        assert_eq!(usages[1].status, "error");

        assert_eq!(usages[2].profile_name, "backup-anthropic");
        assert_eq!(usages[2].model, "claude-opus-4");
        assert_eq!(usages[2].status, "ok");
        assert_eq!(usages[2].input_tokens, OK_ATTEMPT_USAGE.input_tokens);
        assert_eq!(usages[2].output_tokens, OK_ATTEMPT_USAGE.output_tokens);

        let recs = store.records.lock().unwrap();
        assert_eq!(recs.len(), 3);
        assert!(recs[0].error.contains("overloaded"));
        assert!(recs[1].error.contains("insufficient_quota"));
        assert_eq!(recs[2].status, "ok");
    }

    #[tokio::test]
    async fn recording_stream_failover_and_toggle_off_only_writes_usage() {
        let _fast = zero_backoff();
        let store = MockRecordStore::new(false);

        let p1: Arc<dyn Provider> = apex_llmrec::Recorder::wrap_with_store(
            Arc::new(UsageAttemptProvider::new(-1, "status 402: insufficient_quota")),
            Some(store.clone()),
            "model-a",
            "prof-a",
            "",
            "",
            None,
        );
        let p2: Arc<dyn Provider> = apex_llmrec::Recorder::wrap_with_store(
            Arc::new(UsageAttemptProvider::new(0, "")),
            Some(store.clone()),
            "model-b",
            "prof-b",
            "",
            "",
            None,
        );

        let active = Arc::new(AtomicI64::new(1));
        let active_cur = active.clone();
        let active_ex = active.clone();
        let hooks = TestHooks::new(
            Box::new(move || {
                let pid = active_cur.load(Ordering::SeqCst);
                let prov = if pid == 1 { p1.clone() } else { p2.clone() };
                TaskLlmSelection {
                    profile_id: pid,
                    exploration_id: 55,
                    ..TaskLlmSelection::new(prov)
                }
            }),
            Box::new(move |sel, _| {
                active_ex.store(2, Ordering::SeqCst);
                Ok(TaskLLMTransition {
                    previous_profile_id: sel.profile_id,
                    next_profile_id: Some(2),
                    advanced: true,
                    ..Default::default()
                })
            }),
        );

        let mut stream = stream_task_llm_with_worker(
            Context::background(),
            "7",
            "worker",
            CompletionRequest::default(),
            hooks,
        );
        let mut saw_text = String::new();
        while let Some(item) = stream.next().await {
            let ev = item.expect("failover stream should succeed");
            if ev.event_type == StreamEventType::TextDelta {
                saw_text.push_str(&ev.text);
            }
        }
        assert_eq!(saw_text, "done");
        tokio::time::sleep(Duration::from_millis(30)).await;

        let usages = store.usages.lock().unwrap();
        assert_eq!(usages.len(), 2);
        assert_eq!(usages[0].task_id, "7");
        assert_eq!(usages[0].exploration_id, 55);
        assert_eq!(usages[0].worker, "worker");
        assert_eq!(usages[0].profile_name, "prof-a");
        assert_eq!(usages[0].model, "model-a");
        assert_eq!(usages[0].status, "error");
        assert_eq!(usages[0].input_tokens, FAILED_USAGE.input_tokens);

        assert_eq!(usages[1].task_id, "7");
        assert_eq!(usages[1].exploration_id, 55);
        assert_eq!(usages[1].worker, "worker");
        assert_eq!(usages[1].profile_name, "prof-b");
        assert_eq!(usages[1].model, "model-b");
        assert_eq!(usages[1].status, "ok");
        assert_eq!(usages[1].input_tokens, OK_ATTEMPT_USAGE.input_tokens);
        assert_eq!(usages[1].output_tokens, OK_ATTEMPT_USAGE.output_tokens);

        // Recording toggle is off -> llm_records remains empty while llm_usage is populated.
        assert!(store.records.lock().unwrap().is_empty());
    }
}
