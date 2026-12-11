//! Task commands of the chat bridges (issue #5, part 2), ported from
//! `server/chatbridge_commands.go`.
//!
//! Each command calls the same server function as the web UI: `/pause` and
//! `/resume` go through the task control, and plain text goes into the task's
//! one main-agent conversation, which the web chat shows too.
//!
//! A chat selects the task it works on with `/task <id>`; the selection is stored
//! per chat (`chat_bridge_chats`), so two operators in two chats can work on
//! different tasks. The commands that take `[id]` act on that task when no id is
//! given.
//!
//! What goes back to the chat is a summary and a link, never evidence or a
//! credential: task and finding titles, statuses and counts. Free-form text (a
//! main-agent answer, the description of an unnamed task) goes out only when the
//! bridge's `share_text` is on, and then through `safe_text`. Off, an answer is
//! announced with a link instead.
//!
//! Everything the commands read or do on the server goes through
//! [`BridgeBackend`]. [`DbBridgeBackend`] implements it on the database; the
//! task control and the main-agent turn need the engine, which the host
//! registers with [`DbBridgeBackend::with_task_runtime`].

use std::collections::HashMap;
use std::sync::Arc;

use apex_chatbridge::{CommandFn, Request, safe_text};
use apex_db::DB;
use apex_db::exploration::{FindingSeverityCounts, TaskListMetrics};
use apex_notify::CallContext;
use tokio::runtime::Handle;
use tracing::{info, warn};

use crate::chatbridge::{ChatBridgeHandlerSet, chat_bridge_log_tag};

/// Caps `/tasks` and `/findings`.
pub const CHAT_BRIDGE_LIST_LIMIT: usize = 10;
/// Caps a task or finding title in a list.
pub const CHAT_BRIDGE_TITLE_RUNES: usize = 80;
/// Caps a relayed main-agent answer. The full answer stays in the web UI; the
/// reply links to it.
pub const CHAT_BRIDGE_ANSWER_RUNES: usize = 1500;

pub const BRIDGE_NO_TASK_REPLY: &str = "No task selected. Send /tasks to see the tasks, then /task <id>. After that, messages without a slash go to that task's main agent.";

/// The task fields the commands show.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BridgeTask {
    pub id: String,
    /// Key of the task's metrics (`ExpID`).
    pub exp_id: i64,
    pub name: String,
    pub description: String,
    pub goal: String,
    pub status: String,
    pub paused: bool,
    pub queued: bool,
}

/// `isTerminalStatus`.
pub fn is_terminal_status(status: &str) -> bool {
    apex_db::tasks::is_terminal(status)
}

/// `resolvedTaskStatus` without the engine: terminal, queued, paused, else running
/// when the stored status says so, else created.
pub fn resolved_task_status(t: &BridgeTask) -> String {
    if is_terminal_status(&t.status) {
        t.status.clone()
    } else if t.queued {
        "queued".to_string()
    } else if t.paused {
        "paused".to_string()
    } else if t.status == "running" {
        "running".to_string()
    } else {
        "created".to_string()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BridgeFinding {
    pub id: i64,
    pub name: String,
    pub vuln_class: String,
    pub severity: String,
    pub status: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ControlResult {
    pub queued: bool,
}

/// Why a main-agent turn ended without an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TurnEnd {
    PausedWithTask,
    StoppedByUser,
    Cancelled,
    Other,
}

impl TurnEnd {
    /// Maps an abort cause code of the agent runtime (`apex_agent::cancelcause`).
    pub fn from_cause_code(code: &str) -> Self {
        match code {
            "chat_paused_with_task" => Self::PausedWithTask,
            "chat_stopped_by_user" => Self::StoppedByUser,
            _ => Self::Cancelled,
        }
    }
}

/// Names why a turn ended without an answer. Only fixed texts go out: an LLM
/// error message can carry a provider URL or a request excerpt.
pub fn bridge_turn_end_reason(end: TurnEnd) -> &'static str {
    match end {
        TurnEnd::PausedWithTask => "the task was paused",
        TurnEnd::StoppedByUser => "the turn was stopped in ARTEX",
        TurnEnd::Cancelled => "the turn was cancelled",
        TurnEnd::Other => "it hit an error, see the task in ARTEX",
    }
}

pub enum TaskChatError {
    /// The main agent is still answering the previous message.
    Busy,
    Other(String),
}

/// Called once with the answer, or the reason the turn ended without one.
pub type TaskChatDone = Box<dyn FnOnce(String, Option<TurnEnd>) + Send>;

pub struct TaskChatTurn {
    pub message: String,
    pub agent_message: String,
    pub done: TaskChatDone,
}

/// What `startTaskChat` answered at once: the mode (`rule` answers with counts it
/// wrote itself) and that reply.
pub struct TaskChatStarted {
    pub mode: String,
    pub rule_reply: String,
}

/// The server functions the bridge commands call.
pub trait BridgeBackend: Send + Sync {
    fn selected_task(&self, kind: &str, chat_id: &str) -> Result<String, String>;
    fn set_selected_task(
        &self,
        kind: &str,
        chat_id: &str,
        chat_type: &str,
        task_id: i64,
    ) -> Result<(), String>;
    fn task(&self, id: &str) -> Option<BridgeTask>;
    fn list_tasks(&self) -> Vec<BridgeTask>;
    fn resolved_status(&self, t: &BridgeTask) -> String {
        resolved_task_status(t)
    }
    /// Metrics of every task keyed by `exp_id`.
    fn task_metrics_all(&self) -> Result<HashMap<i64, TaskListMetrics>, String>;
    fn task_metrics(&self, exp_id: i64) -> Result<TaskListMetrics, String>;
    /// `pause` or `resume`: the same function as the web UI's button. The error is
    /// the operator-facing reason ("task is already paused").
    fn apply_control(&self, t: &BridgeTask, action: &str) -> Result<ControlResult, String>;
    fn start_task_chat(
        &self,
        t: &BridgeTask,
        turn: TaskChatTurn,
    ) -> Result<TaskChatStarted, TaskChatError>;
    /// The task's findings, most severe first.
    fn findings(&self, task_id: &str, limit: usize) -> Result<Vec<BridgeFinding>, String>;
    /// The stored credentials (passwords) of a task, masked in what the bridge relays.
    fn task_secrets(&self, task_id: &str) -> Vec<String>;
    /// The public address configured for notification back-links ("" if none).
    fn public_base_url(&self) -> String;
    /// Whether the bridge of `kind` allows excerpts of free-form text. Any doubt
    /// (no row, a read error) means no.
    fn share_text(&self, kind: &str) -> bool;
    /// Expands `@`-mentions of the message (`composeChatMentionMessage`).
    fn compose_mention_message(&self, msg: &str) -> Result<String, String> {
        Ok(msg.to_string())
    }
    /// Sends text to the chat of `req` outside the poll loop, dropping it when the
    /// bridge or the chat lost access meanwhile.
    fn deliver(&self, req: &Request, text: &str);
}

pub fn one_line(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Renders finding counts. `compact` skips zero buckets and returns "" when there
/// are none.
pub fn bridge_severity_line(c: &FindingSeverityCounts, compact: bool) -> String {
    let parts = [
        (c.critical, "critical"),
        (c.high, "high"),
        (c.medium, "medium"),
        (c.low, "low"),
    ];
    parts
        .iter()
        .filter(|(n, _)| !(compact && *n == 0))
        .map(|(n, name)| format!("{n} {name}"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn trim_trailing_slash(s: &str) -> &str {
    s.trim_end_matches('/')
}

pub struct BridgeCommands {
    backend: Arc<dyn BridgeBackend>,
}

impl BridgeCommands {
    pub fn new(backend: Arc<dyn BridgeBackend>) -> Arc<Self> {
        Arc::new(Self { backend })
    }

    /// The command table and the text handler the bridge runner uses
    /// (`chatBridgeHandlers`). The built-in commands and the button handler are
    /// added by the caller.
    pub fn handlers(self: &Arc<Self>) -> ChatBridgeHandlerSet {
        fn cmd(
            this: &Arc<BridgeCommands>,
            name: &str,
            usage: &str,
            summary: &str,
            run: fn(&BridgeCommands, &Request) -> String,
        ) -> apex_chatbridge::Command {
            let this = this.clone();
            apex_chatbridge::Command {
                name: name.to_string(),
                usage: usage.to_string(),
                summary: summary.to_string(),
                run: Arc::new(move |_ctx: &CallContext, req: Request| run(&this, &req)),
            }
        }
        let commands = vec![
            cmd(
                self,
                "tasks",
                "",
                "list recent tasks",
                BridgeCommands::tasks,
            ),
            cmd(
                self,
                "task",
                "[id]",
                "select the task this chat works on, or show it",
                BridgeCommands::task,
            ),
            cmd(
                self,
                "pause",
                "[id]",
                "pause the task",
                BridgeCommands::pause,
            ),
            cmd(
                self,
                "resume",
                "[id]",
                "resume the task",
                BridgeCommands::resume,
            ),
            cmd(
                self,
                "findings",
                "[id]",
                "the task's findings, most severe first",
                BridgeCommands::findings,
            ),
        ];
        let this = self.clone();
        let text: CommandFn = Arc::new(move |_ctx: &CallContext, req: Request| this.text(&req));
        ChatBridgeHandlerSet {
            commands,
            text: Some(text),
            callback: None,
        }
    }

    /// Resolves the task a command acts on: the id in `arg`, or the task the chat
    /// selected. Returns the task or the reply to send instead.
    pub fn task_for(&self, req: &Request, arg: &str) -> Result<BridgeTask, String> {
        let arg = arg.trim();
        let mut id = arg.strip_prefix('#').unwrap_or(arg).to_string();
        if id.is_empty() {
            let selected = self
                .backend
                .selected_task(&req.kind, &req.chat_id)
                .map_err(|e| {
                    warn!(
                        "{} read the selected task of chat {}: {e}",
                        chat_bridge_log_tag(&req.kind),
                        req.chat_id
                    );
                    "Could not read the selected task. Try again.".to_string()
                })?;
            if selected.is_empty() {
                return Err(BRIDGE_NO_TASK_REPLY.to_string());
            }
            id = selected;
        }
        let n =
            match id.parse::<i64>() {
                Ok(n) if n > 0 => n,
                _ => return Err(
                    "A task id is a number, for example /task 12. Send /tasks to see the tasks."
                        .to_string(),
                ),
            };
        let id = n.to_string(); // "012" is task 12
        self.backend
            .task(&id)
            .ok_or_else(|| format!("Task #{id} was not found. Send /tasks to see the tasks."))
    }

    pub fn tasks(&self, req: &Request) -> String {
        let list = self.backend.list_tasks();
        if list.is_empty() {
            return "There are no tasks yet. Create one in ARTEX.".to_string();
        }
        let metrics = self.backend.task_metrics_all().unwrap_or_else(|e| {
            warn!("{} task list metrics: {e}", chat_bridge_log_tag(&req.kind));
            HashMap::new()
        });
        let selected = self
            .backend
            .selected_task(&req.kind, &req.chat_id)
            .unwrap_or_default();
        let share = self.backend.share_text(&req.kind);
        let shown = list.len().min(CHAT_BRIDGE_LIST_LIMIT);
        let mut b = format!("Tasks ({shown}");
        if list.len() > CHAT_BRIDGE_LIST_LIMIT {
            b.push_str(&format!(" of {}", list.len()));
        }
        b.push_str("):");
        for t in &list[..shown] {
            b.push_str(&format!(
                "\n#{} {} · {}",
                t.id,
                self.backend.resolved_status(t),
                self.task_title(t, share)
            ));
            let counts = metrics
                .get(&t.exp_id)
                .map(|m| m.findings)
                .unwrap_or_default();
            let f = bridge_severity_line(&counts, true);
            if !f.is_empty() {
                b.push_str(&format!(" · {f}"));
            }
            if t.id == selected {
                b.push_str(" (selected)");
            }
        }
        b.push_str("\n\nSend /task <id> to work on one.");
        b
    }

    pub fn task(&self, req: &Request) -> String {
        if req.args.trim().is_empty() {
            return match self.task_for(req, "") {
                Ok(t) => self.task_summary(req, &t, "Selected task"),
                Err(reply) => reply,
            };
        }
        let t = match self.task_for(req, &req.args) {
            Ok(t) => t,
            Err(reply) => return reply,
        };
        let id: i64 = t.id.parse().unwrap_or(0);
        if let Err(e) = self
            .backend
            .set_selected_task(&req.kind, &req.chat_id, &req.chat_type, id)
        {
            warn!(
                "{} select task {} in chat {}: {e}",
                chat_bridge_log_tag(&req.kind),
                t.id,
                req.chat_id
            );
            return format!("Could not select task #{}. Try again.", t.id);
        }
        info!(
            "{} chat {} selected task {} (user {})",
            chat_bridge_log_tag(&req.kind),
            req.chat_id,
            t.id,
            req.user_id
        );
        format!(
            "{}\n\nMessages without a slash now go to this task's main agent.",
            self.task_summary(req, &t, "Selected task")
        )
    }

    /// The status card of one task.
    pub fn task_summary(&self, req: &Request, t: &BridgeTask, heading: &str) -> String {
        let mut b = format!(
            "{heading} #{}: {}\nStatus: {}",
            t.id,
            self.task_title(t, self.backend.share_text(&req.kind)),
            self.backend.resolved_status(t)
        );
        if let Ok(m) = self.backend.task_metrics(t.exp_id) {
            if m.goals.total > 0 {
                b.push_str(&format!(" · goals {}/{} met", m.goals.met, m.goals.total));
            }
            if m.running_intents > 0 {
                b.push_str(&format!(" · {} worker(s) running", m.running_intents));
            }
            b.push_str(&format!(
                "\nFindings: {}",
                bridge_severity_line(&m.findings, false)
            ));
        }
        let link = self.task_link(&t.id);
        if !link.is_empty() {
            b.push_str(&format!("\n{link}"));
        }
        b
    }

    pub fn pause(&self, req: &Request) -> String {
        self.control(req, "pause")
    }

    pub fn resume(&self, req: &Request) -> String {
        self.control(req, "resume")
    }

    fn control(&self, req: &Request, action: &str) -> String {
        let t = match self.task_for(req, &req.args) {
            Ok(t) => t,
            Err(reply) => return reply,
        };
        let result = match self.backend.apply_control(&t, action) {
            Ok(r) => r,
            // The errors are the operator-facing reasons the web UI shows too.
            Err(e) => return format!("Could not {action} task #{}: {e}.", t.id),
        };
        info!(
            "{} user {} in chat {}: {action} task {}",
            chat_bridge_log_tag(&req.kind),
            req.user_id,
            req.chat_id,
            t.id
        );
        if action == "pause" {
            format!(
                "Task #{} paused. Its main agent still answers messages.",
                t.id
            )
        } else if result.queued {
            format!(
                "Task #{} resumed. It is queued and starts when a run slot frees up.",
                t.id
            )
        } else {
            format!("Task #{} resumed.", t.id)
        }
    }

    pub fn findings(&self, req: &Request) -> String {
        let t = match self.task_for(req, &req.args) {
            Ok(t) => t,
            Err(reply) => return reply,
        };
        let list = self.backend.findings(&t.id, CHAT_BRIDGE_LIST_LIMIT);
        let secrets = self.task_secrets(&t.id);
        let list = match list {
            Ok(l) => l,
            Err(e) => {
                warn!(
                    "{} findings of task {}: {e}",
                    chat_bridge_log_tag(&req.kind),
                    t.id
                );
                return "Could not read the findings. Try again.".to_string();
            }
        };
        let mut b = format!("Findings of task #{}", t.id);
        if let Ok(m) = self.backend.task_metrics(t.exp_id) {
            b.push_str(&format!(": {}", bridge_severity_line(&m.findings, false)));
        }
        if list.is_empty() {
            b.push_str("\nNo findings yet.");
        }
        for f in &list {
            let title = if f.name.is_empty() {
                &f.vuln_class
            } else {
                &f.name
            };
            // Agents write finding titles: filter them like any text they write.
            b.push_str(&format!(
                "\n[{}] {} · {}",
                f.severity.to_lowercase(),
                safe_text(&one_line(title), &secrets, CHAT_BRIDGE_TITLE_RUNES),
                f.status.replace('_', " ")
            ));
            let link = self.finding_link(f.id);
            if !link.is_empty() {
                b.push_str(&format!("\n{link}"));
            }
        }
        let link = self.task_link(&t.id);
        if !link.is_empty() && list.is_empty() {
            b.push_str(&format!("\n{link}"));
        }
        b
    }

    /// Sends a message without a slash to the main agent of the chat's task. The
    /// answer comes later; it is relayed by [`BridgeCommands::relay_answer`].
    pub fn text(self: &Arc<Self>, req: &Request) -> String {
        let t = match self.task_for(req, "") {
            Ok(t) => t,
            Err(reply) => return reply,
        };
        let agent_message = match self.backend.compose_mention_message(&req.args) {
            Ok(m) => m,
            Err(e) => return format!("Could not send the message: {e}"),
        };
        let this = self.clone();
        let relay_req = req.clone();
        let task_id = t.id.clone();
        let done: TaskChatDone = Box::new(move |answer, end| {
            this.relay_answer(&relay_req, &task_id, &answer, end);
        });
        let started = self.backend.start_task_chat(
            &t,
            TaskChatTurn {
                message: req.args.clone(),
                agent_message,
                done,
            },
        );
        let started = match started {
            Ok(s) => s,
            Err(TaskChatError::Busy) => {
                return format!(
                    "The main agent of task #{} is still answering the previous message. Send yours again when that answer arrives.",
                    t.id
                );
            }
            Err(TaskChatError::Other(e)) => {
                return format!("Task #{} cannot take messages now: {e}.", t.id);
            }
        };
        info!(
            "{} user {} in chat {} sent a message to the main agent of task {}",
            chat_bridge_log_tag(&req.kind),
            req.user_id,
            req.chat_id,
            t.id
        );
        if started.mode == "rule" {
            // The rule handler answers with counts it wrote itself; it is still
            // filtered like any reply, with the task's credentials masked.
            return safe_text(
                &started.rule_reply,
                &self.task_secrets(&t.id),
                CHAT_BRIDGE_ANSWER_RUNES,
            );
        }
        format!(
            "Sent to the main agent of task #{}. Its answer will follow here.",
            t.id
        )
    }

    /// Sends the end of a main-agent turn back to the chat that started it.
    pub fn relay_answer(&self, req: &Request, task_id: &str, answer: &str, end: Option<TurnEnd>) {
        let mut b = String::new();
        if let Some(end) = end {
            b.push_str(&format!(
                "The main agent of task #{task_id} stopped without an answer: {}.",
                bridge_turn_end_reason(end)
            ));
        } else if answer.trim().is_empty() {
            b.push_str(&format!(
                "The main agent of task #{task_id} finished without a text answer."
            ));
        } else if !self.backend.share_text(&req.kind) {
            // Excerpts are off: say that there is an answer, not what it says.
            b.push_str(&format!(
                "The main agent of task #{task_id} answered. Read it in ARTEX."
            ));
        } else {
            b.push_str(&format!(
                "Task #{task_id}, main agent:\n\n{}",
                safe_text(
                    answer,
                    &self.task_secrets(task_id),
                    CHAT_BRIDGE_ANSWER_RUNES
                )
            ));
        }
        let link = self.task_link(task_id);
        if !link.is_empty() {
            b.push_str(&format!("\n\nFull conversation: {link}"));
        }
        self.backend.deliver(req, &b);
    }

    fn task_secrets(&self, task_id: &str) -> Vec<String> {
        self.backend.task_secrets(task_id)
    }

    /// Points at the web UI through the public address configured for
    /// notification back-links. Without one the replies carry no link.
    pub fn task_link(&self, task_id: &str) -> String {
        let base = self.backend.public_base_url();
        let base = trim_trailing_slash(&base);
        if base.is_empty() {
            return String::new();
        }
        format!("{base}/function/tasks/detail?id={task_id}")
    }

    pub fn finding_link(&self, id: i64) -> String {
        let base = self.backend.public_base_url();
        let base = trim_trailing_slash(&base);
        if base.is_empty() {
            return String::new();
        }
        format!("{base}/function/findings/detail?id={id}")
    }

    /// The task name. An unnamed task is shown by its description or goal only when
    /// `share` is on, since operators write scope details and sometimes
    /// credentials there; the text is filtered like any excerpt. The name, which
    /// an operator gives as a title, is filtered too.
    pub fn task_title(&self, t: &BridgeTask, share: bool) -> String {
        let mut title = t.name.clone();
        if title.trim().is_empty() && share {
            title = t.description.clone();
            if title.trim().is_empty() {
                title = t.goal.clone();
            }
        }
        let title = safe_text(
            &one_line(&title),
            &self.task_secrets(&t.id),
            CHAT_BRIDGE_TITLE_RUNES,
        );
        if title.is_empty() {
            "(unnamed)".to_string()
        } else {
            title
        }
    }
}

// ---------- database backend ----------

/// The engine side of the task commands: the web UI's pause/resume and the
/// main-agent turn.
pub trait TaskRuntime: Send + Sync {
    fn apply_control(&self, t: &BridgeTask, action: &str) -> Result<ControlResult, String>;
    fn start_task_chat(
        &self,
        t: &BridgeTask,
        turn: TaskChatTurn,
    ) -> Result<TaskChatStarted, TaskChatError>;
}

/// [`BridgeBackend`] on the database. Commands run on blocking threads of the
/// runtime, so the async database calls are driven with the runtime handle.
pub struct DbBridgeBackend {
    pub(crate) db: Arc<DB>,
    pub(crate) handle: Handle,
    runner: Arc<crate::chatbridge::ChatBridgeRunner>,
    runtime: Option<Arc<dyn TaskRuntime>>,
    interceptor: Option<Arc<apex_intercept::Interceptor>>,
}

impl DbBridgeBackend {
    pub fn new(
        db: Arc<DB>,
        runner: Arc<crate::chatbridge::ChatBridgeRunner>,
        handle: Handle,
    ) -> Self {
        Self {
            db,
            handle,
            runner,
            runtime: None,
            interceptor: None,
        }
    }

    /// Registers the engine side of `/pause`, `/resume` and plain text.
    pub fn with_task_runtime(mut self, rt: Arc<dyn TaskRuntime>) -> Self {
        self.runtime = Some(rt);
        self
    }

    /// Registers the interceptor that approval presses decide with.
    pub fn with_interceptor(mut self, i: Arc<apex_intercept::Interceptor>) -> Self {
        self.interceptor = Some(i);
        self
    }

    pub(crate) fn interceptor(&self) -> Option<&Arc<apex_intercept::Interceptor>> {
        self.interceptor.as_ref()
    }

    pub(crate) fn block<F: std::future::Future>(&self, f: F) -> F::Output {
        self.handle.block_on(f)
    }

    fn to_task(t: &apex_db::tasks::Task) -> BridgeTask {
        BridgeTask {
            id: t.id.to_string(),
            exp_id: t.exploration_id,
            name: t.name.clone(),
            description: t.description.clone(),
            goal: t.goal.clone(),
            status: t.status.clone(),
            paused: t.paused,
            queued: t.queued,
        }
    }
}

impl BridgeBackend for DbBridgeBackend {
    fn selected_task(&self, kind: &str, chat_id: &str) -> Result<String, String> {
        self.block(self.db.chat_bridge_task(kind, chat_id))
            .map_err(|e| e.to_string())
    }

    fn set_selected_task(
        &self,
        kind: &str,
        chat_id: &str,
        chat_type: &str,
        task_id: i64,
    ) -> Result<(), String> {
        self.block(
            self.db
                .set_chat_bridge_task(kind, chat_id, chat_type, task_id),
        )
        .map_err(|e| e.to_string())
    }

    fn task(&self, id: &str) -> Option<BridgeTask> {
        let n: i64 = id.parse().ok()?;
        match self.block(self.db.get_task(n)) {
            Ok(Some(t)) => Some(Self::to_task(&t)),
            _ => None,
        }
    }

    fn list_tasks(&self) -> Vec<BridgeTask> {
        self.block(self.db.list_tasks())
            .map(|l| l.iter().map(Self::to_task).collect())
            .unwrap_or_default()
    }

    fn task_metrics_all(&self) -> Result<HashMap<i64, TaskListMetrics>, String> {
        self.block(self.db.task_list_metrics_all())
            .map_err(|e| e.to_string())
    }

    fn task_metrics(&self, exp_id: i64) -> Result<TaskListMetrics, String> {
        self.block(self.db.task_list_metrics(exp_id))
            .map_err(|e| e.to_string())
    }

    fn apply_control(&self, t: &BridgeTask, action: &str) -> Result<ControlResult, String> {
        match &self.runtime {
            Some(rt) => rt.apply_control(t, action),
            None => Err("task control is not available".to_string()),
        }
    }

    fn start_task_chat(
        &self,
        t: &BridgeTask,
        turn: TaskChatTurn,
    ) -> Result<TaskChatStarted, TaskChatError> {
        match &self.runtime {
            Some(rt) => rt.start_task_chat(t, turn),
            None => Err(TaskChatError::Other(
                "the main agent is not available".to_string(),
            )),
        }
    }

    fn findings(&self, task_id: &str, limit: usize) -> Result<Vec<BridgeFinding>, String> {
        let mut f = apex_db::findings::FindingFilter::default();
        f.task_id = task_id.to_string();
        f.sort = "severity".to_string();
        let list = self
            .block(self.db.list_findings_filtered(f, limit as i64))
            .map_err(|e| e.to_string())?;
        Ok(list
            .into_iter()
            .map(|f| BridgeFinding {
                id: f.id,
                name: f.name,
                vuln_class: f.vuln_class,
                severity: f.severity,
                status: f.status,
            })
            .collect())
    }

    fn task_secrets(&self, task_id: &str) -> Vec<String> {
        let Ok(id) = task_id.parse::<i64>() else {
            return Vec::new();
        };
        match self.block(self.db.task_credentials(id)) {
            Ok(creds) => creds
                .into_iter()
                .filter(|c| !c.password.is_empty())
                .map(|c| c.password)
                .collect(),
            Err(e) => {
                warn!("[chatbridge] read credentials of task {task_id} to mask them: {e}");
                Vec::new()
            }
        }
    }

    fn public_base_url(&self) -> String {
        self.block(
            self.db
                .get_setting(crate::notifier::SETTING_NOTIFY_PUBLIC_BASE_URL),
        )
        .ok()
        .flatten()
        .unwrap_or_default()
        .trim()
        .to_string()
    }

    fn share_text(&self, kind: &str) -> bool {
        matches!(self.block(self.db.chat_bridge_by_kind(kind)), Ok(b) if b.share_text)
    }

    fn deliver(&self, req: &Request, text: &str) {
        let runner = self.runner.clone();
        let req = req.clone();
        let text = text.to_string();
        self.handle.spawn(async move {
            if let Err(e) = runner.deliver(&req, &text).await {
                if !runner.cancel_token().is_cancelled() {
                    warn!(
                        "{} answer to chat {} not delivered: {e}",
                        chat_bridge_log_tag(&req.kind),
                        req.chat_id
                    );
                }
            }
        });
    }
}

#[cfg(test)]
pub(crate) mod fakes {
    use super::*;
    use parking_lot::Mutex;

    /// An in-memory server for the command tests: one task and an enabled bridge.
    #[derive(Default)]
    pub struct FakeBackend {
        pub tasks: Mutex<Vec<BridgeTask>>,
        pub selected: Mutex<HashMap<(String, String), String>>,
        pub findings: Mutex<Vec<BridgeFinding>>,
        pub secrets: Mutex<Vec<String>>,
        pub base_url: Mutex<String>,
        pub share: Mutex<bool>,
        pub metrics: Mutex<TaskListMetrics>,
        pub sent: Mutex<Vec<(String, String)>>,
        pub chat_messages: Mutex<Vec<String>>,
        pub text_mode: Mutex<String>,
        pub busy: Mutex<bool>,
    }

    impl FakeBackend {
        pub fn with_task(name: &str, description: &str) -> Arc<Self> {
            let f = Arc::new(Self::default());
            f.tasks.lock().push(BridgeTask {
                id: "12".into(),
                exp_id: 5,
                name: name.into(),
                description: description.into(),
                ..Default::default()
            });
            *f.text_mode.lock() = "rule".into();
            f
        }
    }

    impl BridgeBackend for FakeBackend {
        fn selected_task(&self, kind: &str, chat_id: &str) -> Result<String, String> {
            Ok(self
                .selected
                .lock()
                .get(&(kind.into(), chat_id.into()))
                .cloned()
                .unwrap_or_default())
        }
        fn set_selected_task(
            &self,
            kind: &str,
            chat_id: &str,
            _t: &str,
            id: i64,
        ) -> Result<(), String> {
            self.selected
                .lock()
                .insert((kind.into(), chat_id.into()), id.to_string());
            Ok(())
        }
        fn task(&self, id: &str) -> Option<BridgeTask> {
            self.tasks.lock().iter().find(|t| t.id == id).cloned()
        }
        fn list_tasks(&self) -> Vec<BridgeTask> {
            self.tasks.lock().clone()
        }
        fn task_metrics_all(&self) -> Result<HashMap<i64, TaskListMetrics>, String> {
            Ok(HashMap::from([(5, self.metrics.lock().clone())]))
        }
        fn task_metrics(&self, _exp: i64) -> Result<TaskListMetrics, String> {
            Ok(self.metrics.lock().clone())
        }
        fn apply_control(&self, t: &BridgeTask, action: &str) -> Result<ControlResult, String> {
            let mut tasks = self.tasks.lock();
            let task = tasks.iter_mut().find(|x| x.id == t.id).unwrap();
            match (action, task.paused) {
                ("pause", true) => Err("task is already paused".into()),
                ("pause", false) => {
                    task.paused = true;
                    Ok(ControlResult::default())
                }
                (_, _) => {
                    task.paused = false;
                    Ok(ControlResult::default())
                }
            }
        }
        fn start_task_chat(
            &self,
            _t: &BridgeTask,
            turn: TaskChatTurn,
        ) -> Result<TaskChatStarted, TaskChatError> {
            if *self.busy.lock() {
                return Err(TaskChatError::Busy);
            }
            self.chat_messages.lock().push(turn.message.clone());
            Ok(TaskChatStarted {
                mode: self.text_mode.lock().clone(),
                rule_reply: "Task is in rule mode, 2 findings.".into(),
            })
        }
        fn findings(&self, _id: &str, limit: usize) -> Result<Vec<BridgeFinding>, String> {
            let mut l = self.findings.lock().clone();
            let rank = |s: &str| match s {
                "critical" => 0,
                "high" => 1,
                "medium" => 2,
                _ => 3,
            };
            l.sort_by_key(|f| rank(&f.severity));
            l.truncate(limit);
            Ok(l)
        }
        fn task_secrets(&self, _id: &str) -> Vec<String> {
            self.secrets.lock().clone()
        }
        fn public_base_url(&self) -> String {
            self.base_url.lock().clone()
        }
        fn share_text(&self, _kind: &str) -> bool {
            *self.share.lock()
        }
        fn deliver(&self, req: &Request, text: &str) {
            self.sent
                .lock()
                .push((req.chat_id.clone(), text.to_string()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fakes::FakeBackend;
    use super::*;
    use apex_chatbridge::CHAT_TYPE_PRIVATE;

    const KIND: &str = "t-fake-bridge";

    fn req(name: &str, args: &str) -> Request {
        Request {
            kind: KIND.into(),
            chat_id: "100".into(),
            chat_type: CHAT_TYPE_PRIVATE.into(),
            user_id: "7".into(),
            command: name.into(),
            args: args.into(),
            ..Default::default()
        }
    }

    fn run(cmds: &Arc<BridgeCommands>, name: &str, args: &str) -> String {
        let h = cmds.handlers();
        let r = req(name, args);
        if name.is_empty() {
            return (h.text.unwrap())(&CallContext::background(), r);
        }
        let c = h
            .commands
            .iter()
            .find(|c| c.name == name)
            .unwrap_or_else(|| panic!("no /{name} command"));
        (c.run)(&CallContext::background(), r)
    }

    #[test]
    fn task_commands() {
        let fake = FakeBackend::with_task("", "check the login form");
        let cmds = BridgeCommands::new(fake.clone());

        // Nothing selected yet: commands that need a task say how to pick one,
        // and plain text is not sent anywhere.
        for name in ["task", "pause", "findings", ""] {
            assert_eq!(
                run(&cmds, name, ""),
                BRIDGE_NO_TASK_REPLY,
                "/{name} without a task"
            );
        }

        // The task is unnamed: with excerpts off its description stays in the web UI.
        let got = run(&cmds, "tasks", "");
        assert!(
            got.contains("#12 ")
                && got.contains("(unnamed)")
                && !got.contains("check the login form"),
            "{got}"
        );
        *fake.share.lock() = true;
        assert!(run(&cmds, "tasks", "").contains("check the login form"));
        *fake.share.lock() = false;
        assert!(run(&cmds, "task", "abc").contains("is a number"));
        assert!(run(&cmds, "task", "999999999").contains("was not found"));
        assert!(run(&cmds, "task", "0").contains("is a number"));

        // Selecting is stored per chat and shown by /task and /tasks.
        let got = run(&cmds, "task", "#012");
        assert!(
            got.contains("Selected task #12") && got.contains("main agent"),
            "{got}"
        );
        assert_eq!(
            fake.selected
                .lock()
                .get(&(KIND.into(), "100".into()))
                .map(String::as_str),
            Some("12")
        );
        assert!(run(&cmds, "task", "").contains("Selected task #12"));
        let got = run(&cmds, "tasks", "");
        assert!(got.contains("#12 ") && got.contains("(selected)"), "{got}");

        // /pause and /resume are the web UI's control.
        assert!(run(&cmds, "pause", "").contains("paused"));
        assert!(fake.tasks.lock()[0].paused);
        let got = run(&cmds, "pause", "");
        assert!(
            got.contains("Could not pause") && got.contains("already paused"),
            "{got}"
        );
        assert!(run(&cmds, "resume", "12").contains("resumed"));
        assert!(!fake.tasks.lock()[0].paused);

        // /findings: titles, severities and statuses, never the evidence.
        assert!(run(&cmds, "findings", "").contains("No findings yet"));
        fake.findings.lock().push(BridgeFinding {
            id: 2,
            name: String::new(),
            vuln_class: "info-leak".into(),
            severity: "low".into(),
            status: "open".into(),
        });
        fake.findings.lock().push(BridgeFinding {
            id: 1,
            name: "SQL injection in login".into(),
            vuln_class: "sqli".into(),
            severity: "high".into(),
            status: "needs_review".into(),
        });
        fake.metrics.lock().findings = FindingSeverityCounts {
            critical: 0,
            high: 1,
            medium: 0,
            low: 1,
        };
        let got = run(&cmds, "findings", "");
        assert!(
            got.contains("[high] SQL injection in login · needs review")
                && got.contains("[low] info-leak"),
            "{got}"
        );
        assert!(got.find("[high]") < got.find("[low]"));
        assert!(
            got.starts_with("Findings of task #12: 0 critical, 1 high, 0 medium, 1 low"),
            "{got}"
        );
        // Links appear once a public address is configured.
        *fake.base_url.lock() = "https://artex.example/".into();
        assert!(
            run(&cmds, "findings", "")
                .contains("https://artex.example/function/findings/detail?id=1")
        );
        assert!(
            run(&cmds, "task", "").contains("https://artex.example/function/tasks/detail?id=12")
        );

        // Plain text goes to the task's main agent: here the rule handler, so the
        // reply comes back at once.
        let got = run(&cmds, "", "how is it going?");
        assert!(got.contains("rule mode"), "{got}");
        assert_eq!(fake.chat_messages.lock().as_slice(), ["how is it going?"]);
        // A busy main agent says so.
        *fake.busy.lock() = true;
        assert!(run(&cmds, "", "again").contains("still answering the previous message"));
        // A real answer is announced, not shown.
        *fake.busy.lock() = false;
        *fake.text_mode.lock() = "llm".into();
        assert_eq!(
            run(&cmds, "", "go"),
            "Sent to the main agent of task #12. Its answer will follow here."
        );
    }

    #[test]
    fn titles_and_lists_mask_credentials_and_cap_length() {
        let fake = FakeBackend::with_task("login for Correct-Horse-9 on app.example", "");
        *fake.secrets.lock() = vec!["Correct-Horse-9".into()];
        let cmds = BridgeCommands::new(fake.clone());
        let got = run(&cmds, "tasks", "");
        assert!(!got.contains("Correct-Horse-9"), "{got}");
        // Over ten tasks: the list is capped and says how many exist.
        for i in 13..30 {
            fake.tasks.lock().push(BridgeTask {
                id: i.to_string(),
                exp_id: i,
                name: format!("t{i}"),
                ..Default::default()
            });
        }
        let got = run(&cmds, "tasks", "");
        assert!(got.starts_with("Tasks (10 of 18):"), "{got}");
        assert_eq!(got.matches("\n#").count(), 10);
    }

    #[test]
    fn relay_answer() {
        let fake = FakeBackend::with_task("", "");
        *fake.secrets.lock() = vec!["Correct-Horse-9".into()];
        let cmds = BridgeCommands::new(fake.clone());
        let r = req("", "");
        let answer = "Logged in as admin with Correct-Horse-9.\n```http\nGET /admin HTTP/1.1\nCookie: sid=abcdef123456\n```\nNext I will map the admin panel.";

        // Excerpts are off by default: the chat hears that there is an answer, not what it says.
        cmds.relay_answer(&r, "12", answer, None);
        {
            let sent = fake.sent.lock();
            assert_eq!(sent.len(), 1);
            assert!(
                sent[0].1.contains("answered. Read it in ARTEX") && !sent[0].1.contains("admin"),
                "{}",
                sent[0].1
            );
        }

        // With excerpts on, the answer is relayed through safe_text.
        *fake.share.lock() = true;
        fake.sent.lock().clear();
        cmds.relay_answer(&r, "12", answer, None);
        let sent = fake.sent.lock().clone();
        assert_eq!(sent.len(), 1);
        let msg = &sent[0].1;
        assert!(
            msg.starts_with("Task #12, main agent:")
                && msg.contains("Next I will map the admin panel."),
            "{msg}"
        );
        for leak in ["Correct-Horse-9", "abcdef123456", "GET /admin"] {
            assert!(!msg.contains(leak), "relay leaked {leak:?}: {msg}");
        }

        // A turn that ended without an answer gets a fixed reason, not the error.
        fake.sent.lock().clear();
        cmds.relay_answer(&r, "12", "", Some(TurnEnd::PausedWithTask));
        assert!(fake.sent.lock()[0].1.contains("the task was paused"));
        fake.sent.lock().clear();
        cmds.relay_answer(&r, "12", "  ", None);
        assert!(
            fake.sent.lock()[0]
                .1
                .contains("finished without a text answer")
        );

        // The link follows once a public address is configured.
        *fake.base_url.lock() = "https://artex.example//".into();
        fake.sent.lock().clear();
        cmds.relay_answer(&r, "12", "", Some(TurnEnd::Other));
        let m = fake.sent.lock()[0].1.clone();
        assert!(
            m.ends_with("\n\nFull conversation: https://artex.example/function/tasks/detail?id=12"),
            "{m}"
        );
    }

    #[test]
    fn turn_end_reasons_are_fixed_texts() {
        assert_eq!(
            bridge_turn_end_reason(TurnEnd::PausedWithTask),
            "the task was paused"
        );
        assert_eq!(
            bridge_turn_end_reason(TurnEnd::StoppedByUser),
            "the turn was stopped in ARTEX"
        );
        assert_eq!(
            bridge_turn_end_reason(TurnEnd::Cancelled),
            "the turn was cancelled"
        );
        assert_eq!(
            bridge_turn_end_reason(TurnEnd::Other),
            "it hit an error, see the task in ARTEX"
        );
        assert_eq!(
            TurnEnd::from_cause_code("chat_paused_with_task"),
            TurnEnd::PausedWithTask
        );
        assert_eq!(
            TurnEnd::from_cause_code("chat_stopped_by_user"),
            TurnEnd::StoppedByUser
        );
        assert_eq!(TurnEnd::from_cause_code("shutdown"), TurnEnd::Cancelled);
    }

    #[test]
    fn severity_line_and_one_line() {
        let c = FindingSeverityCounts {
            critical: 0,
            high: 2,
            medium: 0,
            low: 1,
        };
        assert_eq!(
            bridge_severity_line(&c, false),
            "0 critical, 2 high, 0 medium, 1 low"
        );
        assert_eq!(bridge_severity_line(&c, true), "2 high, 1 low");
        assert_eq!(
            bridge_severity_line(&FindingSeverityCounts::default(), true),
            ""
        );
        assert_eq!(one_line("  a \n\t b  c "), "a b c");
    }

    #[test]
    fn resolved_status_order() {
        let mut t = BridgeTask {
            status: "running".into(),
            ..Default::default()
        };
        assert_eq!(resolved_task_status(&t), "running");
        t.paused = true;
        assert_eq!(resolved_task_status(&t), "paused");
        t.queued = true;
        assert_eq!(resolved_task_status(&t), "queued");
        t.status = "done".into();
        assert_eq!(resolved_task_status(&t), "done");
        assert_eq!(resolved_task_status(&BridgeTask::default()), "created");
    }
}
