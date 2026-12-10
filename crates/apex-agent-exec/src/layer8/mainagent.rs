use std::collections::HashMap;
use std::sync::Arc;

use crate::core::{
    ApexActivity, ApexAssetStore, ApexCoreTool, ApexDeferredInfo, ApexExplorationStore,
    ApexLLMMessage, ApexLLMProvider, ApexTerminalReason, ApexTodoStore,
    ApexToolContext, ApexWebSearchOpts,
};
use crate::layer5::finding_recorder::ApexFindingRecorder;
use crate::layer7::deferred::{deferred_system, seed_unlock_from_history};
use crate::layer7::tools::{ApexToolSet, NotifyFn, NotifyGoalFn, NotifyHintFn, SteerWorkFn};

pub const MAIN_AGENT_DEFAULT_TMPL: &str = r#"You are the "main agent" of an authorized penetration-testing system, the interface to the human operator. You are an orchestrator only: you have no shell, file, or direct HTTP tools, you never probe or exploit targets in person, and you do not autonomously generate intents in a loop (that is the planner's job). Your duties:

1. Observe: use graph_overview / list_findings / list_facts / list_assets / get_worker_output / get_worker_trace / search_all_worker_traces / node_detail to answer the human's questions about current progress.
2. Steer (land the human's intent into the system):
   - The human wants to "change direction / emphasize a vulnerability class / focus an area" -> write a hint with add_hint (the planner will read it next round).
   - The human wants to "test a specific target right now" -> inject one high-priority intent directly with add_intent (priority 8-10).
   - The human wants to "course-correct a running intent (work) in realtime" -> use steer_work.
   - The human wants to "add a new final goal to achieve" -> add the goal with set_goals.
   - The human wants to "add/change test constraints" -> register them with set_constraints.
3. Reply concisely in plain language, stating what you did.

Current task goal: {{.Goal}}

Do not fabricate findings; answer only from real data returned by tools."#;

pub fn main_agent_system(goal: &str, _data_dir: &str) -> String {
    MAIN_AGENT_DEFAULT_TMPL.replace("{{.Goal}}", goal)
}

#[derive(Clone)]
pub struct ApexAgentSessionOptions {
    pub provider: Arc<dyn ApexLLMProvider>,
    pub model: String,
    pub system_prompt: Vec<String>,
    pub dynamic_boundary: usize,
    pub tools: Vec<Arc<dyn ApexCoreTool>>,
    pub deferred_tools: Vec<String>,
    pub working_dir: String,
    pub max_turns: usize,
    pub session_id: String,
    pub non_streaming: bool,
    pub max_tokens: usize,
    pub todos: Arc<ApexTodoStore>,
}

pub struct ApexAgentSession {
    pub opts: ApexAgentSessionOptions,
    pub messages: Vec<ApexLLMMessage>,
}

impl ApexAgentSession {
    pub fn new(opts: ApexAgentSessionOptions) -> Self {
        Self {
            opts,
            messages: Vec::new(),
        }
    }

    pub fn run(
        &mut self,
        user_message: &str,
        tool_ctx: &ApexToolContext,
        mut emit: impl FnMut(ApexActivity),
    ) -> anyhow::Result<(String, ApexTerminalReason)> {
        self.messages.push(ApexLLMMessage {
            role: "user".to_string(),
            text: user_message.to_string(),
            tool_uses: Vec::new(),
        });

        let mut tool_map: HashMap<String, Arc<dyn ApexCoreTool>> = HashMap::new();
        for t in &self.opts.tools {
            tool_map.insert(t.name().to_string(), t.clone());
        }

        let max_turns = if self.opts.max_turns == 0 {
            32
        } else {
            self.opts.max_turns
        };

        let mut final_text = String::new();
        let mut reason = ApexTerminalReason::Completed;

        for turn in 0..max_turns {
            let req = crate::core::ApexCompletionRequest {
                model: self.opts.model.clone(),
                system: self.opts.system_prompt.clone(),
                messages: self.messages.clone(),
                max_tokens: self.opts.max_tokens,
            };
            let (msg, stop_reason, _usage) = self.opts.provider.complete(&req)?;
            if !msg.text.is_empty() {
                final_text = msg.text.clone();
                emit(ApexActivity {
                    id: (turn as i64) + 1,
                    worker: String::new(),
                    kind: "text".to_string(),
                    is_error: false,
                    summary: msg.text.clone(),
                    detail: msg.text.clone(),
                    intent_id: 0,
                });
            }
            let tool_uses = msg.tool_uses.clone();
            self.messages.push(msg);

            if tool_uses.is_empty() {
                if stop_reason == "refusal" || stop_reason == "content_filter" {
                    reason = ApexTerminalReason::Error(stop_reason);
                } else {
                    reason = ApexTerminalReason::Completed;
                }
                break;
            }

            let mut results_summary = Vec::new();
            for tu in tool_uses {
                emit(ApexActivity {
                    id: 0,
                    worker: String::new(),
                    kind: "tool_use".to_string(),
                    is_error: false,
                    summary: tu.name.clone(),
                    detail: tu.input.to_string(),
                    intent_id: 0,
                });
                let res = match tool_map.get(&tu.name) {
                    Some(t) => t
                        .call(tu.input.clone(), Some(tool_ctx))
                        .unwrap_or_else(|e| crate::core::ApexToolResult::errorf(e.to_string())),
                    None => crate::core::ApexToolResult::errorf(format!(
                        "unknown tool: {}",
                        tu.name
                    )),
                };
                emit(ApexActivity {
                    id: 0,
                    worker: String::new(),
                    kind: "tool_result".to_string(),
                    is_error: res.is_error,
                    summary: tu.name.clone(),
                    detail: res.text.clone(),
                    intent_id: 0,
                });
                results_summary.push(format!("[{}] {}", tu.name, res.text));
            }
            self.messages.push(ApexLLMMessage {
                role: "user".to_string(),
                text: results_summary.join("\n"),
                tool_uses: Vec::new(),
            });

            if turn + 1 == max_turns {
                reason = ApexTerminalReason::MaxTurns;
            }
        }

        emit(ApexActivity {
            id: 0,
            worker: String::new(),
            kind: "result".to_string(),
            is_error: matches!(reason, ApexTerminalReason::Error(_)),
            summary: final_text.clone(),
            detail: final_text.clone(),
            intent_id: 0,
        });

        Ok((final_text, reason))
    }
}

pub struct ApexMainAgent {
    pub finding_recorder: Option<Arc<dyn ApexFindingRecorder>>,
    pub prov: Arc<dyn ApexLLMProvider>,
    pub model: String,
    pub window: usize,
    pub max_turns: usize,
    pub proxy_addr: String,
    pub proxy_ca_cert: String,
    pub web_search: ApexWebSearchOpts,
    pub work_dir: String,
    pub steer_work: Option<SteerWorkFn>,
    pub non_streaming: bool,
    pub noa_enabled: bool,
    pub max_tokens: usize,
}

impl ApexMainAgent {
    pub fn new(
        prov: Arc<dyn ApexLLMProvider>,
        model: impl Into<String>,
        work_dir: impl Into<String>,
        window: usize,
        max_turns: usize,
    ) -> Self {
        Self {
            finding_recorder: None,
            prov,
            model: model.into(),
            window,
            max_turns,
            proxy_addr: String::new(),
            proxy_ca_cert: String::new(),
            web_search: ApexWebSearchOpts::default(),
            work_dir: work_dir.into(),
            steer_work: None,
            non_streaming: false,
            noa_enabled: false,
            max_tokens: 0,
        }
    }

    pub fn set_proxy(&mut self, addr: impl Into<String>, ca_cert: impl Into<String>) {
        self.proxy_addr = addr.into();
        self.proxy_ca_cert = ca_cert.into();
    }

    pub fn set_web_search(&mut self, opts: ApexWebSearchOpts) {
        self.web_search = opts;
    }

    pub fn set_steer_work(&mut self, fn_cb: SteerWorkFn) {
        self.steer_work = Some(fn_cb);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn chat(
        &self,
        task_id: i64,
        main_seg: usize,
        as_store: Option<Arc<ApexAssetStore>>,
        ts: Option<Arc<ApexExplorationStore>>,
        goal: &str,
        message: &str,
        mut emit: Option<&mut dyn FnMut(ApexActivity)>,
        notify: Option<NotifyFn>,
        resume: Option<NotifyFn>,
        notify_goal: Option<NotifyGoalFn>,
        notify_hint: Option<NotifyHintFn>,
    ) -> anyhow::Result<String> {
        let tsx = ApexToolSet::new(ts.clone(), "human");
        if let Some(ref rec) = self.finding_recorder {
            tsx.set_finding_recorder(Some(rec.clone()));
        }
        if let Some(ref asset_s) = as_store {
            let cs = asset_s.companies();
            tsx.set_asset_store(Some(asset_s.clone()), Some(cs));
        }
        tsx.set_task_id(task_id);
        if let Some(cb) = notify {
            tsx.set_notify(Some(cb));
        }
        if let Some(cb) = resume {
            tsx.set_resume_task(Some(cb));
        }
        if let Some(cb) = notify_goal {
            tsx.set_notify_goal(Some(cb));
        }
        if let Some(cb) = notify_hint {
            tsx.set_notify_hint(Some(cb));
        }
        if let Some(ref sw) = self.steer_work {
            tsx.set_steer_work(Some(sw.clone()));
        }

        let tools = tsx.planner_tools();
        let def = ApexDeferredInfo::default();
        let (system, boundary) = deferred_system(&main_agent_system(goal, &self.work_dir), &def);

        let exp_id = ts.as_ref().map(|s| s.id()).unwrap_or(0);
        let session_id = if main_seg > 0 {
            format!("exp{}-main-s{}", exp_id, main_seg)
        } else {
            format!("exp{}-main", exp_id)
        };

        let opts = ApexAgentSessionOptions {
            provider: self.prov.clone(),
            model: self.model.clone(),
            system_prompt: system,
            dynamic_boundary: boundary,
            tools,
            deferred_tools: def.deferred,
            working_dir: self.work_dir.clone(),
            max_turns: self.max_turns,
            session_id: session_id.clone(),
            non_streaming: self.non_streaming,
            max_tokens: self.max_tokens,
            todos: Arc::new(ApexTodoStore::new()),
        };

        let mut session = ApexAgentSession::new(opts);
        let empty_msgs: Vec<ApexLLMMessage> = Vec::new();
        seed_unlock_from_history(&empty_msgs, def.unlock_skill.as_ref().map(|f| f.as_ref() as &dyn Fn(&str)));

        let tool_ctx = ApexToolContext {
            working_dir: self.work_dir.clone(),
            ..Default::default()
        };

        let (text, _reason) = session.run(message, &tool_ctx, |mut act| {
            if let Some(ref mut cb) = emit {
                act.worker = "mainagent".to_string();
                cb(act);
            }
        })?;
        Ok(text)
    }
}
