use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use crate::core::{
    ApexActivity, ApexAssetStore, ApexCoreTool, ApexDeferredInfo, ApexEgressPolicy,
    ApexExplorationStore, ApexLLMProvider, ApexTodoStore, ApexToolContext,
    ApexWebSearchOpts,
};
use crate::layer5::finding_recorder::ApexFindingRecorder;
use crate::layer5::triage::ApexTriageClient;
use crate::layer6::filetools::default_tools;
use crate::layer6::webfetch::with_web_fetch;
use crate::layer7::deferred::deferred_system;
use crate::layer7::tools::ApexToolSet;
use crate::layer8::antipoll::{ApexPollLoopDetector, ApexPollLoopDetectedError};
use crate::layer8::failloop::ApexFailLoopDetector;
use crate::layer8::mainagent::{ApexAgentSession, ApexAgentSessionOptions};

pub const KEENABLE_SEARCH_TITLE: &str = "APEX";
pub const WORKER_CHAT_MARKER_PREFIX: &str = "<!-- APEX_WORKER_CHAT:";
pub const SETTLE_WRAP_UP_PROMPT: &str = "You are about to be terminated because your budget is exhausted. Do not run any more commands/probes. Please, in order: (1) write back everything you have identified above but not yet written back, item by item — new assets with insert_assets, exploration conclusions/facts with record_fact, confirmed findings with report_finding; (2) **finally, in a single standalone sentence of plain text** summarize what you did and which key conclusions you reached (this sentence is shown as this run's result — be sure to output it).";

pub fn worker_session_id(exploration_id: i64, intent_id: i64) -> String {
    format!("exp{}-worker-i{}", exploration_id, intent_id)
}

pub fn worker_chat_marker(request_id: &str) -> String {
    format!("{}{} -->", WORKER_CHAT_MARKER_PREFIX, request_id)
}

pub fn default_tools_except(base: &str, exclude: &[&str]) -> Vec<Arc<dyn ApexCoreTool>> {
    let drop_set: HashSet<&str> = exclude.iter().copied().collect();
    default_tools(base)
        .into_iter()
        .filter(|t| !drop_set.contains(t.name()))
        .collect()
}

pub fn proxy_env(proxy_addr: &str, ca_cert: &str) -> Vec<(String, String)> {
    if proxy_addr.is_empty() {
        return Vec::new();
    }
    let mut env = vec![
        ("HTTP_PROXY".to_string(), proxy_addr.to_string()),
        ("HTTPS_PROXY".to_string(), proxy_addr.to_string()),
        ("http_proxy".to_string(), proxy_addr.to_string()),
        ("https_proxy".to_string(), proxy_addr.to_string()),
        ("ALL_PROXY".to_string(), proxy_addr.to_string()),
    ];
    if !ca_cert.is_empty() {
        env.push(("SSL_CERT_FILE".to_string(), ca_cert.to_string()));
        env.push(("REQUESTS_CA_BUNDLE".to_string(), ca_cert.to_string()));
        env.push(("CURL_CA_BUNDLE".to_string(), ca_cert.to_string()));
        env.push(("GIT_SSL_CAINFO".to_string(), ca_cert.to_string()));
        env.push(("NODE_EXTRA_CA_CERTS".to_string(), ca_cert.to_string()));
        env.push(("NODE_USE_ENV_PROXY".to_string(), "1".to_string()));
    }
    env
}

pub struct ApexWorker {
    pub finding_recorder: Option<Arc<dyn ApexFindingRecorder>>,
    pub triage: Option<Arc<dyn ApexTriageClient>>,
    pub prov: Arc<dyn ApexLLMProvider>,
    pub model: String,
    pub work_dir: String,
    pub proxy_addr: String,
    pub proxy_ca_cert: String,
    pub web_search: ApexWebSearchOpts,
    pub window: usize,
    pub max_turns: usize,
    pub run_timeout: Duration,
    pub extra_tools: Vec<Arc<dyn ApexCoreTool>>,
    pub inject_constraints: bool,
    pub non_streaming: bool,
    pub noa_enabled: bool,
    pub max_tokens: usize,
    pub lessons_block: String,
    pub egress_policy: Option<Arc<ApexEgressPolicy>>,
}

impl ApexWorker {
    pub fn new(
        prov: Arc<dyn ApexLLMProvider>,
        model: impl Into<String>,
        work_dir: impl Into<String>,
        window: usize,
        max_turns: usize,
        extra_tools: Vec<Arc<dyn ApexCoreTool>>,
    ) -> Self {
        Self {
            finding_recorder: None,
            triage: None,
            prov,
            model: model.into(),
            work_dir: work_dir.into(),
            proxy_addr: String::new(),
            proxy_ca_cert: String::new(),
            web_search: ApexWebSearchOpts::default(),
            window,
            max_turns,
            run_timeout: Duration::ZERO,
            extra_tools,
            inject_constraints: true,
            non_streaming: false,
            noa_enabled: false,
            max_tokens: 0,
            lessons_block: String::new(),
            egress_policy: None,
        }
    }

    pub fn set_proxy(&mut self, addr: impl Into<String>, ca_cert: impl Into<String>) {
        self.proxy_addr = addr.into();
        self.proxy_ca_cert = ca_cert.into();
    }

    pub fn set_web_search(&mut self, opts: ApexWebSearchOpts) {
        self.web_search = opts;
    }

    pub fn set_run_timeout(&mut self, dur: Duration) {
        self.run_timeout = dur;
    }

    pub fn set_lessons_block(&mut self, block: impl Into<String>) {
        self.lessons_block = block.into();
    }

    #[allow(clippy::too_many_arguments)]
    pub fn execute(
        &self,
        worker_name: &str,
        task_id: i64,
        intent_id: i64,
        intent_summary: &str,
        goal: &str,
        as_store: Option<Arc<ApexAssetStore>>,
        ts: Option<Arc<ApexExplorationStore>>,
        mut emit: Option<&mut dyn FnMut(ApexActivity)>,
    ) -> anyhow::Result<String> {
        let tsx = ApexToolSet::new(ts.clone(), worker_name);
        if let Some(ref rec) = self.finding_recorder {
            tsx.set_finding_recorder(Some(rec.clone()));
        }
        if let Some(ref tri) = self.triage {
            tsx.set_triage(Some(tri.clone()));
        }
        if let Some(ref asset_s) = as_store {
            let cs = asset_s.companies();
            tsx.set_asset_store(Some(asset_s.clone()), Some(cs));
        }
        tsx.set_task_id(task_id);
        tsx.set_owner_node(intent_id);

        let mut tools = default_tools(&self.work_dir);
        tools = with_web_fetch(tools, &self.proxy_addr, &self.proxy_ca_cert, None, None);
        tools.push(tsx.record_fact());
        tools.push(tsx.add_finding());
        tools.push(tsx.get_intent_context());
        tools.push(tsx.record_coverage());
        tools.push(tsx.task_brief_tool());
        tools.push(tsx.insert_assets());
        tools.push(tsx.knowledge_lookup());
        tools.push(tsx.save_task_credential());
        tools.push(tsx.list_task_credentials());
        tools.extend(self.extra_tools.clone());

        let def = ApexDeferredInfo::default();
        let sys_prompt = format!(
            "You are {}, a security execution worker.\nTask goal: {}\nAssigned intent #{}: {}\nWrite back facts with record_fact and confirmed vulnerabilities with report_finding.",
            worker_name, goal, intent_id, intent_summary
        );
        let (system, boundary) = deferred_system(&sys_prompt, &def);

        let exp_id = ts.as_ref().map(|s| s.id()).unwrap_or(0);
        let session_id = worker_session_id(exp_id, intent_id);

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
        let tool_ctx = ApexToolContext {
            working_dir: self.work_dir.clone(),
            ..Default::default()
        };

        let mut poll_det = ApexPollLoopDetector::new();
        let mut fail_det = ApexFailLoopDetector::new();
        let mut loop_err: Option<anyhow::Error> = None;
        let mut seq_id = 0usize;
        let mut pending_ids: Vec<String> = Vec::new();

        let prompt = format!("Execute intent #{}: {}", intent_id, intent_summary);
        let (text, _reason) = session.run(&prompt, &tool_ctx, |mut act| {
            if loop_err.is_none() {
                match act.kind.as_str() {
                    "tool_use" => {
                        seq_id += 1;
                        let call_id = format!("call-{}", seq_id);
                        poll_det.on_tool_use(&call_id, &act.summary, &act.detail);
                        fail_det.on_tool_use(&call_id, &act.summary, &act.detail);
                        pending_ids.push(call_id);
                    }
                    "tool_result" => {
                        if let Some(call_id) = pending_ids.pop() {
                            if poll_det.on_tool_result(&call_id, &act.detail, act.is_error) {
                                loop_err = Some(anyhow::Error::new(ApexPollLoopDetectedError));
                            } else if let Some(fe) =
                                fail_det.on_tool_result(&call_id, &act.detail, act.is_error)
                            {
                                loop_err = Some(anyhow::Error::new(fe));
                            }
                        }
                    }
                    _ => {}
                }
            }
            if let Some(ref mut cb) = emit {
                act.worker = worker_name.to_string();
                act.intent_id = intent_id;
                cb(act);
            }
        })?;

        if let Some(e) = loop_err {
            return Err(e);
        }
        Ok(text)
    }
}
