use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use crate::core::{
    ApexActivity, ApexCoreTool, ApexDeferredInfo, ApexEgressPolicy, ApexLLMProvider,
    ApexTodoStore, ApexToolContext, ApexWebSearchOpts,
};
use crate::layer6::filetools::default_tools;
use crate::layer6::webfetch::with_web_fetch;
use crate::layer7::deferred::deferred_system;
use crate::layer8::mainagent::{ApexAgentSession, ApexAgentSessionOptions};

pub const MAX_CHAT_SESSION_ID: usize = 64;
pub const FINDING_RETEST_AGENT_KEY: &str = "finding_retest";

pub fn chat_work_dir_spec(work_dir: &str) -> String {
    format!(
        "\n\n**File output rules**: whenever you need to write a file, write it to the working directory {} (this is the default CWD — relative paths land here, and you may also use this absolute path) — do not write to /tmp or other absolute paths.",
        work_dir
    )
}

pub fn is_orchestration_chat_agent(agent_key: &str) -> bool {
    agent_key == "auto"
}

pub fn chat_system(agent_key: &str, _data_dir: &str, work_dir: &str) -> String {
    let body = format!(
        "You are {}, an autonomous assistant.",
        if agent_key.is_empty() {
            "apex"
        } else {
            agent_key
        }
    );
    if is_orchestration_chat_agent(agent_key) {
        return body;
    }
    format!("{}{}", body, chat_work_dir_spec(work_dir))
}

pub fn chat_base_tools(agent_key: &str, work_dir: &str) -> Vec<Arc<dyn ApexCoreTool>> {
    if is_orchestration_chat_agent(agent_key) {
        return Vec::new();
    }
    default_tools(work_dir)
}

pub fn assemble_chat_tools(
    agent_key: &str,
    work_dir: &str,
    proxy: &str,
    ca_cert: &str,
) -> (Vec<Arc<dyn ApexCoreTool>>, ApexDeferredInfo) {
    let mut tools = chat_base_tools(agent_key, work_dir);
    if !is_orchestration_chat_agent(agent_key) {
        tools = with_web_fetch(tools, proxy, ca_cert, None, None);
    }
    (tools, ApexDeferredInfo::default())
}

pub fn valid_chat_session_id(id: &str) -> bool {
    if id.is_empty() || id.len() > MAX_CHAT_SESSION_ID {
        return false;
    }
    id.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

pub fn session_dir_inside(work_dir: &str, session_work_dir: &str) -> bool {
    let base = normalize_path(Path::new(work_dir).join("sessions").as_path());
    let clean = normalize_path(Path::new(session_work_dir));
    clean == base || clean.starts_with(&base)
}

fn normalize_path(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            c => out.push(c.as_os_str()),
        }
    }
    out
}

pub struct ApexChatAgent {
    pub prov: Arc<dyn ApexLLMProvider>,
    pub model: String,
    pub work_dir: String,
    pub window: usize,
    pub proxy_addr: String,
    pub proxy_ca_cert: String,
    pub web_search: ApexWebSearchOpts,
    pub non_streaming: bool,
    pub noa_enabled: bool,
    pub max_tokens: usize,
    pub egress_policy: Option<Arc<ApexEgressPolicy>>,
}

impl ApexChatAgent {
    pub fn new(
        prov: Arc<dyn ApexLLMProvider>,
        model: impl Into<String>,
        work_dir: impl Into<String>,
        window: usize,
    ) -> Self {
        Self {
            prov,
            model: model.into(),
            work_dir: work_dir.into(),
            window,
            proxy_addr: String::new(),
            proxy_ca_cert: String::new(),
            web_search: ApexWebSearchOpts::default(),
            non_streaming: false,
            noa_enabled: false,
            max_tokens: 0,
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

    #[allow(clippy::too_many_arguments)]
    pub fn chat(
        &self,
        agent_key: &str,
        session_id: &str,
        message: &str,
        max_turns: usize,
        _max_duration: Duration,
        _web_search: bool,
        mut emit: Option<&mut dyn FnMut(ApexActivity)>,
    ) -> anyhow::Result<String> {
        if !valid_chat_session_id(session_id) {
            anyhow::bail!("invalid session id {:?}", session_id);
        }
        let session_work_dir = Path::new(&self.work_dir)
            .join("sessions")
            .join(session_id);
        let session_work_dir_str = session_work_dir.to_string_lossy().to_string();
        if !session_dir_inside(&self.work_dir, &session_work_dir_str) {
            anyhow::bail!("invalid session id {:?}", session_id);
        }

        let (tools, def) = assemble_chat_tools(
            agent_key,
            &session_work_dir_str,
            &self.proxy_addr,
            &self.proxy_ca_cert,
        );
        let sys_prompt = chat_system(agent_key, &self.work_dir, &session_work_dir_str);
        let (system, boundary) = deferred_system(&sys_prompt, &def);

        let opts = ApexAgentSessionOptions {
            provider: self.prov.clone(),
            model: self.model.clone(),
            system_prompt: system,
            dynamic_boundary: boundary,
            tools,
            deferred_tools: def.deferred,
            working_dir: session_work_dir_str.clone(),
            max_turns,
            session_id: session_id.to_string(),
            non_streaming: self.non_streaming,
            max_tokens: self.max_tokens,
            todos: Arc::new(ApexTodoStore::new()),
        };

        let mut session = ApexAgentSession::new(opts);
        let tool_ctx = ApexToolContext {
            working_dir: session_work_dir_str,
            ..Default::default()
        };

        let (text, _reason) = session.run(message, &tool_ctx, |mut act| {
            if let Some(ref mut cb) = emit {
                act.worker = agent_key.to_string();
                cb(act);
            }
        })?;
        Ok(text)
    }
}
