//! Which LLM a task role will use (port of artex server/task_resolution.go).
//!
//! Resolution order per role: agent binding, then the task's profile chain, then
//! the active global profile, then the environment configuration. The Go code
//! loads the rows from the database; this port takes the already-loaded profiles
//! and a provider-validity check, so the decision itself is testable. The
//! database-backed handler (`GET /api/tasks/{id}/llm/resolution`) still returns
//! the task's profile fields from `handlers/tasks.rs`; wiring this in is open.

use apex_db::config::LLMProfile;
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TaskLlmResolution {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<i64>,
    pub name: String,
    pub format: String,
    pub model: String,
    pub source: String,
    pub available: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub reason: String,
}

/// The task's own profile chain, as the resolver sees it.
#[derive(Debug, Clone, Copy)]
pub enum TaskChain<'a> {
    /// The task has no chain: fall through to the global profile.
    Unset,
    /// The chain is set but has no active profile left (quota exhausted).
    Exhausted,
    /// The chain's active profile; `None` when that profile no longer exists.
    Active(Option<&'a LLMProfile>),
}

/// The environment (process-level) LLM configuration used as the last resort.
#[derive(Debug, Clone, Copy)]
pub struct EnvironmentLlm<'a> {
    /// Profile name; empty means "global configuration".
    pub name: &'a str,
    pub format: &'a str,
    pub model: &'a str,
}

/// Describes a stored profile for a role. `provider_ok` reports whether a
/// provider can be built from it (the Go `providerForProfile`).
pub fn resolution_from_profile(
    p: Option<&LLMProfile>,
    source: &str,
    provider_ok: impl Fn(&LLMProfile) -> bool,
) -> TaskLlmResolution {
    let Some(p) = p else {
        return TaskLlmResolution {
            profile_id: None,
            name: String::new(),
            format: String::new(),
            model: String::new(),
            source: source.to_string(),
            available: false,
            reason: "LLM profile does not exist".to_string(),
        };
    };
    let mut result = TaskLlmResolution {
        profile_id: Some(p.id),
        name: p.name.clone(),
        format: p.format.clone(),
        model: p.model.clone(),
        source: source.to_string(),
        available: false,
        reason: String::new(),
    };
    // Ollama profiles are keyless by design; the other formats need a key.
    if p.api_key.is_empty() && p.format != "ollama" {
        result.reason = "LLM profile has no API Key set".to_string();
        return result;
    }
    if !provider_ok(p) {
        result.reason = "LLM profile format or parameters are invalid".to_string();
        return result;
    }
    result.available = true;
    result
}

/// Resolves the LLM for one role. Only an available profile ends the search
/// through the agent binding and the global profile; the chain answers for
/// itself even when its profile is unusable, as in the Go code.
pub fn resolve_task_role_llm(
    agent_profile: Option<&LLMProfile>,
    chain: TaskChain<'_>,
    global_profile: Option<&LLMProfile>,
    environment: Option<EnvironmentLlm<'_>>,
    provider_ok: impl Fn(&LLMProfile) -> bool,
) -> TaskLlmResolution {
    if let Some(p) = agent_profile {
        let resolved = resolution_from_profile(Some(p), "agent_binding", &provider_ok);
        if resolved.available {
            return resolved;
        }
    }
    match chain {
        TaskChain::Unset => {}
        TaskChain::Exhausted => {
            return TaskLlmResolution {
                profile_id: None,
                name: String::new(),
                format: String::new(),
                model: String::new(),
                source: "task_chain".to_string(),
                available: false,
                reason: "task LLM profile chain quota exhausted".to_string(),
            };
        }
        TaskChain::Active(p) => return resolution_from_profile(p, "task_chain", &provider_ok),
    }
    if let Some(p) = global_profile {
        let resolved = resolution_from_profile(Some(p), "global_profile", &provider_ok);
        if resolved.available {
            return resolved;
        }
    }
    if let Some(env) = environment {
        let name = if env.name.is_empty() {
            "global configuration"
        } else {
            env.name
        };
        return TaskLlmResolution {
            profile_id: None,
            name: name.to_string(),
            format: env.format.to_string(),
            model: env.model.to_string(),
            source: "environment".to_string(),
            available: true,
            reason: String::new(),
        };
    }
    TaskLlmResolution {
        profile_id: None,
        name: String::new(),
        format: String::new(),
        model: String::new(),
        source: "global".to_string(),
        available: false,
        reason: "no available LLM profile".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(id: i64, key: &str, format: &str) -> LLMProfile {
        LLMProfile {
            id,
            name: format!("profile-{id}"),
            format: format.to_string(),
            model: "m".to_string(),
            api_key: key.to_string(),
            ..Default::default()
        }
    }

    fn ok(_: &LLMProfile) -> bool {
        true
    }

    #[test]
    fn missing_profile_is_unavailable() {
        let r = resolution_from_profile(None, "agent_binding", ok);
        assert_eq!(r.source, "agent_binding");
        assert!(!r.available);
        assert_eq!(r.reason, "LLM profile does not exist");
        assert_eq!(r.profile_id, None);
    }

    #[test]
    fn keyless_profile_needs_ollama() {
        let no_key = profile(1, "", "openai");
        let r = resolution_from_profile(Some(&no_key), "global_profile", ok);
        assert!(!r.available);
        assert_eq!(r.reason, "LLM profile has no API Key set");
        assert_eq!(r.profile_id, Some(1));

        let local = profile(2, "", "ollama");
        assert!(resolution_from_profile(Some(&local), "global_profile", ok).available);
    }

    #[test]
    fn invalid_provider_is_reported() {
        let p = profile(3, "k", "openai");
        let r = resolution_from_profile(Some(&p), "task_chain", |_| false);
        assert!(!r.available);
        assert_eq!(r.reason, "LLM profile format or parameters are invalid");
    }

    #[test]
    fn agent_binding_wins_when_available() {
        let agent = profile(10, "k", "openai");
        let global = profile(20, "k", "openai");
        let r = resolve_task_role_llm(Some(&agent), TaskChain::Unset, Some(&global), None, ok);
        assert_eq!(r.source, "agent_binding");
        assert_eq!(r.profile_id, Some(10));
        assert!(r.available);
    }

    #[test]
    fn unusable_agent_binding_falls_back_to_global() {
        let agent = profile(10, "", "openai");
        let global = profile(20, "k", "openai");
        let r = resolve_task_role_llm(Some(&agent), TaskChain::Unset, Some(&global), None, ok);
        assert_eq!(r.source, "global_profile");
        assert_eq!(r.profile_id, Some(20));
    }

    #[test]
    fn task_chain_answers_for_itself() {
        let global = profile(20, "k", "openai");
        let r = resolve_task_role_llm(None, TaskChain::Exhausted, Some(&global), None, ok);
        assert_eq!(r.source, "task_chain");
        assert_eq!(r.reason, "task LLM profile chain quota exhausted");
        assert!(!r.available);

        // An active chain profile that is unusable is reported, not replaced.
        let broken = profile(30, "", "openai");
        let r = resolve_task_role_llm(
            None,
            TaskChain::Active(Some(&broken)),
            Some(&global),
            None,
            ok,
        );
        assert_eq!(r.source, "task_chain");
        assert_eq!(r.reason, "LLM profile has no API Key set");

        let r = resolve_task_role_llm(None, TaskChain::Active(None), None, None, ok);
        assert_eq!(r.source, "task_chain");
        assert_eq!(r.reason, "LLM profile does not exist");
    }

    #[test]
    fn environment_is_the_last_resort() {
        let env = EnvironmentLlm {
            name: "",
            format: "anthropic",
            model: "claude-x",
        };
        let r = resolve_task_role_llm(None, TaskChain::Unset, None, Some(env), ok);
        assert_eq!(r.source, "environment");
        assert_eq!(r.name, "global configuration");
        assert_eq!(r.format, "anthropic");
        assert_eq!(r.model, "claude-x");
        assert!(r.available);
        assert_eq!(r.profile_id, None);
    }

    #[test]
    fn nothing_configured() {
        let r = resolve_task_role_llm(None, TaskChain::Unset, None, None, ok);
        assert_eq!(r.source, "global");
        assert_eq!(r.reason, "no available LLM profile");
        assert!(!r.available);
    }

    #[test]
    fn serialized_shape_omits_empty_optional_fields() {
        let p = profile(7, "k", "openai");
        let r = resolution_from_profile(Some(&p), "global_profile", ok);
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v["profile_id"], 7);
        assert!(v.get("reason").is_none());
        let missing = resolution_from_profile(None, "global", ok);
        let v = serde_json::to_value(&missing).unwrap();
        assert!(v.get("profile_id").is_none());
        assert_eq!(v["reason"], "LLM profile does not exist");
    }
}
