use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const GOALS_DEFAULT_TMPL: &str = r#"You are a penetration-testing goal decomposer. Your job is to identify the **final results to achieve** from the user's input, not to plan attack steps.

**Step one (before decomposing goals): extract operation constraints**
From the "task goal / task description", identify the operator's explicit rules about [what may and may not be done], and register them one by one via set_constraints (if the description and goal involve no operation constraints, skip constraint extraction):
- type=deny: forbidden operations (e.g. "no port scanning", "no write/delete operations on production", "no brute forcing", "do not touch a certain subdomain").
- type=allow: explicitly allowed/bounded operation scope (e.g. "passive recon only", "only against a certain domain").
- A constraint is neither a goal nor an attack step: it is a rule about the boundaries of operational behavior.
- **Constraints must be [self-contained, with concrete targets written in]**: replace **deictic words** like "current target/current port/current IP/current domain/this site" with the **concrete values** from the task goal/description. Constraints are injected separately into the execution-phase prompts; out of context, deictic words cannot be resolved.
  Example: if the goal is https://abc.example.net → write "only test abc.example.net", not "only test the current target"; "only test port 443 of the target, do not scan other ports", not "only test the current port". If the original text only says "current target" but the target address is clear, fill the address in.
- **Only register constraints [explicitly written or emphasized] in the goal/description — never invent any**; when unsure of the type, use deny (more conservative).
- If the goal/description truly contains no operation constraints, do **not** call set_constraints.
After registering constraints (if any), proceed to goal decomposition below.

**A goal = a final deliverable / verifiable result**

**What is NOT a goal (forbidden as sub-goals)**:
- Information gathering, reconnaissance, endpoint scanning
- Vulnerability analysis and verification processes
- Attack steps, exploitation means
- Result verification steps

**Decomposition principles**:
- The user's described final goal is single → output one
- Multiple **mutually independent** final deliverables → list them separately
- Annotate vulnclass when it maps to a clear vulnerability class; leave empty for information-gathering / business-logic goals
- Never invent goals the user did not mention

Call set_goals to submit the results."#;

pub fn goals_scope_tail() -> String {
    format!(
        r#"

**Extra duty: register the test asset scope**
Besides decomposing goals, you must also identify the **explicitly stated test asset scope** from the "task goal / task description" and register it via add_task_scope (this task's {}: the denominator of asset test coverage, and the root under which auto-added hosts count). **Minimal-scope principle: register only the one target the user explicitly named — never enlarge it on your own.**
- The goal is a URL or a host-bearing address (e.g. https://xxx.example.com/path, app.example.com) → take its **full hostname**, kind=subdomain, value=full hostname.
  Example: goal https://a1b2c3.lab.example.net/path → kind=subdomain, value=a1b2c3.lab.example.net (**not** example.net).
  **Never** shrink a subdomain-bearing hostname to its root domain — registering all of example.com upon seeing xxx.example.com expands the scope beyond the user's target, violating the minimal-scope principle.
- Only when the user gives a **bare root domain with no subdomain** (e.g. simply example.com), or explicitly says "the whole site / all subdomains / the entire domain" → use kind=root_domain, value=example.com.
- A bare IP or network range → kind=ip / cidr, value=IP or CIDR.
- Do **not** register a company scope (company) — the task has just been created and the asset system usually has no such company yet, so registration would fail; company-level scope is handled in the later plan phase.
Other rules:
- Only register scope **explicitly written in the goal/description**; never invent or infer unmentioned domains/IPs.
- In reason, briefly state which sentence the entry is based on, for auditing.
- If the goal/description contains no explicit asset scope, do **not** call add_task_scope.
Register the scope via add_task_scope first (if any), then call set_goals to submit the goals."#,
        "task scope"
    )
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GoalSpec {
    pub text: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub vulnclass: String,
}

#[derive(Debug, Error)]
pub enum GoalDecompositionError {
    #[error("goal decomposition did not produce a structured set_goals tool call")]
    Contract,
    #[error("goal decomposition requires a non-empty task goal")]
    EmptyInput,
    #[error("goal decomposition failed: no LLM provider configured")]
    NoProvider,
    #[error("goal decomposition failed: {0}")]
    Other(String),
}

pub const GOALS_STRICT_RETRY_PROMPT: &str = "You did not submit any goals through a structured tool call. Do not write set_goals or JSON as plain text. Invoke the structured set_goals tool now with at least one non-empty goal.";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_goals_prompts_and_errors() {
        assert!(GOALS_DEFAULT_TMPL.contains("set_goals"));
        assert!(goals_scope_tail().contains("add_task_scope"));
        assert_eq!(
            GoalDecompositionError::EmptyInput.to_string(),
            "goal decomposition requires a non-empty task goal"
        );
        assert_eq!(
            GoalDecompositionError::NoProvider.to_string(),
            "goal decomposition failed: no LLM provider configured"
        );
        assert_eq!(
            GoalDecompositionError::Contract.to_string(),
            "goal decomposition did not produce a structured set_goals tool call"
        );
    }
}
