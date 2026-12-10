pub mod ctx;

// Layer 1
pub mod cancelcause;
pub mod constraints;
pub mod data_envelope;
pub mod providerstop;
pub mod runinfo;
pub mod session;
pub mod spill;
pub mod taskclock;
pub mod terminalreason;
pub mod untrusted_boundary;
pub mod untrusted_prompt;

// Layer 2 (Providers & Capture)
pub mod assembly;
pub mod bedrock_gateway;
pub mod capture;
pub mod provider;
pub mod session_affinity;
pub mod side_questions;

// Layer 3 (Context, Budget & Prompts)
pub mod budget;
pub mod compaction;
pub mod intent_context;
pub mod noa;
pub mod noa_budget;
pub mod noise_profile;
pub mod prompt;
pub mod promptcatalog;
pub mod task_brief;
pub mod wrapup;

// Layer 4 (Coverage, Coldgraph & Hypotheses)
pub mod coldgraph;
pub mod coverage;
pub mod coverage_ledger;
pub mod discovery_gate;
pub mod fact_assets;
pub mod fact_input;
pub mod fact_input_legacy;
pub mod gate_constant;
pub mod goals;
pub mod hypothesis;

pub(crate) fn first_line(s: &str, max_len: usize) -> String {
    let line = s.lines().next().unwrap_or("").trim();
    if max_len == 0 || line.chars().count() <= max_len {
        return line.to_string();
    }
    let mut out: String = line.chars().take(max_len).collect();
    out.push_str("...");
    out
}
