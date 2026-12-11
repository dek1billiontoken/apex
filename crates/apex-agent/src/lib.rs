//! Unified `apex-agent` crate matching `ARTEX/agent/` 1-to-1.

pub mod antipoll;
pub mod assembly;
pub mod bbot_ingest;
pub mod bbot_ingest_tool;
pub mod bedrock_gateway;
pub mod budget;
pub mod cancelcause;
pub mod capability;
pub mod capture;
pub mod chat;
pub mod coldgraph;
pub mod compaction;
pub mod constraints;
pub mod core;
pub mod coverage;
pub mod coverage_frontier;
pub mod coverage_ledger;
pub mod ctx;
pub mod data_envelope;
pub mod deferred;
pub mod discovery_gate;
pub mod fact_assets;
pub mod fact_input;
pub mod fact_input_legacy;
pub mod fact_scope;
pub mod failloop;
pub mod filetools;
pub mod filetools_identity;
pub mod finding_fingerprint;
pub mod finding_recorder;
pub mod finding_workflow;
pub mod gate_constant;
pub mod goals;
pub mod hypothesis;
pub mod intent_context;
pub mod knowledge_tool;
pub mod mainagent;
pub mod network_access;
pub mod noa;
pub mod noa_budget;
pub mod noise_profile;
pub mod planner;
pub mod planner_focus;
pub mod planner_progress;
pub mod prompt;
pub mod promptcatalog;
pub mod provider;
pub mod providerstop;
pub mod retester;
pub mod runinfo;
pub mod sandbox;
pub mod sandbox_shell;
pub mod scan_ingest;
pub mod scan_ingest_tool;
pub mod session;
pub mod session_affinity;
pub mod side_questions;
pub mod spill;
pub mod task_brief;
pub mod taskclock;
pub mod terminalreason;
pub mod toolcatalog;
pub mod toolrag;
pub mod tools;
pub mod tools_creds;
pub mod tools_digest;
pub mod tools_ghidra;
pub mod tools_insert;
pub mod triage;
pub mod untrusted_boundary;
pub mod untrusted_prompt;
pub mod webfetch;
pub mod worker;
pub mod worker_projection;
pub mod wrapup;

pub(crate) fn first_line(s: &str, max_len: usize) -> String {
    let line = s.lines().next().unwrap_or("").trim();
    if max_len == 0 || line.chars().count() <= max_len {
        return line.to_string();
    }
    let mut out: String = line.chars().take(max_len).collect();
    out.push_str("...");
    out
}
