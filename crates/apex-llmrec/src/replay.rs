//! Replay benchmark scoring harness for evaluating candidate local/open-weight
//! models against recorded frontier `LLMRecord` baselines.

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolParseMode {
    Native,
    FallbackRecovered,
    Malformed,
    None,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplaySample {
    pub record_id: String,
    pub baseline_model: String,
    pub baseline_tool_name: Option<String>,
    pub baseline_cost_microusd: i64,
    pub required_arg_keys: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplayOutcome {
    pub record_id: String,
    pub candidate_model: String,
    pub parse_mode: ToolParseMode,
    pub tool_name: Option<String>,
    pub tool_args: Value,
    pub latency_ms: u64,
    pub candidate_cost_microusd: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReplaySummary {
    pub total_samples: usize,
    pub native_tool_calls: usize,
    pub fallback_recovered_calls: usize,
    pub malformed_calls: usize,
    pub tool_name_matches: usize,
    pub arg_schema_valid: usize,
    pub tool_parse_success_rate: f64,
    pub tool_name_match_rate: f64,
    pub arg_schema_valid_rate: f64,
    pub p50_latency_ms: u64,
    pub p95_latency_ms: u64,
    pub total_baseline_cost_microusd: i64,
    pub total_candidate_cost_microusd: i64,
    pub total_cost_delta_microusd: i64,
}

fn percentile(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len().saturating_sub(1)) * pct) / 100;
    sorted[idx.min(sorted.len() - 1)]
}

/// Evaluates candidate replay outcomes against recorded baseline samples.
pub fn score_replay(samples: &[ReplaySample], outcomes: &[ReplayOutcome]) -> ReplaySummary {
    let mut summary = ReplaySummary::default();
    let mut latencies = Vec::with_capacity(outcomes.len());
    let mut expected_tool_samples = 0usize;

    for (sample, out) in samples.iter().zip(outcomes.iter()) {
        summary.total_samples += 1;
        latencies.push(out.latency_ms);
        summary.total_baseline_cost_microusd = summary
            .total_baseline_cost_microusd
            .saturating_add(sample.baseline_cost_microusd);
        summary.total_candidate_cost_microusd = summary
            .total_candidate_cost_microusd
            .saturating_add(out.candidate_cost_microusd);

        match out.parse_mode {
            ToolParseMode::Native => summary.native_tool_calls += 1,
            ToolParseMode::FallbackRecovered => summary.fallback_recovered_calls += 1,
            ToolParseMode::Malformed => summary.malformed_calls += 1,
            ToolParseMode::None => {}
        }

        if let Some(expected_tool) = &sample.baseline_tool_name {
            expected_tool_samples += 1;
            if out.tool_name.as_deref() == Some(expected_tool.as_str()) {
                summary.tool_name_matches += 1;
            }
            if let Some(obj) = out.tool_args.as_object() {
                if sample.required_arg_keys.iter().all(|k| obj.contains_key(k)) {
                    summary.arg_schema_valid += 1;
                }
            }
        }
    }

    latencies.sort_unstable();
    summary.p50_latency_ms = percentile(&latencies, 50);
    summary.p95_latency_ms = percentile(&latencies, 95);
    summary.total_cost_delta_microusd = summary
        .total_candidate_cost_microusd
        .saturating_sub(summary.total_baseline_cost_microusd);

    if expected_tool_samples > 0 {
        let denom = expected_tool_samples as f64;
        summary.tool_parse_success_rate =
            (summary.native_tool_calls + summary.fallback_recovered_calls) as f64 / denom;
        summary.tool_name_match_rate = summary.tool_name_matches as f64 / denom;
        summary.arg_schema_valid_rate = summary.arg_schema_valid as f64 / denom;
    }

    summary
}
