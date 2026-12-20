use apex_llmrec::replay::{score_replay, ReplayOutcome, ReplaySample, ToolParseMode};
use serde_json::json;

#[test]
fn replay_scores_native_vs_fallback_latency_and_cost_delta() {
    let samples = vec![
        ReplaySample {
            record_id: "r1".into(),
            baseline_model: "claude-opus".into(),
            baseline_tool_name: Some("http_request".into()),
            baseline_cost_microusd: 50_000,
            required_arg_keys: vec!["url".into()],
        },
        ReplaySample {
            record_id: "r2".into(),
            baseline_model: "claude-opus".into(),
            baseline_tool_name: Some("port_scan".into()),
            baseline_cost_microusd: 40_000,
            required_arg_keys: vec!["host".into(), "ports".into()],
        },
    ];
    let outcomes = vec![
        ReplayOutcome {
            record_id: "r1".into(),
            candidate_model: "qwen2.5-coder:7b".into(),
            parse_mode: ToolParseMode::Native,
            tool_name: Some("http_request".into()),
            tool_args: json!({"url": "https://lab.local"}),
            latency_ms: 420,
            candidate_cost_microusd: 0,
        },
        ReplayOutcome {
            record_id: "r2".into(),
            candidate_model: "qwen2.5-coder:7b".into(),
            parse_mode: ToolParseMode::FallbackRecovered,
            tool_name: Some("port_scan".into()),
            tool_args: json!({"host": "192.0.2.10", "ports": [80]}),
            latency_ms: 880,
            candidate_cost_microusd: 0,
        },
    ];

    let s = score_replay(&samples, &outcomes);
    assert_eq!(s.total_samples, 2);
    assert_eq!(s.native_tool_calls, 1);
    assert_eq!(s.fallback_recovered_calls, 1);
    assert_eq!(s.tool_name_matches, 2);
    assert_eq!(s.arg_schema_valid, 2);
    assert!((s.tool_parse_success_rate - 1.0).abs() < f64::EPSILON);
    assert_eq!(s.total_cost_delta_microusd, -90_000);
    assert_eq!(s.p50_latency_ms, 420);
}
