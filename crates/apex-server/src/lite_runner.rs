//! Autonomous Embedded Lite Mode execution runner.
//!
//! Runs bounded, non-destructive HTTP security checks against operator-approved
//! task scopes, persists verified findings to [`apex_db::sqlite::SqliteDB`], and
//! streams live `tool_call`, `finding`, and `status` events over the Lite SSE bus.

use std::sync::Arc;
use std::time::Duration;

use apex_llmpool::{select_tier, CostLedger, RoleRouteContext, TierPolicy};
use reqwest::Client;
use serde_json::json;

use crate::lite_server::LiteServerState;

/// Read-only HTTP hygiene probe paths eligible for Lite Mode assessment.
const SAFE_HYGIENE_PROBES: &[(&str, &str, &str, &[&str])] = &[
    (
        "/.env",
        "Exposed Environment File (/.env)",
        "high",
        &["=", "KEY", "SECRET", "PASSWORD", "DATABASE", "TOKEN"],
    ),
    (
        "/.git/HEAD",
        "Exposed Git Repository Metadata (/.git/HEAD)",
        "high",
        &["ref: refs/"],
    ),
    (
        "/openapi.json",
        "Exposed OpenAPI Specification (/openapi.json)",
        "info",
        &[r#""openapi""#, r#""paths""#],
    ),
    (
        "/swagger.json",
        "Exposed Swagger Specification (/swagger.json)",
        "info",
        &[r#""swagger""#, r#""paths""#],
    ),
];

/// Resolves the Lite Mode task budget cap in micro-USD from `APEX_LITE_MAX_COST_MICROUSD`.
pub fn lite_budget_cap_microusd() -> i64 {
    std::env::var("APEX_LITE_MAX_COST_MICROUSD")
        .ok()
        .and_then(|v| v.trim().parse::<i64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(0)
}

/// Checks whether optional LLM-assisted planning credentials are configured.
pub fn lite_llm_endpoint() -> Option<(String, String, String)> {
    let api_key = std::env::var("APEX_LITE_LLM_API_KEY")
        .or_else(|_| std::env::var("OPENAI_API_KEY"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())?;
    let base_url = std::env::var("APEX_LITE_LLM_URL")
        .or_else(|_| std::env::var("OPENAI_BASE_URL"))
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "https://api.openai.com/v1".to_string());
    let model = std::env::var("APEX_LITE_LLM_MODEL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "gpt-4o-mini".to_string());
    Some((base_url, model, api_key))
}

/// Normalizes a scope target into an HTTP/HTTPS base URL when possible.
pub fn normalize_scope_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        return Some(trimmed.to_string());
    }
    if trimmed.contains(' ') || trimmed.contains('/') {
        return None;
    }
    Some(format!("http://{trimmed}"))
}

/// Executes the Lite Mode assessment workflow for `task_id` asynchronously.
pub async fn run_lite_task(st: Arc<LiteServerState>, task_id: i64) {
    let _ = st.db.update_task_status(task_id, "running");
    st.publish(json!({
        "type": "status",
        "task_id": task_id,
        "state": "running",
        "detail": "lite autonomous runner started",
        "ts": chrono::Utc::now().to_rfc3339(),
    }));

    let scopes = match st.db.list_scopes(task_id) {
        Ok(s) => s,
        Err(e) => {
            let _ = st.db.update_task_status(task_id, "failed");
            st.publish(json!({
                "type": "status",
                "task_id": task_id,
                "state": "failed",
                "detail": format!("failed to load scopes: {e}"),
                "ts": chrono::Utc::now().to_rfc3339(),
            }));
            return;
        }
    };

    let client = Client::builder()
        .timeout(Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::limited(3))
        .build()
        .unwrap_or_else(|_| Client::new());

    // Select planner tier via apex-llmpool and initialize micro-USD CostLedger.
    let policy = TierPolicy::default();
    let ledger = CostLedger::new(lite_budget_cap_microusd(), 0);
    let (planner_tier, planner_reason) = select_tier(
        &policy,
        &RoleRouteContext {
            role: "planner".to_string(),
            intent_phase: String::new(),
            stall_count: 0,
            parse_error_count: 0,
            remaining_budget_pct: ledger.remaining_task_budget_pct(),
            min_tier_floor: None,
        },
    );
    let llm_cfg = lite_llm_endpoint();
    st.publish(json!({
        "type": "plan",
        "task_id": task_id,
        "tier": planner_tier,
        "reason": planner_reason,
        "llm_enabled": llm_cfg.is_some(),
        "budget_remaining_pct": ledger.remaining_task_budget_pct(),
        "ts": chrono::Utc::now().to_rfc3339(),
    }));

    // Optional LLM-assisted prioritization of allowlisted read-only checks.
    if let Some((base_url, model, api_key)) = llm_cfg {
        let scope_list: Vec<&str> = scopes.iter().map(|s| s.value.as_str()).collect();
        let prompt = format!(
            "Return a concise 1-sentence defensive assessment priority order for these authorized scopes {:?} using only these read-only checks: /.env, /.git/HEAD, /openapi.json, /swagger.json.",
            scope_list
        );
        let req_body = json!({
            "model": model,
            "messages": [
                { "role": "system", "content": "You are a concise defensive security assessment planner." },
                { "role": "user", "content": prompt }
            ],
            "max_tokens": 120,
            "temperature": 0.0
        });
        let chat_url = format!("{base_url}/chat/completions");
        if let Ok(resp) = client
            .post(&chat_url)
            .bearer_auth(api_key)
            .json(&req_body)
            .send()
            .await
        {
            if let Ok(payload) = resp.json::<serde_json::Value>().await {
                let summary = payload
                    .pointer("/choices/0/message/content")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if !summary.is_empty() {
                    st.publish(json!({
                        "type": "llm_plan",
                        "task_id": task_id,
                        "tier": planner_tier,
                        "model": model,
                        "summary": summary,
                        "ts": chrono::Utc::now().to_rfc3339(),
                    }));
                }
            }
        }
    }

    let mut seq: i64 = 1;
    let mut targets_scanned = 0usize;

    for scope in &scopes {
        let Some(base_url) = normalize_scope_url(&scope.value) else {
            continue;
        };
        targets_scanned += 1;

        // Step 1: Root HTTP response header & cookie security audit
        st.publish(json!({
            "type": "tool_call",
            "task_id": task_id,
            "seq": seq,
            "tool": "http_header_audit",
            "args_preview": base_url,
            "agent": "lite-runner",
            "ts": chrono::Utc::now().to_rfc3339(),
        }));
        seq += 1;

        if let Ok(resp) = client.get(&base_url).send().await {
            let headers = resp.headers().clone();

            // Missing security headers
            let mut missing = Vec::new();
            for h in [
                "content-security-policy",
                "x-content-type-options",
                "x-frame-options",
            ] {
                if !headers.contains_key(h) {
                    missing.push(h);
                }
            }
            if base_url.starts_with("https://") && !headers.contains_key("strict-transport-security") {
                missing.push("strict-transport-security");
            }
            if !missing.is_empty() {
                record_finding(
                    &st,
                    task_id,
                    &format!("Missing HTTP Security Headers on {base_url}"),
                    "low",
                    "verified",
                    &format!("Missing recommended security headers: {}", missing.join(", ")),
                    &base_url,
                );
            }

            // Server / X-Powered-By version disclosure
            for hdr in ["server", "x-powered-by"] {
                if let Some(val) = headers.get(hdr).and_then(|v| v.to_str().ok()) {
                    let trimmed = val.trim();
                    if trimmed.chars().any(|c| c.is_ascii_digit()) {
                        record_finding(
                            &st,
                            task_id,
                            &format!("Technology Version Disclosure ({hdr}: {trimmed}) on {base_url}"),
                            "info",
                            "verified",
                            &format!("Response header `{hdr}` discloses server/runtime version `{trimmed}`."),
                            &base_url,
                        );
                    }
                }
            }

            // Insecure Set-Cookie flags
            for cookie in headers.get_all("set-cookie") {
                if let Ok(raw) = cookie.to_str() {
                    let lower = raw.to_ascii_lowercase();
                    let missing_httponly = !lower.contains("httponly");
                    let missing_samesite = !lower.contains("samesite");
                    if missing_httponly || missing_samesite {
                        let cookie_name = raw.split('=').next().unwrap_or("cookie").trim();
                        record_finding(
                            &st,
                            task_id,
                            &format!("Insecure Cookie Flags on `{cookie_name}` at {base_url}"),
                            "medium",
                            "verified",
                            &format!(
                                "Set-Cookie `{cookie_name}` is missing security attributes (missing HttpOnly={missing_httponly}, missing SameSite={missing_samesite})."
                            ),
                            &base_url,
                        );
                    }
                }
            }
        }

        // Step 2: Sensitive file & API schema exposure probes
        for (path, title, severity, markers) in SAFE_HYGIENE_PROBES {
            let probe_url = format!("{base_url}{path}");
            st.publish(json!({
                "type": "tool_call",
                "task_id": task_id,
                "seq": seq,
                "tool": "http_probe",
                "args_preview": probe_url,
                "agent": "lite-runner",
                "ts": chrono::Utc::now().to_rfc3339(),
            }));
            seq += 1;

            if let Ok(resp) = client.get(&probe_url).send().await {
                if resp.status().is_success() {
                    if let Ok(body) = resp.text().await {
                        let snippet: String = body.chars().take(4096).collect();
                        if markers.iter().any(|m| snippet.contains(m)) {
                            record_finding(
                                &st,
                                task_id,
                                &format!("{title} at {probe_url}"),
                                severity,
                                "verified",
                                &format!("HTTP 200 response at {probe_url} matched sensitive exposure signature."),
                                &probe_url,
                            );
                        }
                    }
                }
            }
        }
    }

    // Step 3: Verify any queued network targets imported from reddog SAST reports
    let reddog_targets = st
        .queued_reddog_targets
        .lock()
        .await
        .remove(&task_id)
        .unwrap_or_default();
    let mut reddog_verified = 0usize;
    for raw_target in reddog_targets.into_iter().take(25) {
        let Some(url) = normalize_scope_url(&raw_target) else {
            continue;
        };
        // Only probe targets that match an operator-approved scope prefix
        let in_scope = scopes.iter().any(|s| {
            normalize_scope_url(&s.value)
                .map(|base| url.starts_with(&base))
                .unwrap_or(false)
        });
        if !in_scope {
            continue;
        }
        st.publish(json!({
            "type": "tool_call",
            "task_id": task_id,
            "seq": seq,
            "tool": "reddog_verify",
            "args_preview": url,
            "agent": "lite-runner",
            "ts": chrono::Utc::now().to_rfc3339(),
        }));
        seq += 1;
        if let Ok(resp) = client.get(&url).send().await {
            reddog_verified += 1;
            let status = resp.status();
            if status.is_success() {
                record_finding(
                    &st,
                    task_id,
                    &format!("Reddog Target Reachable ({}) at {url}", status.as_u16()),
                    "info",
                    "verified",
                    &format!(
                        "Non-destructive HTTP GET verification confirmed {url} responds with HTTP {}.",
                        status.as_u16()
                    ),
                    &url,
                );
            }
        }
    }

    let ledger_snap = ledger.snapshot();
    let _ = st.db.update_task_status(task_id, "completed");
    st.publish(json!({
        "type": "status",
        "task_id": task_id,
        "state": "completed",
        "detail": format!(
            "lite autonomous runner finished ({targets_scanned} target(s) scanned, {reddog_verified} reddog target(s) verified)"
        ),
        "tier": planner_tier,
        "spent_microusd": ledger_snap.task_spent_microusd,
        "budget_alert": ledger_snap.alert_level,
        "ts": chrono::Utc::now().to_rfc3339(),
    }));
}

fn record_finding(
    st: &LiteServerState,
    task_id: i64,
    name: &str,
    severity: &str,
    verification_status: &str,
    summary: &str,
    asset: &str,
) {
    if let Ok(f) = st
        .db
        .insert_finding(task_id, name, severity, verification_status, summary)
    {
        st.publish(json!({
            "type": "finding",
            "task_id": task_id,
            "id": f.id,
            "name": f.name,
            "severity": f.severity,
            "verification_status": f.verification_status,
            "asset": asset,
            "ts": chrono::Utc::now().to_rfc3339(),
        }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use apex_llmpool::ModelTier;

    #[test]
    fn normalize_scope_url_handles_hosts_and_rejects_invalid() {
        assert_eq!(
            normalize_scope_url("https://example.com/"),
            Some("https://example.com".to_string())
        );
        assert_eq!(
            normalize_scope_url("127.0.0.1:8080"),
            Some("http://127.0.0.1:8080".to_string())
        );
        assert_eq!(normalize_scope_url("invalid host with spaces"), None);
        assert_eq!(normalize_scope_url(""), None);
    }

    #[test]
    fn planner_tier_downgrades_when_budget_low() {
        let policy = TierPolicy::default();
        let (tier, _) = select_tier(
            &policy,
            &RoleRouteContext {
                role: "planner".to_string(),
                intent_phase: String::new(),
                stall_count: 0,
                parse_error_count: 0,
                remaining_budget_pct: Some(5),
                min_tier_floor: None,
            },
        );
        assert!(tier <= ModelTier::Fast);
    }
}
