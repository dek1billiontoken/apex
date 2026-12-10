use apex_db::retarget::RetargetResult;
use serde::Serialize;
use serde_json::json;
use tracing::info;
use url::Url;

use crate::error::ApiError;
use crate::Server;

#[derive(Debug, Clone, Serialize)]
pub struct RetargetOutcome {
    pub task_id: String,
    pub old_host: String,
    pub new_host: String,
    pub updated_goal: String,
    pub stale_intents: usize,
    pub retargeted: RetargetResult,
}

/// Validates and normalizes `old_host` and `new_base_url` for task retargeting.
pub fn validate_retarget_input(old_host: &str, new_base_url: &str) -> Result<(String, String), String> {
    let old_host = old_host.trim().to_string();
    let new_base_url = new_base_url.trim().to_string();
    if old_host.is_empty() || new_base_url.is_empty() {
        return Err("old_host and new_base_url are required".to_string());
    }
    let parsed = Url::parse(&new_base_url)
        .map_err(|_| "new_base_url must be a valid http or https URL".to_string())?;
    let scheme = parsed.scheme();
    if (scheme != "http" && scheme != "https") || parsed.host_str().unwrap_or("").is_empty() {
        return Err("new_base_url must be a valid http or https URL".to_string());
    }
    Ok((old_host, new_base_url))
}

/// Retargets a task when the operator provisions a fresh target instance with a
/// new hostname/URL: updates `tasks.goal`, open goal payloads, constraints, and
/// `task_scope`, stops running/open stale intents targeting `old_host`, and
/// broadcasts a system activity notice.
pub async fn retarget_task(
    srv: &Server,
    task_id: i64,
    old_host: &str,
    new_base_url: &str,
) -> Result<RetargetOutcome, ApiError> {
    let (old_host, new_base_url) =
        validate_retarget_input(old_host, new_base_url).map_err(ApiError::bad_request)?;

    let task = srv
        .db()
        .get_task(task_id)
        .await?
        .ok_or_else(|| ApiError::not_found("task not found"))?;

    let res = srv
        .db()
        .retarget_task(task_id, &old_host, &new_base_url)
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;

    // Stop running, open, or paused intents still referencing the old host.
    let mut stale_intents = 0usize;
    let old_lower = res.old_host.trim().to_ascii_lowercase();
    if !old_lower.is_empty() {
        let store = srv.db().exploration(task.exploration_id);
        if let Ok(intents) = store.list_by_kind("intent", 500).await {
            for intent in intents {
                if !matches!(intent.state.as_str(), "open" | "running" | "paused") {
                    continue;
                }
                let summary = intent
                    .payload
                    .get("summary")
                    .and_then(|s| s.as_str())
                    .unwrap_or_default();
                if !summary.to_ascii_lowercase().contains(&old_lower) {
                    continue;
                }
                if intent.state == "running" {
                    srv.engine.cancel_intent(intent.id);
                }
                if store.set_node_state(intent.id, "stopped").await.is_ok() {
                    stale_intents += 1;
                }
            }
        }
    }

    let summary = format!(
        "Task retargeted from {} to {} ({} stale intent(s) stopped)",
        res.old_host, res.new_host, stale_intents
    );
    srv.broadcaster.publish_activity(
        "retarget",
        json!({
            "task_id": task_id,
            "worker": "system",
            "kind": "text",
            "summary": summary,
        }),
    );

    info!(
        task_id,
        old_host = %res.old_host,
        new_host = %res.new_host,
        stale_intents,
        "[retarget] task retargeted"
    );

    Ok(RetargetOutcome {
        task_id: task_id.to_string(),
        old_host: res.old_host.clone(),
        new_host: res.new_host.clone(),
        updated_goal: res.updated_goal.clone(),
        stale_intents,
        retargeted: res,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_retarget_input_checks_host_and_http_url() {
        assert!(validate_retarget_input("", "https://new.example.com").is_err());
        assert!(validate_retarget_input("old.example.com", "").is_err());
        assert!(validate_retarget_input("old.example.com", "ftp://new.example.com").is_err());
        assert!(validate_retarget_input("old.example.com", "not a url").is_err());

        let (old, new_url) =
            validate_retarget_input(" old.example.com ", " https://new.example.com:8443/app ")
                .unwrap();
        assert_eq!(old, "old.example.com");
        assert_eq!(new_url, "https://new.example.com:8443/app");
    }
}
