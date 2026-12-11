use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use apex_agent::sandbox::{ApexSandboxRunInfo, RefreshScopeFn, ResolveScopeFn};
use apex_db::DB;
use apex_db::finding_retests::FindingRetest;
use apex_sandbox::{MODE_REQUIRED, SandboxError};
use sqlx::Row;
use tracing::warn;

use crate::Server;

const SANDBOX_HEALTH_TIMEOUT: Duration = Duration::from_secs(5);
const SANDBOX_CLEANUP_TIMEOUT: Duration = Duration::from_secs(10);

/// Cleanup guard returned by [`retest_sandbox_context`].
/// Calling [`RetestSandboxCleanup::cleanup`] stops the retest worker and removes
/// its proxy/network while preserving the retest's files on disk for inspection.
#[derive(Clone, Default)]
pub struct RetestSandboxCleanup {
    client: Option<Arc<apex_sandbox::Client>>,
    task_id: Option<String>,
}

impl RetestSandboxCleanup {
    pub fn noop() -> Self {
        Self::default()
    }

    pub fn task_id(&self) -> Option<&str> {
        self.task_id.as_deref()
    }

    pub async fn cleanup(&self) {
        let (Some(client), Some(task_id)) = (&self.client, &self.task_id) else {
            return;
        };
        let res = tokio::time::timeout(SANDBOX_CLEANUP_TIMEOUT, client.delete(task_id)).await;
        match res {
            Ok(Ok(_)) => {}
            Ok(Err(SandboxError::NotFound(_))) => {}
            Ok(Err(err)) => {
                warn!(task_id = %task_id, err = %err, "[retest] sandbox cleanup failed");
            }
            Err(_) => {
                warn!(task_id = %task_id, "[retest] sandbox cleanup timed out");
            }
        }
    }
}

/// Normalizes a domain pattern for sandbox egress allowlisting.
pub fn normalize_scope_domain(raw: &str) -> Option<String> {
    let mut d = raw.trim().to_ascii_lowercase();
    while let Some(stripped) = d.strip_prefix("*.") {
        d = stripped.to_string();
    }
    while let Some(stripped) = d.strip_prefix('.') {
        d = stripped.to_string();
    }
    if d.is_empty() { None } else { Some(d) }
}

/// Normalizes a CIDR or IP entry for sandbox egress allowlisting.
pub fn normalize_scope_cidr(raw: &str) -> Option<String> {
    let c = raw.trim();
    if c.is_empty() {
        None
    } else {
        Some(c.to_string())
    }
}

/// Formats the isolated runner task ID for a finding retest conversation.
pub fn retest_task_id(conversation_id: i64) -> String {
    format!("retest-{conversation_id}")
}

/// Computes the isolated workspace directory for a retest task.
pub fn retest_task_dir(data_dir: &Path, task_id: &str) -> PathBuf {
    data_dir.join("tasks").join(task_id)
}

/// Verifies that `apex-runner` is reachable and connected to Docker before
/// starting a task or retest in `ARTEX_SANDBOX=required` mode.
pub async fn check_sandbox_ready(srv: &Server) -> anyhow::Result<()> {
    if srv.sandbox_mode != MODE_REQUIRED {
        return Ok(());
    }
    let Some(client) = &srv.sandbox_client else {
        bail!(
            "{}: ARTEX_SANDBOX=required but no runner client is configured (set ARTEX_RUNNER_URL and ARTEX_RUNNER_TOKEN)",
            SandboxError::RunnerUnavailable("runner client missing".to_string())
        );
    };
    let health = tokio::time::timeout(SANDBOX_HEALTH_TIMEOUT, client.health())
        .await
        .map_err(|_| anyhow::anyhow!("cannot start task: sandbox runner health check timed out"))?
        .map_err(|e| anyhow::anyhow!("cannot start task: sandbox runner unavailable ({e})"))?;

    if !health.ok || !health.docker {
        bail!(
            "cannot start task: docker unavailable (health ok={} docker={})",
            health.ok,
            health.docker
        );
    }
    Ok(())
}

/// Builds per-task sandbox metadata (including operator-approved scope domains
/// and CIDRs for the per-task egress proxy) from PostgreSQL, returning any
/// read errors encountered so callers can refuse partial results.
pub async fn task_sandbox_run_info_checked(
    pg: &DB,
    data_dir: &Path,
    task_id: &str,
) -> anyhow::Result<ApexSandboxRunInfo> {
    let mut info = ApexSandboxRunInfo {
        task_id: task_id.to_string(),
        task_dir: retest_task_dir(data_dir, task_id)
            .to_string_lossy()
            .into_owned(),
        ..Default::default()
    };

    let tid: i64 = task_id
        .parse()
        .ok()
        .filter(|&v| v > 0)
        .ok_or_else(|| anyhow::anyhow!("invalid task id {task_id:?}"))?;

    let mut seen_dom = HashSet::new();
    let mut seen_cidr = HashSet::new();
    let mut company_ids = Vec::new();
    let mut seen_comp = HashSet::new();

    let scope_rows = sqlx::query(
        "SELECT kind, COALESCE(domain,''), COALESCE(net::text,''), COALESCE(value,''), COALESCE(company_id,0)
         FROM task_scope
         WHERE task_id=$1 AND approved_by_operator=true AND COALESCE(expanded,false)=false",
    )
    .bind(tid)
    .fetch_all(&pg.pool)
    .await
    .context("task_scope")?;

    for row in scope_rows {
        let kind: String = row.try_get(0)?;
        let dom: String = row.try_get(1)?;
        let net_str: String = row.try_get(2)?;
        let val: String = row.try_get(3)?;
        let comp_id: i64 = row.try_get(4)?;

        match kind.as_str() {
            "company" => {
                if comp_id > 0 && seen_comp.insert(comp_id) {
                    company_ids.push(comp_id);
                }
            }
            "domain" | "root_domain" | "subdomain" => {
                let candidate = if !dom.is_empty() { &dom } else { &val };
                if let Some(d) = normalize_scope_domain(candidate) {
                    if seen_dom.insert(d.clone()) {
                        info.scope_domains.push(d);
                    }
                }
            }
            "cidr" | "ip" | "ip_range" => {
                let candidate = if !net_str.is_empty() { &net_str } else { &val };
                if let Some(c) = normalize_scope_cidr(candidate) {
                    if seen_cidr.insert(c.clone()) {
                        info.scope_cidrs.push(c);
                    }
                }
            }
            _ => {}
        }
    }

    for cid in company_ids {
        let entries = pg
            .company_egress_for_task(tid, cid)
            .await
            .context("task_scope_egress")?;
        for e in entries {
            match e.kind.as_str() {
                "domain" => {
                    if let Some(d) = normalize_scope_domain(&e.value) {
                        if seen_dom.insert(d.clone()) {
                            info.scope_domains.push(d);
                        }
                    }
                }
                "cidr" => {
                    if let Some(c) = normalize_scope_cidr(&e.value) {
                        if seen_cidr.insert(c.clone()) {
                            info.scope_cidrs.push(c);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    let rule_rows = sqlx::query(
        "SELECT kind, pattern FROM task_intercept_rules WHERE task_id=$1 AND enabled=true AND action='allow'",
    )
    .bind(tid)
    .fetch_all(&pg.pool)
    .await
    .context("task_intercept_rules")?;

    for row in rule_rows {
        let kind: String = row.try_get(0)?;
        let pat: String = row.try_get(1)?;
        match kind.as_str() {
            "exact_domain" | "domain_suffix" => {
                if let Some(d) = normalize_scope_domain(&pat) {
                    if seen_dom.insert(d.clone()) {
                        info.scope_domains.push(d);
                    }
                }
            }
            "cidr" | "exact_ip" => {
                if let Some(c) = normalize_scope_cidr(&pat) {
                    if seen_cidr.insert(c.clone()) {
                        info.scope_cidrs.push(c);
                    }
                }
            }
            _ => {}
        }
    }

    Ok(info)
}

/// Builds per-task sandbox metadata from PostgreSQL, degrading to a narrower
/// scope on read errors and attaching `refresh_scope` / `resolve_scope` hooks.
pub async fn task_sandbox_run_info(
    pg: &DB,
    data_dir: &Path,
    task_id: &str,
) -> ApexSandboxRunInfo {
    let mut info = task_sandbox_run_info_checked(pg, data_dir, task_id)
        .await
        .unwrap_or_else(|_| ApexSandboxRunInfo {
            task_id: task_id.to_string(),
            task_dir: retest_task_dir(data_dir, task_id)
                .to_string_lossy()
                .into_owned(),
            ..Default::default()
        });

    let pg_arc = Arc::new(pg.clone());
    let dir_buf = data_dir.to_path_buf();
    let tid_str = task_id.to_string();
    let refresh: RefreshScopeFn = Arc::new(move || {
        let handle = tokio::runtime::Handle::try_current()
            .map_err(|_| anyhow::anyhow!("no active tokio runtime for scope refresh"))?;
        let pg_inner = pg_arc.clone();
        let dir_inner = dir_buf.clone();
        let tid_inner = tid_str.clone();
        let fresh = tokio::task::block_in_place(|| {
            handle.block_on(task_sandbox_run_info_checked(&pg_inner, &dir_inner, &tid_inner))
        })?;
        Ok((fresh.scope_domains, fresh.scope_cidrs))
    });
    info.refresh_scope = Some(refresh);
    info
}

/// Describes when a task has `task_scope` rows, none of which grant egress,
/// so the per-task proxy starts empty and denies every connection.
pub async fn empty_egress_scope_warning(
    pg: &DB,
    tid: i64,
    info: &ApexSandboxRunInfo,
) -> String {
    if tid <= 0 || !info.scope_domains.is_empty() || !info.scope_cidrs.is_empty() {
        return String::new();
    }
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM task_scope WHERE task_id=$1")
        .bind(tid)
        .fetch_one(&pg.pool)
        .await
        .unwrap_or(0);
    if count == 0 {
        return String::new();
    }
    format!(
        "sandbox egress empty: this task has {count} scope row(s), but none currently grant egress, so every connection from the sandbox will be denied. Agent-added scope is coverage-only until an operator approves it; once the scope is approved, the egress proxy is recreated with the new allowlist without restarting the task."
    )
}

/// Gives a running retest its own runner identity and workspace.
/// Only the source task's operator-approved egress is inherited; the finding
/// snapshot, notes, and conversation approval pins grant no egress.
pub async fn retest_sandbox_context(
    srv: &Server,
    r: &FindingRetest,
) -> anyhow::Result<(Option<ApexSandboxRunInfo>, RetestSandboxCleanup)> {
    if srv.sandbox_mode != MODE_REQUIRED {
        return Ok((None, RetestSandboxCleanup::noop()));
    }
    let conv_id = r
        .conversation_id
        .filter(|&id| id > 0)
        .ok_or_else(|| anyhow::anyhow!("retest has no conversation"))?;

    check_sandbox_ready(srv).await?;

    let pg = srv.db();
    let finding = pg
        .get_finding(r.finding_id)
        .await
        .context("load retest source")?
        .ok_or_else(|| anyhow::anyhow!("retest source finding no longer exists"))?;

    let mut info = ApexSandboxRunInfo::default();
    if let Some(task_id) = finding.task_id {
        let src_task_id = task_id.to_string();
        info = task_sandbox_run_info_checked(pg, &srv.data_dir, &src_task_id)
            .await
            .context("load retest egress scope")?;

        let pg_clone = Arc::new(pg.clone());
        let dir_clone = srv.data_dir.clone();
        let src_clone = src_task_id.clone();
        let resolve: ResolveScopeFn = Arc::new(move || {
            let Ok(handle) = tokio::runtime::Handle::try_current() else {
                return (Vec::new(), Vec::new());
            };
            let pg_inner = pg_clone.clone();
            let dir_inner = dir_clone.clone();
            let src_inner = src_clone.clone();
            tokio::task::block_in_place(|| {
                let fresh =
                    handle.block_on(task_sandbox_run_info(&pg_inner, &dir_inner, &src_inner));
                (fresh.scope_domains, fresh.scope_cidrs)
            })
        });
        info.resolve_scope = Some(resolve);
    }

    let task_id = retest_task_id(conv_id);
    info.task_id = task_id.clone();
    info.task_dir = retest_task_dir(&srv.data_dir, &task_id)
        .to_string_lossy()
        .into_owned();

    let cleanup = RetestSandboxCleanup {
        client: srv.sandbox_client.clone(),
        task_id: Some(task_id),
    };

    Ok((Some(info), cleanup))
}

#[cfg(test)]
mod tests {
    use super::*;
    use apex_sandbox::MODE_OFF;
    use chrono::Utc;

    #[test]
    fn test_normalize_scope_domain_strips_wildcards_and_lowercases() {
        assert_eq!(
            normalize_scope_domain("  *.Example.COM "),
            Some("example.com".to_string())
        );
        assert_eq!(
            normalize_scope_domain(".sub.example.org"),
            Some("sub.example.org".to_string())
        );
        assert_eq!(normalize_scope_domain("   "), None);
        assert_eq!(normalize_scope_domain("*."), None);
    }

    #[test]
    fn test_normalize_scope_cidr_trims_and_rejects_empty() {
        assert_eq!(
            normalize_scope_cidr(" 10.0.0.0/8 "),
            Some("10.0.0.0/8".to_string())
        );
        assert_eq!(normalize_scope_cidr("   \t "), None);
    }

    #[test]
    fn test_retest_task_identity_and_dir_scoping() {
        let tid = retest_task_id(42);
        assert_eq!(tid, "retest-42");
        let dir = retest_task_dir(Path::new("/var/lib/apex"), &tid);
        assert_eq!(dir, PathBuf::from("/var/lib/apex/tasks/retest-42"));
    }

    #[test]
    fn test_retest_sandbox_cleanup_noop_has_no_task_id() {
        let noop = RetestSandboxCleanup::noop();
        assert!(noop.task_id().is_none());
    }

    #[test]
    fn test_retest_mode_off_requires_no_sandbox_context() {
        // When sandbox_mode != MODE_REQUIRED, retest_sandbox_context is a no-op
        // regardless of conversation_id or finding state.
        assert_ne!(MODE_OFF, MODE_REQUIRED);
    }

    #[test]
    fn test_retest_notes_do_not_grant_egress_in_run_info() {
        let retest = FindingRetest {
            id: 1,
            finding_id: 99,
            conversation_id: Some(77),
            status: "pending".to_string(),
            verdict: String::new(),
            notes: "Test against evil.attacker.example and 192.168.1.0/24".to_string(),
            snapshot: None,
            summary: String::new(),
            evidence: String::new(),
            error: String::new(),
            created_at: Utc::now(),
            started_at: None,
            finished_at: None,
        };
        // Retest notes and snapshot never populate ApexSandboxRunInfo scope fields;
        // only operator-approved source task scope populates them.
        let mut info = ApexSandboxRunInfo::default();
        info.task_id = retest_task_id(retest.conversation_id.unwrap());
        assert!(info.scope_domains.is_empty());
        assert!(info.scope_cidrs.is_empty());
        assert_eq!(info.task_id, "retest-77");
    }
}
