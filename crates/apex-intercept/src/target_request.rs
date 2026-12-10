use crate::context::{InterceptContext, TargetScope};
use crate::db::{
    target_key, Activity, InterceptTarget, TargetPin, TargetRequest as DbTargetRequest,
};
use crate::intercept::Interceptor;
use crate::runtime_egress::scope_ref;
use crate::target::{TARGET_DOMAIN, TARGET_IP};
use crate::target_gate::{scope_name, scope_wait_bound, TargetResult};
use crate::trace::audit_for;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub const TARGET_DENIED: &str = "TARGET_DENIED";
pub const TARGET_TIMEOUT: &str = "TARGET_TIMEOUT";
pub const TARGET_CANCELLED: &str = "TARGET_CANCELLED";
pub const TARGET_WAIT_EXCEEDED: &str = "TARGET_WAIT_EXCEEDED";
pub const TARGET_GATE_UNAVAILABLE: &str = "TARGET_GATE_UNAVAILABLE";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TargetRequest {
    pub host: String,
    pub port: i32,
    pub kind: String,
    pub resolved_ips: Vec<String>,
    pub resolver: String,
    pub resolved_at: DateTime<Utc>,
    pub reason: String,
    pub exempt_void: bool,
    pub name_only: bool,
    pub pin: Option<TargetPin>,
}

pub fn target_name(r: &TargetRequest) -> String {
    if r.port > 0 {
        if r.kind == TARGET_IP && r.host.contains(':') && !r.host.starts_with('[') {
            format!("[{}]:{}", r.host, r.port)
        } else {
            format!("{}:{}", r.host, r.port)
        }
    } else {
        r.host.clone()
    }
}

impl Interceptor {
    pub async fn request_targets(
        &self,
        ctx: &InterceptContext,
        scope: &TargetScope,
        tool_name: &str,
        input: &[u8],
        requests: &[TargetRequest],
    ) -> TargetResult {
        if requests.is_empty() {
            return TargetResult::default();
        }
        let ref_ = match scope_ref(scope) {
            Ok(r) => r,
            Err(e) => {
                return TargetResult {
                    code: TARGET_GATE_UNAVAILABLE.to_string(),
                    host: requests[0].host.clone(),
                    port: requests[0].port,
                    reason: e,
                    ..Default::default()
                };
            }
        };
        let wait_bound = scope_wait_bound(scope);
        let (_, agent_name) = ctx.task_info();

        for req in requests {
            let reason = format!(
                "Target {} requires approval for {}.",
                target_name(req),
                scope_name(scope)
            );
            let dec = crate::intercept::Decision {
                action: "ask".to_string(),
                message: reason.clone(),
                ..Default::default()
            };
            let mut audit = audit_for(ctx, &dec, input, "pending");
            let mut t = InterceptTarget {
                host: req.host.clone(),
                port: req.port,
                kind: req.kind.clone(),
                resolved_ips: req.resolved_ips.clone(),
                resolver: req.resolver.clone(),
                resolved_at: req.resolved_at,
                reason: req.reason.clone(),
                outcome: "requested".to_string(),
                name_only_effective: req.name_only,
                exempt_void: req.exempt_void,
                ..Default::default()
            };
            if let Some(pin) = &req.pin {
                t.pin_id = pin.id;
                t.pin_version = pin.version;
                t.pinned_ips = pin.pinned_ips.clone();
            }
            audit.targets = vec![t];

            let (pending_id, created) = match self
                .db
                .open_target_request(DbTargetRequest {
                    scope: ref_,
                    target_key: target_key(&req.host, req.port),
                    host: req.host.clone(),
                    port: req.port,
                    agent_name: agent_name.to_string(),
                    tool_name: tool_name.to_string(),
                    tool_input: input.to_vec(),
                    reason: reason.clone(),
                    audit: audit.clone(),
                })
                .await
            {
                Ok(res) => res,
                Err(e) => {
                    return TargetResult {
                        code: TARGET_GATE_UNAVAILABLE.to_string(),
                        host: req.host.clone(),
                        port: req.port,
                        reason: format!("could not open target request: {}", e),
                        ..Default::default()
                    };
                }
            };

            if created {
                let detail = serde_json::json!({
                    "pending_id": pending_id,
                    "tool": tool_name,
                    "target": target_name(req),
                    "host": req.host,
                    "port": req.port,
                })
                .to_string();
                let act = Activity {
                    kind: "intercept_request".to_string(),
                    summary: format!("target {} requests approval (#{})", target_name(req), pending_id),
                    detail,
                };
                if scope.conversation_id != 0 {
                    let _ = self.db.append_conv_activity(scope.conversation_id, act).await;
                } else if let Some(emit) = ctx.task_activity_emitter() {
                    emit(act);
                }
            }

            if wait_bound.is_zero() {
                return TargetResult {
                    code: TARGET_WAIT_EXCEEDED.to_string(),
                    host: req.host.clone(),
                    port: req.port,
                    reason: format!("target {} awaits human approval (#{})", target_name(req), pending_id),
                    ..Default::default()
                };
            }

            let rx = self.pending.add(pending_id);
            if let Ok(Some(saved)) = self.db.get_intercept_detail(pending_id).await {
                if saved.row.status != "pending" {
                    self.pending.remove(pending_id);
                    if saved.row.status == "allowed"
                        || saved
                            .audit
                            .as_ref()
                            .is_some_and(|a| a.effective_action == "allow")
                    {
                        continue;
                    }
                    return TargetResult {
                        code: TARGET_DENIED.to_string(),
                        host: req.host.clone(),
                        port: req.port,
                        reason: saved.row.reason,
                        ..Default::default()
                    };
                }
            }

            match tokio::time::timeout(wait_bound, rx).await {
                Ok(Ok(true)) => continue,
                Ok(Ok(false)) => {
                    return TargetResult {
                        code: TARGET_DENIED.to_string(),
                        host: req.host.clone(),
                        port: req.port,
                        reason: format!("target {} was denied", target_name(req)),
                        ..Default::default()
                    };
                }
                Ok(Err(_)) | Err(_) => {
                    self.pending.remove(pending_id);
                    return TargetResult {
                        code: TARGET_WAIT_EXCEEDED.to_string(),
                        host: req.host.clone(),
                        port: req.port,
                        reason: format!(
                            "timed out waiting for approval on {} (#{})",
                            target_name(req),
                            pending_id
                        ),
                        ..Default::default()
                    };
                }
            }
        }
        TargetResult::default()
    }
}

pub fn check_domain_target(host: &str) -> bool {
    !host.is_empty() && TARGET_DOMAIN == "domain"
}
