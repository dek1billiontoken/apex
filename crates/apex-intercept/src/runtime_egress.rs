use crate::context::InterceptContext;
use crate::target_gate::TargetResult;
use crate::intercept::Interceptor;
use serde::Deserialize;

pub fn with_runtime_egress_owner(ctx: InterceptContext) -> InterceptContext {
    ctx.with_runtime_egress_owner()
}

pub fn runtime_egress_owns_call(ctx: &InterceptContext, tool_name: &str, input: &[u8]) -> bool {
    if !ctx.runtime_egress_owner {
        return false;
    }
    if tool_name == "Bash" {
        return true;
    }
    if tool_name == "ExecuteExtraTool" {
        #[derive(Deserialize)]
        struct Inner {
            tool_name: String,
        }
        if let Ok(v) = serde_json::from_slice::<Inner>(input) {
            return v.tool_name == "Bash";
        }
    }
    false
}

impl Interceptor {
    pub(crate) async fn runtime_egress_may_own_call(
        &self,
        ctx: &InterceptContext,
        scope: &crate::context::TargetScope,
    ) -> (bool, TargetResult) {
        if !ctx.runtime_egress_owner {
            return (false, TargetResult::default());
        }
        let ref_ = match scope_ref(scope) {
            Ok(r) => r,
            Err(e) => {
                return (
                    false,
                    TargetResult {
                        code: crate::target_request::TARGET_GATE_UNAVAILABLE.to_string(),
                        reason: e,
                        ..Default::default()
                    },
                );
            }
        };
        if ref_.task_id == 0 {
            return (false, TargetResult::default());
        }
        match self.targets.task_allow_rules(ref_).await {
            Ok(allow_rules) => {
                if allow_rules.iter().any(|r| r.enabled) {
                    (false, TargetResult::default())
                } else {
                    (true, TargetResult::default())
                }
            }
            Err(e) => (
                false,
                TargetResult {
                    code: crate::target_request::TARGET_GATE_UNAVAILABLE.to_string(),
                    reason: format!("the task allow rules could not be read: {}", e),
                    ..Default::default()
                },
            ),
        }
    }
}

pub(crate) fn scope_ref(scope: &crate::context::TargetScope) -> Result<crate::db::TargetScopeRef, String> {
    if !scope.task_id.is_empty() && scope.conversation_id != 0 {
        return Err("target scope names both a task and a conversation".to_string());
    }
    if !scope.task_id.is_empty() {
        let id: i64 = scope
            .task_id
            .parse()
            .map_err(|e| format!("target scope task id {:?}: {}", scope.task_id, e))?;
        if id <= 0 {
            return Err(format!("target scope task id {:?} must be positive", scope.task_id));
        }
        return Ok(crate::db::TargetScopeRef {
            task_id: id,
            conversation_id: 0,
        });
    }
    if scope.conversation_id > 0 {
        return Ok(crate::db::TargetScopeRef {
            task_id: 0,
            conversation_id: scope.conversation_id,
        });
    }
    Err("target scope names neither a task nor a conversation".to_string())
}
