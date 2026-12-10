use crate::db::{Activity, AssessmentIdentity};
use crate::sandbox_identity::SandboxIdentity;
use crate::stateful_guard::{StatefulActor, StatefulTargetGuard};
use crate::trace::ResultBinder;
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone)]
pub struct TaskContextInfo {
    pub task_id: String,
    pub agent_name: String,
    pub emit: Option<Arc<dyn Fn(Activity) + Send + Sync>>,
}

pub type EnabledFn = Arc<dyn Fn() -> bool + Send + Sync>;

#[derive(Clone, Default)]
pub struct TargetScope {
    pub task_id: String,
    pub conversation_id: i64,
    pub enabled: Option<EnabledFn>,
    pub wait_bound: Duration,
    pub assessment_identity: AssessmentIdentity,
}

/// Request/task-scoped context analogous to Go's context.Context values in intercept.
#[derive(Clone, Default)]
pub struct InterceptContext {
    pub conv_id: i64,
    pub task_info: Option<TaskContextInfo>,
    pub target_scope: Option<TargetScope>,
    pub direct_hop: bool,
    pub runtime_egress_owner: bool,
    pub sandbox_identity: Option<SandboxIdentity>,
    pub stateful_guard: Option<Arc<StatefulTargetGuard>>,
    pub stateful_actor: Option<StatefulActor>,
    pub trace_binder: Option<Arc<dyn ResultBinder>>,
}

impl InterceptContext {
    pub fn with_conv_id(mut self, conv_id: i64) -> Self {
        self.conv_id = conv_id;
        self
    }

    pub fn with_task_context(
        mut self,
        task_id: impl Into<String>,
        agent_name: impl Into<String>,
        emit: Option<Arc<dyn Fn(Activity) + Send + Sync>>,
    ) -> Self {
        self.task_info = Some(TaskContextInfo {
            task_id: task_id.into(),
            agent_name: agent_name.into(),
            emit,
        });
        self
    }

    pub fn with_target_scope(mut self, scope: TargetScope) -> Self {
        self.target_scope = Some(scope);
        self
    }

    pub fn with_direct_hop(mut self) -> Self {
        self.direct_hop = true;
        self
    }

    pub fn with_runtime_egress_owner(mut self) -> Self {
        self.runtime_egress_owner = true;
        self
    }

    pub fn with_sandbox_identity(mut self, id: SandboxIdentity) -> Self {
        self.sandbox_identity = Some(id);
        self
    }

    pub fn with_stateful_guard(mut self, g: Arc<StatefulTargetGuard>) -> Self {
        self.stateful_guard = Some(g);
        self
    }

    pub fn with_stateful_actor(mut self, task_id: impl Into<String>, intent_id: i64) -> Self {
        self.stateful_actor = Some(StatefulActor {
            task_id: task_id.into(),
            intent_id,
        });
        self
    }

    pub fn with_trace_binder(mut self, binder: Arc<dyn ResultBinder>) -> Self {
        self.trace_binder = Some(binder);
        self
    }

    pub fn task_info(&self) -> (&str, &str) {
        match &self.task_info {
            Some(t) => (&t.task_id, &t.agent_name),
            None => ("", ""),
        }
    }

    pub fn task_activity_emitter(&self) -> Option<&Arc<dyn Fn(Activity) + Send + Sync>> {
        let info = self.task_info.as_ref()?;
        let scope = self.target_scope.as_ref()?;
        let n: i64 = info.task_id.parse().ok()?;
        if n <= 0
            || n.to_string() != info.task_id
            || info.task_id != scope.task_id
            || scope.conversation_id != 0
            || self.conv_id != 0
        {
            return None;
        }
        info.emit.as_ref()
    }
}
