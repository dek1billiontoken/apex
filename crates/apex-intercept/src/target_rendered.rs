use crate::context::InterceptContext;
use crate::intercept::Interceptor;
use crate::target::Target;
use crate::target_extract::TargetList;
use crate::target_gate::TargetResult;
use crate::target_request::TargetRequest;

impl Interceptor {
    pub async fn check_rendered_text(
        &self,
        ctx: &InterceptContext,
        tool_name: &str,
        rendered_text: &str,
    ) -> (Vec<TargetRequest>, TargetResult) {
        let Some(scope) = &ctx.target_scope else {
            return (Vec::new(), TargetResult::default());
        };
        let Some(enabled) = &scope.enabled else {
            return (Vec::new(), TargetResult::default());
        };
        if !enabled() || rendered_text.is_empty() {
            return (Vec::new(), TargetResult::default());
        }
        let mut tl = TargetList::default();
        tl.scan(rendered_text);
        if tl.targets.is_empty() {
            return (Vec::new(), TargetResult::default());
        }
        self.run_target_check(
            ctx,
            scope,
            tool_name,
            rendered_text.as_bytes(),
            tl.urls,
            tl.targets,
            false,
            false,
            "",
            None,
        )
        .await
    }

    pub async fn check_rendered_targets(
        &self,
        ctx: &InterceptContext,
        tool_name: &str,
        targets: Vec<Target>,
        urls: Vec<String>,
    ) -> (Vec<TargetRequest>, TargetResult) {
        let Some(scope) = &ctx.target_scope else {
            return (Vec::new(), TargetResult::default());
        };
        let Some(enabled) = &scope.enabled else {
            return (Vec::new(), TargetResult::default());
        };
        if !enabled() || targets.is_empty() {
            return (Vec::new(), TargetResult::default());
        }
        self.run_target_check(ctx, scope, tool_name, &[], urls, targets, false, false, "", None)
            .await
    }
}
