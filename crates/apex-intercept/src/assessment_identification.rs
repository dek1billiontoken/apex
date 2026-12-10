use crate::context::InterceptContext;
use url::Url;

/// Returns the configured assessment User-Agent when the request targets an
/// allowed origin in the active task's AssessmentIdentity.
pub fn assessment_user_agent(ctx: &InterceptContext, u: &Url) -> String {
    let Some(scope) = &ctx.target_scope else {
        return String::new();
    };
    let ua = scope.assessment_identity.user_agent();
    if ua.is_empty() {
        return String::new();
    }
    if !scope.assessment_identity.allows_origin(u) {
        return String::new();
    }
    ua.to_string()
}
