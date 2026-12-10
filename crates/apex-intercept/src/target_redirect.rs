use crate::context::InterceptContext;
use crate::intercept::Interceptor;
use crate::target::normalize_target;
use crate::target_gate::TARGET_TOO_MANY;
use url::Url;

pub async fn check_redirect(
    ctx: &InterceptContext,
    interceptor: Option<&Interceptor>,
    from: &Url,
    to: &Url,
) -> Result<(), String> {
    let Some(i) = interceptor else {
        return Ok(());
    };
    let Some(scope) = &ctx.target_scope else {
        return Ok(());
    };
    let Some(enabled) = &scope.enabled else {
        return Ok(());
    };
    if !enabled() {
        return Ok(());
    }
    let target_str = to.as_str();
    let Some(t) = normalize_target(target_str) else {
        return Err(format!("redirect target {:?} is not a valid target", target_str));
    };
    let from_origin = format!(
        "{}:{}",
        from.host_str().unwrap_or(""),
        from.port_or_known_default().unwrap_or(0)
    );
    let (reqs, res) = i
        .check_redirect_target(ctx, scope, t, &from_origin, target_str)
        .await;
    if !res.code.is_empty() {
        return Err(format!("{}: {}", res.code, res.reason));
    }
    if !reqs.is_empty() {
        return Err(format!(
            "{}: redirect to {} requires approval",
            TARGET_TOO_MANY, reqs[0].host
        ));
    }
    Ok(())
}
