use crate::context::InterceptContext;

pub fn with_direct_hop(ctx: InterceptContext) -> InterceptContext {
    ctx.with_direct_hop()
}

pub fn direct_hop(ctx: &InterceptContext) -> bool {
    ctx.direct_hop
}
