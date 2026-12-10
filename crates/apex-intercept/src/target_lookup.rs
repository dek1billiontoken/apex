use crate::context::InterceptContext;
use crate::db::target_key;
use crate::intercept::Interceptor;
use crate::runtime_egress::scope_ref;
use crate::target::{normalize_host, TARGET_DOMAIN};
use crate::target_gate::pins_for;

impl Interceptor {
    pub async fn lookup_allowed(&self, ctx: &InterceptContext, host: &str) -> bool {
        let Some(scope) = &ctx.target_scope else {
            return true;
        };
        let Some(enabled) = &scope.enabled else {
            return true;
        };
        if !enabled() {
            return true;
        }
        let Some((kind, norm_host)) = normalize_host(host, true) else {
            return false;
        };
        if kind != TARGET_DOMAIN {
            return true;
        }
        let Ok(ref_) = scope_ref(scope) else {
            return false;
        };
        let Ok(ex) = self.load_exemptions().await else {
            return false;
        };
        if ex.derived.contains(&target_key(&norm_host, 0))
            || ex.stored.iter().any(|k| k.starts_with(&format!("{}:", norm_host)))
        {
            return true;
        }
        if let Ok(grants) = self.targets.egress_grants(ref_).await {
            let dot_host = format!(".{}", norm_host);
            if grants.iter().any(|g| {
                g.kind == "domain" && (norm_host == g.value || norm_host.ends_with(&dot_host))
            }) {
                return true;
            }
        }
        let Ok(pins) = self.targets.scope_pins(ref_).await else {
            return false;
        };
        !pins_for(&pins, &norm_host, 0).is_empty()
            || pins.iter().any(|p| p.host == norm_host)
    }
}
