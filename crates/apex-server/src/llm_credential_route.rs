//! Port of artex/server/llm_credential_route.go (+ sameLLMEndpoint from server.go).

use apex_agent_core::provider::ProviderConfig;

pub fn same_llm_endpoint(prov_a: &str, base_a: &str, prov_b: &str, base_b: &str) -> bool {
    let a = ProviderConfig::config_from(prov_a, "", base_a, "", "");
    let b = ProviderConfig::config_from(prov_b, "", base_b, "", "");
    a.format == b.format && a.base_url == b.base_url
}

pub fn same_llm_credential_route(cfg: &ProviderConfig, provider: &str, base_url: &str, proxy: &str) -> bool {
    same_llm_route(cfg.format.as_str(), &cfg.base_url, &cfg.proxy, provider, base_url, proxy)
}

pub fn same_llm_route(pa: &str, ba: &str, xa: &str, pb: &str, bb: &str, xb: &str) -> bool {
    same_llm_endpoint(pa, ba, pb, bb) && xa.trim() == xb.trim()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn routes() {
        assert!(same_llm_route("openai", "https://a/v1/", " p ", "openai", "https://a/v1", "p"));
        assert!(!same_llm_route("openai", "https://a/v1", "", "openai", "https://b/v1", ""));
        assert!(!same_llm_route("openai", "https://a/v1", "x", "openai", "https://a/v1", "y"));
    }
}
