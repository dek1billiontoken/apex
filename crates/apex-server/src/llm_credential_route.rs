//! Credential routing for LLM requests (port of artex server/llm_credential_route.go
//! and the `sameLLMEndpoint` helper from server/server.go).
//!
//! A saved API key may only be sent when the request's endpoint matches the
//! endpoint it was saved for, so these comparisons decide whether a stored key
//! applies to a given provider, base URL and proxy.

use apex_agent::provider::ProviderConfig;

/// Reports whether two provider/base URL pairs resolve to the same endpoint after
/// `ConfigFrom`'s normalization (trimmed, endpoint suffix stripped; an empty base
/// URL means the provider's canonical host).
pub fn same_llm_endpoint(prov_a: &str, base_a: &str, prov_b: &str, base_b: &str) -> bool {
    let a = ProviderConfig::config_from(prov_a, "", base_a, "", "");
    let b = ProviderConfig::config_from(prov_b, "", base_b, "", "");
    a.format == b.format && a.base_url == b.base_url
}

/// Reports whether the route (endpoint and proxy) of two provider configurations
/// is the same. The proxy is compared trimmed.
pub fn same_llm_route(
    provider_a: &str,
    base_url_a: &str,
    proxy_a: &str,
    provider_b: &str,
    base_url_b: &str,
    proxy_b: &str,
) -> bool {
    same_llm_endpoint(provider_a, base_url_a, provider_b, base_url_b)
        && proxy_a.trim() == proxy_b.trim()
}

/// Reports whether a stored credential built for `cfg` may be used for the
/// requested provider, base URL and proxy.
pub fn same_llm_credential_route(
    cfg: &ProviderConfig,
    provider: &str,
    base_url: &str,
    proxy: &str,
) -> bool {
    same_llm_route(
        cfg.provider(),
        &cfg.base_url,
        &cfg.proxy,
        provider,
        base_url,
        proxy,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_normalization_matches_config_from() {
        // Trailing endpoint suffixes and slashes are stripped before comparing.
        assert!(same_llm_endpoint(
            "openai",
            "https://gw.example.com/v1/chat/completions/",
            "openai",
            "https://gw.example.com/v1",
        ));
        // A different format on the same base URL is a different endpoint.
        assert!(!same_llm_endpoint(
            "openai",
            "https://gw.example.com/v1",
            "openai-responses",
            "https://gw.example.com/v1",
        ));
        // An empty base URL resolves to the provider's canonical host, which
        // differs from a private gateway.
        assert!(!same_llm_endpoint(
            "anthropic",
            "",
            "anthropic",
            "https://gw.example.com"
        ));
    }

    #[test]
    fn route_requires_matching_trimmed_proxy() {
        assert!(same_llm_route(
            "openai",
            "https://a.example/v1",
            " http://p:8080 ",
            "openai",
            "https://a.example/v1",
            "http://p:8080"
        ));
        assert!(!same_llm_route(
            "openai",
            "https://a.example/v1",
            "http://p:8080",
            "openai",
            "https://a.example/v1",
            ""
        ));
    }

    #[test]
    fn credential_route_uses_the_configured_provider_config() {
        let cfg = ProviderConfig::config_from(
            "openai",
            "gpt-x",
            "https://a.example/v1",
            "k",
            "http://p:8080",
        );
        assert!(same_llm_credential_route(
            &cfg,
            "openai",
            "https://a.example/v1/",
            "http://p:8080"
        ));
        assert!(!same_llm_credential_route(
            &cfg,
            "anthropic",
            "https://a.example/v1",
            "http://p:8080"
        ));
        assert!(!same_llm_credential_route(
            &cfg,
            "openai",
            "https://b.example/v1",
            "http://p:8080"
        ));
    }
}
