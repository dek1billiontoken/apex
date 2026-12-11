//! Draft LLM policy preview (port of artex server/llm_policy_preview.go).
//!
//! Resolves draft settings without credentials, database access, DNS lookups or
//! requests to the provider. It uses the runtime policy resolver
//! (`apex_support::llmpolicy`, the one `ProviderConfig::cache_policy` calls), so
//! the answer matches what a saved profile with the same settings would do. The HTTP route
//! (POST /api/llm/policy) still needs to call this function; see the handler in
//! `handlers/llm.rs`, which is currently a placeholder.

use apex_agent::provider::ProviderConfig;
use apex_support::llmpolicy::{Options, Policy};
use serde::Deserialize;

/// Request body of the preview. Mode fields are flattened beside `provider`,
/// `base_url` and `session_header_key`, as in the Go request struct.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct PolicyPreviewRequest {
    #[serde(flatten)]
    pub options: Options,
    #[serde(default)]
    pub provider: String,
    #[serde(default)]
    pub base_url: String,
    #[serde(default)]
    pub session_header_key: String,
}

/// Resolves the policy for a draft. Errors are invalid settings (a bad mode, a
/// forbidden or malformed header, or a cache key the protocol cannot carry) and
/// map to HTTP 400 in the route.
pub fn preview_llm_policy(req: &PolicyPreviewRequest) -> Result<Policy, String> {
    let mut cfg = ProviderConfig::config_from(&req.provider, "", &req.base_url, "", "");
    cfg.session_header_key = req.session_header_key.trim().to_string();
    cfg.options = req.options.normalize(&cfg.session_header_key)?;
    cfg.cache_policy()
}

/// Parses a JSON body and previews it. Malformed JSON is an error, as in the
/// route's decoder.
pub fn preview_llm_policy_json(body: &[u8]) -> Result<Policy, String> {
    let req: PolicyPreviewRequest = serde_json::from_slice(body).map_err(|e| e.to_string())?;
    preview_llm_policy(&req)
}

#[cfg(test)]
mod tests {
    use super::*;

    // (name, body, platform, session header, prompt cache key, recover session)
    #[allow(clippy::type_complexity)]
    fn table() -> Vec<(
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        bool,
        bool,
    )> {
        vec![
            (
                "tokenhub",
                r#"{"provider":"openai","base_url":" https://tokenhub.tencentmaas.com/v1/chat/completions/ ","session_header_mode":"auto","session_recovery_mode":"auto","prompt_cache_key_mode":"auto"}"#,
                "tokenhub",
                "X-Session-ID",
                true,
                true,
            ),
            (
                "header disabled",
                r#"{"provider":"openai","base_url":"https://tokenhub.tencentmaas.com/v1","session_header_mode":"off","prompt_cache_key_mode":"auto"}"#,
                "tokenhub",
                "",
                true,
                false,
            ),
            (
                "cache off only",
                r#"{"provider":"openai","base_url":"https://tokenhub.tencentmaas.com/v1","prompt_cache_key_mode":"off"}"#,
                "tokenhub",
                "",
                false,
                false,
            ),
            (
                "cache auto only",
                r#"{"provider":"openai","base_url":"https://tokenhub.tencentmaas.com/v1","prompt_cache_key_mode":"auto"}"#,
                "tokenhub",
                "",
                true,
                false,
            ),
            (
                "header auto only",
                r#"{"provider":"openai","base_url":"https://tokenhub.tencentmaas.com/v1","session_header_mode":"auto"}"#,
                "tokenhub",
                "X-Session-ID",
                false,
                false,
            ),
            (
                "omitted modes",
                r#"{"provider":"openai","base_url":"https://tokenhub.tencentmaas.com/v1"}"#,
                "tokenhub",
                "",
                false,
                false,
            ),
            (
                "custom override",
                r#"{"provider":"openai","base_url":"https://private.example/v1","session_header_key":"X-Custom","session_header_mode":"custom","prompt_cache_key_mode":"session"}"#,
                "unknown",
                "X-Custom",
                true,
                false,
            ),
            (
                "no automatic hints",
                r#"{"provider":"openai","base_url":"http://127.0.0.1:9/v1"}"#,
                "unknown",
                "",
                false,
                false,
            ),
            (
                "responses",
                r#"{"provider":"openai-responses","base_url":"https://ark.cn-beijing.volces.com/api/v3/responses","prompt_cache_key_mode":"auto"}"#,
                "ark",
                "",
                true,
                false,
            ),
            (
                "bedrock wire format",
                r#"{"provider":"bedrock-gateway","base_url":"https://openrouter.ai/api","session_header_mode":"auto"}"#,
                "openrouter",
                "x-session-id",
                false,
                false,
            ),
            (
                "unsupported protocol",
                r#"{"provider":"anthropic","base_url":"https://tokenhub.tencentmaas.com/v1"}"#,
                "unknown",
                "",
                false,
                false,
            ),
        ]
    }

    #[test]
    fn preview_matches_expected_policy() {
        for (name, body, platform, header, key, recovery) in table() {
            let p =
                preview_llm_policy_json(body.as_bytes()).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(p.platform, platform, "{name}: platform");
            assert_eq!(p.session_header, header, "{name}: session header");
            assert_eq!(p.prompt_cache_key, key, "{name}: prompt cache key");
            assert_eq!(p.recover_session, recovery, "{name}: recover session");
        }
    }

    #[test]
    fn rejected_drafts() {
        for body in [
            // invalid header
            r#"{"provider":"openai","session_header_mode":"custom","session_header_key":"Authorization"}"#,
            // prompt cache key the Messages protocol cannot carry
            r#"{"provider":"anthropic","prompt_cache_key_mode":"session"}"#,
            // unknown mode value
            r#"{"provider":"openai","session_header_mode":"sometimes"}"#,
            // malformed JSON
            "{",
        ] {
            assert!(
                preview_llm_policy_json(body.as_bytes()).is_err(),
                "accepted {body}"
            );
        }
    }

    #[test]
    fn preview_response_has_no_endpoint_or_credential_fields() {
        let p = preview_llm_policy_json(
            br#"{"provider":"openai","base_url":"https://tokenhub.tencentmaas.com/v1","api_key":"secret"}"#,
        )
        .unwrap();
        let s = serde_json::to_string(&p).unwrap();
        assert!(
            !s.contains("base_url") && !s.contains("api_key") && !s.contains("secret"),
            "{s}"
        );
    }
}
