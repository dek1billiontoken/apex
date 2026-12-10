//! Port of artex/server/llm_policy_preview.go.
//!
//! Resolves draft settings without credentials, database access, DNS lookups,
//! or requests to the provider. It uses the runtime policy resolver.

use apex_agent_core::provider::ProviderConfig;
use apex_support::llmpolicy::{Options, Policy};
use axum::body::Bytes;
use axum::Json;
use serde::Deserialize;
use serde_json::Value;

use crate::error::{ok_json, ApiError, ApiResult};

#[derive(Deserialize)]
struct PreviewReq {
    #[serde(flatten)]
    options: Options,
    #[serde(default)]
    provider: String,
    #[serde(default)]
    base_url: String,
    #[serde(default)]
    session_header_key: String,
}

pub fn preview_llm_policy_body(body: &[u8]) -> Result<Policy, String> {
    if body.len() > 64 << 10 {
        return Err("http: request body too large".into());
    }
    let req: PreviewReq = serde_json::from_slice(body).map_err(|e| e.to_string())?;
    let mut cfg = ProviderConfig::config_from(&req.provider, "", &req.base_url, "", "");
    cfg.session_header_key = req.session_header_key.trim().to_string();
    cfg.options = req.options.normalize(&cfg.session_header_key).map_err(|e| e.to_string())?;
    cfg.cache_policy()
}

pub async fn preview_llm_policy(body: Bytes) -> ApiResult<Json<Value>> {
    let p = preview_llm_policy_body(&body).map_err(ApiError::bad_request)?;
    ok_json(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preview_llm_policy_cases() {
        unsafe { std::env::remove_var("OPENAI_BASE_URL") };
        unsafe { std::env::remove_var("ANTHROPIC_BASE_URL") };
        let cases: &[(&str, &str, &str, &str, bool, bool, bool)] = &[
            ("tokenhub", r#"{"provider":"openai","base_url":" https://tokenhub.tencentmaas.com/v1/chat/completions/ ","session_header_mode":"auto","session_recovery_mode":"auto","prompt_cache_key_mode":"auto"}"#, "tokenhub", "X-Session-ID", true, true, true),
            ("header disabled", r#"{"provider":"openai","base_url":"https://tokenhub.tencentmaas.com/v1","session_header_mode":"off","prompt_cache_key_mode":"auto"}"#, "tokenhub", "", true, false, true),
            ("cache off only", r#"{"provider":"openai","base_url":"https://tokenhub.tencentmaas.com/v1","prompt_cache_key_mode":"off"}"#, "tokenhub", "", false, false, true),
            ("cache auto only", r#"{"provider":"openai","base_url":"https://tokenhub.tencentmaas.com/v1","prompt_cache_key_mode":"auto"}"#, "tokenhub", "", true, false, true),
            ("header auto only", r#"{"provider":"openai","base_url":"https://tokenhub.tencentmaas.com/v1","session_header_mode":"auto"}"#, "tokenhub", "X-Session-ID", false, false, true),
            ("omitted modes", r#"{"provider":"openai","base_url":"https://tokenhub.tencentmaas.com/v1"}"#, "tokenhub", "", false, false, true),
            ("custom override", r#"{"provider":"openai","base_url":"https://private.example/v1","session_header_key":"X-Custom","session_header_mode":"custom","prompt_cache_key_mode":"session"}"#, "unknown", "X-Custom", true, false, true),
            ("no automatic hints", r#"{"provider":"openai","base_url":"http://127.0.0.1:9/v1"}"#, "unknown", "", false, false, true),
            ("default openai", r#"{"provider":"openai"}"#, "openai", "", false, false, true),
            ("responses", r#"{"provider":"openai-responses","base_url":"https://ark.cn-beijing.volces.com/api/v3/responses","prompt_cache_key_mode":"auto"}"#, "ark", "", true, false, true),
            ("bedrock wire format", r#"{"provider":"bedrock-gateway","base_url":"https://openrouter.ai/api","session_header_mode":"auto"}"#, "openrouter", "x-session-id", false, false, true),
            ("unsupported protocol", r#"{"provider":"anthropic","base_url":"https://tokenhub.tencentmaas.com/v1"}"#, "unknown", "", false, false, true),
            ("invalid header", r#"{"provider":"openai","session_header_mode":"custom","session_header_key":"Authorization"}"#, "", "", false, false, false),
            ("unsupported key", r#"{"provider":"anthropic","prompt_cache_key_mode":"session"}"#, "", "", false, false, false),
            ("invalid JSON", "{", "", "", false, false, false),
        ];
        for (name, body, platform, header, key, rec, ok) in cases {
            let r = preview_llm_policy_body(body.as_bytes());
            assert_eq!(r.is_ok(), *ok, "{name}: {r:?}");
            if let Ok(p) = r {
                assert_eq!((p.platform.as_str(), p.session_header.as_str(), p.prompt_cache_key, p.recover_session), (*platform, *header, *key, *rec), "{name}");
                let s = serde_json::to_string(&p).unwrap();
                assert!(!s.contains("base_url") && !s.contains("api_key"));
            }
        }
    }
}
