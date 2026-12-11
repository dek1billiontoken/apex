//! Session-affinity input resolution for LLM profiles (port of artex
//! server/llm_affinity.go).
//!
//! Pointers preserve omitted versus explicit settings, including legacy clients
//! that clear a custom header by sending the empty string.

use apex_db::config::LLMProfile;
use apex_llmpolicy::{CUSTOM, OFF, Options, PolicyError};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AffinityInput {
    pub header: Option<String>,
    pub header_mode: Option<String>,
    pub recovery_mode: Option<String>,
    pub cache_key_mode: Option<String>,
}

/// Merges a request's affinity fields over the stored profile (if any) and
/// returns the effective session header key and normalized options.
pub fn resolve_affinity_input(
    input: &AffinityInput,
    stored: Option<&LLMProfile>,
) -> Result<(String, Options), PolicyError> {
    let (mut key, mut opts) = match stored {
        Some(p) => (p.session_header_key.clone(), p.options.clone()),
        None => (String::new(), Options::default()),
    };
    if let Some(header) = &input.header {
        key = header.trim().to_string();
        if input.header_mode.is_none() {
            opts.session_header_mode = if key.is_empty() { OFF } else { CUSTOM }.to_string();
        }
    }
    if let Some(mode) = &input.header_mode {
        opts.session_header_mode = mode.clone();
    }
    if let Some(mode) = &input.recovery_mode {
        opts.session_recovery_mode = mode.clone();
    }
    if let Some(mode) = &input.cache_key_mode {
        opts.prompt_cache_key_mode = mode.clone();
    }
    let opts = opts.normalize(&key)?;
    Ok((key, opts))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// (name, input, stored profile, key, header mode, recovery mode, cache mode)
    type Case<'a> = (
        &'a str,
        AffinityInput,
        Option<&'a LLMProfile>,
        &'a str,
        &'a str,
        &'a str,
        &'a str,
    );

    fn some(s: &str) -> Option<String> {
        Some(s.to_string())
    }

    fn stored() -> LLMProfile {
        LLMProfile {
            session_header_key: "X-Old".to_string(),
            options: Options {
                session_header_mode: "custom".to_string(),
                session_recovery_mode: "off".to_string(),
                prompt_cache_key_mode: "off".to_string(),
            },
            ..Default::default()
        }
    }

    #[test]
    fn affinity_input_compatibility_table() {
        let old = stored();
        // (name, input, stored, key, header mode, recovery mode, cache mode)
        let cases: Vec<Case> = vec![
            (
                "new defaults",
                AffinityInput::default(),
                None,
                "",
                "off",
                "off",
                "off",
            ),
            (
                "new cache off only",
                AffinityInput {
                    cache_key_mode: some("off"),
                    ..Default::default()
                },
                None,
                "",
                "off",
                "off",
                "off",
            ),
            (
                "new cache auto only",
                AffinityInput {
                    cache_key_mode: some("auto"),
                    ..Default::default()
                },
                None,
                "",
                "off",
                "off",
                "auto",
            ),
            (
                "new custom only",
                AffinityInput {
                    header: some("X-Custom"),
                    ..Default::default()
                },
                None,
                "X-Custom",
                "custom",
                "off",
                "off",
            ),
            (
                "existing cache off only",
                AffinityInput {
                    cache_key_mode: some("off"),
                    ..Default::default()
                },
                Some(&old),
                "X-Old",
                "custom",
                "off",
                "off",
            ),
            (
                "omitted preserves",
                AffinityInput::default(),
                Some(&old),
                "X-Old",
                "custom",
                "off",
                "off",
            ),
            (
                "legacy clear",
                AffinityInput {
                    header: some(""),
                    ..Default::default()
                },
                Some(&old),
                "",
                "off",
                "off",
                "off",
            ),
            (
                "legacy custom",
                AffinityInput {
                    header: some(" X-New "),
                    ..Default::default()
                },
                Some(&old),
                "X-New",
                "custom",
                "off",
                "off",
            ),
            (
                "explicit auto",
                AffinityInput {
                    header: some(""),
                    header_mode: some("auto"),
                    ..Default::default()
                },
                Some(&old),
                "",
                "auto",
                "off",
                "off",
            ),
            (
                "independent modes",
                AffinityInput {
                    recovery_mode: some("auto"),
                    cache_key_mode: some("session"),
                    ..Default::default()
                },
                Some(&old),
                "X-Old",
                "custom",
                "auto",
                "session",
            ),
        ];
        for (name, input, saved, key, mode, recovery, cache) in cases {
            let (got_key, o) = resolve_affinity_input(&input, saved)
                .unwrap_or_else(|e| panic!("{name}: unexpected error {e}"));
            assert_eq!(got_key, key, "{name}: key");
            assert_eq!(o.session_header_mode, mode, "{name}: header mode");
            assert_eq!(o.session_recovery_mode, recovery, "{name}: recovery mode");
            assert_eq!(o.prompt_cache_key_mode, cache, "{name}: cache mode");
        }
    }

    #[test]
    fn empty_custom_header_is_rejected() {
        let input = AffinityInput {
            header_mode: some("custom"),
            ..Default::default()
        };
        assert!(resolve_affinity_input(&input, None).is_err());
    }

    #[test]
    fn forbidden_header_is_rejected() {
        let input = AffinityInput {
            header: some("Authorization"),
            ..Default::default()
        };
        assert!(resolve_affinity_input(&input, None).is_err());
    }
}
