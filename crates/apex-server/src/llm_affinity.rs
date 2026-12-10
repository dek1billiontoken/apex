//! Port of artex/server/llm_affinity.go.

use apex_db::config::LLMProfile;
use apex_llmpolicy::{Options, PolicyError, CUSTOM, OFF};

/// Options preserve omitted versus explicit settings, including legacy clients
/// that clear a custom header by sending the empty string.
#[derive(Debug, Clone, Default)]
pub struct AffinityInput {
    pub header: Option<String>,
    pub header_mode: Option<String>,
    pub recovery_mode: Option<String>,
    pub cache_key_mode: Option<String>,
}

pub fn resolve_affinity_input(
    input: &AffinityInput,
    stored: Option<&LLMProfile>,
) -> Result<(String, Options), PolicyError> {
    let (mut key, mut opts) = match stored {
        Some(p) => (p.session_header_key.clone(), p.options.clone()),
        None => (String::new(), Options::default()),
    };
    if let Some(h) = &input.header {
        key = h.trim().to_string();
        if input.header_mode.is_none() {
            opts.session_header_mode = if key.is_empty() { OFF } else { CUSTOM }.to_string();
        }
    }
    if let Some(m) = &input.header_mode {
        opts.session_header_mode = m.clone();
    }
    if let Some(m) = &input.recovery_mode {
        opts.session_recovery_mode = m.clone();
    }
    if let Some(m) = &input.cache_key_mode {
        opts.prompt_cache_key_mode = m.clone();
    }
    let opts = opts.normalize(&key)?;
    Ok((key, opts))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Option<String> {
        Some(s.to_string())
    }

    #[test]
    fn affinity_input_compatibility() {
        let stored = LLMProfile {
            session_header_key: "X-Old".into(),
            options: Options {
                session_header_mode: "custom".into(),
                session_recovery_mode: "off".into(),
                prompt_cache_key_mode: "off".into(),
            },
            ..Default::default()
        };
        let inp = |h, hm, r, c| AffinityInput { header: h, header_mode: hm, recovery_mode: r, cache_key_mode: c };
        let cases: Vec<(&str, AffinityInput, Option<&LLMProfile>, &str, &str, &str, &str)> = vec![
            ("new defaults", inp(None, None, None, None), None, "", "off", "off", "off"),
            ("new cache off only", inp(None, None, None, p("off")), None, "", "off", "off", "off"),
            ("new cache auto only", inp(None, None, None, p("auto")), None, "", "off", "off", "auto"),
            ("new custom only", inp(p("X-Custom"), None, None, None), None, "X-Custom", "custom", "off", "off"),
            ("existing cache off only", inp(None, None, None, p("off")), Some(&stored), "X-Old", "custom", "off", "off"),
            ("omitted preserves", inp(None, None, None, None), Some(&stored), "X-Old", "custom", "off", "off"),
            ("legacy clear", inp(p(""), None, None, None), Some(&stored), "", "off", "off", "off"),
            ("legacy custom", inp(p(" X-New "), None, None, None), Some(&stored), "X-New", "custom", "off", "off"),
            ("explicit auto", inp(p(""), p("auto"), None, None), Some(&stored), "", "auto", "off", "off"),
            ("independent modes", inp(None, None, p("auto"), p("session")), Some(&stored), "X-Old", "custom", "auto", "session"),
        ];
        for (name, i, saved, key, mode, rec, cache) in cases {
            let (k, o) = resolve_affinity_input(&i, saved).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(k, key, "{name}");
            assert_eq!(o.session_header_mode, mode, "{name}");
            assert_eq!(o.session_recovery_mode, rec, "{name}");
            assert_eq!(o.prompt_cache_key_mode, cache, "{name}");
        }
        assert!(resolve_affinity_input(&inp(None, p("custom"), None, None), None).is_err());
    }
}
