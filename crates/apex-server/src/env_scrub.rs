//! Port of artex/server/env_scrub.go.

/// Credentials read from the environment only at startup (see Go doc on secretEnv).
pub const SECRET_ENV: &[&str] = &[
    "ARTEX_PG_DSN", "ARTEX_PG_PASSWORD", "ARTEX_SECRET_KEY", "ANTHROPIC_API_KEY", "OPENAI_API_KEY",
    "ARTEX_LLM_API_KEY", "ARTEX_LLM_CUSTOM_HEADERS",
    "ARTEX_LLM_PROXY", "ARTEX_LLM_BASE_URL",
    "ARTEX_ARCHIVE_S3_ACCESS_KEY_ID", "ARTEX_ARCHIVE_S3_SECRET_ACCESS_KEY", "ARTEX_ARCHIVE_S3_SESSION_TOKEN",
    "AWS_ACCESS_KEY_ID", "AWS_ACCESS_KEY", "AWS_SECRET_ACCESS_KEY", "AWS_SECRET_KEY", "AWS_SESSION_TOKEN",
    "AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
    "AWS_CONTAINER_AUTHORIZATION_TOKEN", "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
    "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_ROLE_ARN",
];

/// Removes SECRET_ENV from the process environment once startup has read it, so
/// child processes spawned later no longer inherit them.
pub fn scrub_secret_env() {
    for k in SECRET_ENV {
        // SAFETY: called during startup, mirroring os.Unsetenv in Go.
        unsafe { std::env::remove_var(k) };
    }
}

pub fn is_secret_name(name: &str) -> bool {
    SECRET_ENV.contains(&name)
}

#[cfg(test)]
pub(crate) static ENV_LOCK: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;

    fn save() -> Vec<(&'static str, Option<String>)> {
        SECRET_ENV.iter().map(|k| (*k, std::env::var(k).ok())).collect()
    }
    fn restore(v: Vec<(&'static str, Option<String>)>) {
        for (k, val) in v {
            match val {
                Some(s) => unsafe { std::env::set_var(k, s) },
                None => unsafe { std::env::remove_var(k) },
            }
        }
    }

    #[test]
    fn scrub_secret_env_hides_secrets_from_children() {
        let _g = ENV_LOCK.lock();
        let saved = save();
        for k in SECRET_ENV {
            unsafe { std::env::set_var(k, format!("leak-{k}")) };
        }
        unsafe { std::env::set_var("ARTEX_SCRUB_KEEP", "kept") };
        scrub_secret_env();
        let out = std::process::Command::new("sh").arg("-c").arg("env").output();
        restore(saved);
        let Ok(out) = out else { return };
        let env = format!("\n{}", String::from_utf8_lossy(&out.stdout));
        for k in SECRET_ENV {
            assert!(!env.contains(&format!("\n{k}=")), "{k} still reaches child processes");
        }
        assert!(env.contains("\nARTEX_SCRUB_KEEP=kept\n"));
    }

    #[test]
    fn scrub_clears_bedrock_gateway_credentials() {
        let _g = ENV_LOCK.lock();
        let saved = save();
        unsafe { std::env::set_var("ARTEX_LLM_API_KEY", "synthetic-gateway-token") };
        unsafe { std::env::set_var("ARTEX_LLM_CUSTOM_HEADERS", "X-Example-Secret: v") };
        scrub_secret_env();
        let a = std::env::var_os("ARTEX_LLM_API_KEY").is_none();
        let b = std::env::var_os("ARTEX_LLM_CUSTOM_HEADERS").is_none();
        restore(saved);
        assert!(a && b);
    }

    #[test]
    fn secret_env_covers_credential_urls() {
        for k in ["ARTEX_LLM_PROXY", "ARTEX_LLM_BASE_URL"] {
            assert!(is_secret_name(k), "{k} is not in secretEnv");
        }
    }
}
