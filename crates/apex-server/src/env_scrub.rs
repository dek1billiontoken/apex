/// Credentials read from the environment only at startup:
/// `ARTEX_PG_DSN` and `ARTEX_PG_PASSWORD` by Manager, `ARTEX_SECRET_KEY`,
/// LLM API keys and custom headers, `ARTEX_LLM_PROXY` and `ARTEX_LLM_BASE_URL`
/// (both can carry credentials in userinfo), archive S3 credentials, and
/// standard AWS SDK environment credentials.
pub const SECRET_ENV: &[&str] = &[
    "ARTEX_PG_DSN",
    "ARTEX_PG_PASSWORD",
    "ARTEX_SECRET_KEY",
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "ARTEX_LLM_API_KEY",
    "ARTEX_LLM_CUSTOM_HEADERS",
    "ARTEX_LLM_PROXY",
    "ARTEX_LLM_BASE_URL",
    "ARTEX_ARCHIVE_S3_ACCESS_KEY_ID",
    "ARTEX_ARCHIVE_S3_SECRET_ACCESS_KEY",
    "ARTEX_ARCHIVE_S3_SESSION_TOKEN",
    "AWS_ACCESS_KEY_ID",
    "AWS_ACCESS_KEY",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SECRET_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_CONTAINER_CREDENTIALS_FULL_URI",
    "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
    "AWS_CONTAINER_AUTHORIZATION_TOKEN",
    "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
    "AWS_WEB_IDENTITY_TOKEN_FILE",
    "AWS_ROLE_ARN",
];

/// Returns `true` if `name` is in `SECRET_ENV`.
pub fn is_secret_name(name: &str) -> bool {
    SECRET_ENV.contains(&name)
}

/// Removes all `SECRET_ENV` variables from the current process environment
/// once startup has read them, so child processes (agent shells, custom tools,
/// MCP stdio servers) no longer inherit these values.
pub fn scrub_secret_env() {
    for &k in SECRET_ENV {
        // SAFETY: Called during single-threaded startup (or serialized in tests)
        // to scrub credentials before spawning child processes.
        unsafe {
            std::env::remove_var(k);
        }
    }
}

/// Returns `env` with all entries whose key is in `SECRET_ENV` removed.
pub fn without_secret_env(env: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(env.len());
    for kv in env {
        let name = kv.split_once('=').map(|(k, _)| k).unwrap_or(kv.as_str());
        if !is_secret_name(name) {
            out.push(kv.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn scrub_secret_env_hides_secrets_from_children_and_preserves_others() {
        let _guard = ENV_LOCK.lock().unwrap();
        let saved: Vec<(&str, Option<String>)> = SECRET_ENV
            .iter()
            .map(|&k| (k, std::env::var(k).ok()))
            .collect();

        for &k in SECRET_ENV {
            unsafe {
                std::env::set_var(k, format!("leak-{k}"));
            }
        }
        unsafe {
            std::env::set_var("ARTEX_SCRUB_KEEP", "kept");
        }

        scrub_secret_env();

        let out = Command::new("sh")
            .arg("-c")
            .arg("env")
            .output()
            .expect("run sh -c env");
        assert!(out.status.success());
        let env_str = format!("\n{}", String::from_utf8_lossy(&out.stdout));

        for &k in SECRET_ENV {
            assert!(
                !env_str.contains(&format!("\n{k}=")),
                "{k} still reaches child processes"
            );
            assert!(
                std::env::var_os(k).is_none(),
                "{k} is still set after scrub_secret_env"
            );
        }
        assert!(
            env_str.contains("\nARTEX_SCRUB_KEEP=kept\n"),
            "non-secret variable did not reach the child process"
        );

        unsafe {
            std::env::remove_var("ARTEX_SCRUB_KEEP");
            for (k, val) in saved {
                if let Some(v) = val {
                    std::env::set_var(k, v);
                } else {
                    std::env::remove_var(k);
                }
            }
        }
    }

    #[test]
    fn secret_env_covers_gateway_and_credential_urls() {
        assert!(is_secret_name("ARTEX_LLM_API_KEY"));
        assert!(is_secret_name("ARTEX_LLM_CUSTOM_HEADERS"));
        assert!(is_secret_name("ARTEX_LLM_PROXY"));
        assert!(is_secret_name("ARTEX_LLM_BASE_URL"));

        let input = vec![
            "PATH=/usr/bin".to_string(),
            "ARTEX_PG_DSN=postgres://u:p@host/db".to_string(),
            "ARTEX_LLM_PROXY=http://proxyuser:proxypass@proxy.internal:3128".to_string(),
            "HOME=/home/user".to_string(),
        ];
        let filtered = without_secret_env(&input);
        assert_eq!(filtered, vec!["PATH=/usr/bin", "HOME=/home/user"]);
    }
}
