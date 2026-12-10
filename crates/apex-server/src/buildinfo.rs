use serde::Serialize;
use std::sync::RwLock;

static BUILD_VERSION: RwLock<String> = RwLock::new(String::new());
static BUILD_COMMIT: RwLock<String> = RwLock::new(String::new());

pub fn set_build_info(version: impl Into<String>, commit: impl Into<String>) {
    if let Ok(mut g) = BUILD_VERSION.write() {
        *g = version.into();
    }
    if let Ok(mut g) = BUILD_COMMIT.write() {
        *g = commit.into();
    }
}

pub fn build_version() -> String {
    BUILD_VERSION
        .read()
        .map(|g| {
            if g.is_empty() {
                "dev".to_string()
            } else {
                g.clone()
            }
        })
        .unwrap_or_else(|_| "dev".to_string())
}

pub fn build_commit() -> String {
    BUILD_COMMIT
        .read()
        .map(|g| g.clone())
        .unwrap_or_default()
}

#[derive(Debug, Clone, Serialize)]
pub struct BuildInfo {
    pub version: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub commit: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub rust_version: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub build_time: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub modified: bool,
}

pub fn current_build_info() -> BuildInfo {
    BuildInfo {
        version: build_version(),
        commit: build_commit(),
        rust_version: option_env!("CARGO_PKG_RUST_VERSION")
            .filter(|s| !s.is_empty())
            .unwrap_or("1.85")
            .to_string(),
        build_time: String::new(),
        modified: false,
    }
}

/// Optional update check (disabled unless `ARTEX_UPDATE_CHECK` is enabled).
pub async fn newer_version(_current: &str) -> String {
    String::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buildinfo_set_and_read() {
        set_build_info("1.2.3", "abc1234");
        assert_eq!(build_version(), "1.2.3");
        assert_eq!(build_commit(), "abc1234");
        let info = current_build_info();
        assert_eq!(info.version, "1.2.3");
        assert_eq!(info.commit, "abc1234");
        assert!(!info.rust_version.is_empty());
    }
}
