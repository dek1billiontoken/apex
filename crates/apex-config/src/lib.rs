//! Package config loads runtime configuration from a JSON file, with environment
//! variables taking precedence where supported.

pub mod task_user_agents;

pub use task_user_agents::{same_assessment_origin, AssessmentIdentity, TaskUserAgents};

use regex::Regex;
use serde::{Deserialize, Serialize};
use std::env;
use std::fs;
use std::io;
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::LazyLock;
use thiserror::Error;
use url::{form_urlencoded, Url};

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("read config file {path}: {source}")]
    Read { path: String, source: io::Error },
    #[error("parse config file {path}: {message}")]
    Parse { path: String, message: String },
    #[error("APEX_PG_PORT {port:?} is not a TCP port")]
    InvalidPort { port: String },
    #[error(
        "no database config found: APEX_PG_DSN is not set, APEX_PG_HOST/USER/PASSWORD/DBNAME are not set, and config file {path} provides no database (dsn or host/user/dbname). Create the config file or set the environment variable and retry"
    )]
    MissingDatabaseConfig { path: String },
}

/// Database is the PostgreSQL connection config. Either set DSN directly, or set
/// the component fields and a DSN is assembled from them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Database {
    #[serde(default)]
    pub dsn: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub port: i32,
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub dbname: String,
    #[serde(default)]
    pub sslmode: String,
}

impl Database {
    pub fn build_dsn(&self) -> String {
        let mut host = if self.host.is_empty() {
            "127.0.0.1".to_string()
        } else {
            self.host.clone()
        };
        host = host
            .strip_prefix('[')
            .unwrap_or(&host)
            .strip_suffix(']')
            .unwrap_or_else(|| host.strip_prefix('[').unwrap_or(&host))
            .to_string();

        let port = if self.port == 0 { 5432 } else { self.port };
        let ssl = if self.sslmode.is_empty() {
            "disable"
        } else {
            &self.sslmode
        };

        let host_part = if let Ok(ip) = host.parse::<IpAddr>() {
            match ip {
                IpAddr::V6(_) => format!("[{ip}]:{port}"),
                IpAddr::V4(_) => format!("{ip}:{port}"),
            }
        } else if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };

        let mut u = Url::parse(&format!("postgres://{host_part}/{}", self.dbname))
            .expect("valid postgres URL");
        if !self.user.is_empty() {
            let _ = u.set_username(&self.user);
            if !self.password.is_empty() {
                let _ = u.set_password(Some(&self.password));
            }
        }
        u.query_pairs_mut().append_pair("sslmode", ssl);
        u.to_string()
    }
}

/// Config is the on-disk config file shape.
pub const ENV_APEX_MODE: &str = "APEX_MODE";
pub const ENV_APEX_SQLITE_PATH: &str = "APEX_SQLITE_PATH";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Full,
    Lite,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxConfig {
    #[serde(default)]
    pub backend: String,
    #[serde(default)]
    pub bwrap_bin: String,
    #[serde(default)]
    pub workspace_root: String,
    #[serde(default)]
    pub audit_root: String,
}

/// Resolves the runtime mode (`APEX_MODE` env var > `config.json` `mode` > `Mode::Full`).
pub fn runtime_mode() -> Mode {
    if let Ok(raw) = env::var(ENV_APEX_MODE) {
        if raw.trim().eq_ignore_ascii_case("lite") {
            return Mode::Lite;
        }
        if raw.trim().eq_ignore_ascii_case("full") {
            return Mode::Full;
        }
    }
    if let Ok(cfg) = load() {
        return cfg.mode;
    }
    Mode::Full
}

/// Resolves the SQLite database path for Lite Mode (`APEX_SQLITE_PATH` > `config.json` > `<data_dir>/apex.db`).
pub fn sqlite_path(data_dir: &Path) -> PathBuf {
    if let Ok(raw) = env::var(ENV_APEX_SQLITE_PATH) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Ok(cfg) = load() {
        let trimmed = cfg.sqlite_path.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    data_dir.join("apex.db")
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub mode: Mode,
    #[serde(default)]
    pub sqlite_path: String,
    #[serde(default)]
    pub sandbox: SandboxConfig,
    #[serde(default)]
    pub database: Database,
    #[serde(default)]
    pub skill_dir: String,
    #[serde(default, skip_serializing_if = "TaskUserAgents::is_empty")]
    pub task_user_agents: TaskUserAgents,
}

impl Config {
    /// Validates mode-specific configuration invariants and returns non-fatal warnings.
    pub fn validate_for_mode(&self) -> Result<Vec<String>, String> {
        let mut warnings = Vec::new();
        let backend = self.sandbox.backend.trim().to_ascii_lowercase();
        if !backend.is_empty() && !matches!(backend.as_str(), "docker" | "bwrap" | "local" | "auto") {
            return Err(format!(
                "unsupported sandbox.backend {:?}; expected docker, bwrap, local, or auto",
                self.sandbox.backend
            ));
        }

        match self.mode {
            Mode::Lite => {
                if !self.database.dsn.trim().is_empty() || !self.database.host.trim().is_empty() {
                    warnings.push(
                        "database.dsn/host is configured while mode=lite; SQLite will be used instead"
                            .to_string(),
                    );
                }
                if backend == "docker" {
                    warnings.push(
                        "sandbox.backend=docker in mode=lite; consider bwrap for zero-Docker operation"
                            .to_string(),
                    );
                }
            }
            Mode::Full => {
                if !self.sqlite_path.trim().is_empty() {
                    warnings.push(
                        "sqlite_path is set while mode=full; PostgreSQL database config takes precedence"
                            .to_string(),
                    );
                }
            }
        }
        Ok(warnings)
    }
}

/// BaseDir is the directory that anchors all runtime artifacts (config.json and
/// the data/ store).
pub fn base_dir() -> PathBuf {
    let Ok(exe) = env::current_exe() else {
        return PathBuf::from(".");
    };
    let Some(dir) = exe.parent() else {
        return PathBuf::from(".");
    };
    if is_go_run_dir(dir) {
        return PathBuf::from(".");
    }
    dir.to_path_buf()
}

/// KeyDir holds jwt.key and secret.key: APEX_JWT_KEY_DIR or the base dir.
pub fn key_dir() -> PathBuf {
    let raw = env::var("APEX_JWT_KEY_DIR").unwrap_or_default();
    let trimmed = raw.trim();
    let dir = if trimmed.is_empty() {
        base_dir()
    } else {
        PathBuf::from(trimmed)
    };
    fs::canonicalize(&dir).unwrap_or_else(|_| {
        if dir.is_absolute() {
            dir
        } else {
            env::current_dir().map(|c| c.join(&dir)).unwrap_or(dir)
        }
    })
}

fn is_go_run_dir(dir: &Path) -> bool {
    let tmp = env::temp_dir();
    if !tmp.as_os_str().is_empty() && dir.starts_with(&tmp) {
        return true;
    }
    dir.components().any(|c| match c {
        Component::Normal(s) => s == "go-build",
        _ => false,
    })
}

/// Path returns the config file path.
pub fn path() -> PathBuf {
    if let Ok(v) = env::var("APEX_CONFIG") {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    let mut candidates = Vec::new();
    if let Ok(cwd) = env::current_dir() {
        candidates.push(cwd.join("config.json"));
    }
    candidates.push(base_dir().join("config.json"));
    for c in &candidates {
        if c.exists() {
            return c.clone();
        }
    }
    candidates.into_iter().next().unwrap_or_else(|| PathBuf::from("config.json"))
}

/// Load reads and parses the config file. A missing file yields a zero Config.
pub fn load() -> Result<Config, ConfigError> {
    let cfg_path = path();
    let path_str = cfg_path.to_string_lossy().into_owned();
    let bytes = match fs::read(&cfg_path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Config::default()),
        Err(e) => {
            return Err(ConfigError::Read {
                path: path_str,
                source: e,
            });
        }
    };

    #[derive(Deserialize)]
    struct Disk {
        #[serde(flatten)]
        config: Config,
    }

    // Check raw JSON object for presence of "assessment_identification" key (even if null)
    let raw_val: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|e| ConfigError::Parse {
            path: path_str.clone(),
            message: e.to_string(),
        })?;
    if let Some(obj) = raw_val.as_object() {
        if obj.contains_key("assessment_identification") {
            return Err(ConfigError::Parse {
                path: path_str,
                message: "assessment_identification was replaced by task_user_agents. Move each task entry to task_user_agents with its origins list".to_string(),
            });
        }
    }

    let disk: Disk = serde_json::from_slice(&bytes).map_err(|e| ConfigError::Parse {
        path: path_str,
        message: e.to_string(),
    })?;
    Ok(disk.config)
}

/// SkillDir returns the skill root directory with precedence:
/// env APEX_SKILL_DIR > config file (skill_dir) > BaseDir()/skills.
pub fn skill_dir() -> Result<PathBuf, ConfigError> {
    let dir = if let Some(v) = env::var("APEX_SKILL_DIR")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        PathBuf::from(v)
    } else {
        let c = load()?;
        let trimmed = c.skill_dir.trim();
        if !trimmed.is_empty() {
            PathBuf::from(trimmed)
        } else {
            base_dir().join("skills")
        }
    };
    let _ = fs::create_dir_all(&dir);
    Ok(dir)
}

/// PostgresDSN resolves the connection string with precedence:
/// env APEX_PG_DSN > env APEX_PG_HOST/... > config file.
pub fn postgres_dsn() -> Result<(String, String), ConfigError> {
    if let Ok(v) = env::var("APEX_PG_DSN") {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            return Ok((
                trimmed.to_string(),
                "environment variable APEX_PG_DSN".to_string(),
            ));
        }
    }
    if let Some(dsn) = postgres_dsn_from_env()? {
        return Ok((
            dsn,
            "environment variables APEX_PG_HOST/USER/PASSWORD/DBNAME".to_string(),
        ));
    }
    let c = load()?;
    let db = &c.database;
    let dsn_trimmed = db.dsn.trim();
    if !dsn_trimmed.is_empty() {
        return Ok((
            dsn_trimmed.to_string(),
            format!("config file {} (database.dsn)", path().display()),
        ));
    }
    if !db.host.is_empty() || !db.dbname.is_empty() || !db.user.is_empty() {
        return Ok((
            db.build_dsn(),
            format!("config file {} (database fields)", path().display()),
        ));
    }
    Err(ConfigError::MissingDatabaseConfig {
        path: path().display().to_string(),
    })
}

fn postgres_dsn_from_env() -> Result<Option<String>, ConfigError> {
    let host = env::var("APEX_PG_HOST").unwrap_or_default().trim().to_string();
    let user = env::var("APEX_PG_USER").unwrap_or_default().trim().to_string();
    let password = env::var("APEX_PG_PASSWORD").unwrap_or_default();
    let dbname = env::var("APEX_PG_DBNAME").unwrap_or_default().trim().to_string();
    let port_str = env::var("APEX_PG_PORT").unwrap_or_default().trim().to_string();
    let ssl = env::var("APEX_PG_SSLMODE").unwrap_or_default().trim().to_string();

    if host.is_empty()
        && user.is_empty()
        && password.is_empty()
        && dbname.is_empty()
        && port_str.is_empty()
        && ssl.is_empty()
    {
        return Ok(None);
    }

    let port: i32 = if !port_str.is_empty() {
        let n: i32 = port_str.parse().map_err(|_| ConfigError::InvalidPort {
            port: port_str.clone(),
        })?;
        if n <= 0 || n > 65535 {
            return Err(ConfigError::InvalidPort { port: port_str });
        }
        n
    } else {
        0
    };

    Ok(Some(
        Database {
            dsn: String::new(),
            host,
            port,
            user,
            password,
            dbname,
            sslmode: ssl,
        }
        .build_dsn(),
    ))
}

fn is_ascii_word(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

fn has_non_ascii(s: &str) -> bool {
    !s.is_ascii()
}

static LIBPQ_PASSWORD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b((?:ssl|pg)?password|passwd|auth)\s*=\s*").unwrap());

fn find_libpq_password(s: &str) -> Option<(usize, usize, usize)> {
    if has_non_ascii(s) {
        let caps = LIBPQ_PASSWORD.captures(s)?;
        let whole = caps.get(0)?;
        let kw = caps.get(1)?;
        return Some((whole.start(), kw.end(), whole.end()));
    }
    let bytes = s.as_bytes();
    const MIN_KEY_LEN: usize = 4; // "auth"
    let mut i = 0;
    while i + MIN_KEY_LEN <= bytes.len() {
        if i > 0 && is_ascii_word(bytes[i - 1]) {
            i += 1;
            continue;
        }
        let k_start = i;
        let mut k_end = i;
        match bytes[i] {
            b'a' | b'A' => {
                if i + 4 <= bytes.len() && s[i..i + 4].eq_ignore_ascii_case("auth") {
                    k_end = i + 4;
                }
            }
            b'p' | b'P' => {
                if i + 10 <= bytes.len() && s[i..i + 10].eq_ignore_ascii_case("pgpassword") {
                    k_end = i + 10;
                } else if i + 8 <= bytes.len() && s[i..i + 8].eq_ignore_ascii_case("password") {
                    k_end = i + 8;
                } else if i + 6 <= bytes.len() && s[i..i + 6].eq_ignore_ascii_case("passwd") {
                    k_end = i + 6;
                }
            }
            b's' | b'S' => {
                if i + 11 <= bytes.len() && s[i..i + 11].eq_ignore_ascii_case("sslpassword") {
                    k_end = i + 11;
                }
            }
            _ => {}
        }
        if k_end == k_start {
            i += 1;
            continue;
        }
        let mut j = k_end;
        while j < bytes.len()
            && matches!(bytes[j], b' ' | b'\t' | b'\r' | b'\n' | b'\x0c')
        {
            j += 1;
        }
        if j >= bytes.len() || bytes[j] != b'=' {
            i += 1;
            continue;
        }
        j += 1;
        while j < bytes.len()
            && matches!(bytes[j], b' ' | b'\t' | b'\r' | b'\n' | b'\x0c')
        {
            j += 1;
        }
        return Some((k_start, k_end, j));
    }
    None
}

fn is_dsn_secret_param(key: &str) -> bool {
    let lower_owned;
    let k = if has_non_ascii(key) {
        lower_owned = key.to_lowercase();
        lower_owned.as_str()
    } else {
        key
    };
    match k.len() {
        4 => k.eq_ignore_ascii_case("auth"),
        5 => k.eq_ignore_ascii_case("token"),
        6 => {
            k.eq_ignore_ascii_case("apikey")
                || k.eq_ignore_ascii_case("secret")
                || k.eq_ignore_ascii_case("passwd")
        }
        7 => k.eq_ignore_ascii_case("api_key") || k.eq_ignore_ascii_case("api-key"),
        8 => k.eq_ignore_ascii_case("password") || k.eq_ignore_ascii_case("id_token"),
        10 => {
            k.eq_ignore_ascii_case("auth_token")
                || k.eq_ignore_ascii_case("auth-token")
                || k.eq_ignore_ascii_case("pgpassword")
        }
        11 => k.eq_ignore_ascii_case("sslpassword"),
        12 => k.eq_ignore_ascii_case("access_token") || k.eq_ignore_ascii_case("access-token"),
        13 => {
            k.eq_ignore_ascii_case("refresh_token")
                || k.eq_ignore_ascii_case("client_secret")
                || k.eq_ignore_ascii_case("client-secret")
        }
        _ => false,
    }
}

fn redact_keyword_passwords(mut dsn: &str) -> String {
    let Some((mut start, mut key_end, mut i)) = find_libpq_password(dsn) else {
        return dsn.to_string();
    };
    let mut out = String::with_capacity(dsn.len());
    loop {
        out.push_str(&dsn[..start]);
        let key = &dsn[start..key_end];
        if has_non_ascii(key) {
            out.push_str(&key.to_lowercase());
            out.push_str("=****");
        } else {
            match key_end - start {
                10 => out.push_str("pgpassword=****"),
                11 => out.push_str("sslpassword=****"),
                6 => out.push_str("passwd=****"),
                4 => out.push_str("auth=****"),
                _ => out.push_str("password=****"),
            }
        }
        let bytes = dsn.as_bytes();
        let mut quote: u8 = 0;
        if i < bytes.len() && (bytes[i] == b'\'' || bytes[i] == b'"') {
            quote = bytes[i];
            i += 1;
        }
        while i < bytes.len() {
            let c = bytes[i];
            if c == b'\\' {
                i += 1;
                if i < bytes.len() {
                    i += 1;
                }
                continue;
            }
            if quote != 0 {
                i += 1;
                if c == quote {
                    break;
                }
            } else {
                if matches!(c, b' ' | b'\t' | b'\r' | b'\n' | b'\x0b' | b'\x0c') {
                    break;
                }
                i += 1;
            }
        }
        dsn = &dsn[i..];
        match find_libpq_password(dsn) {
            Some((s, ke, vi)) => {
                start = s;
                key_end = ke;
                i = vi;
            }
            None => {
                out.push_str(dsn);
                return out;
            }
        }
    }
}

fn has_split_userinfo_password(u: &Url) -> bool {
    u.fragment().is_some_and(|f| f.contains('@'))
        || u.path().contains('@')
        || u.query().is_some_and(|q| q.contains('@'))
}

fn query_unescape_strict(s: &str) -> Result<String, ()> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err(());
                }
                let hex_str = std::str::from_utf8(&bytes[i + 1..i + 3]).map_err(|_| ())?;
                let val = u8::from_str_radix(hex_str, 16).map_err(|_| ())?;
                out.push(val);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| ())
}

fn redact_params(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut start = 0;
    for i in 0..=bytes.len() {
        if i < bytes.len() && bytes[i] != b'&' && bytes[i] != b';' {
            continue;
        }
        let p = &raw[start..i];
        let key = p.split('=').next().unwrap_or(p);
        match query_unescape_strict(key) {
            Ok(k) if !is_dsn_secret_param(&k) => out.push_str(p),
            _ => {
                out.push_str(key);
                out.push_str("=****");
            }
        }
        if i < bytes.len() {
            out.push(bytes[i] as char);
        }
        start = i + 1;
    }
    out
}

/// Check if a raw query string is valid according to Go's `url.ParseQuery`:
/// rejects `;` and invalid `%` escapes.
fn parse_query_strict(raw_query: &str) -> Result<Vec<(String, String)>, ()> {
    let mut pairs = Vec::new();
    for part in raw_query.split('&') {
        if part.is_empty() {
            continue;
        }
        if part.contains(';') {
            return Err(());
        }
        let (k, v) = match part.split_once('=') {
            Some((k, v)) => (k, v),
            None => (part, ""),
        };
        let k_dec = query_unescape_strict(k)?;
        let v_dec = query_unescape_strict(v)?;
        pairs.push((k_dec, v_dec));
    }
    Ok(pairs)
}

/// Redact is a log-safe view of a PostgreSQL DSN, or of another URL.
pub fn redact(dsn: &str) -> String {
    if dsn.is_empty() {
        return String::new();
    }
    // Note: Go's url.Parse fails on invalid percent escapes in userinfo/query/path,
    // whereas rust `url::Url::parse` can be lenient or strict depending on component.
    // Specifically, check for raw '%' not followed by 2 hex digits in the authority/query.
    if let Ok(mut u) = Url::parse(dsn) {
        if u.cannot_be_a_base() {
            return format!("{}:[redacted]", u.scheme());
        }
        if has_split_userinfo_password(&u) {
            return format!("{}://[redacted]", u.scheme());
        }
        // Check if authority had invalid percent encoding (e.g. `p%ssSecret` or `tok%zz`)
        if let Some(after_scheme) = dsn.split("://").nth(1) {
            let auth = after_scheme.split(&['/', '?', '#'][..]).next().unwrap_or("");
            if let Some(userinfo) = auth.rsplit_once('@').map(|(ui, _)| ui) {
                if has_invalid_percent_escape(userinfo) {
                    return redact_unparsed(dsn);
                }
            }
        }
        if !u.username().is_empty() || u.password().is_some() {
            if u.password().is_some() {
                let _ = u.set_password(Some("%2A%2A%2A%2A"));
            } else if !u.username().is_empty() {
                let _ = u.set_username("%2A%2A%2A%2A");
            }
        }
        let fragment = u.fragment().map(|f| f.to_string());
        u.set_fragment(None);
        if let Some(raw_q) = u.query().map(|q| q.to_string()) {
            let Ok(pairs) = parse_query_strict(&raw_q) else {
                return format!("{}://[redacted]", u.scheme());
            };
            let mut masked = false;
            let mut new_pairs = Vec::with_capacity(pairs.len());
            for (k, v) in pairs {
                if is_dsn_secret_param(&k) {
                    new_pairs.push((k, "****".to_string()));
                    masked = true;
                } else {
                    new_pairs.push((k, v));
                }
            }
            if masked {
                let encoded: String = form_urlencoded::Serializer::new(String::new())
                    .extend_pairs(new_pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())))
                    .finish();
                u.set_query(Some(&encoded));
            }
        }
        if let Some(frag) = fragment {
            if !frag.is_empty() {
                return format!("{}#{}", u, redact_params(&frag));
            }
        }
        return u.to_string();
    }

    redact_unparsed(dsn)
}

fn has_invalid_percent_escape(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            if i + 2 >= b.len()
                || !b[i + 1].is_ascii_hexdigit()
                || !b[i + 2].is_ascii_hexdigit()
            {
                return true;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    false
}

fn redact_unparsed(dsn: &str) -> String {
    let mut s = dsn.to_string();
    if let Some(i) = s.find("://") {
        if let Some(at) = s.rfind('@') {
            if at > i {
                let userinfo = &s[i + 3..at];
                if let Some(c) = userinfo.find(':') {
                    s = format!("{}****{}", &s[..i + 3 + c + 1], &s[at..]);
                } else if !userinfo.contains('/') && !userinfo.contains('?') && !userinfo.contains('#') {
                    s = format!("{}****{}", &s[..i + 3], &s[at..]);
                }
            }
        }
    }
    let trimmed = s.trim();
    if trimmed.len() >= "postgres://".len()
        && (trimmed[.."postgres://".len()].eq_ignore_ascii_case("postgres://")
            || (trimmed.len() >= "postgresql://".len()
                && trimmed[.."postgresql://".len()].eq_ignore_ascii_case("postgresql://")))
    {
        return "postgres://[redacted]".to_string();
    }
    redact_keyword_passwords(&s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tempfile::TempDir;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    fn clear_pg_env() {
        for k in [
            "APEX_PG_HOST",
            "APEX_PG_PORT",
            "APEX_PG_USER",
            "APEX_PG_PASSWORD",
            "APEX_PG_DBNAME",
            "APEX_PG_SSLMODE",
        ] {
            unsafe { env::remove_var(k) };
        }
    }

    #[test]
    fn test_postgres_dsn_precedence() {
        let _g = ENV_LOCK.lock().unwrap();
        let dir = TempDir::new().unwrap();
        let cfg_path = dir.path().join("config.json");
        fs::write(
            &cfg_path,
            r#"{"database":{"host":"10.1.2.3","port":6000,"user":"u","password":"p","dbname":"d","sslmode":"require"}}"#,
        )
        .unwrap();
        unsafe {
            env::set_var("APEX_CONFIG", &cfg_path);
            env::remove_var("APEX_PG_DSN");
        }
        clear_pg_env();

        let (got, _,) = postgres_dsn().unwrap();
        assert_eq!(got, "postgres://u:p@10.1.2.3:6000/d?sslmode=require");

        unsafe { env::set_var("APEX_PG_DSN", "postgres://envwins/x") };
        let (got, _) = postgres_dsn().unwrap();
        assert_eq!(got, "postgres://envwins/x");

        unsafe {
            env::remove_var("APEX_PG_DSN");
            env::set_var("APEX_CONFIG", dir.path().join("nope.json"));
        }
        assert!(postgres_dsn().is_err());

        fs::write(&cfg_path, r#"{"database":{"dsn":"postgres://full/dsn"}}"#).unwrap();
        unsafe { env::set_var("APEX_CONFIG", &cfg_path) };
        let (got, _) = postgres_dsn().unwrap();
        assert_eq!(got, "postgres://full/dsn");
    }

    #[test]
    fn test_postgres_dsn_encodes_component_password() {
        let _g = ENV_LOCK.lock().unwrap();
        let dir = TempDir::new().unwrap();
        clear_pg_env();
        let password = "p/ss w@rd?#%";
        unsafe {
            env::remove_var("APEX_PG_DSN");
            env::set_var("APEX_CONFIG", dir.path().join("nope.json"));
            env::set_var("APEX_PG_HOST", "postgres");
            env::set_var("APEX_PG_PORT", "5432");
            env::set_var("APEX_PG_USER", "apex");
            env::set_var("APEX_PG_PASSWORD", password);
            env::set_var("APEX_PG_DBNAME", "apex");
            env::set_var("APEX_PG_SSLMODE", "disable");
        }

        let (got, source) = postgres_dsn().unwrap();
        assert!(source.contains("APEX_PG_HOST"));
        let u = Url::parse(&got).unwrap();
        assert_eq!(u.username(), "apex");
        assert!(!got.contains(password));
        assert_eq!(u.host_str(), Some("postgres"));
        assert_eq!(u.port(), Some(5432));
        assert_eq!(u.path(), "/apex");

        unsafe { env::set_var("APEX_PG_DSN", "postgres://already/set") };
        let (got, _) = postgres_dsn().unwrap();
        assert_eq!(got, "postgres://already/set");

        unsafe {
            env::remove_var("APEX_PG_DSN");
            env::set_var("APEX_PG_PORT", "nope");
        }
        let err = postgres_dsn().unwrap_err();
        assert!(err.to_string().contains("APEX_PG_PORT"));
        clear_pg_env();
    }

    #[test]
    fn test_redact_masks_every_dsn_password_form() {
        let cases = [
            ("postgres://u:secret@localhost:5432/d?sslmode=require", "secret"),
            ("postgresql://localhost/d?password=secret&sslmode=require", "secret"),
            ("host=localhost user=u password=secret dbname=d", "secret"),
            ("host=localhost password='p a ss' dbname=d", "p a ss"),
            ("not a dsn password=stillsecret", "stillsecret"),
            ("postgres://u:pa#ss@localhost:5432/d?sslmode=disable", "pa#ss"),
            ("postgres://u:pa/ss@localhost/d", "pa/ss"),
            ("postgresql://u:50%off@localhost/d", "50%off"),
            ("postgres://u:a?b@localhost/d", "a?b"),
            ("postgres://u:1234#secret@localhost:5432/d?sslmode=disable", "secret"),
            ("postgres://u:#secret@localhost:5432/d?sslmode=disable", "secret"),
            ("postgres://u:1234/secret@localhost/d", "secret"),
            ("postgres://u:/secret@localhost/d", "secret"),
            ("postgres://u:1234?secret@localhost/d", "secret"),
            ("postgres://u:?secret@localhost/d", "secret"),
            ("postgres://u:1234/a?b@localhost/d", "b@localhost"),
            ("postgres://u:p@ss#secret@localhost:5432/d", "secret"),
            ("postgres://u:p@ss/secret@localhost/d", "secret"),
            ("postgres://localhost/d?password=50%off&sslmode=require", "50%off"),
            ("postgres://localhost/d?sslpassword=50%off&sslmode=require", "50%off"),
            ("postgres://localhost/d?sslmode=require;password=secret", "secret"),
            ("postgres://u:12/x?a=S3CRETMARK@h/d", "S3CRETMARK"),
            ("postgres://u:12/x?a=b&c=S3CRETMARK@h/d", "S3CRETMARK"),
            ("postgres://u:12/S3CRETMARK?a=b@h/d", "S3CRETMARK"),
            ("postgres://localhost/d?token=tok-secret&sslmode=require", "tok-secret"),
            ("postgres://localhost/d?api_key=key-secret&sslmode=require", "key-secret"),
            ("postgres://localhost/d?API_KEY=upper-secret&sslmode=require", "upper-secret"),
            ("postgres://localhost/d?apikey=flat-secret", "flat-secret"),
            ("postgres://localhost/d?access_token=acc-secret", "acc-secret"),
            ("postgres://localhost/d?auth_token=auth-secret", "auth-secret"),
            ("postgres://localhost/d?secret=sec-secret", "sec-secret"),
            ("postgresql://localhost/d?token=pg-tok-secret&sslmode=require", "pg-tok-secret"),
            ("postgres://localhost/d?api-key=dash-secret&client_secret=cs-secret", "dash-secret"),
        ];
        for (input, secret) in cases {
            let got = redact(input);
            assert!(
                !got.contains(secret),
                "redact({input:?}) = {got:?} still contains {secret:?}"
            );
        }
        let benign = "postgres://localhost:5432/d?application_name=team%40ops";
        assert_eq!(redact(benign), benign);
    }

    #[test]
    fn test_redact_unicode_case_folded_secrets() {
        let cases = [
            ("host=db.example paſſword=SECRET_ONE dbname=app", "SECRET_ONE"),
            ("host=db.example sslpaſſword=SECRET_TWO dbname=app", "SECRET_TWO"),
            ("postgres://u@db.example/app?to\u{212A}en=SECRET_THREE", "SECRET_THREE"),
        ];
        for (input, secret) in cases {
            let got = redact(input);
            assert!(!got.contains(secret), "redact({input:?}) = {got:?}");
        }
        assert_eq!(
            redact("host=db.example paſſword=SECRET_ONE"),
            "host=db.example paſſword=****"
        );
    }

    #[test]
    fn test_redact_ssl_password_and_escaped() {
        assert_eq!(
            redact("host=h sslmode=verify-full sslpassword=keypass dbname=d"),
            "host=h sslmode=verify-full sslpassword=**** dbname=d"
        );
        assert_eq!(
            redact("sslpassword='key pass' host=h"),
            "sslpassword=**** host=h"
        );
        assert_eq!(
            redact("host=h PASSWORD=secret dbname=d"),
            "host=h password=**** dbname=d"
        );
        assert_eq!(redact("host=h SSLPASSWORD = keypass"), "host=h sslpassword=****");
        assert_eq!(
            redact("password=one sslpassword=two host=h"),
            "password=**** sslpassword=**** host=h"
        );
        assert_eq!(
            redact("postgres://u:pa%zz@h/d sslpassword=keypass"),
            "postgres://[redacted]"
        );
        assert_eq!(
            redact(r"host=localhost password='pa\'ss' dbname=d"),
            "host=localhost password=**** dbname=d"
        );
        assert_eq!(
            redact(r"host=localhost password=pa\ ss dbname=d"),
            "host=localhost password=**** dbname=d"
        );
        assert_eq!(
            redact("password='pa ss dbname=d"),
            "password=****"
        );
        assert_eq!(redact(r"password=pa\"), "password=****");
        assert_eq!(redact("postgres:user:secret@host"), "postgres:[redacted]");
        assert_eq!(
            redact("postgresql:user:secret@host?password=more"),
            "postgresql:[redacted]"
        );
        assert_eq!(
            redact("postgres://apex:p%ssSecret@db:5432/apex"),
            "postgres://[redacted]"
        );
        assert_eq!(
            redact("postgresql://apex:TopSecret!@db:badport/apex"),
            "postgres://[redacted]"
        );
        assert_eq!(
            redact("postgres://s3cr3ttoken@db.example:5432/app?sslmode=require"),
            "postgres://%2A%2A%2A%2A@db.example:5432/app?sslmode=require"
        );
        assert_eq!(
            redact("https://tok%zz@git.example/x"),
            "https://****@git.example/x"
        );
        assert_eq!(
            redact("https://app.example/cb#access_token=abc123&token_type=bearer"),
            "https://app.example/cb#access_token=****&token_type=bearer"
        );
        assert_eq!(
            redact("https://app.example/cb#a=1;access_token=abc123"),
            "https://app.example/cb#a=1;access_token=****"
        );
        assert_eq!(
            redact("https://app.example/docs#section-2"),
            "https://app.example/docs#section-2"
        );
    }

    #[test]
    fn test_malformed_config_is_an_error() {
        let _g = ENV_LOCK.lock().unwrap();
        let dir = TempDir::new().unwrap();
        let cfg_path = dir.path().join("config.json");
        fs::write(
            &cfg_path,
            r#"{"database":{"host":"h","password":"a"b","dbname":"d"},"skill_dir":"/s"}"#,
        )
        .unwrap();
        unsafe {
            env::set_var("APEX_CONFIG", &cfg_path);
            env::remove_var("APEX_PG_DSN");
            env::remove_var("APEX_SKILL_DIR");
        }
        clear_pg_env();

        assert!(postgres_dsn().unwrap_err().to_string().contains("parse config file"));
        assert!(skill_dir().is_err());
        assert!(load().is_err());
    }

    #[test]
    fn test_build_dsn_host() {
        for (host, want) in [
            ("", "127.0.0.1"),
            ("db.internal", "db.internal"),
            ("10.0.0.5", "10.0.0.5"),
            ("::1", "[::1]"),
            ("2001:db8::5", "[2001:db8::5]"),
            ("[2001:db8::5]", "[2001:db8::5]"),
        ] {
            let dsn = Database {
                host: host.to_string(),
                port: 5433,
                user: "u".to_string(),
                dbname: "apex".to_string(),
                ..Default::default()
            }
            .build_dsn();
            let u = Url::parse(&dsn).unwrap();
            assert_eq!(u.host_str(), Some(want));
            assert_eq!(u.port(), Some(5433));
        }
    }

    #[test]
    fn test_load_task_user_agents() {
        let _g = ENV_LOCK.lock().unwrap();
        let dir = TempDir::new().unwrap();
        let cfg_path = dir.path().join("config.json");
        unsafe { env::set_var("APEX_CONFIG", &cfg_path) };

        let cfg = load().unwrap();
        assert!(cfg.task_user_agents.is_empty());

        let max_ref = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._";
        let body = format!(
            r#"{{"task_user_agents":{{
                "42":{{"reference":"FS-17","origins":["https://SHOP.example.test:443/","http://[2001:db8::1]:8080"]}},
                "43":{{"reference":"","origins":["https://shop.example.test"]}},
                "44":{{"reference":"{max_ref}","origins":["https://shop.example.test"]}},
                "45":{{"origins":["https://shop.example.test"]}}
            }}}}"#
        );
        fs::write(&cfg_path, body).unwrap();
        let cfg = load().unwrap();
        assert_eq!(
            cfg.task_user_agents.get("42").unwrap().user_agent(),
            "APEX-Assessment/1.0 (engagement=FS-17)"
        );
        assert_eq!(
            cfg.task_user_agents.get("43").unwrap().user_agent(),
            "APEX-Assessment/1.0"
        );
        assert_eq!(
            cfg.task_user_agents.get("44").unwrap().user_agent(),
            format!("APEX-Assessment/1.0 (engagement={max_ref})")
        );
        assert_eq!(
            cfg.task_user_agents.get("45").unwrap().user_agent(),
            "APEX-Assessment/1.0"
        );

        let id = cfg.task_user_agents.get("42").unwrap();
        for (raw_url, want) in [
            ("https://shop.example.test/order?status=ok", true),
            ("http://[2001:0db8::1]:8080/order", true),
            ("http://shop.example.test/order", false),
            ("https://shop.example.test:8443/order", false),
            ("https://shop.example.test.evil.test/order", false),
            ("https://SHOP.example.test./order", false),
        ] {
            let u = Url::parse(raw_url).unwrap();
            assert_eq!(id.allows_origin(&u), want, "url={raw_url}");
        }
    }

    #[test]
    fn test_load_rejects_invalid_task_user_agents() {
        let _g = ENV_LOCK.lock().unwrap();
        let oversize = "A".repeat(65);
        let cases = [
            r#"{"":{"origins":["https://test.example"]}}"#,
            r#"{"042":{"origins":["https://test.example"]}}"#,
            r#"{"0":{"origins":["https://test.example"]}}"#,
            r#"{"*":{"origins":["https://test.example"]}}"#,
            r#"["FS-17"]"#,
            r#"{"42":"FS-17"}"#,
            r#"{"42":null}"#,
            r#"{"42":{"reference":null,"origins":["https://test.example"]}}"#,
            r#"{"42":{"reference":"FS-17\r\nX-Other: value","origins":["https://test.example"]}}"#,
            r#"{"42":{"reference":"FS-(17)","origins":["https://test.example"]}}"#,
            r#"{"42":{"reference":"équipe","origins":["https://test.example"]}}"#,
            &format!(r#"{{"42":{{"reference":"{oversize}","origins":["https://test.example"]}}}}"#),
            r#"{"42":{"reference":"FS-17"}}"#,
            r#"{"42":{"origins":[]}}"#,
            r#"{"42":{"origins":[null]}}"#,
            r#"{"42":{"origins":["https://user:testpass@test.example"]}}"#,
            r#"{"42":{"origins":["https://test.example/path"]}}"#,
            r#"{"42":{"origins":["https://test.example?"]}}"#,
            r#"{"42":{"origins":["https://test.example#part"]}}"#,
            r#"{"42":{"origins":["https://K.example.test"]}}"#,
            r#"{"42":{"origins":["https://test.example:0443"]}}"#,
            r#"{"42":{"origins":["https://test.example"]},"43":{"origins":["ftp://test.example"]}}"#,
        ];
        for entries in cases {
            let dir = TempDir::new().unwrap();
            let cfg_path = dir.path().join("config.json");
            fs::write(&cfg_path, format!(r#"{{"task_user_agents":{entries}}}"#)).unwrap();
            unsafe { env::set_var("APEX_CONFIG", &cfg_path) };
            let err = load().unwrap_err();
            assert!(
                err.to_string().contains("task_user_agents"),
                "entries={entries}, err={err}"
            );
        }
    }

    #[test]
    fn test_load_rejects_old_task_user_agents_key() {
        let _g = ENV_LOCK.lock().unwrap();
        for body in [
            r#"{"assessment_identification":{"42":{"origins":["https://test.example"]}}}"#,
            r#"{"assessment_identification":null}"#,
            r#"{"assessment_identification":{},"task_user_agents":{"42":{"origins":["https://test.example"]}}}"#,
        ] {
            let dir = TempDir::new().unwrap();
            let cfg_path = dir.path().join("config.json");
            fs::write(&cfg_path, body).unwrap();
            unsafe { env::set_var("APEX_CONFIG", &cfg_path) };
            let err = load().unwrap_err();
            assert!(err
                .to_string()
                .contains("assessment_identification was replaced by task_user_agents"));
        }
    }
}

#[cfg(test)]
mod lite_validation_tests {
    use super::*;

    #[test]
    fn validate_for_mode_accepts_clean_lite_and_warns_on_pg_override() {
        let mut cfg = Config {
            mode: Mode::Lite,
            sqlite_path: "data/apex-lite.db".to_string(),
            sandbox: SandboxConfig {
                backend: "bwrap".to_string(),
                ..Default::default()
            },
            ..Default::default()
        };
        let warnings = cfg.validate_for_mode().expect("valid lite config");
        assert!(warnings.is_empty());

        cfg.database.dsn = "postgres://localhost/apex".to_string();
        let warnings = cfg.validate_for_mode().expect("valid with warning");
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("SQLite"));
    }

    #[test]
    fn validate_for_mode_rejects_unknown_sandbox_backend() {
        let cfg = Config {
            mode: Mode::Lite,
            sandbox: SandboxConfig {
                backend: "podman-unknown".to_string(),
                ..Default::default()
            },
            ..Default::default()
        };
        let err = cfg.validate_for_mode().unwrap_err();
        assert!(err.contains("unsupported sandbox.backend"));
    }
}
