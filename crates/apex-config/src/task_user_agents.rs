use regex::Regex;
use serde::de::{self, Deserializer};
use serde::ser::Serializer;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use std::sync::LazyLock;
use url::Url;

const ASSESSMENT_USER_AGENT: &str = "ARTEX-Assessment/1.0";

static ASSESSMENT_REFERENCE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9._-]{0,64}$").unwrap());

static ASCII_DNS_LABEL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$").unwrap());

/// TaskUserAgents maps opted-in task IDs to their allowed origins and label.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TaskUserAgents(pub BTreeMap<String, AssessmentIdentity>);

impl TaskUserAgents {
    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn get(&self, task_id: &str) -> Option<&AssessmentIdentity> {
        self.0.get(task_id)
    }
}

impl Serialize for TaskUserAgents {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for TaskUserAgents {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let entries: BTreeMap<String, AssessmentIdentity> =
            BTreeMap::deserialize(deserializer).map_err(|e| {
                de::Error::custom(format!("task_user_agents: {e}"))
            })?;
        for task_id in entries.keys() {
            let valid = match task_id.parse::<i64>() {
                Ok(id) if id > 0 && id.to_string() == *task_id => true,
                _ => false,
            };
            if !valid {
                return Err(de::Error::custom(
                    "task_user_agents task IDs must be positive integers written without a sign or leading zeroes",
                ));
            }
        }
        Ok(TaskUserAgents(entries))
    }
}

/// AssessmentIdentity holds a task's validated assessment identifier and allowed
/// HTTP(S) origins. The zero value is disabled.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AssessmentIdentity {
    user_agent: String,
    origins: HashSet<String>,
}

impl Serialize for AssessmentIdentity {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Raw<'a> {
            user_agent: &'a str,
            origins: Vec<&'a str>,
        }
        let mut origins: Vec<&str> = self.origins.iter().map(|s| s.as_str()).collect();
        origins.sort_unstable();
        Raw {
            user_agent: &self.user_agent,
            origins,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for AssessmentIdentity {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Entry {
            #[serde(default)]
            origins: Vec<serde_json::Value>,
        }

        let val = serde_json::Value::deserialize(deserializer)?;
        let obj = val
            .as_object()
            .ok_or_else(|| de::Error::custom("identity must be a JSON object"))?;
        let has_reference = obj.get("reference").cloned();
        let entry: Entry = serde_json::from_value(val).map_err(de::Error::custom)?;
        if entry.origins.is_empty() {
            return Err(de::Error::custom("each task requires a nonempty origins list"));
        }

        let mut ua = ASSESSMENT_USER_AGENT.to_string();
        if let Some(ref_val) = has_reference {
            let ref_str = ref_val.as_str().ok_or_else(|| {
                de::Error::custom(
                    "reference must be an empty string or contain 1 to 64 characters from A-Z, a-z, 0-9, dot, underscore and hyphen",
                )
            })?;
            if !ASSESSMENT_REFERENCE.is_match(ref_str) {
                return Err(de::Error::custom(
                    "reference must be an empty string or contain 1 to 64 characters from A-Z, a-z, 0-9, dot, underscore and hyphen",
                ));
            }
            if !ref_str.is_empty() {
                ua.push_str(" (engagement=");
                ua.push_str(ref_str);
                ua.push(')');
            }
        }

        let mut origins = HashSet::with_capacity(entry.origins.len());
        for (i, raw_val) in entry.origins.iter().enumerate() {
            let raw = raw_val.as_str().ok_or_else(|| {
                de::Error::custom(format!("origins entry {} must be a string", i + 1))
            })?;
            if raw.contains('#') || raw.contains('?') {
                return Err(de::Error::custom(format!(
                    "origins entry {} must be an exact HTTP(S) origin without credentials, path, query or fragment",
                    i + 1
                )));
            }
            let u = Url::parse(raw).map_err(|_| {
                de::Error::custom(format!(
                    "origins entry {} must be an exact HTTP(S) origin without credentials, path, query or fragment",
                    i + 1
                ))
            })?;
            if !u.username().is_empty()
                || u.password().is_some()
                || (u.path() != "" && u.path() != "/")
                || u.query().is_some()
                || u.fragment().is_some()
            {
                return Err(de::Error::custom(format!(
                    "origins entry {} must be an exact HTTP(S) origin without credentials, path, query or fragment",
                    i + 1
                )));
            }
            // Check raw authority for empty userinfo like "https://@host"
            if let Some(after_scheme) = raw.split("://").nth(1) {
                let auth = after_scheme.split('/').next().unwrap_or("");
                if auth.contains('@') {
                    return Err(de::Error::custom(format!(
                        "origins entry {} must be an exact HTTP(S) origin without credentials, path, query or fragment",
                        i + 1
                    )));
                }
            }
            let key = assessment_origin_key_raw(&u, Some(raw));
            if key.is_empty() {
                return Err(de::Error::custom(format!(
                    "origins entry {} requires HTTP(S), an ASCII DNS name or IP address, and a valid port",
                    i + 1
                )));
            }
            origins.insert(key);
        }

        Ok(AssessmentIdentity {
            user_agent: ua,
            origins,
        })
    }
}

impl AssessmentIdentity {
    /// UserAgent returns the stable identifier for this assessment identity.
    pub fn user_agent(&self) -> &str {
        &self.user_agent
    }

    /// AllowsOrigin reports whether the URL belongs to a configured origin.
    pub fn allows_origin(&self, u: &Url) -> bool {
        if self.origins.is_empty() {
            return false;
        }
        let key = assessment_origin_key(u);
        !key.is_empty() && self.origins.contains(&key)
    }
}

/// SameAssessmentOrigin compares URLs using the same rules as the origin list.
pub fn same_assessment_origin(a: &Url, b: &Url) -> bool {
    let key = assessment_origin_key(a);
    !key.is_empty() && key == assessment_origin_key(b)
}

fn assessment_origin_key(u: &Url) -> String {
    assessment_origin_key_raw(u, None)
}

fn assessment_origin_key_raw(u: &Url, raw: Option<&str>) -> String {
    if u.cannot_be_a_base() {
        return String::new();
    }
    let default_port: u16 = match u.scheme() {
        "http" => 80,
        "https" => 443,
        _ => return String::new(),
    };

    // Extract raw authority to validate port formatting (reject leading zeroes like :0443 or trailing ':')
    let raw_str = raw.unwrap_or_else(|| u.as_str());
    let raw_host_port = raw_str
        .split("://")
        .nth(1)
        .map(|rest| rest.split(&['/', '?', '#'][..]).next().unwrap_or(""))
        .map(|auth| auth.rsplit('@').next().unwrap_or(auth))
        .unwrap_or("");

    if raw_host_port.ends_with(':') {
        return String::new();
    }

    // Check explicit port in raw_host_port (e.g. reject ":0443" or ":0")
    let port_str = if let Some(after_bracket) = raw_host_port.strip_prefix('[') {
        after_bracket
            .split(']')
            .nth(1)
            .and_then(|s| s.strip_prefix(':'))
    } else if raw_host_port.matches(':').count() == 1 {
        raw_host_port.split(':').nth(1)
    } else {
        None
    };

    let port: u16 = if let Some(p) = port_str {
        match p.parse::<u16>() {
            Ok(n) if n != 0 && n.to_string() == p => n,
            _ => return String::new(),
        }
    } else {
        u.port().unwrap_or(default_port)
    };

    let raw_host = if raw_host_port.starts_with('[') {
        raw_host_port
            .split(']')
            .next()
            .map(|s| s.trim_start_matches('['))
            .unwrap_or("")
    } else if raw_host_port.matches(':').count() == 1 {
        raw_host_port.split(':').next().unwrap_or("")
    } else {
        raw_host_port
    };

    let bracketed = raw_host_port.starts_with('[');
    let host_normalized = if let Ok(addr) = raw_host.parse::<IpAddr>() {
        if addr.is_ipv6() != bracketed {
            return String::new();
        }
        if addr.is_ipv6() {
            format!("[{addr}]")
        } else {
            addr.to_string()
        }
    } else {
        // Also check url::Host in case Url normalized an IPv4/IPv6 or punycode
        if bracketed || raw_host.len() > 253 || raw_host.is_empty() {
            return String::new();
        }
        for label in raw_host.split('.') {
            if !ASCII_DNS_LABEL.is_match(label) {
                return String::new();
            }
        }
        raw_host.to_ascii_lowercase()
    };

    format!("{}://{}:{}", u.scheme(), host_normalized, port)
}
