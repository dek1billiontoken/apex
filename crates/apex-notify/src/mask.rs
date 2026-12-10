use std::fmt;

use serde_json::{Map, Value};

use crate::channel::{get_channel, ConfigMap};

pub const MASKED_PREFIX: &str = "__masked__";

pub fn masked_value(secret: &str) -> String {
    if secret.len() <= 6 {
        return MASKED_PREFIX.to_string();
    }
    format!("{}:…{}", MASKED_PREFIX, &secret[secret.len() - 6..])
}

pub fn is_masked(v: &str) -> bool {
    v.starts_with(MASKED_PREFIX)
}

pub fn mask_config(kind: &str, cfg: &ConfigMap) -> ConfigMap {
    let Some(channel) = get_channel(kind) else {
        return Map::new();
    };
    let secrets = channel.secret_keys();
    let mut out = Map::with_capacity(cfg.len());
    for (k, v) in cfg {
        if !secrets.contains(&k.as_str()) {
            out.insert(k.clone(), v.clone());
            continue;
        }
        if let Some(s) = v.as_str() {
            out.insert(k.clone(), Value::String(masked_value(s)));
            continue;
        }
        out.insert(k.clone(), Value::String(MASKED_PREFIX.to_string()));
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrDestinationChangedWithoutCredentials {
    pub changed: Vec<String>,
    pub missing: Vec<String>,
}

impl fmt::Display for ErrDestinationChangedWithoutCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "destination address ({}) has changed; please also re-fill the credential fields ({}): enter a new value, or explicitly leave it empty to indicate the credential is no longer needed. The original credential is only valid for the old address; continuing to use it amounts to handing it to the new address.",
            self.changed.join(", "),
            self.missing.join(", ")
        )
    }
}

impl std::error::Error for ErrDestinationChangedWithoutCredentials {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigUpdateError {
    UnregisteredKind(String),
    MaskedInContainer(String),
    DestinationChanged(ErrDestinationChangedWithoutCredentials),
}

impl fmt::Display for ConfigUpdateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigUpdateError::UnregisteredKind(k) => {
                write!(f, "channel kind {:?} is not registered", k)
            }
            ConfigUpdateError::MaskedInContainer(msg) => write!(f, "{}", msg),
            ConfigUpdateError::DestinationChanged(e) => write!(f, "{}", e),
        }
    }
}

impl std::error::Error for ConfigUpdateError {}

pub fn prepare_config_update(
    kind: &str,
    stored: &ConfigMap,
    incoming: &ConfigMap,
) -> Result<ConfigMap, ConfigUpdateError> {
    let Some(channel) = get_channel(kind) else {
        return Err(ConfigUpdateError::UnregisteredKind(kind.to_string()));
    };
    let secrets = channel.secret_keys();
    let destinations = channel.destination_keys();

    reject_masked_in_containers(incoming, &secrets)?;

    let mut changed = Vec::new();
    for key in destinations {
        let Some(raw) = incoming.get(key) else {
            continue;
        };
        if let Some(s) = raw.as_str() {
            if is_masked(s) {
                continue;
            }
        }
        if !same_config_value(Some(raw), stored.get(key)) {
            changed.push(key.to_string());
        }
    }
    if changed.is_empty() {
        return Ok(merge_config(stored, incoming));
    }

    let mut missing = Vec::new();
    for key in secrets {
        let Some(raw) = incoming.get(key) else {
            missing.push(key.to_string());
            continue;
        };
        if let Some(s) = raw.as_str() {
            if is_masked(s) {
                missing.push(key.to_string());
            }
        }
    }
    if !missing.is_empty() {
        return Err(ConfigUpdateError::DestinationChanged(
            ErrDestinationChangedWithoutCredentials { changed, missing },
        ));
    }
    Ok(merge_config(stored, incoming))
}

fn reject_masked_in_containers(
    incoming: &ConfigMap,
    secret_keys: &[&str],
) -> Result<(), ConfigUpdateError> {
    for key in secret_keys {
        let Some(raw) = incoming.get(*key) else {
            continue;
        };
        if raw.is_string() {
            continue;
        }
        if let Ok(encoded) = serde_json::to_string(raw) {
            if encoded.contains(MASKED_PREFIX) {
                return Err(ConfigUpdateError::MaskedInContainer(format!(
                    "field {} contains the masking marker {:?}: this field can only be left empty as a whole to keep the original, or submitted as a whole with a new value; embedding a masking placeholder inside a structure is not allowed",
                    key, MASKED_PREFIX
                )));
            }
        }
    }
    Ok(())
}

fn same_config_value(a: Option<&Value>, b: Option<&Value>) -> bool {
    if is_blank_config_value(a) && is_blank_config_value(b) {
        return true;
    }
    let (Some(va), Some(vb)) = (a, b) else {
        return false;
    };
    if let (Some(fa), Some(fb)) = (va.as_f64(), vb.as_f64()) {
        return fa == fb;
    }
    match (serde_json::to_string(va), serde_json::to_string(vb)) {
        (Ok(ra), Ok(rb)) => ra == rb,
        _ => false,
    }
}

fn is_blank_config_value(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => true,
        Some(Value::String(s)) => s.trim().is_empty(),
        _ => false,
    }
}

pub fn merge_config(stored: &ConfigMap, incoming: &ConfigMap) -> ConfigMap {
    let mut out = stored.clone();
    for (k, v) in incoming {
        if let Some(s) = v.as_str() {
            if is_masked(s) {
                continue;
            }
            if s.trim().is_empty() {
                out.remove(k);
                continue;
            }
            out.insert(k.clone(), Value::String(s.to_string()));
            continue;
        }
        out.insert(k.clone(), v.clone());
    }
    out
}
