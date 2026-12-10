use std::collections::HashSet;

use apex_notify::{is_masked, masked_value, merge_config, ConfigMap};
use serde_json::Value;

use crate::bridge::get_transport;

pub fn mask_config(kind: &str, cfg: &ConfigMap) -> ConfigMap {
    let Some(t) = get_transport(kind) else {
        return ConfigMap::new();
    };
    let secrets: HashSet<&str> = t.secret_keys().iter().copied().collect();
    let mut out = ConfigMap::new();
    for (k, v) in cfg {
        if !secrets.contains(k.as_str()) {
            out.insert(k.clone(), v.clone());
            continue;
        }
        if let Some(s) = v.as_str() {
            if !s.is_empty() {
                out.insert(k.clone(), Value::String(masked_value(s)));
            }
        }
    }
    out
}

pub fn prepare_config_update(
    kind: &str,
    stored: Option<&ConfigMap>,
    incoming: &ConfigMap,
) -> Result<ConfigMap, String> {
    let Some(t) = get_transport(kind) else {
        return Err(format!("chat bridge kind {:?} is not registered", kind));
    };
    let empty = ConfigMap::new();
    let stored = stored.unwrap_or(&empty);

    let mut changed = false;
    for &k in t.destination_keys() {
        let Some(inc_v) = incoming.get(k) else {
            continue;
        };
        let st_v = stored.get(k);
        let is_blank_pair = inc_v.as_str() == Some("") && st_v.is_none();
        if !same_val(Some(inc_v), st_v) && !is_blank_pair {
            changed = true;
        }
    }
    if changed {
        for &k in t.secret_keys() {
            let s = incoming.get(k).and_then(|v| v.as_str()).unwrap_or("");
            if s.is_empty() || is_masked(s) {
                return Err("the API address changed: enter the bot token again".to_string());
            }
        }
    }
    Ok(merge_config(stored, incoming))
}

fn same_val(a: Option<&Value>, b: Option<&Value>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(va), Some(vb)) => {
            if va == vb {
                return true;
            }
            if let (Some(fa), Some(fb)) = (va.as_f64(), vb.as_f64()) {
                return fa == fb;
            }
            false
        }
        _ => false,
    }
}
