use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

pub const FACT_SCOPE_MAX_HOST: usize = 253;
pub const FACT_SCOPE_MAX_PATH: usize = 512;
pub const FACT_SCOPE_MAX_METHOD: usize = 16;
pub const FACT_SCOPE_MAX_ACTOR: usize = 128;
pub const FACT_SCOPE_MAX_DIM_LEN: usize = 120;
pub const FACT_SCOPE_MAX_DIMENSIONS: usize = 10;

/// Records the concrete conditions under which a fact was observed so
/// downstream workers and the planner do not over-generalize a conditional
/// negative (for example, a 403 as anon on GET /admin) into a blanket claim
/// that the endpoint is unreachable for all actors or methods.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct FactObservationScope {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub method: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub actor: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub untested_dimensions: Vec<String>,
}

/// JSON Schema for `observation_scope` on `record_fact` items.
pub fn fact_observation_scope_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "host": {
                "type": "string",
                "description": "Target host or authority tested (e.g. api.example.com)."
            },
            "path": {
                "type": "string",
                "description": "Endpoint path or route tested (e.g. /api/v1/admin)."
            },
            "method": {
                "type": "string",
                "description": "HTTP method or protocol operation tested (e.g. GET, POST, PUT)."
            },
            "actor": {
                "type": "string",
                "description": "Identity, role, or auth state used (e.g. anon, user_a, admin)."
            },
            "status_code": {
                "type": "integer",
                "minimum": 100,
                "maximum": 599,
                "description": "HTTP status code observed under these conditions (100-599)."
            },
            "untested_dimensions": {
                "type": "array",
                "maxItems": FACT_SCOPE_MAX_DIMENSIONS,
                "items": { "type": "string" },
                "description": "Dimensions not yet tested under this observation (e.g. other_roles, POST_method, alternate_headers)."
            }
        },
        "description": "Optional tested conditions for this fact (strongly recommended when outcome=negative). Records the exact host, path, method, actor, status_code, and untested_dimensions so other actors/methods are not prematurely pruned.",
        "additionalProperties": false
    })
}

/// Enforces case-sensitive field names inside `observation_scope` to match
/// `exact_fact_fields`.
pub fn exact_observation_scope_fields(raw: &Value) -> Result<(), String> {
    if raw.is_null() {
        return Ok(());
    }
    let Some(obj) = raw.as_object() else {
        return Err("observation_scope must be an object".to_string());
    };
    for name in obj.keys() {
        match name.as_str() {
            "host" | "path" | "method" | "actor" | "status_code" | "untested_dimensions" => {}
            _ => {
                return Err(format!(
                    "unknown field observation_scope.{:?} (field names are case-sensitive)",
                    name
                ));
            }
        }
    }
    Ok(())
}

/// Byte-slice variant of `exact_observation_scope_fields` mirroring Go's
/// `exactObservationScopeFields(json.RawMessage)`.
pub fn exact_observation_scope_fields_bytes(raw: &[u8]) -> Result<(), String> {
    let trimmed = raw
        .iter()
        .copied()
        .skip_while(|b| b.is_ascii_whitespace())
        .collect::<Vec<u8>>();
    let trimmed = trimmed
        .into_iter()
        .rev()
        .skip_while(|b| b.is_ascii_whitespace())
        .collect::<Vec<u8>>()
        .into_iter()
        .rev()
        .collect::<Vec<u8>>();
    if trimmed.is_empty() || trimmed == b"null" {
        return Ok(());
    }
    let val: Value = serde_json::from_slice(&trimmed)
        .map_err(|e| format!("observation_scope must be an object: {e}"))?;
    exact_observation_scope_fields(&val)
}

pub fn fold_scope_line(s: &str, max_runes: usize) -> String {
    let replaced: String = s
        .chars()
        .map(|r| {
            if r.is_control() || r == '\u{2028}' || r == '\u{2029}' {
                ' '
            } else {
                r
            }
        })
        .collect();
    let collapsed = replaced
        .split_whitespace()
        .collect::<Vec<&str>>()
        .join(" ");
    if collapsed.chars().count() > max_runes {
        collapsed.chars().take(max_runes).collect()
    } else {
        collapsed
    }
}

pub fn normalize_fact_observation_scope(
    input: Option<&FactObservationScope>,
) -> Result<Option<FactObservationScope>, String> {
    let Some(inp) = input else {
        return Ok(None);
    };
    let host = fold_scope_line(&inp.host, FACT_SCOPE_MAX_HOST)
        .to_lowercase()
        .trim_end_matches('.')
        .to_string();
    let path = fold_scope_line(&inp.path, FACT_SCOPE_MAX_PATH);
    let method = fold_scope_line(&inp.method, FACT_SCOPE_MAX_METHOD).to_uppercase();
    let actor = fold_scope_line(&inp.actor, FACT_SCOPE_MAX_ACTOR);

    let status_code = if let Some(sc) = inp.status_code {
        if !(100..=599).contains(&sc) {
            return Err(format!(
                "observation_scope.status_code must be between 100 and 599 (got {sc})"
            ));
        }
        Some(sc)
    } else {
        None
    };

    let mut dims = Vec::new();
    if !inp.untested_dimensions.is_empty() {
        let mut seen = HashSet::with_capacity(inp.untested_dimensions.len());
        for raw in &inp.untested_dimensions {
            let d = fold_scope_line(raw, FACT_SCOPE_MAX_DIM_LEN);
            if d.is_empty() {
                continue;
            }
            let key = d.to_lowercase();
            if !seen.insert(key) {
                continue;
            }
            dims.push(d);
            if dims.len() == FACT_SCOPE_MAX_DIMENSIONS {
                break;
            }
        }
    }

    if host.is_empty()
        && path.is_empty()
        && method.is_empty()
        && actor.is_empty()
        && status_code.is_none()
        && dims.is_empty()
    {
        return Ok(None);
    }

    Ok(Some(FactObservationScope {
        host,
        path,
        method,
        actor,
        status_code,
        untested_dimensions: dims,
    }))
}

pub fn fact_scope_warning(outcome: &str, scope: Option<&FactObservationScope>) -> &'static str {
    if !outcome.trim().eq_ignore_ascii_case("negative") {
        return "";
    }
    let has_actor = scope.is_some_and(|s| !s.actor.trim().is_empty());
    let has_method = scope.is_some_and(|s| !s.method.trim().is_empty());
    match (has_actor, has_method) {
        (false, false) => {
            "unscoped_negative: actor and method not recorded (other identities/methods remain untested)"
        }
        (false, true) => {
            "unscoped_negative: actor not recorded (other identities/roles remain untested)"
        }
        (true, false) => {
            "unscoped_negative: method not recorded (other methods remain untested)"
        }
        (true, true) => "",
    }
}

pub fn decode_payload_scope(payload: &Value) -> (String, Option<FactObservationScope>) {
    #[derive(Deserialize)]
    struct PayloadScope {
        #[serde(default)]
        outcome: String,
        #[serde(default)]
        observation_scope: Option<FactObservationScope>,
    }
    let Ok(p) = serde_json::from_value::<PayloadScope>(payload.clone()) else {
        return (String::new(), None);
    };
    let norm = normalize_fact_observation_scope(p.observation_scope.as_ref())
        .ok()
        .flatten();
    (p.outcome.trim().to_string(), norm)
}

/// Enriches a compact fact map (used by `recent_facts`, `list_facts`, and
/// `task_brief`) with `outcome`, `observation_scope`, and a visible
/// `scope_warning` whenever a negative fact omits `actor` or `method`.
pub fn attach_compact_fact_scope(m: &mut Map<String, Value>, payload: &Value) {
    let (outcome, scope) = decode_payload_scope(payload);
    if !outcome.is_empty() {
        m.insert("outcome".to_string(), Value::String(outcome.clone()));
    }
    if let Some(ref sc) = scope {
        if let Ok(v) = serde_json::to_value(sc) {
            m.insert("observation_scope".to_string(), v);
        }
    }
    let warn = fact_scope_warning(&outcome, scope.as_ref());
    if !warn.is_empty() {
        m.insert("scope_warning".to_string(), Value::String(warn.to_string()));
    }
}

/// Convenience wrapper accepting an `apex_support::db::Node`.
pub fn attach_compact_fact_scope_node(
    m: &mut Map<String, Value>,
    node: Option<&apex_support::db::Node>,
) {
    let Some(n) = node else {
        return;
    };
    if let Ok(val) = serde_json::from_slice::<Value>(&n.payload) {
        attach_compact_fact_scope(m, &val);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fact_input::{decode_record_fact_input, repair_record_fact_schema};

    #[test]
    fn test_observation_scope_decode_normalize_and_warning() {
        // Case-mismatched nested key is rejected.
        let bad = br#"{"facts":[{"summary":"x","observation_scope":{"Actor":"anon"}}]}"#;
        let err = decode_record_fact_input(bad).unwrap_err();
        assert!(
            err.contains("observation_scope"),
            "expected observation_scope error, got: {err}"
        );

        // Valid scoped negative fact decodes and normalizes.
        let valid = br#"{"facts":[{"outcome":"negative","summary":"403","observation_scope":{"host":"API.TEST.","path":"/admin\n","method":"get","actor":"  anon  ","status_code":403,"untested_dimensions":["admin_role","ADMIN_ROLE","POST_method","   "]}}]}"#;
        let (inp, batch) = decode_record_fact_input(valid).unwrap();
        assert!(batch);
        assert_eq!(inp.facts.len(), 1);
        let norm = normalize_fact_observation_scope(inp.facts[0].observation_scope.as_ref())
            .unwrap()
            .expect("normalized scope should be Some");
        assert_eq!(norm.host, "api.test");
        assert_eq!(norm.path, "/admin");
        assert_eq!(norm.method, "GET");
        assert_eq!(norm.actor, "anon");
        assert_eq!(norm.status_code, Some(403));
        assert_eq!(
            norm.untested_dimensions,
            vec!["admin_role".to_string(), "POST_method".to_string()]
        );
        assert_eq!(fact_scope_warning("negative", Some(&norm)), "");

        // Out-of-range status_code fails cleanly.
        let bad_status = FactObservationScope {
            status_code: Some(999),
            ..Default::default()
        };
        assert!(normalize_fact_observation_scope(Some(&bad_status))
            .unwrap_err()
            .contains("status_code"));
    }

    #[test]
    fn test_unscoped_negative_warnings_and_empty_scope_omitted() {
        assert!(fact_scope_warning("negative", None).contains("actor and method"));
        let method_only = FactObservationScope {
            method: "POST".to_string(),
            path: "/admin".to_string(),
            ..Default::default()
        };
        assert!(fact_scope_warning("negative", Some(&method_only)).contains("actor not recorded"));
        let actor_only = FactObservationScope {
            actor: "anon".to_string(),
            ..Default::default()
        };
        assert!(fact_scope_warning("negative", Some(&actor_only)).contains("method not recorded"));
        assert_eq!(fact_scope_warning("verified", None), "");

        // Empty whitespace-only scope normalizes to None.
        let empty = FactObservationScope {
            host: "   ".to_string(),
            untested_dimensions: vec![" ".to_string()],
            ..Default::default()
        };
        assert_eq!(normalize_fact_observation_scope(Some(&empty)).unwrap(), None);
    }

    #[test]
    fn test_attach_compact_fact_scope_and_repair_schema() {
        let mut m = Map::new();
        let payload = json!({
            "outcome": "negative",
            "summary": "Endpoint /admin returned 403"
        });
        attach_compact_fact_scope(&mut m, &payload);
        assert_eq!(m.get("outcome").and_then(|v| v.as_str()), Some("negative"));
        assert!(m.get("observation_scope").is_none());
        assert!(m
            .get("scope_warning")
            .and_then(|v| v.as_str())
            .unwrap()
            .contains("actor and method"));

        // RepairRecordFactSchema preserves strict observation_scope schema.
        let repaired = repair_record_fact_schema(&json!({}));
        let scope = &repaired["properties"]["facts"]["items"]["properties"]["observation_scope"];
        assert_eq!(scope["additionalProperties"], json!(false));
    }
}
