use std::collections::HashMap;

use serde_json::{json, Value};

use crate::fact_assets::FactItem;
use crate::fact_scope::{exact_observation_scope_fields, fact_observation_scope_schema};

pub const FACT_WHITESPACE: &str = "\t\n\x0b\x0c\r \u{0085}\u{00a0}\u{1680}\u{2000}-\u{200a}\u{2028}\u{2029}\u{202f}\u{205f}\u{3000}";

pub const FACT_SOURCES: &[&str] = &[
    "target_response",
    "tool_output",
    "third_party_intel",
    "operator_input",
    "inference",
];

pub const RECORD_FACT_FACTS_DESCRIPTION: &str = "The facts to record, usually exactly one. Every item is a complete fact with its own summary. This is the only top-level property: never send summary, detail, evidence, confidence, source, intent_id or asset ids beside facts. Returned ids match item order; retry only failed indices.";

pub const RECORD_FACT_CONTRACT_NOTE: &str = "\n★Call shape: exactly {\"facts\":[{...}]} with one item per distinct conclusion (usually one item). Each item carries its own summary, detail, evidence, confidence, source, asset_ids and, when it differs from the intent you are running, intent_id. Nothing else at the top level; a top-level fact field beside facts is refused and nothing is written.";

pub fn record_fact_contract_note() -> &'static str {
    RECORD_FACT_CONTRACT_NOTE
}

pub fn fact_asset_id_schema() -> Value {
    json!({
        "type": ["integer", "string"],
        "minimum": 1,
        "pattern": format!("^[{}]*\\+?0*[1-9][0-9]*[{}]*$", FACT_WHITESPACE, FACT_WHITESPACE),
    })
}

pub fn fact_item_schema() -> Value {
    let summary_pattern = format!(
        "^[{}]*[^{}]([{}]|[^{}])*$",
        FACT_WHITESPACE, FACT_WHITESPACE, FACT_WHITESPACE, FACT_WHITESPACE
    );
    json!({
        "type": "object",
        "properties": {
            "outcome": {"type": "string", "description": "Optional: verified, negative, blocked or incomplete. A checkpoint or blocker is not goal completion."},
            "checkpoint": {"type": "string", "description": "Remaining steps and already-observed progress for incomplete work."},
            "revisit_condition": {"type": "string", "description": "Concrete external prerequisite needed to revisit blocked work."},
            "test_dimension": {"type": "string", "description": "Specific dimension actually tested."},
            "summary": {
                "type": "string",
                "minLength": 1,
                "pattern": summary_pattern,
                "description": "Required: a non-empty one-sentence summary of this conclusion."
            },
            "intent_id": {"type": ["integer", "string"], "description": "The intent that produced this fact. Omit it to link the fact to the intent this worker is running; a batch may name a different intent per item."},
            "detail": {"type": "string", "description": "Details of this fact, including all related observations."},
            "evidence": {"type": "string", "description": "One line of key evidence: the most proving output lines, copied verbatim from one tool output. Put the command and longer output in detail."},
            "confidence": {"type": "string", "description": "observed (seen directly in output) | inferred (inferred from phenomena). Label negative conclusions honestly."},
            "source": {"type": "string", "enum": FACT_SOURCES, "description": "where the content came from: target_response | tool_output | third_party_intel | operator_input | inference (default when omitted)"},
            "asset_ids": {"type": "array", "items": fact_asset_id_schema(), "description": "Asset IDs explicitly involved in this fact. Use asset_ids as the canonical field; tested_asset_ids is accepted as an alias. If both are provided, they must name the same set. Do not infer IDs from the intent."},
            "tested_asset_ids": {"type": "array", "items": fact_asset_id_schema(), "description": "Compatibility alias for asset_ids, not an additional list. When both are provided their sets must match. Only include assets actually involved in this conclusion."},
            "observation_scope": fact_observation_scope_schema()
        },
        "required": ["summary"],
        "additionalProperties": false
    })
}

pub fn record_fact_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "facts": {
                "type": "array",
                "minItems": 1,
                "items": fact_item_schema(),
                "description": RECORD_FACT_FACTS_DESCRIPTION
            }
        },
        "required": ["facts"],
        "additionalProperties": false
    })
}

pub fn repair_record_fact_schema(stored: &Value) -> Value {
    let mut out = record_fact_schema();
    let Some(stored_facts) = stored
        .get("properties")
        .and_then(|p| p.get("facts"))
        .and_then(|f| f.as_object())
    else {
        return out;
    };
    if let Some(d) = stored_facts.get("description").and_then(|s| s.as_str()) {
        if !d.trim().is_empty() {
            out["properties"]["facts"]["description"] = Value::String(d.to_string());
        }
    }
    if let Some(stored_item_props) = stored_facts
        .get("items")
        .and_then(|i| i.get("properties"))
        .and_then(|p| p.as_object())
    {
        if let Some(item_props) = out["properties"]["facts"]["items"]["properties"].as_object_mut()
        {
            for (name, prop) in item_props.iter_mut() {
                let Some(sp) = stored_item_props.get(name).and_then(|x| x.as_object()) else {
                    continue;
                };
                if let Some(prop_obj) = prop.as_object_mut() {
                    for key in ["description", "default"] {
                        if let Some(v) = sp.get(key) {
                            if !v.is_null() {
                                prop_obj.insert(key.to_string(), v.clone());
                            }
                        }
                    }
                }
            }
        }
    }
    out
}

#[derive(Debug, Clone, Default)]
pub struct RecordFactInput {
    pub facts: Vec<FactItem>,
    pub legacy_single: FactItem,
}

const KNOWN_FACT_FIELDS: &[&str] = &[
    "summary",
    "detail",
    "evidence",
    "confidence",
    "source",
    "intent_id",
    "asset_ids",
    "tested_asset_ids",
    "outcome",
    "checkpoint",
    "revisit_condition",
    "test_dimension",
    "observation_scope",
];

pub fn exact_fact_fields(
    raw: &[u8],
    top_level: bool,
) -> Result<HashMap<String, Value>, String> {
    let v: Value = serde_json::from_slice(raw).map_err(|e| e.to_string())?;
    let Some(obj) = v.as_object() else {
        return Err("record_fact input and each fact must be objects".to_string());
    };
    let mut out = HashMap::with_capacity(obj.len());
    for (name, val) in obj {
        if KNOWN_FACT_FIELDS.contains(&name.as_str()) {
            if name == "observation_scope" {
                exact_observation_scope_fields(val)?;
            }
            out.insert(name.clone(), val.clone());
        } else if name == "facts" {
            if !top_level {
                return Err(format!("unknown field {:?}", name));
            }
            out.insert(name.clone(), val.clone());
        } else {
            return Err(format!(
                "unknown field {:?} (field names are case-sensitive)",
                name
            ));
        }
    }
    Ok(out)
}

fn check_batch_top_level(
    fields: &HashMap<String, Value>,
    item_count: usize,
) -> Result<(), String> {
    let mut extra: Vec<String> = fields
        .keys()
        .filter(|k| k.as_str() != "intent_id" && k.as_str() != "facts")
        .map(|k| format!("{:?}", k))
        .collect();
    if extra.is_empty() {
        return Ok(());
    }
    extra.sort();
    Err(format!(
        "top-level field(s) {} are not allowed beside facts ({} item(s)): record_fact takes only {{\"facts\":[...]}}; put every field of a fact inside its facts item and send nothing else at the top level",
        extra.join(", "),
        item_count
    ))
}

pub fn decode_record_fact_input(raw: &[u8]) -> Result<(RecordFactInput, bool), String> {
    let fields = exact_fact_fields(raw, true)?;
    let batch = fields.contains_key("facts");
    if batch {
        let Some(arr) = fields.get("facts").and_then(|v| v.as_array()) else {
            return Err("facts must be an array".to_string());
        };
        if arr.is_empty() {
            return Err(
                "facts must be a non-empty array of complete facts, each with its own summary"
                    .to_string(),
            );
        }
        for (i, item) in arr.iter().enumerate() {
            let bytes = serde_json::to_vec(item).map_err(|e| e.to_string())?;
            exact_fact_fields(&bytes, false).map_err(|e| format!("facts[{i}]: {e}"))?;
        }
        check_batch_top_level(&fields, arr.len())?;
        let facts: Vec<FactItem> =
            serde_json::from_value(Value::Array(arr.clone())).map_err(|e| e.to_string())?;
        let mut legacy_single = FactItem::default();
        if let Some(iid) = fields.get("intent_id") {
            legacy_single.intent_id = Some(iid.clone());
        }
        Ok((
            RecordFactInput {
                facts,
                legacy_single,
            },
            true,
        ))
    } else {
        let legacy_single: FactItem = serde_json::from_slice(raw).map_err(|e| e.to_string())?;
        Ok((
            RecordFactInput {
                facts: Vec::new(),
                legacy_single,
            },
            false,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decode_record_fact_input_shapes() {
        let valid = br#"{"facts":[{"summary":"Open port 443","confidence":"observed","source":"tool_output"}]}"#;
        let (inp, batch) = decode_record_fact_input(valid).unwrap();
        assert!(batch);
        assert_eq!(inp.facts.len(), 1);
        assert_eq!(inp.facts[0].summary, "Open port 443");

        // Top-level summary beside facts is rejected.
        let both = br#"{"summary":"dup","facts":[{"summary":"Open port 443"}]}"#;
        let err = decode_record_fact_input(both).unwrap_err();
        assert!(err.contains("top-level field(s)"));

        // Case-sensitive field rejection.
        let wrong_case = br#"{"facts":[{"Summary":"Open port 443"}]}"#;
        assert!(decode_record_fact_input(wrong_case).is_err());

        // Legacy single fact without facts[].
        let legacy = br#"{"summary":"Legacy single"}"#;
        let (inp, batch) = decode_record_fact_input(legacy).unwrap();
        assert!(!batch);
        assert_eq!(inp.legacy_single.summary, "Legacy single");
    }

    #[test]
    fn test_repair_record_fact_schema_drops_top_level_fields() {
        let stored = json!({
            "type": "object",
            "properties": {
                "summary": {"type": "string"},
                "facts": {
                    "type": "array",
                    "description": "custom facts desc",
                    "items": {
                        "properties": {
                            "summary": {"description": "custom summary"}
                        }
                    }
                }
            }
        });
        let repaired = repair_record_fact_schema(&stored);
        let top_props = repaired["properties"].as_object().unwrap();
        assert!(top_props.contains_key("facts"));
        assert!(!top_props.contains_key("summary"));
        assert_eq!(repaired["properties"]["facts"]["description"], "custom facts desc");
        assert_eq!(
            repaired["properties"]["facts"]["items"]["properties"]["summary"]["description"],
            "custom summary"
        );
    }
}
