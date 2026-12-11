//! record_fact contract refresh (port of the pure part of artex
//! server/fact_input_schema.go).
//!
//! `SeedTool` only inserts new rows, so an already-seeded `record_fact` row keeps
//! describing an earlier contract. The refresh replaces only text that equals a
//! known previous default; operator edits stay, and a description that matches no
//! known default is reported and left in place. The structure itself is repaired
//! by `apex_agent::fact_input::repair_record_fact_schema`, which the Go code also
//! calls on every start.
//!
//! The database steps (reading the tool row, the one-time settings flag and the
//! compare-and-swap UPDATE) are not ported here; they belong with the server
//! startup wiring.

use apex_agent::fact_input::repair_record_fact_schema;
use apex_agent::fact_input_legacy::record_fact_legacy_descriptions;
use serde_json::Value;

/// What happened to the stored description.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DescriptionChange {
    /// Already the current default.
    Unchanged,
    /// A previous default; replaced with the current one.
    ReplacedLegacy,
    /// Matches no known default (operator edit or an older release); kept.
    KeptUnknown,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RecordFactRefresh {
    pub description: String,
    pub description_change: DescriptionChange,
    pub schema: Value,
}

/// Computes the refreshed description and schema for a stored `record_fact` row.
///
/// `seed_description` and `seed_schema` are the current built-in contract. The
/// stored schema is repaired first, then the facts description and the item
/// descriptions that still equal a previous default are replaced. Returns an error
/// when the stored schema lacks the `facts` object the contract needs.
pub fn refresh_record_fact_contract(
    stored_description: &str,
    stored_schema: &Value,
    seed_description: &str,
    seed_schema: &Value,
) -> Result<RecordFactRefresh, String> {
    let (legacy_tool, legacy_facts, legacy_items) = record_fact_legacy_descriptions();

    let (description, description_change) = if stored_description == seed_description {
        (seed_description.to_string(), DescriptionChange::Unchanged)
    } else if legacy_tool.contains(&stored_description) {
        (
            seed_description.to_string(),
            DescriptionChange::ReplacedLegacy,
        )
    } else {
        (
            stored_description.to_string(),
            DescriptionChange::KeptUnknown,
        )
    };

    let mut repaired = repair_record_fact_schema(stored_schema);
    let canon_facts = seed_schema
        .pointer("/properties/facts")
        .ok_or("seed record_fact schema has no facts property")?;
    let facts = repaired
        .pointer_mut("/properties/facts")
        .and_then(Value::as_object_mut)
        .ok_or("record_fact schema has no facts property")?;

    let facts_text_is_legacy = facts
        .get("description")
        .and_then(Value::as_str)
        .is_some_and(|d| legacy_facts.contains(&d));
    if let Some(canon) = canon_facts
        .get("description")
        .filter(|_| facts_text_is_legacy)
    {
        facts.insert("description".to_string(), canon.clone());
    }

    let canon_items = canon_facts
        .pointer("/items/properties")
        .and_then(Value::as_object);
    if let (Some(items), Some(canon_items)) = (
        facts
            .get_mut("items")
            .and_then(|i| i.get_mut("properties"))
            .and_then(Value::as_object_mut),
        canon_items,
    ) {
        for (name, old) in &legacy_items {
            let want = canon_items.get(*name).and_then(|w| w.get("description"));
            if let (Some(prop), Some(want)) = (items.get_mut(*name), want)
                && prop.get("description").and_then(Value::as_str) == Some(*old)
                && let Some(obj) = prop.as_object_mut()
            {
                obj.insert("description".to_string(), want.clone());
            }
        }
    }

    Ok(RecordFactRefresh {
        description,
        description_change,
        schema: repaired,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use apex_agent::fact_input::record_fact_schema;
    use apex_agent::fact_input_legacy::{
        RECORD_FACT_LEGACY_DESCRIPTION, RECORD_FACT_LEGACY_FACTS_DESCRIPTION,
    };
    use apex_agent::toolcatalog::builtin_tool_seeds;

    /// The current record_fact contract: the description of the built-in seed and
    /// the canonical facts-only schema that the repair step publishes.
    fn seed() -> (String, Value) {
        let s = builtin_tool_seeds()
            .into_iter()
            .find(|s| s.key == "record_fact")
            .expect("record_fact is a built-in seed");
        (s.desc, record_fact_schema())
    }

    /// A row seeded by the previous release: legacy facts text and legacy summary text.
    fn legacy_schema() -> Value {
        let legacy_items = record_fact_legacy_descriptions().2;
        let mut schema = record_fact_schema();
        schema["properties"]["facts"]["description"] =
            Value::from(RECORD_FACT_LEGACY_FACTS_DESCRIPTION);
        if let Some(summary) = schema["properties"]["facts"]["items"]["properties"]
            .get_mut("summary")
            .and_then(Value::as_object_mut)
        {
            summary.insert("description".into(), Value::from(legacy_items["summary"]));
        }
        schema
    }

    #[test]
    fn current_contract_is_left_as_is() {
        let (desc, schema) = seed();
        let r = refresh_record_fact_contract(&desc, &schema, &desc, &schema).unwrap();
        assert_eq!(r.description_change, DescriptionChange::Unchanged);
        assert_eq!(r.description, desc);
        assert_eq!(r.schema, schema);
    }

    #[test]
    fn legacy_description_and_facts_text_are_replaced() {
        let (desc, schema) = seed();
        let r = refresh_record_fact_contract(
            RECORD_FACT_LEGACY_DESCRIPTION,
            &legacy_schema(),
            &desc,
            &schema,
        )
        .unwrap();
        assert_eq!(r.description_change, DescriptionChange::ReplacedLegacy);
        assert_eq!(r.description, desc);
        assert_eq!(
            r.schema["properties"]["facts"]["description"],
            schema["properties"]["facts"]["description"]
        );
        assert_eq!(
            r.schema["properties"]["facts"]["items"]["properties"]["summary"]["description"],
            schema["properties"]["facts"]["items"]["properties"]["summary"]["description"]
        );
    }

    #[test]
    fn operator_edits_are_kept() {
        let (desc, schema) = seed();
        let mut edited = legacy_schema();
        edited["properties"]["facts"]["description"] = Value::from("Operator wording for facts.");
        let r =
            refresh_record_fact_contract("Operator wording for the tool.", &edited, &desc, &schema)
                .unwrap();
        assert_eq!(r.description_change, DescriptionChange::KeptUnknown);
        assert_eq!(r.description, "Operator wording for the tool.");
        assert_eq!(
            r.schema["properties"]["facts"]["description"],
            "Operator wording for facts."
        );
    }

    #[test]
    fn seed_without_facts_is_an_error() {
        // Repair always publishes a facts object, so only a broken seed reaches
        // the error branch.
        let (desc, _) = seed();
        let stored = record_fact_schema();
        let broken_seed = serde_json::json!({"properties": {}});
        assert!(refresh_record_fact_contract(&desc, &stored, &desc, &broken_seed).is_err());
    }
}
