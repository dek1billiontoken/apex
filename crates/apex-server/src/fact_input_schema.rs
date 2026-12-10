//! Port of artex/server/fact_input_schema.go: keeps the seeded record_fact tool's
//! schema and contract texts current without overwriting operator edits.

use apex_agent_core::fact_input::repair_record_fact_schema;
use apex_agent_core::fact_input_legacy::record_fact_legacy_descriptions;
use apex_agent_exec::layer7::toolcatalog::{ApexToolSeed, builtin_tool_seeds};
use apex_db::DB;
use serde_json::Value;
use tracing::{info, warn};

pub const REFRESH_FLAG: &str = "tool_schema_refresh_record_fact_evidence_lines";

/// Pure core of refreshRecordFactContract: returns the refreshed (description,
/// schema). Only text equal to a previous code default is replaced.
pub fn refresh_record_fact_texts(desc: &str, schema: &Value, seed: &ApexToolSeed) -> (String, Value) {
    let (legacy_tool, legacy_facts, legacy_items) = record_fact_legacy_descriptions();
    let new_desc = if desc == seed.desc {
        desc.to_string()
    } else if legacy_tool.contains(&desc) {
        seed.desc.clone()
    } else {
        warn!("[facts] record_fact description does not match a known default (operator edit or an older release); the facts-only schema is published anyway, review the text in the tool catalog");
        desc.to_string()
    };
    let mut repaired = repair_record_fact_schema(schema);
    let canon_facts = &seed.schema["properties"]["facts"];
    if let Some(facts) = repaired.pointer_mut("/properties/facts").and_then(Value::as_object_mut) {
        if let Some(d) = facts.get("description").and_then(Value::as_str) {
            if legacy_facts.contains(&d) {
                facts.insert("description".into(), canon_facts["description"].clone());
            }
        }
        if let Some(items) = facts.get_mut("items").and_then(|i| i.get_mut("properties")).and_then(Value::as_object_mut) {
            for (name, old) in &legacy_items {
                let want = &canon_facts["items"]["properties"][*name];
                if let Some(prop) = items.get_mut(*name).and_then(Value::as_object_mut) {
                    if want.is_object() && prop.get("description").and_then(Value::as_str) == Some(*old) {
                        prop.insert("description".into(), want["description"].clone());
                    }
                }
            }
        }
    }
    (new_desc, repaired)
}

/// refreshRecordFactContract: one-time per flag value.
pub async fn refresh_record_fact_contract(pg: &DB) {
    if pg.get_setting(REFRESH_FLAG).await.ok().flatten().as_deref() == Some("true") {
        return;
    }
    let seed = builtin_tool_seeds().into_iter().find(|s| s.key == "record_fact");
    let row = match pg.get_tool("record_fact").await {
        Ok(r) => r,
        Err(e) => {
            warn!("[facts] read record_fact for the contract refresh: {e}");
            return;
        }
    };
    let (Some(row), Some(seed)) = (row, seed) else { return };
    if !row.system || row.kind != "builtin" {
        let _ = pg.set_setting(REFRESH_FLAG, "true").await;
        return;
    }
    let (desc, repaired) = refresh_record_fact_texts(&row.description, &row.schema, &seed);
    let raw = repaired.to_string();
    if let Err(e) = sqlx::query(
        "UPDATE tools SET description=$1, schema=$2::jsonb, updated_at=now()
WHERE key='record_fact' AND system AND kind='builtin'
  AND (description IS DISTINCT FROM $1 OR schema IS DISTINCT FROM $2::jsonb)",
    )
    .bind(&desc)
    .bind(&raw)
    .execute(&pg.pool)
    .await
    {
        warn!("[facts] refresh record_fact contract: {e}");
        return;
    }
    let _ = pg.set_setting(REFRESH_FLAG, "true").await;
    info!("[facts] record_fact now publishes the current contract texts (one-time)");
}

/// seedFactInputSchema: compare-and-swap repair of the stored schema.
pub async fn seed_fact_input_schema(pg: &DB) {
    let row = match pg.get_tool("record_fact").await {
        Ok(Some(r)) if r.system && r.kind == "builtin" => r,
        Ok(_) => return,
        Err(e) => {
            warn!("[facts] read record_fact schema: {e}");
            return;
        }
    };
    let raw = repair_record_fact_schema(&row.schema).to_string();
    if let Err(e) = sqlx::query(
        "UPDATE tools SET schema=$2::jsonb, updated_at=now()
WHERE key='record_fact' AND system AND kind='builtin'
  AND schema=$1::jsonb AND schema IS DISTINCT FROM $2::jsonb",
    )
    .bind(row.schema.to_string())
    .bind(&raw)
    .execute(&pg.pool)
    .await
    {
        warn!("[facts] repair record_fact schema: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed() -> ApexToolSeed {
        builtin_tool_seeds().into_iter().find(|s| s.key == "record_fact").expect("record_fact seed")
    }

    #[test]
    fn legacy_texts_refreshed_operator_texts_kept() {
        let seed = seed();
        let (tool, facts, _) = record_fact_legacy_descriptions();
        let schema = serde_json::json!({"type":"object","properties":{"facts":{"type":"array","description": facts[0],"items":{"type":"object","properties":{}}}}});
        let (d, s) = refresh_record_fact_texts(tool[0], &schema, &seed);
        assert_eq!(d, seed.desc);
        assert_eq!(s["properties"]["facts"]["description"], seed.schema["properties"]["facts"]["description"]);
        let (d, _) = refresh_record_fact_texts("operator tool", &schema, &seed);
        assert_eq!(d, "operator tool");
        let req = s["required"].as_array().cloned().unwrap_or_default();
        assert_eq!(req, vec![Value::from("facts")]);
    }
}
