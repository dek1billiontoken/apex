use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::fact_scope::FactObservationScope;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FactItem {
    #[serde(default)]
    pub outcome: String,
    #[serde(default)]
    pub checkpoint: String,
    #[serde(default)]
    pub revisit_condition: String,
    #[serde(default)]
    pub test_dimension: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub intent_id: Option<Value>,
    #[serde(default)]
    pub detail: String,
    #[serde(default)]
    pub evidence: String,
    #[serde(default)]
    pub confidence: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub asset_ids: Option<Vec<Value>>,
    #[serde(default)]
    pub tested_asset_ids: Option<Vec<Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observation_scope: Option<FactObservationScope>,
}

pub fn parse_pid(v: &Value) -> i64 {
    if let Some(n) = v.as_i64() {
        return n;
    }
    if let Some(s) = v.as_str() {
        return s.trim().parse::<i64>().unwrap_or(0);
    }
    0
}

pub fn parse_fact_asset_ids(field: &str, raw: &[Value]) -> Result<Vec<i64>, String> {
    let mut ids = Vec::with_capacity(raw.len());
    for (i, value) in raw.iter().enumerate() {
        let id = parse_pid(value);
        if id <= 0 {
            return Err(format!("{field}[{i}] must be a positive integer asset ID"));
        }
        ids.push(id);
    }
    ids.sort_unstable();
    ids.dedup();
    Ok(ids)
}

impl FactItem {
    /// Accepts `asset_ids` and its explicit `tested_asset_ids` alias.
    /// Never unions conflicting lists.
    pub fn fact_asset_anchors(&self) -> Result<Vec<i64>, String> {
        let assets = match &self.asset_ids {
            Some(raw) => parse_fact_asset_ids("asset_ids", raw)?,
            None => Vec::new(),
        };
        let tested = match &self.tested_asset_ids {
            Some(raw) => parse_fact_asset_ids("tested_asset_ids", raw)?,
            None => Vec::new(),
        };
        if self.asset_ids.is_some() && self.tested_asset_ids.is_some() && assets != tested {
            return Err(
                "asset_ids and tested_asset_ids must contain the same asset IDs when both are provided; use one field or correct the conflicting lists"
                    .to_string(),
            );
        }
        if self.tested_asset_ids.is_some() {
            Ok(tested)
        } else {
            Ok(assets)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_fact_asset_anchors() {
        let item = FactItem {
            asset_ids: Some(vec![json!(5), json!("2"), json!(5)]),
            ..Default::default()
        };
        assert_eq!(item.fact_asset_anchors().unwrap(), vec![2, 5]);

        let same = FactItem {
            asset_ids: Some(vec![json!(5), json!(2)]),
            tested_asset_ids: Some(vec![json!(2), json!(5)]),
            ..Default::default()
        };
        assert_eq!(same.fact_asset_anchors().unwrap(), vec![2, 5]);

        let conflict = FactItem {
            asset_ids: Some(vec![json!(5)]),
            tested_asset_ids: Some(vec![json!(6)]),
            ..Default::default()
        };
        assert!(conflict.fact_asset_anchors().is_err());

        let invalid = FactItem {
            asset_ids: Some(vec![json!(0)]),
            ..Default::default()
        };
        assert!(invalid.fact_asset_anchors().is_err());
    }
}
