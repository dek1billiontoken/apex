use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const FACT_SUBTYPE_HYPOTHESIS: &str = "hypothesis";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct HypothesisPayload {
    #[serde(default)]
    pub subtype: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub hypothesis: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub direction: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub close_reason: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reopen_reason: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub new_evidence: String,
}

pub fn decode_hypothesis_payload(raw: &[u8], node_state: &str) -> Option<HypothesisPayload> {
    let mut p: HypothesisPayload = serde_json::from_slice(raw).ok()?;
    if p.subtype != FACT_SUBTYPE_HYPOTHESIS {
        return None;
    }
    if p.status.is_empty() {
        p.status = if node_state == "stopped" {
            "closed".to_string()
        } else {
            "open".to_string()
        };
    }
    Some(p)
}

pub fn normalize_direction(s: &str) -> String {
    s.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

pub fn check_closed_hypothesis(
    hypotheses: &[(i64, HypothesisPayload)],
    hypothesis_id: i64,
    intent_summary: &str,
    new_evidence: &str,
    reopen_reason: &str,
) -> Result<Option<(i64, HypothesisPayload)>, String> {
    let intent_dir = normalize_direction(intent_summary);
    let mut matched: Option<(i64, HypothesisPayload)> = None;
    for (id, p) in hypotheses {
        if p.status != "closed" {
            continue;
        }
        if hypothesis_id > 0 && *id == hypothesis_id {
            matched = Some((*id, p.clone()));
            break;
        }
        if !intent_dir.is_empty() {
            let mut h_dir = normalize_direction(&p.direction);
            if h_dir.is_empty() {
                h_dir = normalize_direction(&p.hypothesis);
            }
            if !h_dir.is_empty() && h_dir == intent_dir {
                matched = Some((*id, p.clone()));
                break;
            }
        }
    }
    let Some((id, mut mp)) = matched else {
        return Ok(None);
    };
    if new_evidence.trim().is_empty() || reopen_reason.trim().is_empty() {
        return Err(format!(
            "hypothesis #{} is closed ({}): variants of a closed hypothesis are blocked unless both new_evidence and reopen_reason are provided",
            id, mp.close_reason
        ));
    }
    mp.new_evidence = new_evidence.trim().to_string();
    mp.reopen_reason = reopen_reason.trim().to_string();
    mp.status = "open".to_string();
    Ok(Some((id, mp)))
}

pub fn hypothesis_overview(hypotheses: &[(i64, HypothesisPayload)]) -> (Vec<Value>, Vec<Value>) {
    let mut open_list = Vec::new();
    let mut closed_list = Vec::new();
    for (id, p) in hypotheses {
        let mut m = json!({
            "id": id,
            "hypothesis": p.hypothesis,
        });
        if !p.direction.is_empty() {
            m.as_object_mut()
                .unwrap()
                .insert("direction".into(), Value::String(p.direction.clone()));
        }
        if p.status == "closed" {
            m.as_object_mut()
                .unwrap()
                .insert("close_reason".into(), Value::String(p.close_reason.clone()));
            closed_list.push(m);
        } else {
            open_list.push(m);
        }
    }
    (open_list, closed_list)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_closed_hypothesis_blocks_and_reopens() {
        let hyps = vec![(
            7,
            HypothesisPayload {
                subtype: FACT_SUBTYPE_HYPOTHESIS.into(),
                status: "closed".into(),
                hypothesis: "SQLi on /login".into(),
                direction: "sqli /api/login".into(),
                close_reason: "parameterized query confirmed".into(),
                ..Default::default()
            },
        )];

        // Variant without new_evidence + reopen_reason is blocked.
        let err = check_closed_hypothesis(&hyps, 0, "sqli /api/login", "", "").unwrap_err();
        assert!(err.contains("hypothesis #7 is closed"));

        // With both, it reopens.
        let reopened = check_closed_hypothesis(
            &hyps,
            7,
            "sqli /api/login",
            "found raw string concat in v2",
            "new endpoint",
        )
        .unwrap()
        .unwrap();
        assert_eq!(reopened.1.status, "open");

        let (open_l, closed_l) = hypothesis_overview(&hyps);
        assert!(open_l.is_empty());
        assert_eq!(closed_l.len(), 1);
    }
}
