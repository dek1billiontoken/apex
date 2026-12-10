use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde_json::{Map, Value, json};

use crate::core::{ApexExplorationStore, ApexNode, ApexRecordFindingInput, KIND_FINDING};

pub const DEFAULT_TRIAGE_MIN_CONFIDENCE: f64 = 0.5;
pub const TRIAGE_MAX_EXISTING: usize = 10;
pub const TRIAGE_MAX_SUMMARY_CHARS: usize = 400;
pub const TRIAGE_MAX_STATE_CHARS: usize = 6000;
pub const TRIAGE_HTTP_TIMEOUT: Duration = Duration::from_secs(20);

pub const DUPLICATE_INSTRUCTIONS: &str = "The CANDIDATE finding is new. Decide whether it is the SAME defect as one of the REGISTERED findings (same endpoint, same parameter, same root cause) or a genuinely distinct finding. Answer 'none' when the candidate is distinct even if it shares the vulnerability class with a registered one.";

static TRIAGE_DUP_MIN_CONFIDENCE_BITS: AtomicU64 = AtomicU64::new(0x3fe0_0000_0000_0000); // 0.5f64

pub fn set_triage_min_confidence(v: f64) {
    let val = if v <= 0.0 || v.is_nan() {
        DEFAULT_TRIAGE_MIN_CONFIDENCE
    } else {
        v
    };
    TRIAGE_DUP_MIN_CONFIDENCE_BITS.store(val.to_bits(), Ordering::SeqCst);
}

pub fn triage_dup_threshold() -> f64 {
    f64::from_bits(TRIAGE_DUP_MIN_CONFIDENCE_BITS.load(Ordering::SeqCst))
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApexTriageCandidate {
    pub finding_id: i64,
    pub node_id: i64,
    pub name: String,
    pub vuln_class: String,
    pub severity: String,
    pub summary: String,
    pub related_task: i64,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ApexDuplicateAnswer {
    pub duplicate_of: i64,
    pub duplicate_of_node: i64,
    pub confidence: f64,
}

pub trait ApexTriageClient: Send + Sync {
    fn duplicate(
        &self,
        cand: &ApexTriageCandidate,
        existing: &[ApexTriageCandidate],
    ) -> anyhow::Result<ApexDuplicateAnswer>;
}

#[derive(Debug, Clone, Default)]
pub struct ApexSystemOneClient {
    pub base_url: String,
    pub api_key: String,
    pub model: String,
    pub timeout: Option<Duration>,
}

impl ApexTriageClient for ApexSystemOneClient {
    fn duplicate(
        &self,
        cand: &ApexTriageCandidate,
        existing: &[ApexTriageCandidate],
    ) -> anyhow::Result<ApexDuplicateAnswer> {
        if self.base_url.trim().is_empty() || self.model.trim().is_empty() {
            anyhow::bail!("triage: base_url and model are required");
        }
        if existing.is_empty() || cand.summary.trim().is_empty() {
            return Ok(ApexDuplicateAnswer::default());
        }
        // Offline / pure-Rust transport placeholder: real HTTP transport injected in server layer.
        let _body = json!({
            "model": self.model,
            "state": build_duplicate_state(cand, existing),
            "questions": {
                "duplicate_of": {
                    "type": "choice",
                    "instructions": DUPLICATE_INSTRUCTIONS,
                    "criteria": duplicate_criteria(existing),
                }
            }
        });
        Ok(ApexDuplicateAnswer::default())
    }
}

pub fn build_duplicate_state(
    cand: &ApexTriageCandidate,
    existing: &[ApexTriageCandidate],
) -> String {
    let mut b = String::new();
    b.push_str(&format!(
        "CANDIDATE FINDING\nclass: {}\nseverity: {}\nname: {}\nsummary: {}\n\nREGISTERED FINDINGS\n",
        cand.vuln_class,
        cand.severity,
        cand.name,
        cap_text(&cand.summary, TRIAGE_MAX_SUMMARY_CHARS)
    ));
    for e in existing {
        let rel = if e.related_task > 0 {
            format!(" (related task {})", e.related_task)
        } else {
            String::new()
        };
        b.push_str(&format!(
            "[{}]{} class={} severity={} name={} | {}\n",
            e.finding_id,
            rel,
            e.vuln_class,
            e.severity,
            e.name,
            cap_text(&e.summary, TRIAGE_MAX_SUMMARY_CHARS)
        ));
    }
    if b.len() > TRIAGE_MAX_STATE_CHARS {
        cut_runes(&b, TRIAGE_MAX_STATE_CHARS).to_string()
    } else {
        b
    }
}

pub fn duplicate_criteria(existing: &[ApexTriageCandidate]) -> Map<String, Value> {
    let mut c = Map::new();
    c.insert(
        "none".to_string(),
        Value::String(
            "a genuinely distinct finding (different endpoint, parameter or root cause)".to_string(),
        ),
    );
    for e in existing {
        let mut desc = e.name.trim().to_string();
        let s = e.summary.trim();
        if !s.is_empty() {
            if !desc.is_empty() {
                desc.push_str(" | ");
            }
            desc.push_str(s);
        }
        if desc.is_empty() {
            desc = "registered finding".to_string();
        }
        c.insert(e.finding_id.to_string(), Value::String(desc));
    }
    c
}

pub fn triage_duplicate_hit(ans: &ApexDuplicateAnswer) -> bool {
    ans.duplicate_of > 0 && ans.confidence >= triage_dup_threshold()
}

pub fn parse_duplicate_answer(
    raw: &[u8],
    existing_ids: &HashSet<i64>,
) -> anyhow::Result<ApexDuplicateAnswer> {
    let v: Value = serde_json::from_slice(raw)
        .map_err(|e| anyhow::anyhow!("triage: bad answer json: {}", e))?;
    let a = v
        .get("answers")
        .and_then(|x| x.get("duplicate_of"))
        .and_then(|x| x.as_object())
        .ok_or_else(|| anyhow::anyhow!("triage: answer has no duplicate_of"))?;
    let choice = a
        .get("choice")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim();
    let mut conf = a
        .get("confidence")
        .and_then(|x| x.as_f64())
        .unwrap_or(0.0);
    if conf == 0.0 {
        if let Some(probs) = a.get("probabilities").and_then(|x| x.as_object()) {
            conf = probs.get(choice).and_then(|x| x.as_f64()).unwrap_or(0.0);
        }
    }
    if choice.is_empty() || choice == "none" {
        return Ok(ApexDuplicateAnswer {
            duplicate_of: 0,
            duplicate_of_node: 0,
            confidence: conf,
        });
    }
    match choice.parse::<i64>() {
        Ok(id) if existing_ids.contains(&id) => Ok(ApexDuplicateAnswer {
            duplicate_of: id,
            duplicate_of_node: 0,
            confidence: conf,
        }),
        _ => Ok(ApexDuplicateAnswer {
            duplicate_of: 0,
            duplicate_of_node: 0,
            confidence: conf,
        }),
    }
}

pub fn cap_text(s: &str, n: usize) -> String {
    if n > 0 && s.len() > n {
        format!("{}…", cut_runes(s, n))
    } else {
        s.to_string()
    }
}

pub fn cut_runes(s: &str, n: usize) -> &str {
    if n == 0 || s.len() <= n {
        return s;
    }
    let mut cut = n;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    &s[..cut]
}

pub fn triage_first_line(b: &[u8]) -> String {
    let s = String::from_utf8_lossy(b);
    let trimmed = s.trim();
    let line = trimmed.split('\n').next().unwrap_or("");
    if line.len() > 200 {
        cut_runes(line, 200).to_string()
    } else {
        line.to_string()
    }
}

pub fn with_node_id(
    mut ans: ApexDuplicateAnswer,
    existing: &[ApexTriageCandidate],
) -> ApexDuplicateAnswer {
    if ans.duplicate_of <= 0 {
        return ans;
    }
    for e in existing {
        if e.finding_id == ans.duplicate_of {
            ans.duplicate_of_node = e.node_id;
            break;
        }
    }
    ans
}

pub fn triage_candidates(
    nodes: &[ApexNode],
    input: &ApexRecordFindingInput,
) -> Vec<ApexTriageCandidate> {
    let mut usable: Vec<ApexNode> = nodes
        .iter()
        .filter(|n| n.finding_id > 0)
        .cloned()
        .collect();
    usable.sort_by(|a, b| b.id.cmp(&a.id));
    let relevant = triage_relevant(&usable, input, TRIAGE_MAX_EXISTING);
    relevant
        .into_iter()
        .map(|n| ApexTriageCandidate {
            finding_id: n.finding_id,
            node_id: n.id,
            name: str_field(&n.payload, "name"),
            vuln_class: str_field(&n.payload, "vulnclass"),
            severity: str_field(&n.payload, "severity"),
            summary: str_field(&n.payload, "summary"),
            related_task: if n.inherited { n.source_task_id } else { 0 },
        })
        .collect()
}

pub fn triage_relevant(
    nodes: &[ApexNode],
    input: &ApexRecordFindingInput,
    cap: usize,
) -> Vec<ApexNode> {
    if cap == 0 || nodes.len() <= cap {
        return nodes.to_vec();
    }
    let cand_ep = endpoint_tokens(&input.summary);
    let mut ranked: Vec<(ApexNode, i32)> = nodes
        .iter()
        .map(|n| {
            let mut s = 0;
            if !input.vuln_class.is_empty() && str_field(&n.payload, "vulnclass") == input.vuln_class
            {
                s += 2;
            }
            if !cand_ep.is_empty() {
                let eps = endpoint_tokens(&str_field(&n.payload, "summary"));
                if eps.iter().any(|ep| cand_ep.contains(ep)) {
                    s += 2;
                }
            }
            if n.inherited {
                s += 1;
            }
            (n.clone(), s)
        })
        .collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.0.id.cmp(&a.0.id)));
    ranked.into_iter().take(cap).map(|(n, _)| n).collect()
}

pub fn endpoint_tokens(s: &str) -> HashSet<String> {
    let lower = s.to_ascii_lowercase();
    let mut out = HashSet::new();
    let bytes = lower.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'/' {
            let rest = &lower[i..];
            let matched_prefix = rest.starts_with("/rest/")
                || rest.starts_with("/api/")
                || (rest.starts_with("/v")
                    && rest.len() > 3
                    && rest.as_bytes()[2].is_ascii_digit()
                    && rest.as_bytes()[3] == b'/');
            if matched_prefix {
                let mut end = i + 1;
                while end < bytes.len() {
                    let b = bytes[end];
                    if b.is_ascii_lowercase()
                        || b.is_ascii_digit()
                        || matches!(b, b'_' | b'{' | b'}' | b'.' | b'/' | b'-')
                    {
                        end += 1;
                    } else {
                        break;
                    }
                }
                let tok = lower[i..end].trim_end_matches(['.', ',', ';']);
                if !tok.is_empty() {
                    out.insert(tok.to_string());
                }
                i = end;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn str_field(p: &Value, k: &str) -> String {
    p.get(k)
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string()
}

pub fn triage_duplicate(
    triage: Option<&dyn ApexTriageClient>,
    ts: Option<&ApexExplorationStore>,
    task_id: i64,
    input: &ApexRecordFindingInput,
) -> Option<ApexDuplicateAnswer> {
    let client = triage?;
    let store = ts?;
    let mut nodes = store.list_by_kind_with_sources(KIND_FINDING, 500).ok()?;
    if nodes.is_empty() {
        return None;
    }
    if !input.asset_ids.is_empty() {
        if let Ok(cross) =
            store.findings_sharing_assets(&input.asset_ids, task_id, TRIAGE_MAX_EXISTING)
        {
            let seen: HashSet<i64> = nodes.iter().map(|n| n.id).collect();
            for n in cross {
                if !seen.contains(&n.id) {
                    nodes.push(n);
                }
            }
        }
    }
    let _ = store.populate_finding_traffic_ids(&mut nodes);
    let existing = triage_candidates(&nodes, input);
    if existing.is_empty() {
        return None;
    }
    let cand = ApexTriageCandidate {
        name: input.name.clone(),
        vuln_class: input.vuln_class.clone(),
        severity: input.severity.clone(),
        summary: input.summary.clone(),
        ..Default::default()
    };
    let ans = client.duplicate(&cand, &existing).ok()?;
    Some(with_node_id(ans, &existing))
}
