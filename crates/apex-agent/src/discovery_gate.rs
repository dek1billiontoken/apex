use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::task_brief::extract_intent_target_hosts;

/// Enforces a real wordlist run (at least 50 entries) so a trivial 1-entry run
/// cannot satisfy criterion (a) of `DiscoveryArtifact`.
pub const MIN_DISCOVERY_WORDLIST_ENTRIES: usize = 50;

pub const FACT_SUBTYPE_DISCOVERY_COVERAGE: &str = "discovery_coverage";

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct DiscoveryWordlistRun {
    pub wordlist: String,
    pub entries_tested: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub discovered: Vec<String>,
}

/// Captures the 5 mandatory quality checks before a route space may be declared exhausted.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct DiscoveryArtifact {
    pub wordlist_run: DiscoveryWordlistRun,
    #[serde(default)]
    pub nested_paths: Vec<String>,
    #[serde(default)]
    pub parameters_tested: Vec<String>,
    #[serde(default)]
    pub method_matrix: Vec<String>,
    #[serde(default)]
    pub static_docs_js_reviewed: Vec<String>,
}

impl DiscoveryArtifact {
    pub fn missing_checks(&self) -> Vec<String> {
        let mut missing = Vec::new();
        if self.wordlist_run.wordlist.trim().is_empty()
            || self.wordlist_run.entries_tested < MIN_DISCOVERY_WORDLIST_ENTRIES
        {
            missing.push(format!(
                "(a) wordlist_run with non-empty wordlist (e.g. skills/api-recon/wordlists/api.txt) and entries_tested >= {}",
                MIN_DISCOVERY_WORDLIST_ENTRIES
            ));
        }
        if non_empty_trimmed(&self.nested_paths).is_empty() {
            missing.push("(b) nested_paths under discovered routes".to_string());
        }
        if non_empty_trimmed(&self.parameters_tested).is_empty() {
            missing.push("(c) parameters_tested (parameter discovery)".to_string());
        }
        if non_empty_trimmed(&self.method_matrix).is_empty() {
            missing.push("(d) method_matrix (HTTP method matrix)".to_string());
        }
        if non_empty_trimmed(&self.static_docs_js_reviewed).is_empty() {
            missing.push("(e) static_docs_js_reviewed (static docs/JS review)".to_string());
        }
        missing
    }

    pub fn compact_summary(&self) -> String {
        format!(
            "wordlist={}({}) nested={} params={} methods={} docs_js={}",
            self.wordlist_run.wordlist.trim(),
            self.wordlist_run.entries_tested,
            non_empty_trimmed(&self.nested_paths).len(),
            non_empty_trimmed(&self.parameters_tested).len(),
            non_empty_trimmed(&self.method_matrix).join(","),
            non_empty_trimmed(&self.static_docs_js_reviewed).len(),
        )
    }
}

fn non_empty_trimmed(items: &[String]) -> Vec<String> {
    items
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}

pub fn is_route_exhaustion_claim(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let phrases = [
        "route space exhaust",
        "route exhaust",
        "routes exhaust",
        "exhausted all routes",
        "exhausted routes",
        "no more api routes",
        "no more routes",
        "endpoint space exhaust",
        "endpoint exhaust",
        "wordlist exhaust",
        "surface exhaust",
    ];
    if phrases.iter().any(|p| lower.contains(p)) {
        return true;
    }
    lower.contains("root noun") && (lower.contains("404") || lower.contains("all "))
}

pub fn is_route_discovery_risk_area(risk_area: &str) -> bool {
    let r = risk_area.trim().to_ascii_lowercase();
    matches!(
        r.as_str(),
        "route_discovery"
            | "api_routes"
            | "routes"
            | "endpoints"
            | "surface_discovery"
            | "route_enumeration"
            | "endpoint_enumeration"
    ) || r.contains("route_discovery")
        || r.contains("endpoint_discovery")
        || r.contains("surface_discovery")
}

pub fn normalize_discovery_surface_host(surface: &str) -> String {
    let mut s = surface.trim().to_ascii_lowercase();
    if s.is_empty() {
        return String::new();
    }
    if let Some(rest) = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
    {
        let host_port = rest.split(['/', '?', '#']).next().unwrap_or("");
        let hostname = if host_port.starts_with('[') {
            host_port
                .split(']')
                .next()
                .unwrap_or("")
                .trim_start_matches('[')
        } else {
            host_port.split(':').next().unwrap_or("")
        };
        if !hostname.is_empty() {
            return hostname.trim_end_matches('.').to_string();
        }
    }
    if let Some(idx) = s.find(['/', '?', '#']) {
        s.truncate(idx);
    }
    if s.starts_with('[') {
        if let Some(end) = s.find(']') {
            return s[1..end].to_string();
        }
    }
    if s.matches(':').count() == 1 {
        if let Some((host, _)) = s.split_once(':') {
            s = host.to_string();
        }
    }
    s.trim_end_matches('.').to_string()
}

pub fn is_likely_non_host_filename(tok: &str) -> bool {
    const EXTS: &[&str] = &[
        ".txt", ".js", ".mjs", ".ts", ".json", ".yaml", ".yml", ".xml", ".html", ".htm", ".css",
        ".png", ".jpg", ".svg", ".go", ".py", ".sh", ".md", ".csv", ".log", ".pdf",
    ];
    EXTS.iter().any(|ext| tok.ends_with(ext))
}

pub fn extract_discovery_claim_hosts(text: &str) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut hosts = Vec::new();
    for h in extract_intent_target_hosts(text, &[]) {
        if seen.insert(h.clone()) {
            hosts.push(h);
        }
    }
    for tok in text.split(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != '-') {
        let lower = tok.to_ascii_lowercase();
        if lower.contains('.')
            && !lower.starts_with('.')
            && !lower.ends_with('.')
            && !is_likely_non_host_filename(&lower)
            && seen.insert(lower.clone())
        {
            hosts.push(lower);
        }
    }
    hosts
}

#[derive(Debug, Clone)]
pub struct StoredDiscoveryCoverage {
    pub surface: String,
    pub host: String,
    pub artifact: DiscoveryArtifact,
}

pub fn decode_discovery_coverage_payload(payload: &[u8]) -> Option<StoredDiscoveryCoverage> {
    let v: Value = serde_json::from_slice(payload).ok()?;
    if v.get("subtype")?.as_str()? != FACT_SUBTYPE_DISCOVERY_COVERAGE {
        return None;
    }
    let art: DiscoveryArtifact = serde_json::from_value(v.get("artifact")?.clone()).ok()?;
    let surface = v
        .get("surface")
        .and_then(|s| s.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let mut host = v
        .get("host")
        .and_then(|s| s.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if host.is_empty() {
        host = normalize_discovery_surface_host(&surface);
    }
    Some(StoredDiscoveryCoverage {
        surface,
        host,
        artifact: art,
    })
}

pub fn has_complete_discovery_coverage_for_claim(
    stored: &[StoredDiscoveryCoverage],
    claim_text: &str,
    root_text: &str,
) -> bool {
    let complete: Vec<&StoredDiscoveryCoverage> = stored
        .iter()
        .filter(|sc| sc.artifact.missing_checks().is_empty())
        .collect();
    if complete.is_empty() {
        return false;
    }
    let mut claim_hosts = extract_discovery_claim_hosts(claim_text);
    if claim_hosts.is_empty() && !root_text.is_empty() {
        claim_hosts = extract_discovery_claim_hosts(root_text);
    }
    if claim_hosts.is_empty() {
        return true;
    }
    let claim_lower = claim_text.trim().to_ascii_lowercase();
    for target_host in &claim_hosts {
        let matched = complete.iter().any(|sc| {
            (!sc.host.is_empty() && sc.host == *target_host)
                || (!sc.surface.is_empty()
                    && (sc.surface == *target_host || claim_lower.contains(&sc.surface)))
        });
        if !matched {
            return false;
        }
    }
    true
}

pub fn discovery_coverage_fact_payload(surface: &str, art: &DiscoveryArtifact) -> Value {
    let host = normalize_discovery_surface_host(surface);
    json!({
        "subtype": FACT_SUBTYPE_DISCOVERY_COVERAGE,
        "surface": surface,
        "host": host,
        "artifact": art,
        "summary": format!("Discovery quality coverage complete for {} ({})", surface, art.compact_summary()),
        "source": "tool_output",
        "confidence": "observed",
        "evidence": art.compact_summary(),
    })
}

pub fn missing_discovery_coverage_error_for_claim(
    stored: &[StoredDiscoveryCoverage],
    claim_text: &str,
    root_text: &str,
) -> Result<(), String> {
    if has_complete_discovery_coverage_for_claim(stored, claim_text, root_text) {
        return Ok(());
    }
    let hosts = extract_discovery_claim_hosts(claim_text);
    let scope_note = if hosts.is_empty() {
        String::new()
    } else {
        format!(" matching target host/surface {}", hosts.join(", "))
    };
    Err(format!(
        "route space cannot be declared exhausted without a complete record_coverage discovery_artifact{} covering all 5 checks: (a) wordlist_run (e.g. skills/api-recon/wordlists/api.txt, entries_tested >= {}), (b) nested_paths under discovered routes, (c) parameters_tested, (d) method_matrix, (e) static_docs_js_reviewed; a shallow 404 on root nouns is not exhaustive",
        scope_note, MIN_DISCOVERY_WORDLIST_ENTRIES
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_discovery_artifact_validation_and_claim_matching() {
        let partial = DiscoveryArtifact {
            wordlist_run: DiscoveryWordlistRun {
                wordlist: "skills/api-recon/wordlists/api.txt".into(),
                entries_tested: 120,
                discovered: vec![],
            },
            ..Default::default()
        };
        let missing = partial.missing_checks();
        assert_eq!(missing.len(), 4);
        assert!(missing[0].contains("(b)"));

        let full = DiscoveryArtifact {
            wordlist_run: DiscoveryWordlistRun {
                wordlist: "skills/api-recon/wordlists/api.txt".into(),
                entries_tested: 120,
                discovered: vec!["/api/v1/users".into()],
            },
            nested_paths: vec!["/api/v1/users/profile".into()],
            parameters_tested: vec!["id".into()],
            method_matrix: vec!["GET".into(), "POST".into()],
            static_docs_js_reviewed: vec!["/docs".into()],
        };
        assert!(full.missing_checks().is_empty());

        let stored = vec![StoredDiscoveryCoverage {
            surface: "https://api.lab.local/".into(),
            host: "api.lab.local".into(),
            artifact: full,
        }];
        assert!(missing_discovery_coverage_error_for_claim(
            &stored,
            "route space exhausted on https://api.lab.local/",
            ""
        )
        .is_ok());

        // Different host must still be rejected.
        assert!(missing_discovery_coverage_error_for_claim(
            &stored,
            "route space exhausted on https://other.lab.local/",
            ""
        )
        .is_err());

        assert!(is_route_exhaustion_claim("route space exhausted after 404 on 10 root nouns"));
        assert!(!is_route_exhaustion_claim("Captured flag CTF{1} from /api/v1/upload"));
    }
}
