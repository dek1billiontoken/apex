//! Inbound bridge from `reddog` (JSON and SARIF 2.1.0 reports) into APEX
//! Asset Graph / Exploration Graph grey-box verification targets.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ReddogImportOptions {
    #[serde(default)]
    pub include_suppressed: bool,
    #[serde(default)]
    pub include_baseline: bool,
    #[serde(default = "default_true")]
    pub create_intents: bool,
    #[serde(default = "default_min_severity")]
    pub min_severity: String,
}

fn default_true() -> bool {
    true
}

fn default_min_severity() -> String {
    "low".to_string()
}

impl Default for ReddogImportOptions {
    fn default() -> Self {
        Self {
            include_suppressed: false,
            include_baseline: false,
            create_intents: true,
            min_severity: default_min_severity(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum ReddogLocation {
    File {
        path: String,
        #[serde(default)]
        line: Option<u32>,
    },
    Network {
        host: String,
        #[serde(default)]
        port: Option<u16>,
        #[serde(default)]
        service: Option<String>,
    },
    Package {
        name: String,
        version: String,
        #[serde(default)]
        target: String,
    },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReddogExploitIntel {
    #[serde(default)]
    pub kev: bool,
    #[serde(default)]
    pub epss: Option<f64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReddogCallPath {
    #[serde(default)]
    pub reached: bool,
    #[serde(default)]
    pub path: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReddogReachability {
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub call_path: Option<ReddogCallPath>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReddogAiReview {
    #[serde(default)]
    pub verdict: String,
    #[serde(default)]
    pub confidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum ReddogFindingStatus {
    Suppressed {
        #[serde(default)]
        reason: String,
    },
    Baseline,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReddogFinding {
    #[serde(default)]
    pub fingerprint: String,
    #[serde(default)]
    pub duplicate_of: Option<String>,
    #[serde(default)]
    pub scanner: String,
    #[serde(default)]
    pub rule_id: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub remediation: Option<String>,
    #[serde(default)]
    pub location: Option<ReddogLocation>,
    #[serde(default)]
    pub cve: Vec<String>,
    #[serde(default)]
    pub references: Vec<String>,
    #[serde(default)]
    pub status: Option<ReddogFindingStatus>,
    #[serde(default)]
    pub exploit: Option<ReddogExploitIntel>,
    #[serde(default)]
    pub reachability: Option<ReddogReachability>,
    #[serde(default)]
    pub ai_review: Option<ReddogAiReview>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReddogReport {
    #[serde(default)]
    pub tool: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub scan_id: String,
    #[serde(default)]
    pub findings: Vec<ReddogFinding>,
}

/// Normalized target ready to upsert into APEX Asset Graph / Exploration Graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedGreyboxTarget {
    pub external_fingerprint: String,
    pub rule_id: String,
    pub scanner: String,
    pub severity: String,
    pub priority: i32,
    pub title: String,
    pub normalized_location: String,
    pub location_kind: String, // "network" | "file" | "package" | "unknown"
    pub create_intent: bool,
    pub cve: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReddogImportPlan {
    pub total_seen: usize,
    pub targets: Vec<PlannedGreyboxTarget>,
    pub skipped_suppressed: usize,
    pub skipped_baseline: usize,
    pub skipped_duplicate: usize,
    pub skipped_below_severity: usize,
}

pub fn severity_rank(sev: &str) -> u8 {
    match sev.trim().to_ascii_lowercase().as_str() {
        "critical" => 4,
        "high" => 3,
        "medium" | "moderate" => 2,
        "low" => 1,
        _ => 0,
    }
}

/// Normalizes static file paths (`\` -> `/`, strips leading `./`).
pub fn normalize_static_path(path: &str) -> String {
    let replaced = path.trim().replace('\\', "/");
    let stripped = replaced.strip_prefix("./").unwrap_or(&replaced);
    stripped.to_string()
}

/// Computes deterministic APEX Exploration Node priority (`5..=100`).
pub fn compute_priority(f: &ReddogFinding) -> i32 {
    let mut score: i32 = match severity_rank(&f.severity) {
        4 => 85,
        3 => 70,
        2 => 50,
        1 => 30,
        _ => 15,
    };
    if f.exploit.as_ref().is_some_and(|e| e.kev) {
        score += 15;
    }
    if f.reachability
        .as_ref()
        .and_then(|r| r.call_path.as_ref())
        .is_some_and(|cp| cp.reached)
    {
        score += 10;
    }
    if let Some(ai) = &f.ai_review {
        if ai.verdict.eq_ignore_ascii_case("false_positive")
            && ai.confidence.eq_ignore_ascii_case("high")
        {
            score -= 15;
        }
    }
    score.clamp(5, 100)
}

/// Parses either native `reddog-report.json` or SARIF 2.1.0 (`runs[].results[]`).
pub fn parse_reddog_input(raw: &str) -> Result<Vec<ReddogFinding>, String> {
    let v: Value = serde_json::from_str(raw).map_err(|e| format!("invalid JSON: {e}"))?;
    if v.get("runs").and_then(Value::as_array).is_some() {
        return Ok(parse_sarif_runs(&v));
    }
    let report: ReddogReport =
        serde_json::from_value(v).map_err(|e| format!("invalid reddog report: {e}"))?;
    Ok(report.findings)
}

fn parse_sarif_runs(v: &Value) -> Vec<ReddogFinding> {
    let mut out = Vec::new();
    let Some(runs) = v.get("runs").and_then(Value::as_array) else {
        return out;
    };
    for run in runs {
        let Some(results) = run.get("results").and_then(Value::as_array) else {
            continue;
        };
        for r in results {
            let rule_id = r
                .get("ruleId")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let title = r
                .get("message")
                .and_then(|m| m.get("text"))
                .and_then(Value::as_str)
                .unwrap_or(&rule_id)
                .to_string();
            let props = r.get("properties");
            let severity = props
                .and_then(|p| p.get("severity"))
                .and_then(Value::as_str)
                .map(|s| s.to_string())
                .unwrap_or_else(|| match r.get("level").and_then(Value::as_str) {
                    Some("error") => "high".to_string(),
                    Some("warning") => "medium".to_string(),
                    _ => "low".to_string(),
                });
            let scanner = props
                .and_then(|p| p.get("scanner"))
                .and_then(Value::as_str)
                .unwrap_or("reddog")
                .to_string();
            let fingerprint = r
                .get("partialFingerprints")
                .and_then(|pf| pf.get("reddog/v1"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let location = r
                .get("locations")
                .and_then(Value::as_array)
                .and_then(|ls| ls.first())
                .and_then(|l| l.get("physicalLocation"))
                .and_then(|pl| {
                    let uri = pl
                        .get("artifactLocation")
                        .and_then(|a| a.get("uri"))
                        .and_then(Value::as_str)?;
                    let line = pl
                        .get("region")
                        .and_then(|reg| reg.get("startLine"))
                        .and_then(Value::as_u64)
                        .map(|n| n as u32);
                    Some(ReddogLocation::File {
                        path: uri.to_string(),
                        line,
                    })
                });
            let status = if r
                .get("suppressions")
                .and_then(Value::as_array)
                .is_some_and(|s| !s.is_empty())
            {
                Some(ReddogFindingStatus::Suppressed {
                    reason: "sarif_suppressed".to_string(),
                })
            } else if r.get("baselineState").and_then(Value::as_str) == Some("unchanged") {
                Some(ReddogFindingStatus::Baseline)
            } else {
                None
            };
            let duplicate_of = props
                .and_then(|p| p.get("duplicateOf"))
                .and_then(Value::as_str)
                .map(|s| s.to_string());

            out.push(ReddogFinding {
                fingerprint,
                duplicate_of,
                scanner,
                rule_id,
                category: String::new(),
                severity,
                title,
                description: String::new(),
                remediation: None,
                location,
                cve: Vec::new(),
                references: Vec::new(),
                status,
                exploit: None,
                reachability: None,
                ai_review: None,
            });
        }
    }
    out
}

/// Converts parsed `reddog` findings into a deduplicated, prioritized import plan.
pub fn build_import_plan(
    findings: &[ReddogFinding],
    opts: &ReddogImportOptions,
) -> ReddogImportPlan {
    let min_rank = severity_rank(&opts.min_severity);
    let mut plan = ReddogImportPlan {
        total_seen: findings.len(),
        ..Default::default()
    };
    let mut seen_fps: HashSet<String> = HashSet::new();

    for f in findings {
        match &f.status {
            Some(ReddogFindingStatus::Suppressed { .. }) if !opts.include_suppressed => {
                plan.skipped_suppressed += 1;
                continue;
            }
            Some(ReddogFindingStatus::Baseline) if !opts.include_baseline => {
                plan.skipped_baseline += 1;
                continue;
            }
            _ => {}
        }

        if f.duplicate_of.as_deref().is_some_and(|d| !d.is_empty()) {
            plan.skipped_duplicate += 1;
            continue;
        }

        if severity_rank(&f.severity) < min_rank {
            plan.skipped_below_severity += 1;
            continue;
        }

        let (location_kind, normalized_location) = match &f.location {
            Some(ReddogLocation::Network {
                host,
                port,
                service,
            }) => {
                let scheme = match (service.as_deref(), *port) {
                    (Some("https"), _) | (_, Some(443 | 8443)) => "https",
                    (Some("http"), _) | (_, Some(80 | 8080)) => "http",
                    _ => "tcp",
                };
                let loc = match port {
                    Some(p) => format!("{scheme}://{host}:{p}"),
                    None => format!("{scheme}://{host}"),
                };
                ("network".to_string(), loc)
            }
            Some(ReddogLocation::File { path, line }) => {
                let norm = normalize_static_path(path);
                let loc = match line {
                    Some(l) => format!("{norm}:{l}"),
                    None => norm,
                };
                ("file".to_string(), loc)
            }
            Some(ReddogLocation::Package {
                name,
                version,
                target,
            }) => {
                let loc = if target.is_empty() {
                    format!("{name}@{version}")
                } else {
                    format!("{name}@{version} ({})", normalize_static_path(target))
                };
                ("package".to_string(), loc)
            }
            None => ("unknown".to_string(), String::new()),
        };

        let fp_core = if !f.fingerprint.is_empty() {
            f.fingerprint.clone()
        } else {
            format!("{}:{}:{}", f.scanner, f.rule_id, normalized_location)
        };
        let namespaced_fp = format!("reddog/v1:{fp_core}");
        if !seen_fps.insert(namespaced_fp.clone()) {
            plan.skipped_duplicate += 1;
            continue;
        }

        plan.targets.push(PlannedGreyboxTarget {
            external_fingerprint: namespaced_fp,
            rule_id: f.rule_id.clone(),
            scanner: f.scanner.clone(),
            severity: f.severity.to_ascii_lowercase(),
            priority: compute_priority(f),
            title: f.title.clone(),
            normalized_location,
            location_kind,
            create_intent: opts.create_intents,
            cve: f.cve.clone(),
        });
    }

    plan.targets
        .sort_by(|a, b| b.priority.cmp(&a.priority).then_with(|| a.rule_id.cmp(&b.rule_id)));
    plan
}
