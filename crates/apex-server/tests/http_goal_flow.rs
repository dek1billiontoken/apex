//! End-to-end integration tests for the HTTP bound-traffic finding -> prove_goal -> done pipeline.
//!
//! Spins up a real local loopback HTTP/1.1 target server on `127.0.0.1:0` and exercises:
//! - Goal ambiguity gate (`goal_gate_check`)
//! - Live HTTP/1.1 capture over loopback TCP (`tokio::net::TcpListener` / `TcpStream`)
//! - Traffic ingestion (`traffic_ingest::ingest_exchanges`) and HAR 1.2 import/export (`traffic_har`)
//! - Content-addressed evidence binding (`evidence_store::prepare_blocking`, `read_evidence_preview`)
//! - Finding verification (`finding_verification::evaluate_finding_verification`, including gzip & CORS)
//! - Host-matching & triage-status proof gate (`PlanState::set_met` -> `done`)
//!
//! Requires ZERO internet, ZERO Docker, and ZERO PostgreSQL.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::net::SocketAddr;
use std::path::Path;

use apex_db::finding_traffic::{FindingTrafficBinding, TrafficRef};
use apex_db::finding_verification::{
    VERIFICATION_NOT_ASSESSED, VERIFICATION_UNVERIFIED, VERIFICATION_VERIFIED,
};
use apex_db::findings::DBFinding;
use apex_server::agent_tools::PlanState;
use apex_server::evidence_store::{prepare_blocking, read_evidence_preview};
use apex_server::finding_traffic_export::evidence_hash_path;
use apex_server::finding_verification::evaluate_finding_verification;
use apex_server::goal_gate::goal_gate_check;
use apex_server::traffic_har::{export_traffic_har_bytes, import_traffic_har_bytes};
use apex_server::traffic_hooks::{
    TamperDryRunHttpReq, TamperDryRunHttpResp, dry_run_hook,
};
use apex_server::traffic_ingest::{IngestTrafficResp, ingest_exchanges};
use apex_traffic::external::ExternalExchange;
use apex_traffic::rewrite::{Matchers, Phase};
use apex_traffic::rewrite_hooks::HookSpec;
use apex_traffic::{ApexTraffic, FilterOptions};
use base64::Engine as _;
use chrono::Utc;
use flate2::Compression;
use flate2::write::GzEncoder;
use serde_json::json;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use url::Url;

const ADMIN_SECRET: &str = "APEX-SECRET-FLAG-987654";
const GZIP_SECRET: &str = "GZIP-VAULT-TOKEN-445566";
const CORS_SECRET: &str = "CORS-CRED-LEAK-778899";

struct LoopbackTarget {
    addr: SocketAddr,
    _handle: tokio::task::JoinHandle<()>,
}

impl LoopbackTarget {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback listener");
        let addr = listener.local_addr().expect("local addr");
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    let req_text = String::from_utf8_lossy(&buf[..n]);
                    let mut lines = req_text.split("\r\n");
                    let req_line = lines.next().unwrap_or("");
                    let path = req_line.split_whitespace().nth(1).unwrap_or("/");
                    let mut origin: Option<String> = None;
                    for line in lines {
                        if line.is_empty() {
                            break;
                        }
                        if let Some((k, v)) = line.split_once(':') {
                            if k.trim().eq_ignore_ascii_case("Origin") {
                                origin = Some(v.trim().to_string());
                            }
                        }
                    }

                    let (status, headers, body): (&str, Vec<(&str, String)>, Vec<u8>) = match path {
                        "/api/admin/secret" => (
                            "200 OK",
                            vec![
                                ("Content-Type", "application/json".into()),
                                ("X-Target-Env", "loopback-e2e".into()),
                            ],
                            format!(
                                "{{\n  \"admin_token\":   \"{ADMIN_SECRET}\",\n  \"role\": \"superuser\"\n}}"
                            )
                            .into_bytes(),
                        ),
                        "/api/gzip-secret" => {
                            let plain = format!("{{\"vault_key\":\"{GZIP_SECRET}\"}}");
                            let mut enc = GzEncoder::new(Vec::new(), Compression::default());
                            enc.write_all(plain.as_bytes()).unwrap();
                            let gz = enc.finish().unwrap();
                            (
                                "200 OK",
                                vec![
                                    ("Content-Type", "application/json".into()),
                                    ("Content-Encoding", "gzip".into()),
                                ],
                                gz,
                            )
                        }
                        "/api/cors-leak" => {
                            let reflected = origin.unwrap_or_else(|| "*".into());
                            (
                                "200 OK",
                                vec![
                                    ("Content-Type", "application/json".into()),
                                    ("Access-Control-Allow-Origin", reflected),
                                    ("Access-Control-Allow-Credentials", "true".into()),
                                ],
                                format!("{{\"session_secret\":\"{CORS_SECRET}\"}}").into_bytes(),
                            )
                        }
                        "/api/cors-safe" => (
                            "200 OK",
                            vec![("Content-Type", "application/json".into())],
                            b"{\"status\":\"safe-endpoint-without-acao\"}".to_vec(),
                        ),
                        "/api/public/health" => (
                            "200 OK",
                            vec![("Content-Type", "application/json".into())],
                            b"{\"status\":\"healthy-no-secret-here\"}".to_vec(),
                        ),
                        _ => (
                            "404 Not Found",
                            vec![("Content-Type", "text/plain".into())],
                            b"not found".to_vec(),
                        ),
                    };

                    let mut resp = format!("HTTP/1.1 {status}\r\n");
                    for (k, v) in headers {
                        resp.push_str(&format!("{k}: {v}\r\n"));
                    }
                    resp.push_str(&format!(
                        "Content-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    ));
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        Self {
            addr,
            _handle: handle,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.addr, path)
    }

    fn host(&self) -> String {
        self.addr.ip().to_string()
    }
}

struct CapturedHttp {
    method: String,
    url: String,
    status: i32,
    request_headers: BTreeMap<String, String>,
    request_body: String,
    response_headers: BTreeMap<String, String>,
    response_body: Vec<u8>,
}

impl CapturedHttp {
    fn into_external_exchange(&self) -> ExternalExchange {
        ExternalExchange {
            method: self.method.clone(),
            url: self.url.clone(),
            status: self.status,
            request_headers: self.request_headers.clone(),
            request_body: self.request_body.clone(),
            response_headers: self.response_headers.clone(),
            response_body: String::from_utf8_lossy(&self.response_body).into_owned(),
        }
    }

    fn to_har_bytes(&self) -> Vec<u8> {
        let req_headers: Vec<_> = self
            .request_headers
            .iter()
            .map(|(k, v)| json!({"name": k, "value": v}))
            .collect();
        let resp_headers: Vec<_> = self
            .response_headers
            .iter()
            .map(|(k, v)| json!({"name": k, "value": v}))
            .collect();
        let mime = self
            .response_headers
            .get("content-type")
            .cloned()
            .unwrap_or_else(|| "application/octet-stream".into());
        let is_binary = self
            .response_headers
            .get("content-encoding")
            .map(|v| !v.eq_ignore_ascii_case("identity"))
            .unwrap_or(false)
            || std::str::from_utf8(&self.response_body).is_err();
        let content = if is_binary {
            json!({
                "size": self.response_body.len(),
                "mimeType": mime,
                "text": base64::engine::general_purpose::STANDARD.encode(&self.response_body),
                "encoding": "base64",
            })
        } else {
            json!({
                "size": self.response_body.len(),
                "mimeType": mime,
                "text": String::from_utf8_lossy(&self.response_body),
            })
        };
        let doc = json!({
            "log": {
                "version": "1.2",
                "creator": {"name": "apex-e2e-test", "version": "1.0"},
                "entries": [{
                    "startedDateTime": Utc::now().to_rfc3339(),
                    "time": 1.0,
                    "request": {
                        "method": self.method,
                        "url": self.url,
                        "httpVersion": "HTTP/1.1",
                        "headers": req_headers,
                        "headersSize": -1,
                        "bodySize": self.request_body.len(),
                    },
                    "response": {
                        "status": self.status,
                        "statusText": "OK",
                        "httpVersion": "HTTP/1.1",
                        "headers": resp_headers,
                        "content": content,
                        "redirectURL": "",
                        "headersSize": -1,
                        "bodySize": self.response_body.len(),
                    },
                }]
            }
        });
        serde_json::to_vec(&doc).expect("serialize HAR")
    }
}

async fn http_get(
    addr: SocketAddr,
    path: &str,
    extra_headers: &[(&str, &str)],
) -> CapturedHttp {
    let mut stream = TcpStream::connect(addr).await.expect("connect loopback");
    let mut req_headers = BTreeMap::new();
    req_headers.insert("host".to_string(), addr.to_string());
    req_headers.insert("user-agent".to_string(), "apex-http-goal-e2e/1.0".to_string());
    for (k, v) in extra_headers {
        req_headers.insert(k.to_ascii_lowercase(), (*v).to_string());
    }

    let mut raw_req = format!("GET {path} HTTP/1.1\r\n");
    for (k, v) in &req_headers {
        raw_req.push_str(&format!("{k}: {v}\r\n"));
    }
    raw_req.push_str("Connection: close\r\n\r\n");

    stream.write_all(raw_req.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();

    let mut raw_resp = Vec::new();
    stream.read_to_end(&mut raw_resp).await.unwrap();

    let split = raw_resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP response header delimiter");
    let head_str = std::str::from_utf8(&raw_resp[..split]).expect("UTF-8 response head");
    let body = raw_resp[split + 4..].to_vec();

    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().expect("status line");
    let status: i32 = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("numeric status");

    let mut response_headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            response_headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    CapturedHttp {
        method: "GET".to_string(),
        url: format!("http://{addr}{path}"),
        status,
        request_headers: req_headers,
        request_body: String::new(),
        response_headers,
        response_body: body,
    }
}

fn binding_from_prepared(
    finding_id: i64,
    prepared: apex_db::finding_traffic::PreparedTrafficEvidence,
    position: i32,
) -> FindingTrafficBinding {
    FindingTrafficBinding {
        id: (position + 1) as i64,
        finding_id,
        snapshot_id: prepared.snapshot.id.clone(),
        role: prepared.r#ref.role,
        note: prepared.r#ref.note,
        position,
        created_at: Utc::now(),
        snapshot: prepared.snapshot,
    }
}

/// Evaluates the full `prove_goal` -> `done` contract for an HTTP finding:
/// 1. Triage status must not be `false_positive`, `duplicate`, or `ignored`.
/// 2. At least one bound traffic snapshot must exist in the capture store and match
///    one of the finding's linked asset hosts (matching `verify_finding_proof_for_node`).
/// 3. S1 verification (`evaluate_finding_verification`) must return `VERIFICATION_VERIFIED`.
/// Only when all three hold does `plan.set_met(...)` close the goal.
fn prove_goal_with_http_finding(
    traffic: &ApexTraffic,
    evidence_dir: &Path,
    finding: &DBFinding,
    asset_hosts: &[String],
    bindings: &[FindingTrafficBinding],
    poe: i32,
    quotes: &[String],
    plan: &PlanState,
) -> Result<(), String> {
    let status = finding.status.trim().to_ascii_lowercase();
    if matches!(status.as_str(), "false_positive" | "duplicate" | "ignored") {
        return Err(format!(
            "prove_goal refused: finding {} has blocked triage status {status:?}",
            finding.id
        ));
    }

    if bindings.is_empty() {
        return Err("prove_goal refused: finding has no bound traffic_ref".to_string());
    }
    if asset_hosts.is_empty() {
        return Err("prove_goal refused: finding has no linked asset hosts".to_string());
    }

    let normalized_assets: Vec<String> = asset_hosts
        .iter()
        .map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .collect();

    let mut matched = 0usize;
    let mut missing_in_capture = false;
    let mut host_mismatch = false;

    for b in bindings {
        let tid = b.snapshot.source_traffic_id.trim();
        if tid.is_empty() || !traffic.exchange_exists(tid).unwrap_or(false) {
            missing_in_capture = true;
            continue;
        }
        let Ok(u) = Url::parse(b.snapshot.url.trim()) else {
            host_mismatch = true;
            continue;
        };
        let snap_host = u
            .host_str()
            .unwrap_or("")
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if snap_host.is_empty() || !normalized_assets.iter().any(|h| h == &snap_host) {
            host_mismatch = true;
            continue;
        }
        matched += 1;
    }

    if matched == 0 {
        return Err(if host_mismatch && !missing_in_capture {
            "prove_goal refused: bound traffic host does not match any asset of the finding"
                .to_string()
        } else {
            "prove_goal refused: bound traffic_ref does not exist in this task's capture"
                .to_string()
        });
    }

    let (verdict, note) =
        evaluate_finding_verification(finding, bindings, evidence_dir, poe, quotes);
    if verdict != VERIFICATION_VERIFIED {
        return Err(format!(
            "prove_goal refused: finding verification returned {verdict} ({note})"
        ));
    }

    plan.set_met(format!(
        "all 1 goals are met (proven by verified HTTP finding {})",
        finding.id
    ));
    Ok(())
}

#[tokio::test]
async fn positive_http_capture_ingest_bind_verify_and_close_goal() {
    let target = LoopbackTarget::start().await;
    let target_url = target.url("/api/admin/secret");

    // 1. Goal gate accepts concrete HTTP target goal.
    let goal = format!(
        "Verify unauthenticated secret exposure on {target_url} and prove the leaked admin token with bound HTTP traffic."
    );
    assert_eq!(goal_gate_check(&goal), Ok(()));

    // 2. Capture real HTTP traffic from the local loopback server and ingest it.
    let dir = TempDir::new().unwrap();
    let traffic_dir = dir.path().join("traffic");
    let evidence_dir = dir.path().join("evidence");
    let tr = ApexTraffic::open(&traffic_dir, "").unwrap();

    let captured = http_get(target.addr, "/api/admin/secret", &[]).await;
    assert_eq!(captured.status, 200);

    let ingest_resp = ingest_exchanges(&tr, vec![captured.into_external_exchange()]).unwrap();
    assert_eq!(
        ingest_resp,
        IngestTrafficResp {
            ingested: 1,
            failed: 0,
        }
    );

    let (items, total) = tr
        .filter(&FilterOptions {
            host: target.host(),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(total, 1);
    let traffic_id = items[0].id.clone();

    // 3. Bind the captured exchange into content-addressed evidence blobs.
    let prepared = prepare_blocking(
        &evidence_dir,
        &tr,
        vec![TrafficRef {
            traffic_id: traffic_id.clone(),
            role: "proof".to_string(),
            note: "unauthenticated secret disclosure".to_string(),
        }],
    )
    .unwrap();
    assert_eq!(prepared.len(), 1);
    assert_eq!(prepared[0].snapshot.source_traffic_id, traffic_id);
    assert_eq!(prepared[0].snapshot.status, 200);

    // Evidence viewer preview reads the stored blob cleanly.
    let preview =
        read_evidence_preview(&evidence_dir, &prepared[0].snapshot, "response", 0, 4096).unwrap();
    assert!(!preview.binary);
    assert!(preview.content.contains(ADMIN_SECRET));

    // 4. Finding verification passes (with whitespace-normalized quote) and closes the goal.
    let finding = DBFinding {
        id: 101,
        vuln_class: "broken_access_control".to_string(),
        status: "open".to_string(),
        ..Default::default()
    };
    let bindings = vec![binding_from_prepared(finding.id, prepared.into_iter().next().unwrap(), 0)];
    let plan = PlanState::default();
    assert!(!plan.met());

    let res = prove_goal_with_http_finding(
        &tr,
        &evidence_dir,
        &finding,
        &[target.host()],
        &bindings,
        3,
        &[format!("\"admin_token\": \"{ADMIN_SECRET}\"")],
        &plan,
    );
    assert_eq!(res, Ok(()));
    assert!(plan.met(), "goal should be marked met after verified HTTP finding");
    assert!(plan.reason().contains("finding 101"));
}

#[tokio::test]
async fn positive_har_roundtrip_and_gzip_response_verification() {
    let target = LoopbackTarget::start().await;
    let dir = TempDir::new().unwrap();
    let tr_a = ApexTraffic::open(&dir.path().join("traffic_a"), "").unwrap();
    let tr_b = ApexTraffic::open(&dir.path().join("traffic_b"), "").unwrap();
    let evidence_dir = dir.path().join("evidence");

    // Capture a real gzip-encoded HTTP response from the loopback target.
    let captured = http_get(
        target.addr,
        "/api/gzip-secret",
        &[("Accept-Encoding", "gzip")],
    )
    .await;
    assert_eq!(captured.status, 200);
    assert_eq!(
        captured.response_headers.get("content-encoding").map(String::as_str),
        Some("gzip")
    );

    // Import into store A via HAR 1.2 (base64 binary content).
    let har_in = captured.to_har_bytes();
    let imp_a = import_traffic_har_bytes(&tr_a, &har_in).unwrap();
    assert_eq!(imp_a.imported, 1);

    // Export from store A and re-import into fresh store B to verify roundtrip fidelity.
    let (har_exported, meta) =
        export_traffic_har_bytes(&tr_a, &FilterOptions::default(), "test-1.0").unwrap();
    assert_eq!(meta.exported, 1);
    assert!(!meta.truncated);

    let imp_b = import_traffic_har_bytes(&tr_b, &har_exported).unwrap();
    assert_eq!(imp_b.imported, 1);

    let (items, total) = tr_b.filter(&FilterOptions::default()).unwrap();
    assert_eq!(total, 1);
    let tid = items[0].id.clone();

    let prepared = prepare_blocking(
        &evidence_dir,
        &tr_b,
        vec![TrafficRef {
            traffic_id: tid,
            role: "verification".to_string(),
            note: "gzipped vault secret".to_string(),
        }],
    )
    .unwrap();
    assert_eq!(prepared.len(), 1);

    let finding = DBFinding {
        id: 202,
        vuln_class: "sensitive_data_exposure".to_string(),
        status: "open".to_string(),
        ..Default::default()
    };
    let bindings = vec![binding_from_prepared(finding.id, prepared.into_iter().next().unwrap(), 0)];
    let plan = PlanState::default();

    let res = prove_goal_with_http_finding(
        &tr_b,
        &evidence_dir,
        &finding,
        &[target.host()],
        &bindings,
        4,
        &[format!("\"vault_key\":\"{GZIP_SECRET}\"")],
        &plan,
    );
    assert_eq!(res, Ok(()));
    assert!(plan.met());
}

#[tokio::test]
async fn positive_and_negative_cors_proof_validation_over_loopback() {
    let target = LoopbackTarget::start().await;
    let dir = TempDir::new().unwrap();
    let tr = ApexTraffic::open(&dir.path().join("traffic"), "").unwrap();
    let evidence_dir = dir.path().join("evidence");

    let leak = http_get(
        target.addr,
        "/api/cors-leak",
        &[("Origin", "https://attacker.example")],
    )
    .await;
    let safe = http_get(
        target.addr,
        "/api/cors-safe",
        &[("Origin", "https://attacker.example")],
    )
    .await;

    let resp = ingest_exchanges(
        &tr,
        vec![leak.into_external_exchange(), safe.into_external_exchange()],
    )
    .unwrap();
    assert_eq!(resp.ingested, 2);

    let (items, _) = tr.filter(&FilterOptions::default()).unwrap();
    let leak_id = items
        .iter()
        .find(|x| x.url.contains("/api/cors-leak"))
        .unwrap()
        .id
        .clone();
    let safe_id = items
        .iter()
        .find(|x| x.url.contains("/api/cors-safe"))
        .unwrap()
        .id
        .clone();

    let cors_finding = DBFinding {
        id: 303,
        vuln_class: "cors".to_string(),
        status: "open".to_string(),
        ..Default::default()
    };

    // Positive: reflected Origin + ACAC: true passes CORS proof validation and closes goal.
    let leak_prep = prepare_blocking(
        &evidence_dir,
        &tr,
        vec![TrafficRef {
            traffic_id: leak_id,
            role: "proof".to_string(),
            note: String::new(),
        }],
    )
    .unwrap();
    let leak_bindings = vec![binding_from_prepared(
        cors_finding.id,
        leak_prep.into_iter().next().unwrap(),
        0,
    )];
    let plan_ok = PlanState::default();
    assert_eq!(
        prove_goal_with_http_finding(
            &tr,
            &evidence_dir,
            &cors_finding,
            &[target.host()],
            &leak_bindings,
            3,
            &[format!("\"session_secret\":\"{CORS_SECRET}\"")],
            &plan_ok,
        ),
        Ok(())
    );
    assert!(plan_ok.met());

    // Negative: missing ACAO header is rejected even when response body quote matches.
    let safe_prep = prepare_blocking(
        &evidence_dir,
        &tr,
        vec![TrafficRef {
            traffic_id: safe_id,
            role: "proof".to_string(),
            note: String::new(),
        }],
    )
    .unwrap();
    let safe_bindings = vec![binding_from_prepared(
        cors_finding.id,
        safe_prep.into_iter().next().unwrap(),
        0,
    )];
    let plan_bad = PlanState::default();
    let err = prove_goal_with_http_finding(
        &tr,
        &evidence_dir,
        &cors_finding,
        &[target.host()],
        &safe_bindings,
        3,
        &["safe-endpoint-without-acao".to_string()],
        &plan_bad,
    )
    .unwrap_err();
    assert!(err.contains("CORS proof validation failed"), "unexpected err: {err}");
    assert!(!plan_bad.met(), "goal must stay open when CORS proof fails");
}

#[tokio::test]
async fn negative_unbound_mismatched_tampered_and_blocked_findings_keep_goal_open() {
    let target = LoopbackTarget::start().await;
    let dir = TempDir::new().unwrap();
    let tr = ApexTraffic::open(&dir.path().join("traffic"), "").unwrap();
    let evidence_dir = dir.path().join("evidence");

    let captured = http_get(target.addr, "/api/public/health", &[]).await;
    ingest_exchanges(&tr, vec![captured.into_external_exchange()]).unwrap();
    let tid = tr.filter(&FilterOptions::default()).unwrap().0[0].id.clone();

    let finding = DBFinding {
        id: 404,
        vuln_class: "broken_access_control".to_string(),
        status: "open".to_string(),
        ..Default::default()
    };

    // 1. Unbound finding (no traffic bindings) -> rejected.
    let plan = PlanState::default();
    let err = prove_goal_with_http_finding(
        &tr,
        &evidence_dir,
        &finding,
        &[target.host()],
        &[],
        3,
        &["healthy-no-secret-here".to_string()],
        &plan,
    )
    .unwrap_err();
    assert!(err.contains("no bound traffic_ref"), "unexpected err: {err}");
    assert!(!plan.met());

    // 2. Supporting-only binding (not role=proof or verification) -> rejected.
    let sup_prep = prepare_blocking(
        &evidence_dir,
        &tr,
        vec![TrafficRef {
            traffic_id: tid.clone(),
            role: "supporting".to_string(),
            note: "background request only".to_string(),
        }],
    )
    .unwrap();
    let sup_bindings = vec![binding_from_prepared(
        finding.id,
        sup_prep.into_iter().next().unwrap(),
        0,
    )];
    let err = prove_goal_with_http_finding(
        &tr,
        &evidence_dir,
        &finding,
        &[target.host()],
        &sup_bindings,
        3,
        &["healthy-no-secret-here".to_string()],
        &plan,
    )
    .unwrap_err();
    assert!(err.contains("no proof traffic bound"), "unexpected err: {err}");
    assert!(!plan.met());

    // Prepare a real proof binding for remaining negative checks.
    let proof_prep = prepare_blocking(
        &evidence_dir,
        &tr,
        vec![TrafficRef {
            traffic_id: tid.clone(),
            role: "proof".to_string(),
            note: String::new(),
        }],
    )
    .unwrap();
    let proof_bindings = vec![binding_from_prepared(
        finding.id,
        proof_prep.into_iter().next().unwrap(),
        0,
    )];

    // 3. Host mismatch (traffic is for 127.0.0.1, finding asset is another host) -> rejected.
    let err = prove_goal_with_http_finding(
        &tr,
        &evidence_dir,
        &finding,
        &["unrelated-asset.internal".to_string()],
        &proof_bindings,
        3,
        &["healthy-no-secret-here".to_string()],
        &plan,
    )
    .unwrap_err();
    assert!(err.contains("host does not match"), "unexpected err: {err}");
    assert!(!plan.met());

    // 4. Quote not present in bound response body -> rejected.
    let err = prove_goal_with_http_finding(
        &tr,
        &evidence_dir,
        &finding,
        &[target.host()],
        &proof_bindings,
        3,
        &[format!("\"admin_token\":\"{ADMIN_SECRET}\"")],
        &plan,
    )
    .unwrap_err();
    assert!(err.contains(VERIFICATION_UNVERIFIED), "unexpected err: {err}");
    assert!(err.contains("quote not found"), "unexpected err: {err}");
    assert!(!plan.met());

    // 5. POE below L3 -> rejected.
    let err = prove_goal_with_http_finding(
        &tr,
        &evidence_dir,
        &finding,
        &[target.host()],
        &proof_bindings,
        2,
        &["healthy-no-secret-here".to_string()],
        &plan,
    )
    .unwrap_err();
    assert!(err.contains("POE L2 below L3"), "unexpected err: {err}");
    assert!(!plan.met());

    // 6. False positive / duplicate / ignored triage status -> rejected even with valid proof.
    for blocked in ["false_positive", "duplicate", "ignored"] {
        let mut f = finding.clone();
        f.status = blocked.to_string();
        let err = prove_goal_with_http_finding(
            &tr,
            &evidence_dir,
            &f,
            &[target.host()],
            &proof_bindings,
            3,
            &["healthy-no-secret-here".to_string()],
            &plan,
        )
        .unwrap_err();
        assert!(err.contains("blocked triage status"), "unexpected err for {blocked}: {err}");
        assert!(!plan.met());
    }

    // 7. Missing traffic ID in capture store fails closed in prepare_blocking.
    assert!(
        prepare_blocking(
            &evidence_dir,
            &tr,
            vec![TrafficRef {
                traffic_id: "nonexistent-traffic-id-9999".to_string(),
                role: "proof".to_string(),
                note: String::new(),
            }],
        )
        .is_err()
    );

    // 8. Tampered evidence blob on disk fails closed as `not_assessed`.
    let resp_blob = evidence_hash_path(&evidence_dir, &proof_bindings[0].snapshot.resp_hash).unwrap();
    fs::write(&resp_blob, b"tampered-bytes-do-not-match-sha256").unwrap();
    let err = prove_goal_with_http_finding(
        &tr,
        &evidence_dir,
        &finding,
        &[target.host()],
        &proof_bindings,
        3,
        &["healthy-no-secret-here".to_string()],
        &plan,
    )
    .unwrap_err();
    assert!(err.contains(VERIFICATION_NOT_ASSESSED), "unexpected err: {err}");
    assert!(err.contains("evidence body unreadable"), "unexpected err: {err}");
    assert!(!plan.met());
}

#[test]
fn goal_gate_and_tamper_hook_dry_run_integration() {
    // Goal gate rejects short or targetless goals and accepts concrete loopback/Docker HTTP URLs.
    assert!(goal_gate_check("check http://127.0.0.1:8080").is_err());
    assert!(
        goal_gate_check(
            "Explore everything thoroughly and report any security issues you happen to notice along the way."
        )
        .is_err()
    );
    assert_eq!(
        goal_gate_check(
            "Test http://127.0.0.1:18080/api/admin/secret for unauthenticated token disclosure and prove the finding with bound HTTP traffic."
        ),
        Ok(())
    );
    assert_eq!(
        goal_gate_check(
            "Test http://host.docker.internal:18080/api/secret for missing auth checks and close the goal once verified evidence is bound."
        ),
        Ok(())
    );

    // Tamper hook dry-run mutates an HTTP request targeting the local host and records a trace.
    let spec = HookSpec {
        id: 7,
        name: "inject-proof-header".to_string(),
        enabled: true,
        phase: Phase::Request,
        priority: 1,
        version: 1,
        matchers: Matchers {
            host: "127.0.0.1".to_string(),
            ..Default::default()
        },
        code: r#"package hook
func OnRequest(req *Request) error {
    req.SetHeader("X-Apex-Probe", "http-goal-e2e")
    return nil
}"#
        .to_string(),
        sensitive: false,
    };
    let req_in = TamperDryRunHttpReq {
        method: "GET".to_string(),
        url: "http://127.0.0.1:18080/api/admin/secret".to_string(),
        headers: Default::default(),
        body: String::new(),
    };
    let res = dry_run_hook(spec, &req_in, &TamperDryRunHttpResp::default(), vec![9, 8, 7, 6]).unwrap();
    assert!(res.changed);
    assert_eq!(
        res.request.headers.get("X-Apex-Probe").unwrap(),
        &vec!["http-goal-e2e".to_string()]
    );
    assert!(!res.lines.is_empty());
}
