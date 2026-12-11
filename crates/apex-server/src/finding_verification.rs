use std::io::Read;
use std::path::Path;

use anyhow::bail;
use apex_agent::toolcatalog::builtin_tool_seeds;
use apex_db::DB;
use apex_db::cors_verification::{is_cors_finding, validate_cors_proof_heads};
use apex_db::finding_traffic::{FindingTrafficBinding, TrafficEvidenceSnapshot};
use apex_db::finding_verification::{
    VERIFICATION_NOT_ASSESSED, VERIFICATION_UNVERIFIED, VERIFICATION_VERIFIED,
};
use apex_db::findings::DBFinding;
use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};
use serde_json::{Map, Value};
use tracing::warn;

use crate::Server;
use crate::finding_traffic_export::open_evidence_body;

pub const VERIFICATION_MIN_POE: i32 = 3;
pub const VERIFICATION_MIN_QUOTE_RUNES: usize = 8;
pub const VERIFICATION_READ_CAP: usize = 4 << 20;
pub const VERIFICATION_NOTE_QUOTE_LEN: usize = 60;

/// One bound response body, read through the evidence store and normalized
/// for the substring check.
#[derive(Debug, Clone, Default)]
pub struct BoundBody {
    pub text: String,
    pub truncated: bool,
    pub non_text: bool,
}

/// Trims and collapses every run of whitespace to a single ASCII space.
/// Case is preserved.
pub fn normalize_evidence_text(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Undoes the HTTP `Content-Encoding` declared in `resp_head` on a captured
/// response body, returning at most `limit` decoded bytes and whether the
/// output was truncated. Only `identity` and one layer of `gzip` or `deflate`
/// are handled. Any other coding, stacked coding, or stream decode failure is
/// an error: raw bytes are never returned in place of a failed decode.
pub fn decode_evidence_body(
    resp_head: &str,
    raw: &[u8],
    limit: usize,
) -> anyhow::Result<(Vec<u8>, bool)> {
    let mut coding = "";
    for line in resp_head.split('\n') {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if !name.trim().eq_ignore_ascii_case("Content-Encoding") {
            continue;
        }
        for part in value.split(',') {
            let v = part.trim().to_ascii_lowercase();
            match v.as_str() {
                "" | "identity" => {}
                "gzip" => {
                    if !coding.is_empty() {
                        bail!("unsupported content-encoding: more than one compressed layer");
                    }
                    coding = "gzip";
                }
                "deflate" => {
                    if !coding.is_empty() {
                        bail!("unsupported content-encoding: more than one compressed layer");
                    }
                    coding = "deflate";
                }
                other => bail!("unsupported content-encoding: {other:?}"),
            }
        }
    }

    if coding.is_empty() || raw.is_empty() {
        if raw.len() > limit {
            return Ok((raw[..limit].to_vec(), true));
        }
        return Ok((raw.to_vec(), false));
    }

    let mut out = Vec::new();
    let cap = (limit as u64).saturating_add(1);
    match coding {
        "gzip" => {
            let dec = GzDecoder::new(raw);
            dec.take(cap)
                .read_to_end(&mut out)
                .map_err(|e| anyhow::anyhow!("gzip body: {e}"))?;
        }
        "deflate" => {
            // HTTP "deflate" is the zlib format (RFC 9110); some servers send a
            // bare deflate stream instead, told apart by the zlib header.
            let is_zlib = raw.len() >= 2
                && (raw[0] & 0x0f) == 8
                && (raw[0] >> 4) <= 7
                && (((raw[0] as u16) << 8) | (raw[1] as u16)) % 31 == 0;
            if is_zlib {
                let dec = ZlibDecoder::new(raw);
                dec.take(cap)
                    .read_to_end(&mut out)
                    .map_err(|e| anyhow::anyhow!("deflate body: {e}"))?;
            } else {
                let dec = DeflateDecoder::new(raw);
                dec.take(cap)
                    .read_to_end(&mut out)
                    .map_err(|e| anyhow::anyhow!("deflate body: {e}"))?;
            }
        }
        _ => unreachable!(),
    }

    if out.len() > limit {
        out.truncate(limit);
        return Ok((out, true));
    }
    Ok((out, false))
}

/// Reads the response side of a bound snapshot from `evidence_dir`, capped at
/// [`VERIFICATION_READ_CAP`], and decodes its `Content-Encoding` under the same cap.
pub fn read_bound_response(
    evidence_dir: &Path,
    snap: &TrafficEvidenceSnapshot,
) -> anyhow::Result<BoundBody> {
    let (f, _) = open_evidence_body(evidence_dir, snap, "response")?;
    let mut raw = Vec::new();
    f.take((VERIFICATION_READ_CAP as u64) + 1)
        .read_to_end(&mut raw)?;

    let mut bb = BoundBody::default();
    if raw.len() > VERIFICATION_READ_CAP {
        bb.truncated = true;
        raw.truncate(VERIFICATION_READ_CAP);
    }

    let (mut decoded, cut) = decode_evidence_body(&snap.resp_head, &raw, VERIFICATION_READ_CAP)?;
    if cut {
        bb.truncated = true;
    }

    if bb.truncated {
        // The cap may cut a multi-byte rune: drop at most 3 trailing bytes.
        for _ in 0..3 {
            if decoded.is_empty() || std::str::from_utf8(&decoded).is_ok() {
                break;
            }
            decoded.pop();
        }
    }

    if decoded.contains(&0) {
        bb.non_text = true;
        return Ok(bb);
    }
    let Ok(text) = std::str::from_utf8(&decoded) else {
        bb.non_text = true;
        return Ok(bb);
    };

    bb.text = normalize_evidence_text(text);
    Ok(bb)
}

/// Returns `true` if `nq` (already whitespace-normalized) appears verbatim in
/// any text [`BoundBody`].
pub fn quote_in_bodies(nq: &str, bodies: &[BoundBody]) -> bool {
    bodies
        .iter()
        .any(|bb| !bb.non_text && bb.text.contains(nq))
}

/// Returns the first [`VERIFICATION_NOTE_QUOTE_LEN`] runes of the trimmed quote.
pub fn short_quote(q: &str) -> String {
    q.trim().chars().take(VERIFICATION_NOTE_QUOTE_LEN).collect()
}

/// Pure verification evaluator operating on a loaded finding, its traffic bindings,
/// and the evidence directory on disk. Never returns `"verified"` unless every rule passes.
pub fn evaluate_finding_verification(
    finding: &DBFinding,
    bindings: &[FindingTrafficBinding],
    evidence_dir: &Path,
    poe: i32,
    quotes: &[String],
) -> (String, String) {
    let proofs: Vec<&FindingTrafficBinding> = bindings
        .iter()
        .filter(|b| b.role == "proof" || b.role == "verification")
        .collect();

    if proofs.is_empty() {
        return (
            VERIFICATION_UNVERIFIED.to_string(),
            "no proof traffic bound".to_string(),
        );
    }

    if is_cors_finding(&finding.vuln_class) {
        for proof in &proofs {
            if let Err(err) =
                validate_cors_proof_heads(&proof.snapshot.req_head, &proof.snapshot.resp_head)
            {
                return (
                    VERIFICATION_UNVERIFIED.to_string(),
                    format!("CORS proof validation failed: {err}"),
                );
            }
        }
    }

    if poe < VERIFICATION_MIN_POE {
        return (
            VERIFICATION_UNVERIFIED.to_string(),
            format!("POE L{poe} below L{VERIFICATION_MIN_POE}"),
        );
    }

    if quotes.is_empty() {
        return (
            VERIFICATION_UNVERIFIED.to_string(),
            "no evidence quotes provided".to_string(),
        );
    }

    let checked: Vec<&String> = quotes
        .iter()
        .filter(|q| normalize_evidence_text(q).chars().count() >= VERIFICATION_MIN_QUOTE_RUNES)
        .collect();

    if checked.is_empty() {
        return (
            VERIFICATION_UNVERIFIED.to_string(),
            "evidence quote too short".to_string(),
        );
    }

    let mut bodies = Vec::with_capacity(proofs.len());
    for b in proofs {
        match read_bound_response(evidence_dir, &b.snapshot) {
            Ok(bb) => bodies.push(bb),
            Err(err) => {
                // Fail closed: an unreadable body is never an "unverified" verdict.
                return (
                    VERIFICATION_NOT_ASSESSED.to_string(),
                    format!("evidence body unreadable: {err}"),
                );
            }
        }
    }

    for q in checked {
        let nq = normalize_evidence_text(q);
        if !nq.is_empty() && quote_in_bodies(&nq, &bodies) {
            continue;
        }
        if bodies.iter().any(|bb| bb.non_text) {
            return (
                VERIFICATION_NOT_ASSESSED.to_string(),
                "non-text evidence".to_string(),
            );
        }
        if bodies.iter().any(|bb| bb.truncated) {
            return (
                VERIFICATION_NOT_ASSESSED.to_string(),
                "quote not found within read cap of bound evidence".to_string(),
            );
        }
        return (
            VERIFICATION_UNVERIFIED.to_string(),
            format!("quote not found in bound evidence: {}", short_quote(q)),
        );
    }

    (VERIFICATION_VERIFIED.to_string(), String::new())
}

/// Computes the S1 verification state of a finding from PostgreSQL and the
/// server's evidence store directory.
pub async fn assess_finding_verification(
    srv: &Server,
    finding_id: i64,
    poe: i32,
    quotes: &[String],
) -> (String, String) {
    let pg = srv.db();
    let finding = match pg.get_finding(finding_id).await {
        Ok(Some(f)) => f,
        Ok(None) => {
            return (
                VERIFICATION_NOT_ASSESSED.to_string(),
                "finding not found".to_string(),
            );
        }
        Err(err) => {
            return (
                VERIFICATION_NOT_ASSESSED.to_string(),
                format!("finding read error: {err}"),
            );
        }
    };

    let tr = match pg.get_finding_traffic(finding_id).await {
        Ok(tr) => tr,
        Err(err) => {
            return (
                VERIFICATION_NOT_ASSESSED.to_string(),
                format!("binding read error: {err}"),
            );
        }
    };

    let evidence_dir = srv.data_dir.join("evidence");
    evaluate_finding_verification(&finding, &tr.bindings, &evidence_dir, poe, quotes)
}

/// Idempotently adds `poe_level` and `evidence_quotes` properties from
/// `update_finding_report_schema` into existing databases while preserving
/// user edits.
pub async fn seed_finding_verification_schema(pg: &DB, update_finding_report_schema: &Value) {
    let Some(props) = update_finding_report_schema
        .get("properties")
        .and_then(Value::as_object)
    else {
        return;
    };
    seed_tool_properties(pg, "update_finding_report", props, &["poe_level", "evidence_quotes"])
        .await;
}

/// Idempotently adds `counterevidence` and `confidence_rationale` properties
/// from the built-in `report_finding` seed into existing databases.
pub async fn seed_finding_evidence_schema(pg: &DB) {
    for seed in builtin_tool_seeds() {
        if seed.key != "report_finding" {
            continue;
        }
        let Some(props) = seed.schema.get("properties").and_then(Value::as_object) else {
            return;
        };
        seed_tool_properties(
            pg,
            "report_finding",
            props,
            &["counterevidence", "confidence_rationale"],
        )
        .await;
        return;
    }
}

async fn seed_tool_properties(
    pg: &DB,
    tool_key: &str,
    props: &Map<String, Value>,
    names: &[&str],
) {
    for &name in names {
        let Some(prop_val) = props.get(name) else {
            continue;
        };
        if let Err(err) = sqlx::query(
            "UPDATE tools SET schema=jsonb_set(schema,ARRAY['properties',$2::text],$3::jsonb,true),updated_at=now()
             WHERE key=$1 AND system AND NOT(COALESCE(schema->'properties','{}'::jsonb) ? $2)",
        )
        .bind(tool_key)
        .bind(name)
        .bind(prop_val)
        .execute(&pg.pool)
        .await
        {
            warn!(tool = tool_key, prop = name, err = %err, "[verification] schema upgrade failed");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding_traffic_export::evidence_hash_path;
    use chrono::Utc;
    use flate2::Compression;
    use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};
    use sha2::{Digest, Sha256};
    use std::fs;
    use std::io::Write;
    use tempfile::TempDir;

    fn write_evidence_blob(dir: &Path, bytes: &[u8]) -> (String, i64) {
        let hash = hex::encode(Sha256::digest(bytes));
        let path = evidence_hash_path(dir, &hash).unwrap();
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, bytes).unwrap();
        (hash, bytes.len() as i64)
    }

    fn binding_with_body(
        dir: &Path,
        role: &str,
        req_head: &str,
        resp_head: &str,
        body: &[u8],
    ) -> FindingTrafficBinding {
        let (resp_hash, resp_len) = write_evidence_blob(dir, body);
        let (req_hash, req_len) = write_evidence_blob(dir, b"");
        FindingTrafficBinding {
            id: 1,
            finding_id: 1,
            snapshot_id: "snap".to_string(),
            role: role.to_string(),
            note: String::new(),
            position: 0,
            created_at: Utc::now(),
            snapshot: TrafficEvidenceSnapshot {
                id: "snap".to_string(),
                req_head: req_head.to_string(),
                resp_head: resp_head.to_string(),
                req_hash,
                resp_hash,
                req_len,
                resp_len,
                ..Default::default()
            },
        }
    }

    #[test]
    fn test_normalize_evidence_text_collapses_whitespace_and_preserves_case() {
        assert_eq!(
            normalize_evidence_text("  Hello   \n\t World\r\n  123 "),
            "Hello World 123"
        );
    }

    #[test]
    fn test_decode_evidence_body_identity_gzip_zlib_and_raw_deflate() {
        let plain = b"SensitiveAdminToken=99887766";

        // Identity
        let (out, trunc) = decode_evidence_body("HTTP/1.1 200 OK\r\n", plain, 1024).unwrap();
        assert_eq!(out, plain);
        assert!(!trunc);

        // Gzip
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(plain).unwrap();
        let gz_bytes = gz.finish().unwrap();
        let (out, trunc) =
            decode_evidence_body("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n", &gz_bytes, 1024)
                .unwrap();
        assert_eq!(out, plain);
        assert!(!trunc);

        // Zlib (RFC 9110 deflate)
        let mut zl = ZlibEncoder::new(Vec::new(), Compression::default());
        zl.write_all(plain).unwrap();
        let zl_bytes = zl.finish().unwrap();
        let (out, trunc) = decode_evidence_body(
            "HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\n",
            &zl_bytes,
            1024,
        )
        .unwrap();
        assert_eq!(out, plain);
        assert!(!trunc);

        // Bare deflate
        let mut df = DeflateEncoder::new(Vec::new(), Compression::default());
        df.write_all(plain).unwrap();
        let df_bytes = df.finish().unwrap();
        let (out, trunc) = decode_evidence_body(
            "HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\n",
            &df_bytes,
            1024,
        )
        .unwrap();
        assert_eq!(out, plain);
        assert!(!trunc);
    }

    #[test]
    fn test_decode_evidence_body_rejects_stacked_and_unsupported_encodings() {
        let err = decode_evidence_body("Content-Encoding: gzip, deflate\r\n", b"abc", 1024)
            .unwrap_err();
        assert!(err.to_string().contains("more than one compressed layer"));

        let err = decode_evidence_body("Content-Encoding: br\r\n", b"abc", 1024).unwrap_err();
        assert!(err.to_string().contains("unsupported content-encoding"));

        // Corrupt gzip stream must error, never return raw bytes
        let err = decode_evidence_body("Content-Encoding: gzip\r\n", b"not-gzip", 1024)
            .unwrap_err();
        assert!(err.to_string().contains("gzip body"));
    }

    #[test]
    fn test_decode_evidence_body_truncates_at_limit() {
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(b"0123456789abcdef").unwrap();
        let gz_bytes = gz.finish().unwrap();
        let (out, trunc) =
            decode_evidence_body("Content-Encoding: gzip\r\n", &gz_bytes, 8).unwrap();
        assert!(trunc);
        assert_eq!(out, b"01234567");
    }

    #[test]
    fn test_read_bound_response_detects_binary_nul() {
        let dir = TempDir::new().unwrap();
        let b = binding_with_body(dir.path(), "proof", "", "HTTP/1.1 200 OK", b"abc\x00def");
        let bb = read_bound_response(dir.path(), &b.snapshot).unwrap();
        assert!(bb.non_text);
        assert!(bb.text.is_empty());
    }

    #[test]
    fn test_evaluate_verification_rules_poe_quotes_cors_and_fail_closed() {
        let dir = TempDir::new().unwrap();
        let finding = DBFinding {
            id: 1,
            vuln_class: "sqli".to_string(),
            ..Default::default()
        };

        // 1. No proof bindings
        let supporting = binding_with_body(
            dir.path(),
            "supporting",
            "",
            "HTTP/1.1 200 OK",
            b"admin:password123",
        );
        let (st, note) = evaluate_finding_verification(
            &finding,
            &[supporting],
            dir.path(),
            4,
            &["admin:password123".to_string()],
        );
        assert_eq!(st, VERIFICATION_UNVERIFIED);
        assert_eq!(note, "no proof traffic bound");

        // 2. POE below L3
        let proof = binding_with_body(
            dir.path(),
            "proof",
            "",
            "HTTP/1.1 200 OK",
            b"root:x:0:0:root:/root:/bin/bash",
        );
        let (st, note) = evaluate_finding_verification(
            &finding,
            &[proof.clone()],
            dir.path(),
            2,
            &["root:x:0:0:root".to_string()],
        );
        assert_eq!(st, VERIFICATION_UNVERIFIED);
        assert_eq!(note, "POE L2 below L3");

        // 3. Quote too short (< 8 runes)
        let (st, note) = evaluate_finding_verification(
            &finding,
            &[proof.clone()],
            dir.path(),
            3,
            &["root:x".to_string()],
        );
        assert_eq!(st, VERIFICATION_UNVERIFIED);
        assert_eq!(note, "evidence quote too short");

        // 4. Valid quote (with whitespace normalization) -> verified
        let spaced_proof = binding_with_body(
            dir.path(),
            "verification",
            "",
            "HTTP/1.1 200 OK",
            b"user_id=1\n\t  email=admin@example.com",
        );
        let (st, note) = evaluate_finding_verification(
            &finding,
            &[spaced_proof],
            dir.path(),
            3,
            &["user_id=1 email=admin@example.com".to_string()],
        );
        assert_eq!(st, VERIFICATION_VERIFIED);
        assert!(note.is_empty());

        // 5. Missing quote in body -> unverified with shortQuote
        let (st, note) = evaluate_finding_verification(
            &finding,
            &[proof],
            dir.path(),
            3,
            &["nonexistent_secret_value".to_string()],
        );
        assert_eq!(st, VERIFICATION_UNVERIFIED);
        assert!(note.starts_with("quote not found in bound evidence:"));

        // 6. CORS finding fails if ACAO header is missing
        let cors_finding = DBFinding {
            id: 2,
            vuln_class: "cors".to_string(),
            ..Default::default()
        };
        let bad_cors = binding_with_body(
            dir.path(),
            "proof",
            "GET /api HTTP/1.1\r\nOrigin: https://evil.example",
            "HTTP/1.1 200 OK\r\nContent-Type: application/json",
            b"{\"ok\":true}",
        );
        let (st, note) = evaluate_finding_verification(
            &cors_finding,
            &[bad_cors],
            dir.path(),
            3,
            &["{\"ok\":true}".to_string()],
        );
        assert_eq!(st, VERIFICATION_UNVERIFIED);
        assert!(note.starts_with("CORS proof validation failed:"));
    }

    #[test]
    fn test_short_quote_truncates_by_runes() {
        let long = "a".repeat(80);
        let s = short_quote(&long);
        assert_eq!(s.chars().count(), VERIFICATION_NOTE_QUOTE_LEN);
    }
}
