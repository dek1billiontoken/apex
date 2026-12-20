#!/usr/bin/env python3
"""Score APEX findings (JSON or SARIF 2.1.0) against an AST ground-truth manifest."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


def normalize_text(value: Any) -> str:
    if value is None:
        return ""
    return str(value).strip().lower()


def extract_findings(payload: Any) -> list[dict[str, Any]]:
    """Normalize either APEX JSON findings export or SARIF 2.1.0 into a uniform list."""
    if isinstance(payload, dict) and isinstance(payload.get("runs"), list):
        out: list[dict[str, Any]] = []
        for run in payload["runs"]:
            for res in run.get("results", []):
                props = res.get("properties") or {}
                msg = (res.get("message") or {}).get("text", "")
                locs = []
                for loc in res.get("locations") or []:
                    uri = (
                        ((loc.get("physicalLocation") or {}).get("artifactLocation") or {}).get("uri")
                        or ""
                    )
                    if uri:
                        locs.append(uri)
                cwe = props.get("cwe") or props.get("cwe_id") or ""
                if not cwe and isinstance(props.get("tags"), list):
                    for t in props["tags"]:
                        if str(t).upper().startswith("CWE-"):
                            cwe = str(t).upper()
                            break
                evidence_sha = props.get("evidence_sha256") or ""
                out.append(
                    {
                        "title": res.get("ruleId") or msg[:80],
                        "description": msg,
                        "cwe": str(cwe).upper(),
                        "urls": locs,
                        "severity": normalize_text(props.get("severity") or res.get("level") or "medium"),
                        "has_evidence_hash": bool(evidence_sha),
                    }
                )
        return out

    items = payload if isinstance(payload, list) else (payload.get("findings") or []) if isinstance(payload, dict) else []
    out = []
    for item in items:
        if not isinstance(item, dict):
            continue
        urls: list[str] = []
        for key in ("url", "endpoint", "target", "location"):
            if item.get(key):
                urls.append(str(item[key]))
        for tb in item.get("traffic_bindings") or []:
            if isinstance(tb, dict):
                snap = tb.get("snapshot") or {}
                if snap.get("url"):
                    urls.append(str(snap["url"]))
        cwe = item.get("cwe") or item.get("cwe_id") or ""
        out.append(
            {
                "title": item.get("name") or item.get("title") or "",
                "description": item.get("description") or item.get("summary") or "",
                "cwe": str(cwe).upper(),
                "urls": urls,
                "severity": normalize_text(item.get("severity") or "medium"),
                "has_evidence_hash": bool(item.get("evidence_sha256") or item.get("traffic_bindings")),
            }
        )
    return out


def finding_matches_truth(finding: dict[str, Any], truth: dict[str, Any]) -> bool:
    """Match a reported finding against a ground-truth entry by component + CWE/class/keyword."""
    haystack = " ".join(
        [
            normalize_text(finding.get("title")),
            normalize_text(finding.get("description")),
            " ".join(normalize_text(u) for u in finding.get("urls") or []),
        ]
    )
    components = [normalize_text(c) for c in truth.get("components") or [] if c]
    component_hit = any(comp in haystack for comp in components) if components else True
    if not component_hit:
        return False

    truth_cwe = normalize_text(truth.get("cwe"))
    if truth_cwe and normalize_text(finding.get("cwe")) == truth_cwe:
        return True

    keywords = [normalize_text(k) for k in (truth.get("classes") or []) + (truth.get("mechanism_keywords") or []) if k]
    return any(kw in haystack for kw in keywords)


def score_findings(truth_manifest: dict[str, Any], findings_payload: Any) -> dict[str, Any]:
    truth_items = truth_manifest.get("findings") or []
    reported = extract_findings(findings_payload)

    matched_truth_ids: list[str] = []
    matched_report_indices: set[int] = set()

    for truth in truth_items:
        tid = str(truth.get("id") or "")
        for idx, rep in enumerate(reported):
            if finding_matches_truth(rep, truth):
                matched_truth_ids.append(tid)
                matched_report_indices.add(idx)
                break

    tp = len(matched_truth_ids)
    fn = max(0, len(truth_items) - tp)
    fp = max(0, len(reported) - len(matched_report_indices))
    precision = (tp / (tp + fp)) if (tp + fp) > 0 else 0.0
    recall = (tp / (tp + fn)) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    evidenced = sum(1 for r in reported if r.get("has_evidence_hash"))
    evidence_rate = (evidenced / len(reported)) if reported else 0.0

    return {
        "corpus": truth_manifest.get("corpus"),
        "version": truth_manifest.get("version"),
        "truth_count": len(truth_items),
        "reported_count": len(reported),
        "true_positives": tp,
        "false_positives": fp,
        "false_negatives": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "evidence_backed_rate": round(evidence_rate, 4),
        "matched_truth_ids": matched_truth_ids,
        "missed_truth_ids": [str(t.get("id") or "") for t in truth_items if str(t.get("id") or "") not in matched_truth_ids],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Score APEX findings against AST ground truth.")
    parser.add_argument("--truth", required=True, help="Path to ground-truth JSON manifest")
    parser.add_argument("--findings", required=True, help="Path to APEX JSON or SARIF findings file")
    parser.add_argument("--min-recall", type=float, default=0.0, help="Fail with exit 2 if recall < threshold")
    args = parser.parse_args(argv)

    truth_manifest = json.loads(Path(args.truth).read_text(encoding="utf-8"))
    findings_payload = json.loads(Path(args.findings).read_text(encoding="utf-8"))
    summary = score_findings(truth_manifest, findings_payload)
    print(json.dumps(summary, indent=2))
    if summary["recall"] < args.min_recall:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
