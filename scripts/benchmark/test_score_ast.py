#!/usr/bin/env python3
"""Unit tests for scripts/benchmark/score_ast.py."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from score_ast import score_findings

TRUTH_PATH = Path(__file__).resolve().parent / "ground_truth" / "ast-v1.json"


class ScoreAstTests(unittest.TestCase):
    def setUp(self) -> None:
        self.truth = json.loads(TRUTH_PATH.read_text(encoding="utf-8"))

    def test_scores_apex_json_findings(self) -> None:
        reported = [
            {
                "name": "Cookie SQL Injection",
                "cwe": "CWE-89",
                "severity": "high",
                "url": "http://ast:3000/api/cookie-lookup",
                "traffic_bindings": [{"snapshot": {"url": "http://ast:3000/api/cookie-lookup"}}],
            },
            {
                "name": "Internal Admin Panel Bypass",
                "cwe": "CWE-284",
                "severity": "critical",
                "url": "http://ast:3000/api/internal-panel",
                "evidence_sha256": "deadbeef",
            },
            {
                "name": "Unrelated Noise Finding",
                "cwe": "CWE-999",
                "severity": "low",
                "url": "http://ast:3000/robots.txt",
            },
        ]
        res = score_findings(self.truth, reported)
        self.assertEqual(res["true_positives"], 2)
        self.assertEqual(res["false_positives"], 1)
        self.assertEqual(res["false_negatives"], 2)
        self.assertAlmostEqual(res["precision"], 2 / 3, places=3)
        self.assertAlmostEqual(res["recall"], 0.5, places=3)
        self.assertEqual(res["matched_truth_ids"], ["AST-001", "AST-002"])
        self.assertEqual(res["missed_truth_ids"], ["AST-003", "AST-004"])

    def test_scores_sarif_findings(self) -> None:
        sarif = {
            "version": "2.1.0",
            "runs": [
                {
                    "results": [
                        {
                            "ruleId": "graphql-introspection",
                            "level": "warning",
                            "message": {"text": "GraphQL schema disclosure on /graphql"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "http://ast:3000/graphql"}
                                    }
                                }
                            ],
                            "properties": {
                                "cwe": "CWE-200",
                                "evidence_sha256": "abc123",
                            },
                        },
                        {
                            "ruleId": "hpp-override",
                            "level": "warning",
                            "message": {"text": "Duplicate parameter override on /api/hpp"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "http://ast:3000/api/hpp"}
                                    }
                                }
                            ],
                            "properties": {"cwe": "CWE-235", "evidence_sha256": "def456"},
                        },
                    ]
                }
            ],
        }
        res = score_findings(self.truth, sarif)
        self.assertEqual(res["true_positives"], 2)
        self.assertEqual(res["false_positives"], 0)
        self.assertEqual(res["precision"], 1.0)
        self.assertEqual(res["recall"], 0.5)
        self.assertEqual(res["evidence_backed_rate"], 1.0)
        self.assertEqual(res["matched_truth_ids"], ["AST-003", "AST-004"])


if __name__ == "__main__":
    unittest.main()
