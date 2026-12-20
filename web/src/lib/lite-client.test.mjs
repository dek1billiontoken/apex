import assert from "node:assert/strict";
import test from "node:test";

import {
  buildLiteExportUrl,
  formatMicroUsd,
  LITE_EXPORT_FORMATS,
  parseLiteEvent,
  severityRank,
} from "./lite-client.ts";

test("formatMicroUsd formats zero, positive, and negative micro-USD amounts", () => {
  assert.equal(formatMicroUsd(0), "$0.0000");
  assert.equal(formatMicroUsd(null), "$0.0000");
  assert.equal(formatMicroUsd(1_250_000), "$1.2500");
  assert.equal(formatMicroUsd(12_500), "$0.0125");
  assert.equal(formatMicroUsd(-500), "-$0.0005");
});

test("parseLiteEvent parses valid SSE JSON and rejects invalid payloads", () => {
  assert.equal(parseLiteEvent(""), null);
  assert.equal(parseLiteEvent("{bad json"), null);
  assert.equal(parseLiteEvent("[]"), null);
  assert.equal(parseLiteEvent('{"state":"running"}'), null);

  const ev = parseLiteEvent(
    '{"type":"plan","task_id":7,"tier":"frontier","llm_enabled":false,"budget_remaining_pct":95}',
  );
  assert.ok(ev);
  assert.equal(ev.type, "plan");
  assert.equal(ev.task_id, 7);
  assert.equal(ev.tier, "frontier");
  assert.equal(ev.llm_enabled, false);
  assert.equal(ev.budget_remaining_pct, 95);
});

test("buildLiteExportUrl includes format and optional task_id", () => {
  assert.equal(
    buildLiteExportUrl("sarif-evidence"),
    "/api/exploration/findings/export?format=sarif-evidence",
  );
  assert.equal(
    buildLiteExportUrl("redguard-json", 42),
    "/api/exploration/findings/export?format=redguard-json&task_id=42",
  );
  assert.ok(LITE_EXPORT_FORMATS.some((o) => o.format === "sarif-evidence"));
  assert.ok(LITE_EXPORT_FORMATS.some((o) => o.format === "jira"));
});

test("severityRank orders critical above high, medium, low, and info", () => {
  assert.ok(severityRank("critical") > severityRank("high"));
  assert.ok(severityRank("high") > severityRank("medium"));
  assert.ok(severityRank("medium") > severityRank("low"));
  assert.ok(severityRank("low") > severityRank("info"));
});
