import assert from "node:assert/strict";
import test from "node:test";

import {
  buildAuditQueryParams,
  buildInterceptRulePayload,
  canManageEmergencyStop,
  canManageUsers,
  canRunSafetyLab,
  canViewAudit,
  classifyRuleExpiry,
  shortHash,
} from "./security-governance.ts";

test("role permission helpers enforce least privilege", () => {
  assert.equal(canManageUsers("admin"), true);
  assert.equal(canManageUsers("security_admin"), false);
  assert.equal(canManageUsers("operator"), false);

  assert.equal(canManageEmergencyStop("admin"), true);
  assert.equal(canManageEmergencyStop("security_admin"), true);
  assert.equal(canManageEmergencyStop("security_operator"), false);
  assert.equal(canManageEmergencyStop("viewer"), false);

  assert.equal(canViewAudit("admin"), true);
  assert.equal(canViewAudit("security_admin"), true);
  assert.equal(canViewAudit("auditor"), true);
  assert.equal(canViewAudit("operator"), false);

  assert.equal(canRunSafetyLab("security_operator"), true);
  assert.equal(canRunSafetyLab("auditor"), true);
  assert.equal(canRunSafetyLab("viewer"), false);
});

test("shortHash formats empty and full SHA-256 strings", () => {
  assert.equal(shortHash(null), "—");
  assert.equal(shortHash("abcdef"), "abcdef");
  assert.equal(shortHash("0123456789abcdef0123", 12), "0123456789ab…");
});

test("buildAuditQueryParams trims whitespace and skips empty filters", () => {
  assert.equal(buildAuditQueryParams({}), "");
  assert.equal(
    buildAuditQueryParams({
      task_id: 42,
      trace_id: " task-42 ",
      event_type: "security.emergency_stop.activated",
      actor: " ",
      limit: 100,
    }),
    "task_id=42&trace_id=task-42&event_type=security.emergency_stop.activated&limit=100",
  );
});

test("classifyRuleExpiry distinguishes permanent, active, and expired timestamps", () => {
  const now = Date.parse("2026-12-13T12:00:00Z");
  assert.equal(classifyRuleExpiry(null, now), "permanent");
  assert.equal(classifyRuleExpiry(undefined, now), "permanent");
  assert.equal(classifyRuleExpiry("not-a-date", now), "permanent");
  assert.equal(classifyRuleExpiry("2026-12-13T13:00:00Z", now), "active");
  assert.equal(classifyRuleExpiry("2026-12-13T11:59:59Z", now), "expired");
});

test("buildInterceptRulePayload never sends both expires_at and ttl_seconds", () => {
  const base = {
    name: "Temporary allow",
    enabled: true,
    priority: 10,
    match_target: "tool_input",
    match_type: "string",
    pattern: "nmap",
    action: "allow",
    message: "",
    timeout_enabled: false,
    timeout_seconds: 60,
    timeout_action: "deny",
  };

  const permanent = buildInterceptRulePayload({
    ...base,
    expires_at: "2026-12-14T00:00:00Z",
    ttl_mode: "permanent",
    custom_ttl_minutes: 60,
  });
  assert.equal(permanent.expires_at, null);
  assert.equal("ttl_seconds" in permanent, false);

  const preset = buildInterceptRulePayload({
    ...base,
    expires_at: "2026-12-14T00:00:00Z",
    ttl_mode: "3600",
    custom_ttl_minutes: 60,
  });
  assert.equal(preset.ttl_seconds, 3600);
  assert.equal("expires_at" in preset, false);

  const custom = buildInterceptRulePayload({
    ...base,
    expires_at: null,
    ttl_mode: "custom",
    custom_ttl_minutes: 45,
  });
  assert.equal(custom.ttl_seconds, 2700);
  assert.equal("expires_at" in custom, false);

  const keep = buildInterceptRulePayload({
    ...base,
    expires_at: "2026-12-15T00:00:00Z",
    ttl_mode: "keep",
    custom_ttl_minutes: 60,
  });
  assert.equal(keep.expires_at, "2026-12-15T00:00:00Z");
  assert.equal("ttl_seconds" in keep, false);
});
