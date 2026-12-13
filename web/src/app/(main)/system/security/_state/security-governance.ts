import type { InterceptRuleInput, SecurityAuditFilter } from "@/lib/types";

export const ALL_SECURITY_ROLES = [
  "admin",
  "security_admin",
  "security_operator",
  "approver",
  "operator",
  "auditor",
  "viewer",
] as const;

export type SecurityRoleName = (typeof ALL_SECURITY_ROLES)[number];

export function canManageUsers(role: string | null | undefined): boolean {
  return role === "admin";
}

export function canManageEmergencyStop(role: string | null | undefined): boolean {
  return role === "admin" || role === "security_admin";
}

export function canViewAudit(role: string | null | undefined): boolean {
  return role === "admin" || role === "security_admin" || role === "auditor";
}

export function canRunSafetyLab(role: string | null | undefined): boolean {
  return role === "admin" || role === "security_admin" || role === "security_operator" || role === "auditor";
}

export function shortHash(hash: string | null | undefined, length = 12): string {
  if (!hash) return "—";
  if (hash.length <= length) return hash;
  return `${hash.slice(0, length)}…`;
}

export function buildAuditQueryParams(filter: SecurityAuditFilter = {}): string {
  const sp = new URLSearchParams();
  if (filter.task_id !== undefined && Number.isFinite(filter.task_id)) {
    sp.set("task_id", String(filter.task_id));
  }
  if (filter.trace_id?.trim()) sp.set("trace_id", filter.trace_id.trim());
  if (filter.event_type?.trim()) sp.set("event_type", filter.event_type.trim());
  if (filter.actor?.trim()) sp.set("actor", filter.actor.trim());
  if (filter.limit !== undefined && filter.limit > 0) sp.set("limit", String(filter.limit));
  return sp.toString();
}

export type RuleExpiryState = "permanent" | "active" | "expired";

export function classifyRuleExpiry(expiresAt: string | null | undefined, nowMs = Date.now()): RuleExpiryState {
  if (!expiresAt) return "permanent";
  const ts = Date.parse(expiresAt);
  if (!Number.isFinite(ts)) return "permanent";
  return ts <= nowMs ? "expired" : "active";
}

export type RuleTtlMode = "permanent" | "keep" | "3600" | "14400" | "86400" | "604800" | "custom";

export interface RuleExpiryFormSlice {
  expires_at: string | null;
  ttl_mode: RuleTtlMode;
  custom_ttl_minutes: number;
}

/**
 * Builds the backend payload for create/update intercept rule without ever sending
 * both `expires_at` and `ttl_seconds` in the same request.
 */
export function buildInterceptRulePayload<
  T extends Omit<InterceptRuleInput, "expires_at" | "ttl_seconds"> & RuleExpiryFormSlice,
>(form: T): InterceptRuleInput {
  const { expires_at, ttl_mode, custom_ttl_minutes, ...base } = form;
  if (ttl_mode === "permanent") {
    return { ...base, expires_at: null };
  }
  if (ttl_mode === "keep") {
    return { ...base, expires_at: expires_at ?? null };
  }
  if (ttl_mode === "custom") {
    const minutes = Number.isFinite(custom_ttl_minutes) ? Math.max(1, Math.round(custom_ttl_minutes)) : 60;
    return { ...base, ttl_seconds: minutes * 60 };
  }
  const presetSeconds = Number.parseInt(ttl_mode, 10);
  if (Number.isFinite(presetSeconds) && presetSeconds > 0) {
    return { ...base, ttl_seconds: presetSeconds };
  }
  return { ...base, expires_at: null };
}
