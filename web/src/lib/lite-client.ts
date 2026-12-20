export type LiteExportFormat =
  | "sarif-evidence"
  | "sarif"
  | "redguard-json"
  | "defectdojo"
  | "jira"
  | "json";

export interface LiteExportOption {
  format: LiteExportFormat;
  label: string;
  hint: string;
}

export const LITE_EXPORT_FORMATS: LiteExportOption[] = [
  { format: "sarif-evidence", label: "SARIF + SHA-256", hint: "Evidence-hashed SARIF 2.1.0" },
  { format: "sarif", label: "SARIF", hint: "GitHub Code Scanning" },
  { format: "redguard-json", label: "RedGuard", hint: "WAF correlation bundle" },
  { format: "defectdojo", label: "DefectDojo", hint: "v2 engagement import" },
  { format: "jira", label: "Jira ADF", hint: "REST v3 ADF payload" },
  { format: "json", label: "JSON", hint: "Raw findings list" },
];

export interface LiteReadyResponse {
  ok: boolean;
  mode?: string;
  db?: string;
  sqlite_path?: string;
  sandbox_backend?: string;
  error?: string;
}

export interface LiteTask {
  id: number;
  name: string;
  goal: string;
  status: string;
}

export interface LiteFinding {
  id: number;
  task_id: number;
  name: string;
  severity: string;
  verification_status: string;
}

export interface LiteSseEvent {
  type: string;
  task_id?: number;
  state?: string;
  detail?: string;
  tier?: string;
  reason?: unknown;
  llm_enabled?: boolean;
  model?: string;
  summary?: string;
  tool?: string;
  args_preview?: string;
  seq?: number;
  id?: number;
  name?: string;
  severity?: string;
  verification_status?: string;
  asset?: string;
  spent_microusd?: number;
  budget_remaining_pct?: number | null;
  budget_alert?: string;
  findings_imported?: number;
  persisted_findings?: number;
  queued_network_targets?: number;
  ts?: string;
}

export function formatMicroUsd(microusd: number | null | undefined): string {
  const safe = typeof microusd === "number" && Number.isFinite(microusd) ? microusd : 0;
  const neg = safe < 0;
  const abs = Math.abs(safe);
  const dollars = Math.floor(abs / 1_000_000);
  const frac = Math.floor((abs % 1_000_000) / 100)
    .toString()
    .padStart(4, "0");
  return `${neg ? "-" : ""}$${dollars}.${frac}`;
}

export function parseLiteEvent(raw: string): LiteSseEvent | null {
  if (!raw || !raw.trim()) return null;
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
    const obj = parsed as Record<string, unknown>;
    if (typeof obj.type !== "string" || !obj.type.trim()) return null;
    return obj as unknown as LiteSseEvent;
  } catch {
    return null;
  }
}

export function buildLiteExportUrl(format: LiteExportFormat, taskId?: number | null): string {
  const params = new URLSearchParams({ format });
  if (typeof taskId === "number" && taskId > 0) {
    params.set("task_id", String(taskId));
  }
  return `/api/exploration/findings/export?${params.toString()}`;
}

export function severityRank(severity: string): number {
  switch (severity.trim().toLowerCase()) {
    case "critical":
      return 4;
    case "high":
      return 3;
    case "medium":
    case "moderate":
      return 2;
    case "low":
      return 1;
    default:
      return 0;
  }
}
