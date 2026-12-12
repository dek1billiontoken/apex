// Response & request normalization helpers bridging APEX Rust backend shapes
// and legacy/mock shapes without breaking existing consumers or tests.

import type {
  Activity,
  ArchiveBatchItem,
  Asset,
  Audit,
  CommandRecord,
  Edge,
  ExplorationNodePage,
  Finding,
  FindingAsset,
  FindingAssetNode,
  FindingAssetTree,
  FindingDeepenResponse,
  FindingGroup,
  FindingGroupsPage,
  FindingRetest,
  FindingsPage,
  IntentState,
  LLMRecordItem,
  LogLine,
  NotificationDelivery,
  SessionTokenUsage,
  TamperHook,
  TamperHooksListResp,
  Task,
  TaskArchive,
  TaskArchivePage,
  TaskGoal,
  TaskNode,
  TokenTotal,
  TokenUsage,
  TrafficExchange,
  TrafficHARExportMeta,
  TrafficResp,
  WorkspaceEntry,
  WorkspaceListing,
} from "./types";

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/**
 * Accepts either a bare JSON array (returned by many APEX Rust endpoints) or a
 * wrapped object `{ [key]: T[] }` (legacy/mock endpoints) and always returns an array.
 */
export function unwrapList<T>(raw: unknown, ...keys: string[]): T[] {
  if (Array.isArray(raw)) return raw as T[];
  if (isRecord(raw)) {
    for (const key of keys) {
      const candidate = raw[key];
      if (Array.isArray(candidate)) return candidate as T[];
    }
  }
  return [];
}

/** Convert string or number IDs to positive finite integers for Rust `Vec<i64>` handlers. */
export function toNumericIds(ids: ReadonlyArray<string | number>): number[] {
  const out: number[] = [];
  for (const id of ids) {
    const n = typeof id === "number" ? id : Number.parseInt(String(id), 10);
    if (Number.isFinite(n) && n > 0) out.push(n);
  }
  return out;
}

export function normalizeTaskList(raw: unknown): { tasks: Task[]; active: string } {
  if (Array.isArray(raw)) {
    return { tasks: raw as Task[], active: "" };
  }
  if (isRecord(raw)) {
    const tasks = Array.isArray(raw.tasks) ? (raw.tasks as Task[]) : [];
    const active =
      typeof raw.active === "string"
        ? raw.active
        : raw.active_task_id != null
          ? String(raw.active_task_id)
          : "";
    return { tasks, active };
  }
  return { tasks: [], active: "" };
}

export function normalizeActiveTask(raw: unknown): { active: string } {
  if (isRecord(raw)) {
    if (typeof raw.active === "string") return { active: raw.active };
    if (raw.active_task_id != null) return { active: String(raw.active_task_id) };
  }
  return { active: "" };
}

export function normalizeTaskGoal(raw: unknown): TaskGoal {
  if (!isRecord(raw)) {
    return { id: "", text: "", state: "open", ts: "" };
  }
  const achieved = raw.achieved === true;
  const rawState =
    typeof raw.state === "string"
      ? raw.state
      : typeof raw.status === "string"
        ? raw.status
        : undefined;
  const state = rawState ?? (achieved ? "met" : "open");
  const text =
    typeof raw.text === "string"
      ? raw.text
      : typeof raw.title === "string"
        ? raw.title
        : "";
  const vulnclass =
    typeof raw.vulnclass === "string"
      ? raw.vulnclass
      : typeof raw.vuln_class === "string"
        ? raw.vuln_class
        : typeof raw.description === "string" && raw.description
          ? raw.description
          : undefined;
  return {
    ...(raw as unknown as TaskGoal),
    id: raw.id != null ? String(raw.id) : "",
    text,
    state,
    vulnclass,
    ts: typeof raw.ts === "string" ? raw.ts : raw.ts != null ? String(raw.ts) : "",
  };
}

export function normalizeTaskGoals(raw: unknown): TaskGoal[] {
  return unwrapList<unknown>(raw, "goals", "items").map(normalizeTaskGoal);
}

export function normalizeFinding(raw: unknown): Finding {
  if (!isRecord(raw)) return raw as Finding;
  const vulnclass =
    typeof raw.vulnclass === "string"
      ? raw.vulnclass
      : typeof raw.vuln_class === "string"
        ? raw.vuln_class
        : undefined;
  if (vulnclass !== undefined && raw.vulnclass === undefined) {
    return { ...(raw as unknown as Finding), vulnclass };
  }
  return raw as unknown as Finding;
}

export function normalizeFindingsPage(raw: unknown, page = 1, pageSize = 20): FindingsPage {
  if (Array.isArray(raw)) {
    const items = raw.map(normalizeFinding);
    return { items, total: items.length, page, page_size: pageSize };
  }
  if (isRecord(raw)) {
    const items = unwrapList<unknown>(raw, "items", "findings").map(normalizeFinding);
    const total = typeof raw.total === "number" ? raw.total : items.length;
    const resolvedPage = typeof raw.page === "number" ? raw.page : page;
    const resolvedSize = typeof raw.page_size === "number" ? raw.page_size : pageSize;
    return { items, total, page: resolvedPage, page_size: resolvedSize };
  }
  return { items: [], total: 0, page, page_size: pageSize };
}

export function normalizeFindingGroupsPage(raw: unknown, page = 1, pageSize = 20): FindingGroupsPage {
  if (isRecord(raw)) {
    const items = unwrapList<FindingGroup>(raw, "items", "groups");
    const total = typeof raw.total === "number" ? raw.total : items.length;
    const findingTotal =
      typeof raw.finding_total === "number"
        ? raw.finding_total
        : items.reduce((sum, g) => sum + (typeof g.count === "number" ? g.count : 0), 0);
    const resolvedPage = typeof raw.page === "number" ? raw.page : page;
    const resolvedSize = typeof raw.page_size === "number" ? raw.page_size : pageSize;
    return { items, total, finding_total: findingTotal, page: resolvedPage, page_size: resolvedSize };
  }
  return { items: [], total: 0, finding_total: 0, page, page_size: pageSize };
}

export function normalizeFindingAssetTree(raw: unknown): FindingAssetTree {
  if (Array.isArray(raw)) {
    const nodes = raw as FindingAssetNode[];
    return { nodes, finding_total: nodes.length, truncated: false };
  }
  if (isRecord(raw)) {
    const nodes = unwrapList<FindingAssetNode>(raw, "nodes", "items");
    const findingTotal = typeof raw.finding_total === "number" ? raw.finding_total : nodes.length;
    const truncated = Boolean(raw.truncated);
    return { nodes, finding_total: findingTotal, truncated };
  }
  return { nodes: [], finding_total: 0, truncated: false };
}

export function normalizeStartFindingRetest(raw: unknown): { retest: FindingRetest; created: boolean } {
  if (isRecord(raw)) {
    const created = typeof raw.created === "boolean" ? raw.created : raw.reused === true ? false : true;
    return {
      retest: raw.retest as FindingRetest,
      created,
    };
  }
  return raw as { retest: FindingRetest; created: boolean };
}

export function normalizeDeepenFinding(raw: unknown): FindingDeepenResponse {
  if (isRecord(raw)) {
    return {
      intent_id: raw.intent_id != null ? String(raw.intent_id) : "",
      task_id: raw.task_id != null ? String(raw.task_id) : "",
      state: (typeof raw.state === "string" ? raw.state : "open") as IntentState,
      queued: typeof raw.queued === "boolean" ? raw.queued : raw.ok === true,
    };
  }
  return raw as FindingDeepenResponse;
}

export function normalizeActivityResp(raw: unknown): { items: Activity[]; cursor: number } {
  if (Array.isArray(raw)) {
    const items = raw as Activity[];
    const cursor = items.reduce((max, a) => (typeof a.seq === "number" && a.seq > max ? a.seq : max), 0);
    return { items, cursor };
  }
  if (isRecord(raw)) {
    const items = unwrapList<Activity>(raw, "items");
    const cursor =
      typeof raw.cursor === "number"
        ? raw.cursor
        : items.reduce((max, a) => (typeof a.seq === "number" && a.seq > max ? a.seq : max), 0);
    return { items, cursor };
  }
  return { items: [], cursor: 0 };
}

export function normalizeActivityHistoryResp(
  raw: unknown,
  limit = 200,
): { items: Activity[]; snapshotCursor: number; earliestCursor: number; hasMore: boolean } {
  if (Array.isArray(raw)) {
    const items = raw as Activity[];
    let snapshotCursor = 0;
    let earliestCursor = 0;
    for (const a of items) {
      if (typeof a.seq === "number") {
        if (a.seq > snapshotCursor) snapshotCursor = a.seq;
        if (earliestCursor === 0 || a.seq < earliestCursor) earliestCursor = a.seq;
      }
    }
    return { items, snapshotCursor, earliestCursor, hasMore: items.length >= limit };
  }
  if (isRecord(raw)) {
    const items = unwrapList<Activity>(raw, "items");
    const snapshotCursor = typeof raw.snapshot_cursor === "number" ? raw.snapshot_cursor : 0;
    const earliestCursor = typeof raw.earliest_cursor === "number" ? raw.earliest_cursor : 0;
    const hasMore = Boolean(raw.has_more);
    return { items, snapshotCursor, earliestCursor, hasMore };
  }
  return { items: [], snapshotCursor: 0, earliestCursor: 0, hasMore: false };
}

/**
 * Parses an SSE frame from `/api/exploration/activity/stream`.
 * Supports both direct `Activity` JSON (legacy) and APEX Rust's `{ task_id, activity }`
 * envelope, filtering out frames belonging to a different task when `taskId` is provided.
 */
export function unwrapActivitySSEFrame(rawData: string, taskId?: string): Activity | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawData);
  } catch {
    return null;
  }
  if (!isRecord(parsed)) return null;
  if (taskId && parsed.task_id != null && String(parsed.task_id) !== String(taskId)) {
    return null;
  }
  if (isRecord(parsed.activity)) {
    const inner = parsed.activity;
    if (taskId && inner.task_id != null && String(inner.task_id) !== String(taskId)) {
      return null;
    }
    return inner as unknown as Activity;
  }
  if (typeof parsed.kind === "string" || typeof parsed.seq === "number") {
    return parsed as unknown as Activity;
  }
  return null;
}

export function normalizeExplorationNodesPage(raw: unknown, page = 1, size = 20): ExplorationNodePage {
  if (Array.isArray(raw)) {
    const items = raw as TaskNode[];
    return { items, total: items.length, page, size, edges: [], refs: {}, assets: {} };
  }
  if (isRecord(raw)) {
    const items = unwrapList<TaskNode>(raw, "items", "nodes");
    return {
      items,
      total: typeof raw.total === "number" ? raw.total : items.length,
      page: typeof raw.page === "number" ? raw.page : page,
      size: typeof raw.size === "number" ? raw.size : size,
      edges: unwrapList<Edge>(raw.edges),
      refs: isRecord(raw.refs) ? (raw.refs as Record<string, TaskNode>) : {},
      assets: isRecord(raw.assets) ? (raw.assets as Record<string, FindingAsset[]>) : {},
    };
  }
  return { items: [], total: 0, page, size, edges: [], refs: {}, assets: {} };
}

export function normalizeIntentsPage(raw: unknown, limit = 300): { items: TaskNode[]; hasMore: boolean } {
  if (Array.isArray(raw)) {
    const items = raw as TaskNode[];
    return { items, hasMore: items.length >= limit };
  }
  if (isRecord(raw)) {
    const items = unwrapList<TaskNode>(raw, "items", "intents");
    return { items, hasMore: Boolean(raw.has_more) };
  }
  return { items: [], hasMore: false };
}

export function normalizeMainSessions(
  raw: unknown,
): { sessions: { seq: number; created_at: string }[]; current: number } {
  if (Array.isArray(raw)) {
    const sessions = raw as { seq: number; created_at: string }[];
    const current = sessions.reduce((max, s) => (typeof s.seq === "number" && s.seq > max ? s.seq : max), 0);
    return { sessions, current };
  }
  if (isRecord(raw)) {
    const sessions = unwrapList<{ seq: number; created_at: string }>(raw, "sessions", "items");
    const current = typeof raw.current === "number" ? raw.current : 0;
    return { sessions, current };
  }
  return { sessions: [], current: 0 };
}

export function normalizeTokenStats(raw: unknown): {
  workers: TokenUsage[];
  sessions: SessionTokenUsage[];
  total: TokenTotal;
} {
  const emptyTotal: TokenTotal = {
    input_tokens: 0,
    output_tokens: 0,
    cache_read_tokens: 0,
    cache_write_tokens: 0,
  };
  if (isRecord(raw)) {
    const workers = unwrapList<TokenUsage>(raw, "workers", "by_worker");
    const sessions = unwrapList<SessionTokenUsage>(raw, "sessions");
    const total = isRecord(raw.total) ? ({ ...emptyTotal, ...raw.total } as TokenTotal) : emptyTotal;
    return { workers, sessions, total };
  }
  return { workers: [], sessions: [], total: emptyTotal };
}

export function normalizeAudit(raw: unknown): Audit {
  if (Array.isArray(raw)) {
    return { entries: raw as Audit["entries"], attributions: {} };
  }
  if (isRecord(raw)) {
    return {
      entries: unwrapList<NonNullable<Audit["entries"]>[number]>(raw, "entries", "items"),
      attributions: isRecord(raw.attributions) ? (raw.attributions as Record<string, number>) : {},
    };
  }
  return { entries: [], attributions: {} };
}

export function normalizeGC(raw: unknown): { removed: number } {
  if (isRecord(raw)) {
    if (typeof raw.removed === "number") return { removed: raw.removed };
    if (typeof raw.expired_sessions_deleted === "number") return { removed: raw.expired_sessions_deleted };
  }
  return { removed: 0 };
}

export function normalizeAssetsList(raw: unknown): { assets: Asset[]; total: number } {
  if (Array.isArray(raw)) {
    const assets = raw as Asset[];
    return { assets, total: assets.length };
  }
  if (isRecord(raw)) {
    const assets = unwrapList<Asset>(raw, "assets", "items");
    const total =
      typeof raw.total === "number"
        ? raw.total
        : typeof raw.count === "number"
          ? raw.count
          : assets.length;
    return { assets, total };
  }
  return { assets: [], total: 0 };
}

export function normalizeWorkspaceListing(raw: unknown, dirPath = ""): WorkspaceListing {
  const basePath = isRecord(raw) && typeof raw.path === "string" ? raw.path : dirPath;
  const rawEntries = unwrapList<unknown>(raw, "entries", "items");
  const cleanBase = basePath.replace(/^\/+|\/+$/g, "");
  const entries: WorkspaceEntry[] = rawEntries.map((item) => {
    if (!isRecord(item)) {
      return { name: "", path: "", dir: false, size: 0, mtime: "" };
    }
    const name = typeof item.name === "string" ? item.name : "";
    const entryPath =
      typeof item.path === "string" && item.path ? item.path : cleanBase ? `${cleanBase}/${name}` : name;
    const dir = typeof item.dir === "boolean" ? item.dir : Boolean(item.is_dir);
    const size = typeof item.size === "number" ? item.size : 0;
    const mtime = typeof item.mtime === "string" ? item.mtime : "";
    return { name, path: entryPath, dir, size, mtime };
  });
  return { path: basePath, entries };
}

export function normalizeTrafficResp(raw: unknown): TrafficResp {
  if (isRecord(raw)) {
    const exchanges = unwrapList<TrafficExchange>(raw, "exchanges", "items");
    return {
      ...(raw as unknown as TrafficResp),
      enabled: typeof raw.enabled === "boolean" ? raw.enabled : true,
      exchanges,
      total: typeof raw.total === "number" ? raw.total : exchanges.length,
    };
  }
  if (Array.isArray(raw)) {
    const exchanges = raw as TrafficExchange[];
    return { enabled: true, exchanges, total: exchanges.length };
  }
  return { enabled: false, exchanges: [], total: 0 };
}

export function normalizeTrafficHooksResp(raw: unknown): TamperHooksListResp {
  if (Array.isArray(raw)) {
    return { hooks: raw as TamperHook[], enabled_by_env: false };
  }
  if (isRecord(raw)) {
    return {
      hooks: unwrapList<TamperHook>(raw, "hooks", "items"),
      enabled_by_env: Boolean(raw.enabled_by_env),
    };
  }
  return { hooks: [], enabled_by_env: false };
}

export function normalizeNotifyDeliveries(
  raw: unknown,
  page = 1,
  pageSize = 50,
): { deliveries: NotificationDelivery[]; total: number; page: number; page_size: number } {
  if (Array.isArray(raw)) {
    const deliveries = raw as NotificationDelivery[];
    return { deliveries, total: deliveries.length, page, page_size: pageSize };
  }
  if (isRecord(raw)) {
    const deliveries = unwrapList<NotificationDelivery>(raw, "deliveries", "items");
    return {
      deliveries,
      total: typeof raw.total === "number" ? raw.total : deliveries.length,
      page: typeof raw.page === "number" ? raw.page : page,
      page_size: typeof raw.page_size === "number" ? raw.page_size : pageSize,
    };
  }
  return { deliveries: [], total: 0, page, page_size: pageSize };
}

export function normalizeLLMRecordsResp(raw: unknown): { records: LLMRecordItem[]; total: number } {
  if (Array.isArray(raw)) {
    const records = raw as LLMRecordItem[];
    return { records, total: records.length };
  }
  if (isRecord(raw)) {
    const records = unwrapList<LLMRecordItem>(raw, "records", "items");
    return {
      records,
      total: typeof raw.total === "number" ? raw.total : records.length,
    };
  }
  return { records: [], total: 0 };
}

export function normalizeDetectPython(raw: unknown): { python_interpreter: string } {
  if (isRecord(raw)) {
    if (typeof raw.python_interpreter === "string") {
      return { python_interpreter: raw.python_interpreter };
    }
    if (typeof raw.python === "string") {
      return { python_interpreter: raw.python };
    }
  }
  return { python_interpreter: "" };
}

export function normalizeCommandsResp(raw: unknown): { commands: CommandRecord[]; total: number } {
  if (Array.isArray(raw)) {
    const commands = raw as CommandRecord[];
    return { commands, total: commands.length };
  }
  if (isRecord(raw)) {
    const commands = unwrapList<CommandRecord>(raw, "commands", "items");
    return {
      commands,
      total: typeof raw.total === "number" ? raw.total : commands.length,
    };
  }
  return { commands: [], total: 0 };
}

export function normalizeLogsHistory(raw: unknown, limit = 200): { items: LogLine[]; has_more: boolean } {
  if (Array.isArray(raw)) {
    const items = raw as LogLine[];
    return { items, has_more: items.length >= limit };
  }
  if (isRecord(raw)) {
    const items = unwrapList<LogLine>(raw, "items", "logs");
    return { items, has_more: Boolean(raw.has_more) };
  }
  return { items: [], has_more: false };
}

export function normalizeTaskArchivesPage(raw: unknown, page = 1, size = 20): TaskArchivePage {
  if (Array.isArray(raw)) {
    const items = raw as TaskArchive[];
    return { items, total: items.length, page, size };
  }
  if (isRecord(raw)) {
    const items = unwrapList<TaskArchive>(raw, "items", "archives");
    return {
      items,
      total: typeof raw.total === "number" ? raw.total : items.length,
      page: typeof raw.page === "number" ? raw.page : page,
      size: typeof raw.size === "number" ? raw.size : size,
    };
  }
  return { items: [], total: 0, page, size };
}

export function normalizeArchiveBatch(raw: unknown): { items: ArchiveBatchItem[] } {
  return { items: unwrapList<ArchiveBatchItem>(raw, "items") };
}

export function normalizeChangePasswordResp(raw: unknown): { ok: boolean; token?: string } {
  if (isRecord(raw)) {
    const token = typeof raw.token === "string" && raw.token ? raw.token : undefined;
    const ok = typeof raw.ok === "boolean" ? raw.ok : Boolean(token);
    return token ? { ok, token } : { ok };
  }
  return { ok: false };
}

export function normalizeHARExportHeaders(getHeader: (name: string) => string | null): TrafficHARExportMeta {
  const pick = (apexName: string, legacyName: string): string | null =>
    getHeader(apexName) ?? getHeader(legacyName);
  const exported = Number(pick("X-APEX-HAR-Exported", "X-ARTEX-HAR-Exported") ?? "0") || 0;
  const matched = Number(pick("X-APEX-HAR-Matched", "X-ARTEX-HAR-Matched") ?? "0") || 0;
  const truncated = pick("X-APEX-HAR-Truncated", "X-ARTEX-HAR-Truncated") === "true";
  const truncatedReason = pick("X-APEX-HAR-Truncated-Reason", "X-ARTEX-HAR-Truncated-Reason") ?? undefined;
  return { exported, matched, truncated, truncatedReason };
}
