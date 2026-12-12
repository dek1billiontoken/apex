import assert from "node:assert/strict";
import { test } from "node:test";

import {
  normalizeActiveTask,
  normalizeActivityHistoryResp,
  normalizeActivityResp,
  normalizeArchiveBatch,
  normalizeAssetsList,
  normalizeAudit,
  normalizeChangePasswordResp,
  normalizeCommandsResp,
  normalizeDeepenFinding,
  normalizeDetectPython,
  normalizeExplorationNodesPage,
  normalizeFinding,
  normalizeFindingAssetTree,
  normalizeFindingGroupsPage,
  normalizeFindingsPage,
  normalizeGC,
  normalizeHARExportHeaders,
  normalizeIntentsPage,
  normalizeLLMRecordsResp,
  normalizeLogsHistory,
  normalizeMainSessions,
  normalizeNotifyDeliveries,
  normalizeStartFindingRetest,
  normalizeTaskArchivesPage,
  normalizeTaskGoal,
  normalizeTaskGoals,
  normalizeTaskList,
  normalizeTokenStats,
  normalizeTrafficHooksResp,
  normalizeTrafficResp,
  normalizeWorkspaceListing,
  toNumericIds,
  unwrapActivitySSEFrame,
  unwrapList,
} from "./api-compat.ts";

test("unwrapList handles bare arrays, wrapped keys, null, and malformed values", () => {
  assert.deepEqual(unwrapList([1, 2], "items"), [1, 2]);
  assert.deepEqual(unwrapList({ agents: [{ key: "main" }] }, "agents"), [{ key: "main" }]);
  assert.deepEqual(unwrapList({ items: ["a"] }, "records", "items"), ["a"]);
  assert.deepEqual(unwrapList({ agents: null }, "agents"), []);
  assert.deepEqual(unwrapList(null, "agents"), []);
});

test("toNumericIds extracts positive integers and drops invalid values", () => {
  assert.deepEqual(toNumericIds(["12", 34, "0", "-5", "abc"]), [12, 34]);
});

test("normalizeTaskList and normalizeActiveTask support both Rust and legacy payloads", () => {
  const bare = normalizeTaskList([{ id: "7", goal: "test" }]);
  assert.equal(bare.tasks.length, 1);
  assert.equal(bare.active, "");

  const wrapped = normalizeTaskList({ tasks: [{ id: "7" }], active_task_id: 7 });
  assert.equal(wrapped.active, "7");

  assert.deepEqual(normalizeActiveTask({ active_task_id: 42 }), { active: "42" });
  assert.deepEqual(normalizeActiveTask({ active: "9" }), { active: "9" });
  assert.deepEqual(normalizeActiveTask({ active_task_id: null }), { active: "" });
});

test("normalizeTaskGoals maps Rust title/status/achieved/description fields to TaskGoal", () => {
  const goals = normalizeTaskGoals([
    { id: 3, title: "Find SQLi", status: "open", achieved: false, description: "sqli" },
    { id: 4, title: "Auth bypass", achieved: true },
  ]);
  assert.equal(goals.length, 2);
  assert.equal(goals[0].id, "3");
  assert.equal(goals[0].text, "Find SQLi");
  assert.equal(goals[0].state, "open");
  assert.equal(goals[0].vulnclass, "sqli");
  assert.equal(goals[1].state, "met");

  const legacy = normalizeTaskGoal({ id: "g1", text: "Check IDOR", state: "open", vulnclass: "idor", ts: "2026-01-01" });
  assert.equal(legacy.text, "Check IDOR");
  assert.equal(legacy.vulnclass, "idor");
});

test("normalizeFinding and findings paging/groups/tree/retests/deepen handle Rust shapes", () => {
  const f = normalizeFinding({ id: 1, name: "SQLi", vuln_class: "sqli", severity: "high" });
  assert.equal(f.vulnclass, "sqli");

  const page = normalizeFindingsPage([{ id: 1, name: "XSS", vuln_class: "xss" }], 2, 25);
  assert.equal(page.total, 1);
  assert.equal(page.page, 2);
  assert.equal(page.page_size, 25);
  assert.equal(page.items[0].vulnclass, "xss");

  const groups = normalizeFindingGroupsPage(
    { groups: [{ task_id: 1, count: 3, critical: 1, high: 2, medium: 0, low: 0 }], total: 1, page_size: 20 },
    1,
    20,
  );
  assert.equal(groups.items.length, 1);
  assert.equal(groups.finding_total, 3);

  const tree = normalizeFindingAssetTree({ items: [{ key: "host:example.com", count: 2 }] });
  assert.equal(tree.nodes.length, 1);
  assert.equal(tree.finding_total, 1);

  assert.equal(normalizeStartFindingRetest({ retest: { id: 5 }, reused: true }).created, false);
  assert.equal(normalizeStartFindingRetest({ retest: { id: 6 }, reused: false }).created, true);
  assert.equal(normalizeStartFindingRetest({ retest: { id: 7 }, created: true }).created, true);

  const deepen = normalizeDeepenFinding({ ok: true, intent_id: 99 });
  assert.equal(deepen.intent_id, "99");
  assert.equal(deepen.queued, true);
});

test("unwrapActivitySSEFrame unwraps Rust { task_id, activity } frames and filters foreign tasks", () => {
  const wrapped = JSON.stringify({
    task_id: 42,
    activity: { seq: 10, kind: "text", worker: "main", summary: "hello" },
  });
  const matched = unwrapActivitySSEFrame(wrapped, "42");
  assert.ok(matched);
  assert.equal(matched.seq, 10);
  assert.equal(matched.summary, "hello");

  assert.equal(unwrapActivitySSEFrame(wrapped, "99"), null);

  const direct = JSON.stringify({ seq: 11, kind: "tool_call", worker: "worker-1", summary: "bash" });
  const directRes = unwrapActivitySSEFrame(direct, "42");
  assert.ok(directRes);
  assert.equal(directRes.seq, 11);

  assert.equal(unwrapActivitySSEFrame("not-json", "42"), null);
});

test("activity, nodes, intents, main sessions, tokenStats, audit, gc normalizers handle Rust shapes", () => {
  const act = normalizeActivityResp([{ seq: 5 }, { seq: 12 }]);
  assert.equal(act.cursor, 12);

  const hist = normalizeActivityHistoryResp([{ seq: 3 }, { seq: 8 }], 2);
  assert.equal(hist.snapshotCursor, 8);
  assert.equal(hist.earliestCursor, 3);
  assert.equal(hist.hasMore, true);

  const nodes = normalizeExplorationNodesPage([{ id: "n1" }], 1, 20);
  assert.equal(nodes.items.length, 1);
  assert.deepEqual(nodes.edges, []);

  const intents = normalizeIntentsPage([{ id: "i1" }], 50);
  assert.equal(intents.hasMore, false);

  const ms = normalizeMainSessions([{ seq: 1, created_at: "t1" }, { seq: 2, created_at: "t2" }]);
  assert.equal(ms.current, 2);

  const tokens = normalizeTokenStats({
    total: { input_tokens: 100, output_tokens: 50 },
    by_worker: [{ worker: "main", input_tokens: 100, output_tokens: 50 }],
  });
  assert.equal(tokens.workers.length, 1);
  assert.equal(tokens.total.input_tokens, 100);
  assert.equal(tokens.total.cache_read_tokens, 0);

  const audit = normalizeAudit([]);
  assert.deepEqual(audit, { entries: [], attributions: {} });

  assert.deepEqual(normalizeGC({ expired_sessions_deleted: 4 }), { removed: 4 });
  assert.deepEqual(normalizeGC({ removed: 2 }), { removed: 2 });
});

test("assets, workspace, traffic, hooks, notify, llmRecords, python, commands, logs, archives normalizers", () => {
  const assets = normalizeAssetsList([{ id: 1, value: "example.com" }]);
  assert.equal(assets.total, 1);
  assert.equal(assets.assets.length, 1);

  const ws = normalizeWorkspaceListing([{ name: "reports", is_dir: true, size: 0 }, { name: "a.txt", is_dir: false, size: 12 }], "task-1");
  assert.equal(ws.path, "task-1");
  assert.equal(ws.entries[0].dir, true);
  assert.equal(ws.entries[0].path, "task-1/reports");
  assert.equal(ws.entries[1].dir, false);
  assert.equal(ws.entries[1].size, 12);

  const traffic = normalizeTrafficResp({ items: [{ id: "e1", host: "example.com" }], total: 1 });
  assert.equal(traffic.enabled, true);
  assert.equal(traffic.exchanges?.length, 1);

  const hooks = normalizeTrafficHooksResp([{ id: 1, name: "h1" }]);
  assert.equal(hooks.hooks.length, 1);
  assert.equal(hooks.enabled_by_env, false);

  const deliveries = normalizeNotifyDeliveries({ items: [{ id: 1 }], total: 1 }, 1, 50);
  assert.equal(deliveries.deliveries.length, 1);

  const llm = normalizeLLMRecordsResp({ items: [{ id: 10 }], total: 1 });
  assert.equal(llm.records.length, 1);

  assert.deepEqual(normalizeDetectPython({ available: true, python: "/usr/bin/python3", version: "3.12" }), {
    python_interpreter: "/usr/bin/python3",
  });

  const cmds = normalizeCommandsResp([{ id: 1, tool: "bash" }]);
  assert.equal(cmds.total, 1);

  const logs = normalizeLogsHistory([{ seq: 1, text: "line" }], 200);
  assert.equal(logs.items.length, 1);
  assert.equal(logs.has_more, false);

  const archives = normalizeTaskArchivesPage([{ id: 1 }], 1, 20);
  assert.equal(archives.items.length, 1);

  const batch = normalizeArchiveBatch([{ id: "1", ok: true }]);
  assert.equal(batch.items.length, 1);
});

test("normalizeChangePasswordResp handles both Rust { token } and legacy { ok }", () => {
  assert.deepEqual(normalizeChangePasswordResp({ token: "jwt.new.token" }), {
    ok: true,
    token: "jwt.new.token",
  });
  assert.deepEqual(normalizeChangePasswordResp({ ok: true }), { ok: true });
});

test("normalizeHARExportHeaders prefers X-APEX-HAR-* and falls back to X-ARTEX-HAR-*", () => {
  const legacyHeaders = new Map([
    ["X-ARTEX-HAR-Exported", "15"],
    ["X-ARTEX-HAR-Matched", "20"],
    ["X-ARTEX-HAR-Truncated", "true"],
    ["X-ARTEX-HAR-Truncated-Reason", "max_entries"],
  ]);
  assert.deepEqual(
    normalizeHARExportHeaders((k) => legacyHeaders.get(k) ?? null),
    { exported: 15, matched: 20, truncated: true, truncatedReason: "max_entries" },
  );

  const apexHeaders = new Map([
    ["X-APEX-HAR-Exported", "5"],
    ["X-APEX-HAR-Matched", "5"],
    ["X-APEX-HAR-Truncated", "false"],
  ]);
  assert.deepEqual(
    normalizeHARExportHeaders((k) => apexHeaders.get(k) ?? null),
    { exported: 5, matched: 5, truncated: false, truncatedReason: undefined },
  );
});
