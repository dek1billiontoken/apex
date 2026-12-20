"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  CheckCircle2,
  Download,
  Play,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Upload,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { openSSE } from "@/lib/api";
import { apiFetch } from "@/lib/api-fetch";
import type { SSEStream } from "@/lib/sse";
import {
  buildLiteExportUrl,
  formatMicroUsd,
  LITE_EXPORT_FORMATS,
  type LiteFinding,
  type LiteReadyResponse,
  type LiteSseEvent,
  type LiteTask,
  parseLiteEvent,
  severityRank,
} from "@/lib/lite-client";

const SEVERITY_VARIANT: Record<string, "destructive" | "default" | "secondary" | "outline"> = {
  critical: "destructive",
  high: "destructive",
  medium: "default",
  low: "secondary",
  info: "outline",
};

export default function LiteConsolePage() {
  const [ready, setReady] = useState<LiteReadyResponse | null>(null);
  const [tasks, setTasks] = useState<LiteTask[]>([]);
  const [selectedTaskId, setSelectedTaskId] = useState<number | null>(null);
  const [findings, setFindings] = useState<LiteFinding[]>([]);
  const [events, setEvents] = useState<LiteSseEvent[]>([]);
  const [sseConnected, setSseConnected] = useState(false);

  const [name, setName] = useState("lite-audit");
  const [goal, setGoal] = useState("Verify security headers, cookies, and exposed metadata");
  const [target, setTarget] = useState("http://127.0.0.1:8080");
  const [reddogText, setReddogText] = useState("");
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const [plannerTier, setPlannerTier] = useState<string>("deterministic");
  const [llmEnabled, setLlmEnabled] = useState<boolean>(false);
  const [spentMicroUsd, setSpentMicroUsd] = useState<number>(0);
  const [budgetAlert, setBudgetAlert] = useState<string>("ok");
  const [llmSummary, setLlmSummary] = useState<string | null>(null);

  const esRef = useRef<SSEStream | null>(null);

  const loadReady = useCallback(async () => {
    try {
      const res = await apiFetch("/api/ready");
      const data = (await res.json()) as LiteReadyResponse;
      setReady(data);
    } catch {
      setReady({ ok: false, error: "Server unreachable" });
    }
  }, []);

  const loadTasks = useCallback(async () => {
    try {
      const res = await apiFetch("/api/tasks");
      if (!res.ok) return;
      const data = (await res.json()) as { tasks?: LiteTask[] };
      const list = Array.isArray(data.tasks) ? data.tasks : [];
      setTasks(list);
      setSelectedTaskId((prev) => prev ?? list[0]?.id ?? null);
    } catch {
      // Ignore transient network errors
    }
  }, []);

  const loadFindings = useCallback(async (taskId: number | null) => {
    if (!taskId) {
      setFindings([]);
      return;
    }
    try {
      const res = await apiFetch(`/api/tasks/${taskId}/findings`);
      if (!res.ok) return;
      const data = (await res.json()) as { findings?: LiteFinding[] };
      const list = Array.isArray(data.findings) ? data.findings : [];
      setFindings(list);
    } catch {
      // Ignore transient network errors
    }
  }, []);

  useEffect(() => {
    void loadReady();
    void loadTasks();
  }, [loadReady, loadTasks]);

  useEffect(() => {
    if (!selectedTaskId) return;
    void loadFindings(selectedTaskId);
    setEvents([]);
    setLlmSummary(null);

    if (esRef.current) {
      esRef.current.close();
      esRef.current = null;
    }

    const es = openSSE(`/api/tasks/${selectedTaskId}/events`);
    esRef.current = es;
    es.onopen = () => setSseConnected(true);
    es.onerror = () => setSseConnected(false);
    es.onmessage = (msg) => {
      const ev = parseLiteEvent(msg.data);
      if (!ev) return;
      setEvents((prev) => [ev, ...prev].slice(0, 80));

      if (ev.tier) setPlannerTier(ev.tier);
      if (typeof ev.llm_enabled === "boolean") setLlmEnabled(ev.llm_enabled);
      if (typeof ev.spent_microusd === "number") setSpentMicroUsd(ev.spent_microusd);
      if (typeof ev.budget_alert === "string") setBudgetAlert(ev.budget_alert);
      if (ev.type === "llm_plan" && typeof ev.summary === "string") {
        setLlmSummary(ev.summary);
      }
      if (ev.type === "finding" || ev.type === "reddog_imported") {
        void loadFindings(selectedTaskId);
      }
      if (ev.type === "status") {
        void loadTasks();
        void loadFindings(selectedTaskId);
      }
    };

    return () => {
      es.close();
      esRef.current = null;
      setSseConnected(false);
    };
  }, [selectedTaskId, loadFindings, loadTasks]);

  const handleLaunchRun = async () => {
    if (!target.trim()) return;
    setBusy(true);
    setStatusMessage(null);
    try {
      const createRes = await apiFetch("/api/tasks", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ name: name.trim() || "lite-audit", goal: goal.trim() }),
      });
      if (!createRes.ok) {
        setStatusMessage(`Failed to create task (HTTP ${createRes.status})`);
        return;
      }
      const created = (await createRes.json()) as { id?: number; task_id?: number };
      const taskId = created.id ?? created.task_id;
      if (!taskId) {
        setStatusMessage("Task creation response did not include an id.");
        return;
      }

      await apiFetch(`/api/tasks/${taskId}/scope`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ kind: "url", value: target.trim(), note: "lite-console" }),
      });

      const runRes = await apiFetch(`/api/tasks/${taskId}/run`, { method: "POST" });
      if (!runRes.ok && runRes.status !== 202) {
        setStatusMessage(`Created task #${taskId}, but failed to start runner (HTTP ${runRes.status})`);
      } else {
        setStatusMessage(`Started autonomous Lite run for task #${taskId}.`);
      }
      setSelectedTaskId(taskId);
      await loadTasks();
    } catch (err) {
      setStatusMessage(err instanceof Error ? err.message : "Failed to launch Lite run.");
    } finally {
      setBusy(false);
    }
  };

  const handleImportReddog = async () => {
    if (!selectedTaskId || !reddogText.trim()) return;
    setBusy(true);
    setStatusMessage(null);
    try {
      const res = await apiFetch(`/api/tasks/${selectedTaskId}/import/reddog`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: reddogText,
      });
      if (!res.ok) {
        setStatusMessage(`Reddog import failed (HTTP ${res.status})`);
        return;
      }
      const data = (await res.json()) as {
        persisted_findings?: number;
        queued_network_targets?: number;
      };
      setStatusMessage(
        `Imported ${data.persisted_findings ?? 0} reddog finding(s); queued ${data.queued_network_targets ?? 0} network target(s) for verification.`,
      );
      setReddogText("");
      await loadFindings(selectedTaskId);
    } catch (err) {
      setStatusMessage(err instanceof Error ? err.message : "Reddog import failed.");
    } finally {
      setBusy(false);
    }
  };

  const sortedFindings = useMemo(
    () =>
      [...findings].sort(
        (a, b) => severityRank(b.severity) - severityRank(a.severity) || a.id - b.id,
      ),
    [findings],
  );

  const verifiedCount = sortedFindings.filter((f) => f.verification_status === "verified").length;

  return (
    <div className="mx-auto flex w-full max-w-6xl flex-col gap-6 p-4 md:p-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">APEX Lite Console</h1>
          <p className="text-muted-foreground text-sm">
            Zero-DB SQLite runner, live SSE telemetry, CostLedger meter, Reddog ingest, and
            evidence-backed exports.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Badge variant={ready?.ok ? "default" : "destructive"}>
            {ready?.ok ? `Ready (${ready.mode ?? "server"})` : "Offline"}
          </Badge>
          {ready?.db && <Badge variant="secondary">DB: {ready.db}</Badge>}
          {ready?.sandbox_backend && (
            <Badge variant="outline">Sandbox: {ready.sandbox_backend}</Badge>
          )}
          <Badge variant={sseConnected ? "default" : "outline"}>
            <Activity className="mr-1 h-3 w-3" />
            {sseConnected ? "SSE Live" : "SSE Idle"}
          </Badge>
          <Button
            variant="outline"
            size="sm"
            onClick={() => {
              void loadReady();
              void loadTasks();
              void loadFindings(selectedTaskId);
            }}
          >
            <RefreshCw className="mr-1 h-3.5 w-3.5" />
            Refresh
          </Button>
        </div>
      </div>

      {/* CostLedger & Planner Summary */}
      <div className="grid gap-4 md:grid-cols-4">
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Planner Tier</CardDescription>
            <CardTitle className="text-lg capitalize">{plannerTier}</CardTitle>
          </CardHeader>
          <CardContent>
            <Badge variant={llmEnabled ? "default" : "secondary"}>
              <Sparkles className="mr-1 h-3 w-3" />
              {llmEnabled ? "LLM-assisted" : "Deterministic"}
            </Badge>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>CostLedger Spent</CardDescription>
            <CardTitle className="font-mono text-lg">{formatMicroUsd(spentMicroUsd)}</CardTitle>
          </CardHeader>
          <CardContent>
            <Badge variant={budgetAlert === "ok" ? "outline" : "destructive"}>
              Alert: {budgetAlert}
            </Badge>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Findings (Task #{selectedTaskId ?? "-"})</CardDescription>
            <CardTitle className="text-lg">{sortedFindings.length}</CardTitle>
          </CardHeader>
          <CardContent>
            <span className="text-muted-foreground text-xs">{verifiedCount} verified</span>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Total Tasks</CardDescription>
            <CardTitle className="text-lg">{tasks.length}</CardTitle>
          </CardHeader>
          <CardContent>
            <span className="text-muted-foreground text-xs">{events.length} SSE event(s)</span>
          </CardContent>
        </Card>
      </div>

      {llmSummary && (
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="flex items-center gap-2 text-sm">
              <Sparkles className="h-4 w-4" />
              LLM Priority Plan
            </CardTitle>
          </CardHeader>
          <CardContent>
            <p className="text-sm">{llmSummary}</p>
          </CardContent>
        </Card>
      )}

      {statusMessage && (
        <div className="bg-muted rounded-md border px-3 py-2 text-sm">{statusMessage}</div>
      )}

      {/* Launch Form + Export Bar */}
      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Launch Autonomous Lite Run</CardTitle>
            <CardDescription>
              Creates a task, registers the authorized scope, and triggers{" "}
              <code>POST /api/tasks/&#123;id&#125;/run</code>.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <Input
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Task name"
            />
            <Input
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder="Authorized target URL (e.g. http://127.0.0.1:8080)"
            />
            <Input
              value={goal}
              onChange={(e) => setGoal(e.target.value)}
              placeholder="Assessment goal"
            />
            <Button onClick={handleLaunchRun} disabled={busy || !target.trim()}>
              <Play className="mr-1.5 h-4 w-4" />
              Start Lite Run
            </Button>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base">Reddog SAST Import (Red↔Blue)</CardTitle>
            <CardDescription>
              Paste a <code>reddog</code> JSON or SARIF report to queue verification checks on task #
              {selectedTaskId ?? "-"}.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <Textarea
              value={reddogText}
              onChange={(e) => setReddogText(e.target.value)}
              placeholder='{"findings": [{"rule_id":"RD-001","title":"...","severity":"high"}]}'
              rows={4}
              className="font-mono text-xs"
            />
            <div className="flex flex-wrap gap-2">
              <Button
                variant="secondary"
                onClick={handleImportReddog}
                disabled={busy || !selectedTaskId || !reddogText.trim()}
              >
                <Upload className="mr-1.5 h-4 w-4" />
                Import & Queue Verify
              </Button>
              {selectedTaskId && (
                <Button
                  variant="outline"
                  disabled={busy}
                  onClick={async () => {
                    await apiFetch(`/api/tasks/${selectedTaskId}/run`, { method: "POST" });
                    setStatusMessage(`Triggered verification run for task #${selectedTaskId}.`);
                  }}
                >
                  <Play className="mr-1.5 h-4 w-4" />
                  Re-run Verify
                </Button>
              )}
            </div>
          </CardContent>
        </Card>
      </div>

      {/* One-Click Evidence Exports */}
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="text-base">One-Click Triage & Evidence Exports</CardTitle>
          <CardDescription>
            Download verified findings directly from{" "}
            <code>/api/exploration/findings/export</code>.
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-wrap gap-2">
          {LITE_EXPORT_FORMATS.map((opt) => (
            <Button key={opt.format} variant="outline" size="sm" asChild>
              <a href={buildLiteExportUrl(opt.format, selectedTaskId)} download>
                <Download className="mr-1.5 h-3.5 w-3.5" />
                {opt.label}
              </a>
            </Button>
          ))}
        </CardContent>
      </Card>

      {/* Task Switcher + Findings + Live SSE Timeline */}
      <div className="grid gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader className="pb-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <CardTitle className="text-base">Findings</CardTitle>
              <div className="flex flex-wrap gap-1.5">
                {tasks.slice(0, 8).map((t) => (
                  <Button
                    key={t.id}
                    size="sm"
                    variant={selectedTaskId === t.id ? "default" : "outline"}
                    onClick={() => setSelectedTaskId(t.id)}
                  >
                    #{t.id} {t.status}
                  </Button>
                ))}
              </div>
            </div>
          </CardHeader>
          <CardContent className="flex flex-col gap-2">
            {sortedFindings.length === 0 ? (
              <p className="text-muted-foreground text-sm">
                No findings recorded for this task yet.
              </p>
            ) : (
              sortedFindings.map((f) => (
                <div
                  key={f.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-md border p-3"
                >
                  <div className="flex items-center gap-2">
                    {f.verification_status === "verified" ? (
                      <ShieldCheck className="text-primary h-4 w-4 shrink-0" />
                    ) : (
                      <ShieldAlert className="text-muted-foreground h-4 w-4 shrink-0" />
                    )}
                    <span className="text-sm font-medium">{f.name}</span>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <Badge variant={SEVERITY_VARIANT[f.severity.toLowerCase()] ?? "outline"}>
                      {f.severity}
                    </Badge>
                    <Badge variant="outline">
                      <CheckCircle2 className="mr-1 h-3 w-3" />
                      {f.verification_status}
                    </Badge>
                  </div>
                </div>
              ))
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="text-base">Live SSE Timeline</CardTitle>
            <CardDescription>Real-time runner events from SQLite Lite bus.</CardDescription>
          </CardHeader>
          <CardContent className="flex max-h-96 flex-col gap-2 overflow-y-auto">
            {events.length === 0 ? (
              <p className="text-muted-foreground text-sm">Waiting for runner events...</p>
            ) : (
              events.map((ev, idx) => (
                <div
                  key={`${ev.type}-${ev.seq ?? idx}-${ev.ts ?? idx}`}
                  className="rounded-md border p-2 text-xs"
                >
                  <div className="flex items-center justify-between gap-2">
                    <Badge variant="secondary">{ev.type}</Badge>
                    {ev.tier && <span className="text-muted-foreground">{ev.tier}</span>}
                  </div>
                  <p className="text-muted-foreground mt-1 break-all">
                    {ev.tool
                      ? `${ev.tool}: ${ev.args_preview ?? ""}`
                      : (ev.detail ?? ev.summary ?? ev.name ?? ev.state ?? "")}
                  </p>
                </div>
              ))
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
