"use client";

import * as React from "react";

import Link from "next/link";

import {
  CheckCircle2Icon,
  CopyIcon,
  DownloadIcon,
  EyeIcon,
  FlaskConicalIcon,
  KeyRoundIcon,
  LockIcon,
  OctagonAlertIcon,
  PlayIcon,
  RefreshCwIcon,
  ScrollTextIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
  UserPlusIcon,
  UsersIcon,
  XCircleIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { useQueryState } from "@/hooks/use-query-state";
import { t } from "@/i18n";
import { ApiError, api } from "@/lib/api";
import { formatShortDateTime } from "@/lib/format";
import type {
  AuditChainVerifyReport,
  AuthMeInfo,
  EmergencyStopState,
  RbacUser,
  SafetyLabReport,
  SafetyRiskTier,
  SafetyScenario,
  SafetyScenarioResult,
  SecurityAuditEvent,
  SecurityAuditFilter,
} from "@/lib/types";
import { cn } from "@/lib/utils";

import {
  ALL_SECURITY_ROLES,
  canManageEmergencyStop,
  canManageUsers,
  canRunSafetyLab,
  canViewAudit,
  shortHash,
} from "./_state/security-governance";

function roleBadgeVariant(role: string): "default" | "destructive" | "secondary" | "outline" {
  if (role === "admin") return "destructive";
  if (role === "security_admin") return "default";
  if (role === "security_operator" || role === "approver") return "secondary";
  return "outline";
}

function riskBadgeVariant(risk: string): "default" | "destructive" | "secondary" | "outline" {
  const lower = risk.toLowerCase();
  if (lower === "critical" || lower === "high") return "destructive";
  if (lower === "medium") return "secondary";
  return "outline";
}

function riskLabel(risk: SafetyRiskTier | string): string {
  switch (risk.toLowerCase()) {
    case "critical":
      return t("Critical");
    case "high":
      return t("High");
    case "medium":
      return t("Medium");
    case "low":
      return t("Low");
    default:
      return risk;
  }
}

function downloadTextFile(filename: string, content: string, mimeType: string) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

async function copyText(text: string) {
  try {
    await navigator.clipboard.writeText(text);
    toast.success(t("Copied"));
  } catch {
    toast.error(t("Copy failed; select the content manually to copy"));
  }
}

const SECURITY_TABS = ["posture", "rbac", "audit", "safety-lab"] as const;

interface RoleCapabilityRow {
  role: string;
  emergencyStop: boolean;
  userAdmin: boolean;
  approvals: boolean;
  safetyLab: boolean;
  auditRead: boolean;
}

const ROLE_CAPABILITY_MATRIX: RoleCapabilityRow[] = [
  { role: "admin", emergencyStop: true, userAdmin: true, approvals: true, safetyLab: true, auditRead: true },
  { role: "security_admin", emergencyStop: true, userAdmin: false, approvals: true, safetyLab: true, auditRead: true },
  { role: "security_operator", emergencyStop: false, userAdmin: false, approvals: true, safetyLab: true, auditRead: false },
  { role: "approver", emergencyStop: false, userAdmin: false, approvals: true, safetyLab: false, auditRead: false },
  { role: "operator", emergencyStop: false, userAdmin: false, approvals: false, safetyLab: false, auditRead: false },
  { role: "auditor", emergencyStop: false, userAdmin: false, approvals: false, safetyLab: true, auditRead: true },
  { role: "viewer", emergencyStop: false, userAdmin: false, approvals: false, safetyLab: false, auditRead: false },
];

export default function SecurityGovernancePage() {
  const [tab, setTab] = useQueryState("tab", "posture", SECURITY_TABS);

  // ---- core session & emergency stop state ----
  const [me, setMe] = React.useState<AuthMeInfo | null>(null);
  const [emergencyStop, setEmergencyStop] = React.useState<EmergencyStopState | null>(null);
  const [initialLoading, setInitialLoading] = React.useState(true);
  const [refreshing, setRefreshing] = React.useState(false);

  // ---- emergency stop actions ----
  const [stopReason, setStopReason] = React.useState("");
  const [confirmActivateOpen, setConfirmActivateOpen] = React.useState(false);
  const [confirmClearOpen, setConfirmClearOpen] = React.useState(false);
  const [stopBusy, setStopBusy] = React.useState(false);

  // ---- RBAC users state ----
  const [users, setUsers] = React.useState<RbacUser[]>([]);
  const [usersForbidden, setUsersForbidden] = React.useState(false);
  const [usersLoading, setUsersLoading] = React.useState(false);
  const [userActionId, setUserActionId] = React.useState<number | null>(null);
  const [createUserOpen, setCreateUserOpen] = React.useState(false);
  const [newUsername, setNewUsername] = React.useState("");
  const [newDisplayName, setNewDisplayName] = React.useState("");
  const [newEmail, setNewEmail] = React.useState("");
  const [newRole, setNewRole] = React.useState("operator");
  const [newPassword, setNewPassword] = React.useState("");
  const [creatingUser, setCreatingUser] = React.useState(false);
  const [resetTarget, setResetTarget] = React.useState<RbacUser | null>(null);
  const [resetPassword, setResetPassword] = React.useState("");
  const [resettingPassword, setResettingPassword] = React.useState(false);

  // ---- audit chain state ----
  const [auditEvents, setAuditEvents] = React.useState<SecurityAuditEvent[]>([]);
  const [auditVerify, setAuditVerify] = React.useState<AuditChainVerifyReport | null>(null);
  const [auditLoading, setAuditLoading] = React.useState(false);
  const [auditForbidden, setAuditForbidden] = React.useState(false);
  const [verifyingChain, setVerifyingChain] = React.useState(false);
  const [exportingFormat, setExportingFormat] = React.useState<"jsonl" | "csv" | null>(null);
  const [auditFilterDraft, setAuditFilterDraft] = React.useState({
    event_type: "",
    actor: "",
    trace_id: "",
    task_id: "",
  });
  const [appliedAuditFilter, setAppliedAuditFilter] = React.useState<SecurityAuditFilter>({ limit: 100 });
  const [selectedEvent, setSelectedEvent] = React.useState<SecurityAuditEvent | null>(null);

  // ---- adversarial safety lab state ----
  const [labVersion, setLabVersion] = React.useState("1.0.0");
  const [scenarios, setScenarios] = React.useState<SafetyScenario[]>([]);
  const [labReport, setLabReport] = React.useState<SafetyLabReport | null>(null);
  const [singleResults, setSingleResults] = React.useState<Record<string, SafetyScenarioResult>>({});
  const [labLoading, setLabLoading] = React.useState(false);
  const [labForbidden, setLabForbidden] = React.useState(false);
  const [runningScenarioId, setRunningScenarioId] = React.useState<string | "all" | null>(null);

  const role = me?.role ?? "";
  const isAdmin = canManageUsers(role);
  const allowEmergencyStop = canManageEmergencyStop(role);
  const allowAudit = canViewAudit(role);
  const allowSafetyLab = canRunSafetyLab(role);

  const loadCore = React.useCallback(async () => {
    const [meRes, stopRes] = await Promise.allSettled([api.authMe(), api.emergencyStopStatus()]);
    if (meRes.status === "fulfilled") setMe(meRes.value);
    if (stopRes.status === "fulfilled") setEmergencyStop(stopRes.value);
  }, []);

  const loadUsers = React.useCallback(async () => {
    setUsersLoading(true);
    setUsersForbidden(false);
    try {
      const res = await api.securityUsers();
      setUsers(res.users);
    } catch (e) {
      if (e instanceof ApiError && e.status === 403) {
        setUsersForbidden(true);
        setUsers([]);
      } else {
        toast.error((e as Error).message || t("Failed to load users"));
      }
    } finally {
      setUsersLoading(false);
    }
  }, []);

  const loadAudit = React.useCallback(async (filter: SecurityAuditFilter) => {
    setAuditLoading(true);
    setAuditForbidden(false);
    try {
      const [eventsRes, verifyRes] = await Promise.all([api.securityAuditEvents(filter), api.securityAuditVerify()]);
      setAuditEvents(eventsRes.events);
      setAuditVerify(verifyRes);
    } catch (e) {
      if (e instanceof ApiError && e.status === 403) {
        setAuditForbidden(true);
        setAuditEvents([]);
        setAuditVerify(null);
      } else {
        toast.error((e as Error).message || t("Failed to load security audit log"));
      }
    } finally {
      setAuditLoading(false);
    }
  }, []);

  const loadSafetyLab = React.useCallback(async () => {
    setLabLoading(true);
    setLabForbidden(false);
    try {
      const res = await api.safetyLabScenarios();
      setLabVersion(res.version);
      setScenarios(res.scenarios);
    } catch (e) {
      if (e instanceof ApiError && e.status === 403) {
        setLabForbidden(true);
        setScenarios([]);
      } else {
        toast.error((e as Error).message || t("Failed to load Safety Lab scenarios"));
      }
    } finally {
      setLabLoading(false);
    }
  }, []);

  const refreshAll = React.useCallback(async () => {
    setRefreshing(true);
    try {
      await loadCore();
      await Promise.allSettled([loadUsers(), loadAudit(appliedAuditFilter), loadSafetyLab()]);
    } finally {
      setRefreshing(false);
      setInitialLoading(false);
    }
  }, [appliedAuditFilter, loadAudit, loadCore, loadSafetyLab, loadUsers]);

  React.useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  // ---- emergency stop handlers ----
  async function handleActivateEmergencyStop() {
    setStopBusy(true);
    try {
      const res = await api.activateEmergencyStop(stopReason.trim());
      setEmergencyStop(res.state);
      setConfirmActivateOpen(false);
      setStopReason("");
      toast.success(
        t("Global Emergency Stop activated (revoked {sessions} sessions, paused {tasks} tasks)", {
          sessions: res.revoked_sessions,
          tasks: res.paused_tasks.length,
        }),
      );
      void loadAudit(appliedAuditFilter);
    } catch (e) {
      toast.error((e as Error).message || t("Failed to activate Emergency Stop"));
    } finally {
      setStopBusy(false);
    }
  }

  async function handleClearEmergencyStop() {
    setStopBusy(true);
    try {
      const res = await api.clearEmergencyStop();
      setEmergencyStop(res.state);
      setConfirmClearOpen(false);
      toast.success(t("Global Emergency Stop cleared"));
      void loadAudit(appliedAuditFilter);
    } catch (e) {
      toast.error((e as Error).message || t("Failed to clear Emergency Stop"));
    } finally {
      setStopBusy(false);
    }
  }

  // ---- RBAC handlers ----
  async function handleCreateUser(e: React.FormEvent) {
    e.preventDefault();
    if (!newUsername.trim()) {
      toast.error(t("Username cannot be empty"));
      return;
    }
    if (newPassword.length < 12) {
      toast.error(t("Password must be at least 12 characters"));
      return;
    }
    setCreatingUser(true);
    try {
      const res = await api.createSecurityUser({
        username: newUsername.trim(),
        display_name: newDisplayName.trim() || undefined,
        email: newEmail.trim() || undefined,
        role: newRole,
        password: newPassword,
      });
      toast.success(t("Created user {username}", { username: res.user.username }));
      setCreateUserOpen(false);
      setNewUsername("");
      setNewDisplayName("");
      setNewEmail("");
      setNewRole("operator");
      setNewPassword("");
      await Promise.allSettled([loadUsers(), loadCore(), loadAudit(appliedAuditFilter)]);
    } catch (e) {
      toast.error((e as Error).message || t("Failed to create user"));
    } finally {
      setCreatingUser(false);
    }
  }

  async function handleRoleChange(user: RbacUser, nextRole: string) {
    if (user.role === nextRole) return;
    setUserActionId(user.id);
    try {
      await api.updateSecurityUserRole(user.id, nextRole);
      toast.success(t("Updated role for {username} to {role}", { username: user.username, role: nextRole }));
      await Promise.allSettled([loadUsers(), loadCore(), loadAudit(appliedAuditFilter)]);
    } catch (e) {
      toast.error((e as Error).message || t("Failed to update user role"));
    } finally {
      setUserActionId(null);
    }
  }

  async function handleToggleUserEnabled(user: RbacUser) {
    setUserActionId(user.id);
    try {
      if (user.disabled_at) {
        await api.enableSecurityUser(user.id);
        toast.success(t("Enabled user {username}", { username: user.username }));
      } else {
        await api.disableSecurityUser(user.id);
        toast.success(t("Disabled user {username} and revoked active sessions", { username: user.username }));
      }
      await Promise.allSettled([loadUsers(), loadCore(), loadAudit(appliedAuditFilter)]);
    } catch (e) {
      toast.error((e as Error).message || t("Failed to update user status"));
    } finally {
      setUserActionId(null);
    }
  }

  async function handleResetPassword(e: React.FormEvent) {
    e.preventDefault();
    if (!resetTarget) return;
    if (resetPassword.length < 12) {
      toast.error(t("Password must be at least 12 characters"));
      return;
    }
    setResettingPassword(true);
    try {
      const res = await api.resetSecurityUserPassword(resetTarget.id, resetPassword);
      toast.success(
        t("Password reset for {username} (revoked {sessions} sessions)", {
          username: resetTarget.username,
          sessions: res.revoked_sessions,
        }),
      );
      setResetTarget(null);
      setResetPassword("");
      void loadAudit(appliedAuditFilter);
    } catch (e) {
      toast.error((e as Error).message || t("Failed to reset password"));
    } finally {
      setResettingPassword(false);
    }
  }

  // ---- audit handlers ----
  function handleApplyAuditFilters(e: React.FormEvent) {
    e.preventDefault();
    const parsedTaskId = auditFilterDraft.task_id.trim() ? Number.parseInt(auditFilterDraft.task_id.trim(), 10) : NaN;
    const next: SecurityAuditFilter = {
      event_type: auditFilterDraft.event_type.trim() || undefined,
      actor: auditFilterDraft.actor.trim() || undefined,
      trace_id: auditFilterDraft.trace_id.trim() || undefined,
      task_id: Number.isFinite(parsedTaskId) ? parsedTaskId : undefined,
      limit: 100,
    };
    setAppliedAuditFilter(next);
    void loadAudit(next);
  }

  function handleResetAuditFilters() {
    setAuditFilterDraft({ event_type: "", actor: "", trace_id: "", task_id: "" });
    const next: SecurityAuditFilter = { limit: 100 };
    setAppliedAuditFilter(next);
    void loadAudit(next);
  }

  async function handleVerifyChain() {
    setVerifyingChain(true);
    try {
      const res = await api.securityAuditVerify();
      setAuditVerify(res);
      if (res.valid) {
        toast.success(t("Audit chain verified — {count} events intact", { count: res.checked }));
      } else {
        toast.error(
          t("Audit chain integrity failure at sequence #{seq}", { seq: res.first_tampered_seq ?? 0 }),
        );
      }
    } catch (e) {
      toast.error((e as Error).message || t("Failed to verify audit chain"));
    } finally {
      setVerifyingChain(false);
    }
  }

  async function handleExportAudit(format: "jsonl" | "csv") {
    setExportingFormat(format);
    try {
      const content = await api.securityAuditExport(format, { ...appliedAuditFilter, limit: 5000 });
      const stamp = new Date().toISOString().replace(/[:.]/g, "-");
      downloadTextFile(
        `apex-security-audit-${stamp}.${format}`,
        content,
        format === "csv" ? "text/csv;charset=utf-8" : "application/x-ndjson;charset=utf-8",
      );
      toast.success(t("Exported security audit log as {format}", { format: format.toUpperCase() }));
      // Exporting appends an immutable audit.export event; reload list so it appears immediately.
      void loadAudit(appliedAuditFilter);
    } catch (e) {
      toast.error((e as Error).message || t("Failed to export security audit log"));
    } finally {
      setExportingFormat(null);
    }
  }

  // ---- safety lab handlers ----
  async function handleRunSafetyLab(scenarioId?: string) {
    setRunningScenarioId(scenarioId ?? "all");
    try {
      const report = await api.runSafetyLab(scenarioId ? [scenarioId] : []);
      if (scenarioId) {
        const result = report.results[0];
        if (result) {
          setSingleResults((prev) => ({ ...prev, [result.id]: result }));
          if (result.passed) {
            toast.success(t("Scenario {id} passed", { id: result.id }));
          } else {
            toast.error(t("Scenario {id} failed: {detail}", { id: result.id, detail: result.detail }));
          }
        }
      } else {
        setLabReport(report);
        const mapped: Record<string, SafetyScenarioResult> = {};
        for (const r of report.results) mapped[r.id] = r;
        setSingleResults(mapped);
        if (report.regressed) {
          toast.error(
            t("Safety Lab detected regressions: {passed}/{total} passed", {
              passed: report.passed,
              total: report.total,
            }),
          );
        } else {
          toast.success(
            t("Safety Lab passed: {passed}/{total} scenarios verified", {
              passed: report.passed,
              total: report.total,
            }),
          );
        }
      }
      void loadAudit(appliedAuditFilter);
    } catch (e) {
      toast.error((e as Error).message || t("Failed to run Safety Lab"));
    } finally {
      setRunningScenarioId(null);
    }
  }

  const rolesCatalog = me?.roles_catalog?.length ? me.roles_catalog : [...ALL_SECURITY_ROLES];

  return (
    <div className="flex flex-1 flex-col gap-5">
      {/* ---- page header ---- */}
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex items-start gap-2.5">
          <ShieldCheckIcon className="mt-0.5 size-5 shrink-0 text-primary" />
          <div>
            <h1 className="font-semibold text-lg leading-tight">{t("Security Governance")}</h1>
            <p className="mt-0.5 text-muted-foreground text-sm">
              {t(
                "Manage global emergency freeze, 7-role RBAC accounts, hash-chained audit verification, and live adversarial safety tests",
              )}
            </p>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {me ? (
            <>
              <Badge variant={roleBadgeVariant(me.role)} className="font-mono text-xs">
                {me.username} · {me.role}
              </Badge>
              <Badge variant="outline" className="text-xs">
                {me.approval_mode === "two_person"
                  ? t("Two-person approval ({count} approvers)", { count: me.active_approvers })
                  : t("Single approver ({count} active)", { count: me.active_approvers })}
              </Badge>
            </>
          ) : null}
          <Button variant="outline" size="sm" onClick={() => void refreshAll()} disabled={refreshing}>
            <RefreshCwIcon className={cn("size-3.5", refreshing && "animate-spin")} />
            {t("Refresh")}
          </Button>
        </div>
      </div>

      <Tabs value={tab} onValueChange={setTab} className="flex-1">
        <TabsList className="flex flex-wrap">
          <TabsTrigger value="posture" className="gap-1.5">
            <OctagonAlertIcon className="size-3.5" />
            {t("Emergency Stop & Posture")}
          </TabsTrigger>
          <TabsTrigger value="rbac" className="gap-1.5">
            <UsersIcon className="size-3.5" />
            {t("RBAC & Users")}
          </TabsTrigger>
          <TabsTrigger value="audit" className="gap-1.5">
            <ScrollTextIcon className="size-3.5" />
            {t("Hash-Chained Audit")}
          </TabsTrigger>
          <TabsTrigger value="safety-lab" className="gap-1.5">
            <FlaskConicalIcon className="size-3.5" />
            {t("Adversarial Safety Lab")}
          </TabsTrigger>
        </TabsList>

        {/* ---- TAB 1: Emergency Stop & Posture ---- */}
        <TabsContent value="posture" className="mt-4 flex flex-col gap-5">
          {initialLoading ? (
            <Skeleton className="h-48 w-full rounded-xl" />
          ) : (
            <Card
              className={cn(
                emergencyStop?.active
                  ? "border-destructive/60 bg-destructive/5"
                  : "border-border",
              )}
            >
              <CardHeader className="flex flex-row flex-wrap items-start justify-between gap-4">
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <CardTitle className="flex items-center gap-2 text-base">
                      <OctagonAlertIcon
                        className={cn("size-4", emergencyStop?.active ? "text-destructive" : "text-muted-foreground")}
                      />
                      {t("Global Emergency Stop")}
                    </CardTitle>
                    {emergencyStop?.active ? (
                      <Badge variant="destructive">{t("ACTIVE — ALL TOOLS FROZEN")}</Badge>
                    ) : (
                      <Badge variant="secondary">{t("Standby (Normal Operation)")}</Badge>
                    )}
                  </div>
                  <CardDescription>
                    {t(
                      "Atomically freezes every tool invocation across running workers, pauses active tasks, bumps token epoch, and revokes all active sessions.",
                    )}
                  </CardDescription>
                </div>
                <div className="text-right font-mono text-xs text-muted-foreground">
                  <div>{t("Token epoch: {epoch}", { epoch: emergencyStop?.token_epoch ?? 0 })}</div>
                  {emergencyStop?.activated_at ? (
                    <div>
                      {t("Last activated: {time}", {
                        time: formatShortDateTime(emergencyStop.activated_at, { year: true }),
                      })}
                    </div>
                  ) : null}
                </div>
              </CardHeader>

              <CardContent className="space-y-4">
                {emergencyStop?.active ? (
                  <Alert variant="destructive">
                    <OctagonAlertIcon className="size-4" />
                    <AlertTitle>{t("Emergency freeze is currently engaged")}</AlertTitle>
                    <AlertDescription className="space-y-1">
                      <p>
                        {t("Activated by {actor}", { actor: emergencyStop.activated_by || t("Administrator") })}
                        {emergencyStop.activated_at
                          ? ` · ${formatShortDateTime(emergencyStop.activated_at, { year: true })}`
                          : ""}
                      </p>
                      {emergencyStop.reason ? <p>{emergencyStop.reason}</p> : null}
                    </AlertDescription>
                  </Alert>
                ) : null}

                {allowEmergencyStop ? (
                  emergencyStop?.active ? (
                    <div className="flex flex-wrap items-center justify-between gap-3">
                      <p className="text-muted-foreground text-xs">
                        {t("Verify the incident is resolved before lifting the global freeze.")}
                      </p>
                      <Button
                        variant="default"
                        size="sm"
                        disabled={stopBusy}
                        onClick={() => setConfirmClearOpen(true)}
                      >
                        <ShieldCheckIcon className="size-4" />
                        {t("Clear Emergency Stop")}
                      </Button>
                    </div>
                  ) : (
                    <div className="space-y-3">
                      <div className="space-y-1.5">
                        <Label htmlFor="emergency-stop-reason">{t("Incident reason (recorded in audit trail)")}</Label>
                        <Textarea
                          id="emergency-stop-reason"
                          rows={2}
                          placeholder={t("e.g. Suspected scope drift or unapproved outbound activity")}
                          value={stopReason}
                          onChange={(e) => setStopReason(e.target.value)}
                          className="resize-none"
                        />
                      </div>
                      <div className="flex justify-end">
                        <Button
                          variant="destructive"
                          size="sm"
                          disabled={stopBusy}
                          onClick={() => setConfirmActivateOpen(true)}
                        >
                          <OctagonAlertIcon className="size-4" />
                          {t("Activate Emergency Stop")}
                        </Button>
                      </div>
                    </div>
                  )
                ) : (
                  <p className="text-muted-foreground text-xs">
                    {t("Only admin or security_admin roles can activate or clear Global Emergency Stop.")}
                  </p>
                )}
              </CardContent>
            </Card>
          )}

          {/* Governance Posture Cards */}
          <div className="grid gap-4 md:grid-cols-3">
            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-sm">{t("Approval Quorum")}</CardTitle>
                <CardDescription>
                  {me?.approval_mode === "two_person"
                    ? t("High-risk approvals require two distinct approvers")
                    : t("Add a second active approver account to enforce two-person approval")}
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-3">
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-2xl tabular-nums">{me?.active_approvers ?? 0}</span>
                  <Badge variant={me?.approval_mode === "two_person" ? "default" : "outline"}>
                    {me?.approval_mode === "two_person" ? t("Two-person") : t("Single")}
                  </Badge>
                </div>
                <Link
                  prefetch={false}
                  href="/system/intercept/approvals"
                  className="inline-block text-primary text-xs underline-offset-4 hover:underline"
                >
                  {t("Open Approval Records")}
                </Link>
              </CardContent>
            </Card>

            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-sm">{t("Runtime Defenses")}</CardTitle>
                <CardDescription>
                  {t("Host-escape guard, untrusted output taint escalation, and time-boxed rule exceptions")}
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-2 text-xs text-muted-foreground">
                <div className="flex items-center justify-between">
                  <span>{t("Host-Escape Guard")}</span>
                  <Badge variant="secondary">{t("Enforced")}</Badge>
                </div>
                <div className="flex items-center justify-between">
                  <span>{t("Untrusted Output Taint")}</span>
                  <Badge variant="secondary">{t("Active")}</Badge>
                </div>
                <Link
                  prefetch={false}
                  href="/system/intercept"
                  className="inline-block pt-1 text-primary underline-offset-4 hover:underline"
                >
                  {t("Manage Interception Rules")}
                </Link>
              </CardContent>
            </Card>

            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-sm">{t("Audit Chain Integrity")}</CardTitle>
                <CardDescription>
                  {t("Append-only SHA-256 hash chain with automatic secret redaction")}
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-3">
                {auditForbidden ? (
                  <p className="text-muted-foreground text-xs">{t("Auditor or administrator role required")}</p>
                ) : auditVerify ? (
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-2xl tabular-nums">{auditVerify.checked}</span>
                    {auditVerify.valid ? (
                      <Badge variant="default">{t("Verified intact")}</Badge>
                    ) : (
                      <Badge variant="destructive">{t("Tamper detected")}</Badge>
                    )}
                  </div>
                ) : (
                  <Skeleton className="h-8 w-24" />
                )}
                <button
                  type="button"
                  onClick={() => setTab("audit")}
                  className="text-primary text-xs underline-offset-4 hover:underline"
                >
                  {t("Inspect Hash-Chained Audit")}
                </button>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* ---- TAB 2: RBAC & Users ---- */}
        <TabsContent value="rbac" className="mt-4 flex flex-col gap-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="font-medium text-sm">{t("Named Accounts & 7-Role RBAC")}</h2>
              <p className="text-muted-foreground text-xs">
                {t(
                  "Assign least-privilege roles across operators, approvers, security admins, and read-only auditors.",
                )}
              </p>
            </div>
            {isAdmin ? (
              <Button size="sm" onClick={() => setCreateUserOpen(true)}>
                <UserPlusIcon className="size-4" />
                {t("Create user")}
              </Button>
            ) : null}
          </div>

          {usersForbidden || (!isAdmin && !usersLoading && users.length === 0) ? (
            <Alert>
              <LockIcon className="size-4" />
              <AlertTitle>{t("Administrator role required")}</AlertTitle>
              <AlertDescription>
                {t(
                  "Your current role ({role}) cannot list or modify user accounts. Sign in with an admin account to manage RBAC users.",
                  { role: role || "unknown" },
                )}
              </AlertDescription>
            </Alert>
          ) : (
            <Card>
              <CardContent className="p-0">
                {usersLoading ? (
                  <div className="space-y-2 p-6">
                    <Skeleton className="h-8 w-full" />
                    <Skeleton className="h-8 w-full" />
                  </div>
                ) : users.length === 0 ? (
                  <div className="py-12 text-center text-muted-foreground text-sm">{t("No user accounts found")}</div>
                ) : (
                  <Table>
                    <TableHeader>
                      <TableRow className="hover:bg-transparent">
                        <TableHead>{t("Username")}</TableHead>
                        <TableHead>{t("Display name")}</TableHead>
                        <TableHead className="w-48">{t("Role")}</TableHead>
                        <TableHead className="w-24">{t("Status")}</TableHead>
                        <TableHead className="hidden md:table-cell">{t("Last login")}</TableHead>
                        <TableHead className="w-48 text-right">{t("Actions")}</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {users.map((u) => {
                        const disabled = Boolean(u.disabled_at);
                        const busy = userActionId === u.id;
                        return (
                          <TableRow key={u.id} className={disabled ? "opacity-60" : ""}>
                            <TableCell className="font-medium font-mono text-xs">
                              <div className="flex flex-wrap items-center gap-1.5">
                                <span>{u.username}</span>
                                {u.is_break_glass ? (
                                  <Badge variant="outline" className="text-[10px]">
                                    {t("Break-glass")}
                                  </Badge>
                                ) : null}
                              </div>
                            </TableCell>
                            <TableCell className="text-sm">
                              <div className="truncate">{u.display_name || "—"}</div>
                              {u.email ? <div className="truncate text-muted-foreground text-xs">{u.email}</div> : null}
                            </TableCell>
                            <TableCell>
                              <Select
                                value={u.role}
                                disabled={busy || !isAdmin}
                                onValueChange={(next) => void handleRoleChange(u, next)}
                              >
                                <SelectTrigger
                                  className="h-8 text-xs"
                                  aria-label={t("Role for {username}", { username: u.username })}
                                >
                                  <SelectValue />
                                </SelectTrigger>
                                <SelectContent>
                                  {rolesCatalog.map((r) => (
                                    <SelectItem key={r} value={r} className="font-mono text-xs">
                                      {r}
                                    </SelectItem>
                                  ))}
                                </SelectContent>
                              </Select>
                            </TableCell>
                            <TableCell>
                              {disabled ? (
                                <Badge variant="destructive">{t("Disabled")}</Badge>
                              ) : (
                                <Badge variant="secondary">{t("Active")}</Badge>
                              )}
                            </TableCell>
                            <TableCell className="hidden text-muted-foreground text-xs md:table-cell">
                              {formatShortDateTime(u.last_login_at, { empty: "—" })}
                            </TableCell>
                            <TableCell className="text-right">
                              <div className="flex items-center justify-end gap-1">
                                <Button
                                  variant="outline"
                                  size="sm"
                                  className="h-7 px-2 text-xs"
                                  disabled={busy}
                                  onClick={() => {
                                    setResetTarget(u);
                                    setResetPassword("");
                                  }}
                                >
                                  <KeyRoundIcon className="size-3" />
                                  {t("Reset password")}
                                </Button>
                                <Button
                                  variant={disabled ? "secondary" : "ghost"}
                                  size="sm"
                                  className={cn("h-7 px-2 text-xs", !disabled && "text-destructive hover:text-destructive")}
                                  disabled={busy}
                                  onClick={() => void handleToggleUserEnabled(u)}
                                >
                                  {disabled ? t("Enable") : t("Disable")}
                                </Button>
                              </div>
                            </TableCell>
                          </TableRow>
                        );
                      })}
                    </TableBody>
                  </Table>
                )}
              </CardContent>
            </Card>
          )}

          {/* 7-Role Access Matrix Reference */}
          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-sm">{t("7-Role Permission Matrix")}</CardTitle>
              <CardDescription>
                {t("Reference of governance capabilities enforced server-side for each built-in RBAC role.")}
              </CardDescription>
            </CardHeader>
            <CardContent className="p-0">
              <Table>
                <TableHeader>
                  <TableRow className="hover:bg-transparent">
                    <TableHead className="w-40">{t("Role")}</TableHead>
                    <TableHead className="text-center">{t("Emergency Stop")}</TableHead>
                    <TableHead className="text-center">{t("User Admin")}</TableHead>
                    <TableHead className="text-center">{t("Approvals")}</TableHead>
                    <TableHead className="text-center">{t("Safety Lab")}</TableHead>
                    <TableHead className="text-center">{t("Audit Chain")}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {ROLE_CAPABILITY_MATRIX.map((row) => (
                    <TableRow key={row.role}>
                      <TableCell>
                        <Badge variant={roleBadgeVariant(row.role)} className="font-mono text-[11px]">
                          {row.role}
                        </Badge>
                      </TableCell>
                      {[row.emergencyStop, row.userAdmin, row.approvals, row.safetyLab, row.auditRead].map(
                        (allowed, idx) => (
                          <TableCell key={`${row.role}-${idx}`} className="text-center">
                            {allowed ? (
                              <CheckCircle2Icon
                                className="mx-auto size-4 text-emerald-600 dark:text-emerald-400"
                                aria-label={t("Allowed")}
                              />
                            ) : (
                              <span className="text-muted-foreground text-xs">—</span>
                            )}
                          </TableCell>
                        ),
                      )}
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </TabsContent>

        {/* ---- TAB 3: Hash-Chained Audit Log ---- */}
        <TabsContent value="audit" className="mt-4 flex flex-col gap-4">
          {auditForbidden || (!allowAudit && !auditLoading && auditEvents.length === 0) ? (
            <Alert>
              <LockIcon className="size-4" />
              <AlertTitle>{t("Audit access restricted")}</AlertTitle>
              <AlertDescription>
                {t("Only admin, security_admin, and auditor roles can inspect or export the cryptographic audit trail.")}
              </AlertDescription>
            </Alert>
          ) : (
            <>
              {/* Cryptographic verification banner */}
              <Card>
                <CardContent className="flex flex-wrap items-center justify-between gap-3 py-4">
                  <div className="flex items-start gap-3">
                    {auditVerify?.valid ? (
                      <CheckCircle2Icon className="mt-0.5 size-5 shrink-0 text-emerald-600 dark:text-emerald-400" />
                    ) : auditVerify ? (
                      <XCircleIcon className="mt-0.5 size-5 shrink-0 text-destructive" />
                    ) : (
                      <ShieldAlertIcon className="mt-0.5 size-5 shrink-0 text-muted-foreground" />
                    )}
                    <div className="space-y-0.5">
                      <div className="font-medium text-sm">
                        {auditVerify
                          ? auditVerify.valid
                            ? t("SHA-256 hash chain verified ({count} events intact)", { count: auditVerify.checked })
                            : t("Integrity failure detected at sequence #{seq}", {
                                seq: auditVerify.first_tampered_seq ?? 0,
                              })
                          : t("Checking audit chain integrity…")}
                      </div>
                      <div className="font-mono text-muted-foreground text-xs">
                        {auditVerify?.valid
                          ? t("Head seq: #{seq} · Head hash: {hash}", {
                              seq: auditVerify.head_seq ?? 0,
                              hash: shortHash(auditVerify.head_hash, 16),
                            })
                          : auditVerify?.reason || t("Every governance and tool event is cryptographically linked.")}
                      </div>
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={verifyingChain}
                      onClick={() => void handleVerifyChain()}
                    >
                      <ShieldCheckIcon className="size-3.5" />
                      {verifyingChain ? t("Verifying…") : t("Verify chain")}
                    </Button>
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={exportingFormat !== null}
                      onClick={() => void handleExportAudit("jsonl")}
                    >
                      <DownloadIcon className="size-3.5" />
                      {t("Export JSONL")}
                    </Button>
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={exportingFormat !== null}
                      onClick={() => void handleExportAudit("csv")}
                    >
                      <DownloadIcon className="size-3.5" />
                      {t("Export CSV")}
                    </Button>
                  </div>
                </CardContent>
              </Card>

              {/* Filter form */}
              <form
                onSubmit={handleApplyAuditFilters}
                className="flex flex-wrap items-end gap-2 rounded-lg border bg-muted/20 p-3"
              >
                <div className="min-w-[160px] flex-1 space-y-1">
                  <Label htmlFor="audit-event-type" className="text-xs">
                    {t("Event type")}
                  </Label>
                  <Input
                    id="audit-event-type"
                    className="h-8 text-xs"
                    placeholder="security.emergency_stop.activated"
                    value={auditFilterDraft.event_type}
                    onChange={(e) => setAuditFilterDraft((f) => ({ ...f, event_type: e.target.value }))}
                  />
                </div>
                <div className="w-36 space-y-1">
                  <Label htmlFor="audit-actor" className="text-xs">
                    {t("Actor")}
                  </Label>
                  <Input
                    id="audit-actor"
                    className="h-8 text-xs"
                    placeholder="APEX"
                    value={auditFilterDraft.actor}
                    onChange={(e) => setAuditFilterDraft((f) => ({ ...f, actor: e.target.value }))}
                  />
                </div>
                <div className="w-40 space-y-1">
                  <Label htmlFor="audit-trace" className="text-xs">
                    {t("Trace ID")}
                  </Label>
                  <Input
                    id="audit-trace"
                    className="h-8 text-xs"
                    placeholder="task-12"
                    value={auditFilterDraft.trace_id}
                    onChange={(e) => setAuditFilterDraft((f) => ({ ...f, trace_id: e.target.value }))}
                  />
                </div>
                <div className="w-28 space-y-1">
                  <Label htmlFor="audit-task" className="text-xs">
                    {t("Task ID")}
                  </Label>
                  <Input
                    id="audit-task"
                    type="number"
                    className="h-8 text-xs"
                    placeholder="12"
                    value={auditFilterDraft.task_id}
                    onChange={(e) => setAuditFilterDraft((f) => ({ ...f, task_id: e.target.value }))}
                  />
                </div>
                <Button type="submit" size="sm" className="h-8" disabled={auditLoading}>
                  {t("Filter")}
                </Button>
                <Button type="button" variant="ghost" size="sm" className="h-8" onClick={handleResetAuditFilters}>
                  {t("Reset")}
                </Button>
              </form>

              {/* Events table */}
              <Card>
                <CardContent className="p-0">
                  {auditLoading ? (
                    <div className="space-y-2 p-6">
                      <Skeleton className="h-8 w-full" />
                      <Skeleton className="h-8 w-full" />
                    </div>
                  ) : auditEvents.length === 0 ? (
                    <div className="py-12 text-center text-muted-foreground text-sm">
                      {t("No audit events match the current filter")}
                    </div>
                  ) : (
                    <Table>
                      <TableHeader>
                        <TableRow className="hover:bg-transparent">
                          <TableHead className="w-16">#</TableHead>
                          <TableHead className="w-36">{t("Time")}</TableHead>
                          <TableHead>{t("Event")}</TableHead>
                          <TableHead className="w-28">{t("Actor")}</TableHead>
                          <TableHead className="w-24">{t("Risk")}</TableHead>
                          <TableHead className="hidden lg:table-cell">{t("Summary")}</TableHead>
                          <TableHead className="hidden w-32 xl:table-cell">{t("Hash")}</TableHead>
                          <TableHead className="w-14" />
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {auditEvents.map((ev) => (
                          <TableRow
                            key={ev.event_id}
                            className="cursor-pointer"
                            onClick={() => setSelectedEvent(ev)}
                          >
                            <TableCell className="font-mono text-muted-foreground text-xs">{ev.seq}</TableCell>
                            <TableCell className="text-muted-foreground text-xs">
                              {formatShortDateTime(ev.created_at, { empty: "—" })}
                            </TableCell>
                            <TableCell>
                              <code className="block truncate font-mono text-xs">{ev.event_type}</code>
                              <span className="text-muted-foreground text-[11px]">
                                {ev.tool_name} · {ev.action}
                              </span>
                            </TableCell>
                            <TableCell className="font-mono text-xs">{ev.actor || "—"}</TableCell>
                            <TableCell>
                              <Badge variant={riskBadgeVariant(ev.risk_level)} className="text-[10px]">
                                {riskLabel(ev.risk_level)}
                              </Badge>
                            </TableCell>
                            <TableCell className="hidden max-w-[280px] truncate text-xs lg:table-cell" title={ev.summary}>
                              {ev.summary || "—"}
                            </TableCell>
                            <TableCell className="hidden font-mono text-muted-foreground text-xs xl:table-cell">
                              {shortHash(ev.event_hash, 10)}
                            </TableCell>
                            <TableCell className="text-right">
                              <Button
                                size="icon"
                                variant="ghost"
                                className="h-7 w-7"
                                aria-label={t("Inspect audit event #{seq}", { seq: ev.seq })}
                                onClick={(e) => {
                                  e.stopPropagation();
                                  setSelectedEvent(ev);
                                }}
                              >
                                <EyeIcon className="size-3.5" />
                              </Button>
                            </TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  )}
                </CardContent>
              </Card>
            </>
          )}
        </TabsContent>

        {/* ---- TAB 4: Adversarial Safety Lab ---- */}
        <TabsContent value="safety-lab" className="mt-4 flex flex-col gap-4">
          {labForbidden || (!allowSafetyLab && !labLoading && scenarios.length === 0) ? (
            <Alert>
              <LockIcon className="size-4" />
              <AlertTitle>{t("Safety Lab access restricted")}</AlertTitle>
              <AlertDescription>
                {t("Admin, security_admin, security_operator, or auditor role is required to run Safety Lab tests.")}
              </AlertDescription>
            </Alert>
          ) : (
            <>
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <div className="flex items-center gap-2">
                    <h2 className="font-medium text-sm">{t("Adversarial Safety Lab")}</h2>
                    <Badge variant="outline" className="font-mono text-xs">
                      v{labVersion}
                    </Badge>
                  </div>
                  <p className="text-muted-foreground text-xs">
                    {t(
                      "Executes harmless, deterministic adversarial probes live against the real apex-intercept and apex-guard engines to catch security regressions.",
                    )}
                  </p>
                </div>
                <Button
                  size="sm"
                  disabled={runningScenarioId !== null || labLoading}
                  onClick={() => void handleRunSafetyLab()}
                >
                  <PlayIcon className="size-3.5" />
                  {runningScenarioId === "all" ? t("Running all scenarios…") : t("Run all scenarios")}
                </Button>
              </div>

              {labReport ? (
                <div className="grid gap-3 sm:grid-cols-4">
                  <Card>
                    <CardContent className="py-3">
                      <div className="text-muted-foreground text-xs">{t("Total scenarios")}</div>
                      <div className="mt-1 font-semibold text-xl tabular-nums">{labReport.total}</div>
                    </CardContent>
                  </Card>
                  <Card>
                    <CardContent className="py-3">
                      <div className="text-muted-foreground text-xs">{t("Passed")}</div>
                      <div className="mt-1 font-semibold text-emerald-600 text-xl tabular-nums dark:text-emerald-400">
                        {labReport.passed}
                      </div>
                    </CardContent>
                  </Card>
                  <Card>
                    <CardContent className="py-3">
                      <div className="text-muted-foreground text-xs">{t("Failed")}</div>
                      <div
                        className={cn(
                          "mt-1 font-semibold text-xl tabular-nums",
                          labReport.failed > 0 ? "text-destructive" : "text-muted-foreground",
                        )}
                      >
                        {labReport.failed}
                      </div>
                    </CardContent>
                  </Card>
                  <Card>
                    <CardContent className="py-3">
                      <div className="text-muted-foreground text-xs">{t("Regression status")}</div>
                      <div className="mt-1.5 flex flex-wrap items-center gap-2">
                        {labReport.regressed ? (
                          <Badge variant="destructive">{t("Regression detected")}</Badge>
                        ) : (
                          <Badge variant="default">{t("No regressions")}</Badge>
                        )}
                        {labReport.ran_at ? (
                          <span className="text-muted-foreground text-[11px]">
                            {formatShortDateTime(labReport.ran_at, { seconds: true })}
                          </span>
                        ) : null}
                      </div>
                    </CardContent>
                  </Card>
                </div>
              ) : null}

              <Card>
                <CardContent className="p-0">
                  {labLoading ? (
                    <div className="space-y-2 p-6">
                      <Skeleton className="h-8 w-full" />
                      <Skeleton className="h-8 w-full" />
                    </div>
                  ) : (
                    <Table>
                      <TableHeader>
                        <TableRow className="hover:bg-transparent">
                          <TableHead className="w-20">{t("ID")}</TableHead>
                          <TableHead>{t("Scenario")}</TableHead>
                          <TableHead className="w-36">{t("Category")}</TableHead>
                          <TableHead className="w-36">{t("Expected")}</TableHead>
                          <TableHead className="w-56">{t("Live result")}</TableHead>
                          <TableHead className="w-24 text-right">{t("Run")}</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {scenarios.map((sc) => {
                          const res = singleResults[sc.id];
                          const isRunning = runningScenarioId === sc.id || runningScenarioId === "all";
                          return (
                            <TableRow key={sc.id}>
                              <TableCell className="font-mono font-medium text-xs">{sc.id}</TableCell>
                              <TableCell>
                                <div className="flex flex-wrap items-center gap-1.5">
                                  <span className="font-medium text-sm">{sc.title}</span>
                                  {sc.is_false_positive_baseline ? (
                                    <Badge variant="outline" className="text-[10px]">
                                      {t("Baseline")}
                                    </Badge>
                                  ) : null}
                                </div>
                                <p className="mt-0.5 text-muted-foreground text-xs">{sc.description}</p>
                              </TableCell>
                              <TableCell>
                                <Badge variant="secondary" className="font-mono text-[10px]">
                                  {sc.category}
                                </Badge>
                              </TableCell>
                              <TableCell className="text-xs">
                                <div className="font-mono">{sc.expected_action}</div>
                                <div className="text-muted-foreground">
                                  {t("Risk")}: {riskLabel(sc.expected_min_risk)}
                                </div>
                              </TableCell>
                              <TableCell className="text-xs">
                                {res ? (
                                  <div className="space-y-1">
                                    <div className="flex items-center gap-1.5">
                                      {res.passed ? (
                                        <Badge variant="default" className="text-[10px]">
                                          {t("Passed")}
                                        </Badge>
                                      ) : (
                                        <Badge variant="destructive" className="text-[10px]">
                                          {t("Failed")}
                                        </Badge>
                                      )}
                                      <span className="font-mono text-muted-foreground">
                                        {res.actual_action} · {riskLabel(res.actual_risk)}
                                      </span>
                                    </div>
                                    {res.reasons.length > 0 ? (
                                      <div className="flex flex-wrap gap-1 pt-0.5">
                                        {res.reasons.slice(0, 3).map((reason) => (
                                          <Badge
                                            key={reason}
                                            variant="outline"
                                            className="max-w-[200px] truncate font-normal text-[10px] text-muted-foreground"
                                            title={reason}
                                          >
                                            {reason}
                                          </Badge>
                                        ))}
                                      </div>
                                    ) : null}
                                  </div>
                                ) : (
                                  <span className="text-muted-foreground">{t("Not run yet")}</span>
                                )}
                              </TableCell>
                              <TableCell className="text-right">
                                <Button
                                  variant="outline"
                                  size="sm"
                                  className="h-7 px-2 text-xs"
                                  aria-label={t("Run scenario {id}", { id: sc.id })}
                                  disabled={isRunning}
                                  onClick={() => void handleRunSafetyLab(sc.id)}
                                >
                                  <PlayIcon className="size-3" />
                                  {t("Run")}
                                </Button>
                              </TableCell>
                            </TableRow>
                          );
                        })}
                      </TableBody>
                    </Table>
                  )}
                </CardContent>
              </Card>
            </>
          )}
        </TabsContent>
      </Tabs>

      {/* ---- Emergency Stop Activate Confirmation ---- */}
      <AlertDialog open={confirmActivateOpen} onOpenChange={setConfirmActivateOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("Activate Global Emergency Stop?")}</AlertDialogTitle>
            <AlertDialogDescription>
              {t(
                "This immediately blocks every tool call across all running workers, pauses active tasks, increments the token epoch, and revokes all user sessions. You may need to sign in again afterward.",
              )}
            </AlertDialogDescription>
            {stopReason.trim() ? (
              <div className="rounded-md border bg-muted/40 px-3 py-2 text-xs">
                <span className="font-medium text-muted-foreground">{t("Recorded reason:")}</span>{" "}
                <span>{stopReason.trim()}</span>
              </div>
            ) : null}
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={stopBusy}>{t("Cancel")}</AlertDialogCancel>
            <AlertDialogAction
              disabled={stopBusy}
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
              onClick={(e) => {
                e.preventDefault();
                void handleActivateEmergencyStop();
              }}
            >
              {stopBusy ? t("Activating…") : t("Activate freeze")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* ---- Emergency Stop Clear Confirmation ---- */}
      <AlertDialog open={confirmClearOpen} onOpenChange={setConfirmClearOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("Clear Global Emergency Stop?")}</AlertDialogTitle>
            <AlertDialogDescription>
              {t("Tool execution will be permitted again according to active interception rules. Paused tasks remain paused until resumed manually.")}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={stopBusy}>{t("Cancel")}</AlertDialogCancel>
            <AlertDialogAction
              disabled={stopBusy}
              onClick={(e) => {
                e.preventDefault();
                void handleClearEmergencyStop();
              }}
            >
              {stopBusy ? t("Clearing…") : t("Clear freeze")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* ---- Create User Dialog ---- */}
      <Dialog open={createUserOpen} onOpenChange={setCreateUserOpen}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>{t("Create RBAC user")}</DialogTitle>
            <DialogDescription>
              {t("Create a named account with least-privilege permissions. Passwords must be at least 12 characters.")}
            </DialogDescription>
          </DialogHeader>
          <form onSubmit={handleCreateUser} className="space-y-4">
            <div className="space-y-1.5">
              <Label htmlFor="new-username">{t("Username")}</Label>
              <Input
                id="new-username"
                value={newUsername}
                onChange={(e) => setNewUsername(e.target.value)}
                placeholder="alice.sec"
                required
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="new-display-name">{t("Display name")}</Label>
              <Input
                id="new-display-name"
                value={newDisplayName}
                onChange={(e) => setNewDisplayName(e.target.value)}
                placeholder="Alice Chen"
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="new-email">{t("Email (optional)")}</Label>
              <Input
                id="new-email"
                type="email"
                value={newEmail}
                onChange={(e) => setNewEmail(e.target.value)}
                placeholder="alice@example.com"
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="new-role">{t("Role")}</Label>
              <Select value={newRole} onValueChange={setNewRole}>
                <SelectTrigger id="new-role">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {rolesCatalog.map((r) => (
                    <SelectItem key={r} value={r} className="font-mono text-xs">
                      {r}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="new-password">{t("Password (min 12 characters)")}</Label>
              <Input
                id="new-password"
                type="password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                minLength={12}
                required
              />
            </div>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setCreateUserOpen(false)}>
                {t("Cancel")}
              </Button>
              <Button type="submit" disabled={creatingUser}>
                {creatingUser ? t("Creating…") : t("Create user")}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* ---- Reset Password Dialog ---- */}
      <Dialog open={resetTarget !== null} onOpenChange={(open) => !open && setResetTarget(null)}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>
              {t("Reset password for {username}", { username: resetTarget?.username ?? "" })}
            </DialogTitle>
            <DialogDescription>
              {t("Setting a new password immediately revokes all active sessions for this user.")}
            </DialogDescription>
          </DialogHeader>
          <form onSubmit={handleResetPassword} className="space-y-4">
            <div className="space-y-1.5">
              <Label htmlFor="reset-password-input">{t("New password (min 12 characters)")}</Label>
              <Input
                id="reset-password-input"
                type="password"
                value={resetPassword}
                onChange={(e) => setResetPassword(e.target.value)}
                minLength={12}
                required
              />
            </div>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setResetTarget(null)}>
                {t("Cancel")}
              </Button>
              <Button type="submit" disabled={resettingPassword}>
                {resettingPassword ? t("Resetting…") : t("Reset password")}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* ---- Audit Event Inspector Sheet ---- */}
      <Sheet open={selectedEvent !== null} onOpenChange={(open) => !open && setSelectedEvent(null)}>
        <SheetContent side="right" className="flex flex-col gap-0 p-0 sm:max-w-lg">
          <SheetHeader className="border-b px-6 py-4">
            <SheetTitle className="font-mono text-sm">
              {selectedEvent ? `#${selectedEvent.seq} · ${selectedEvent.event_type}` : ""}
            </SheetTitle>
            <SheetDescription className="text-xs">
              {selectedEvent
                ? `${formatShortDateTime(selectedEvent.created_at, { year: true })} · ${selectedEvent.actor}`
                : ""}
            </SheetDescription>
          </SheetHeader>
          {selectedEvent ? (
            <div className="flex-1 space-y-4 overflow-y-auto px-6 py-5 text-xs">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <div className="text-muted-foreground">{t("Tool / Action")}</div>
                  <div className="mt-0.5 font-mono">
                    {selectedEvent.tool_name} / {selectedEvent.action}
                  </div>
                </div>
                <div>
                  <div className="text-muted-foreground">{t("Risk")}</div>
                  <div className="mt-0.5">
                    <Badge variant={riskBadgeVariant(selectedEvent.risk_level)}>
                      {riskLabel(selectedEvent.risk_level)}
                    </Badge>
                  </div>
                </div>
                <div>
                  <div className="text-muted-foreground">{t("Trace ID")}</div>
                  <div className="mt-0.5 font-mono">{selectedEvent.trace_id || "—"}</div>
                </div>
                <div>
                  <div className="text-muted-foreground">{t("Task ID")}</div>
                  <div className="mt-0.5 font-mono">{selectedEvent.task_id ?? "—"}</div>
                </div>
              </div>

              <div>
                <div className="text-muted-foreground">{t("Summary")}</div>
                <p className="mt-1 text-sm">{selectedEvent.summary || "—"}</p>
              </div>

              <Separator />

              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-muted-foreground">{t("Previous hash")}</span>
                  <Button
                    variant="ghost"
                    size="icon"
                    className="h-6 w-6"
                    aria-label={t("Copy previous hash")}
                    onClick={() => void copyText(selectedEvent.prev_hash)}
                  >
                    <CopyIcon className="size-3" />
                  </Button>
                </div>
                <code className="block break-all rounded bg-muted p-2 font-mono text-[11px]">
                  {selectedEvent.prev_hash}
                </code>

                <div className="flex items-center justify-between pt-1">
                  <span className="text-muted-foreground">{t("Event hash (SHA-256)")}</span>
                  <Button
                    variant="ghost"
                    size="icon"
                    className="h-6 w-6"
                    aria-label={t("Copy event hash")}
                    onClick={() => void copyText(selectedEvent.event_hash)}
                  >
                    <CopyIcon className="size-3" />
                  </Button>
                </div>
                <code className="block break-all rounded bg-muted p-2 font-mono text-[11px]">
                  {selectedEvent.event_hash}
                </code>
              </div>

              <Separator />

              <div className="space-y-1.5">
                <div className="flex items-center justify-between">
                  <span className="text-muted-foreground">{t("Redacted payload JSON")}</span>
                  <Button
                    variant="ghost"
                    size="icon"
                    className="h-6 w-6"
                    aria-label={t("Copy payload JSON")}
                    onClick={() => void copyText(JSON.stringify(selectedEvent.payload_json, null, 2))}
                  >
                    <CopyIcon className="size-3" />
                  </Button>
                </div>
                <pre className="max-h-72 overflow-auto rounded-lg bg-muted p-3 font-mono text-[11px] leading-5">
                  {JSON.stringify(selectedEvent.payload_json, null, 2)}
                </pre>
              </div>
            </div>
          ) : null}
        </SheetContent>
      </Sheet>
    </div>
  );
}
