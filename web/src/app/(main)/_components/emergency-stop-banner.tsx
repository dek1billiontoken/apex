"use client";

import { useEffect, useState } from "react";

import Link from "next/link";

import { OctagonAlert } from "lucide-react";

import { t } from "@/i18n";
import { api, EMERGENCY_STOP_REFRESH_EVENT } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";
import type { EmergencyStopState } from "@/lib/types";

export function EmergencyStopBanner() {
  const [state, setState] = useState<EmergencyStopState | null>(null);

  useEffect(() => {
    let activeController: AbortController | null = null;
    let disposed = false;

    const refresh = () => {
      if (disposed) return;
      activeController?.abort();
      const controller = new AbortController();
      activeController = controller;
      api
        .emergencyStopStatus(controller.signal)
        .then((res) => {
          if (disposed || controller.signal.aborted) return;
          if (res && typeof res.active === "boolean") {
            setState(res);
          } else {
            setState(null);
          }
        })
        .catch(() => {
          // Stay silent on transient network/auth errors so normal pages are unaffected.
        });
    };

    refresh();
    const stop = setVisibleInterval(refresh, 15_000);
    window.addEventListener("focus", refresh);
    window.addEventListener(EMERGENCY_STOP_REFRESH_EVENT, refresh);
    return () => {
      disposed = true;
      activeController?.abort();
      stop();
      window.removeEventListener("focus", refresh);
      window.removeEventListener(EMERGENCY_STOP_REFRESH_EVENT, refresh);
    };
  }, []);

  if (!state?.active) return null;

  return (
    <div
      role="alert"
      className="flex shrink-0 flex-wrap items-center justify-center gap-x-2.5 gap-y-1 border-destructive/60 border-b bg-destructive px-4 py-1.5 text-destructive-foreground text-xs font-medium"
    >
      <OctagonAlert className="size-3.5 shrink-0" />
      <span>
        {state.reason
          ? t("Global Emergency Stop is active (epoch {epoch}) — all tool calls are frozen: {reason}", {
              epoch: state.token_epoch,
              reason: state.reason,
            })
          : t("Global Emergency Stop is active (epoch {epoch}) — all tool calls are frozen.", {
              epoch: state.token_epoch,
            })}
      </span>
      <Link prefetch={false} href="/system/security" className="underline underline-offset-2">
        {t("Manage Emergency Stop")}
      </Link>
    </div>
  );
}
