"use client";

import { useEffect, useRef, useState } from "react";

export type TraceStage =
  | "REQUEST_START"
  | "CACHE_HIT"
  | "WEB_RISK"
  | "stage_gatekeeper"
  | "MODEL_ARMOR"
  | "GEMINI_JAILBREAK"
  | "SECURITY_FILTER_BLOCK"
  | "CLAIMS_EXTRACTED"
  | "CLAIM_VERIFIED"
  | "GROUNDING_DEGRADED"
  | "COMPLETE";

export interface TraceEvent {
  trace_id: string;
  stage: TraceStage;
  ts_ms: number;
  data: Record<string, unknown>;
}

export type TraceConnectionStatus = "live" | "reconnecting" | "off";

interface TraceState {
  runId: string;
  events: TraceEvent[];
  status: TraceConnectionStatus;
}

const API_BASE =
  process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

export function useLiveTrace(
  onEvent?: (evt: TraceEvent) => void,
  runId?: string | null
) {
  const normalizedRunId = (runId ?? "").trim();
  const [state, setState] = useState<TraceState>({
    runId: normalizedRunId,
    events: [],
    status: "reconnecting",
  });
  const onEventRef = useRef(onEvent);

  useEffect(() => {
    onEventRef.current = onEvent;
  }, [onEvent]);

  useEffect(() => {
    const query = normalizedRunId
      ? `?run_id=${encodeURIComponent(normalizedRunId)}`
      : "";
    const es = new EventSource(`${API_BASE}/api/stream${query}`);
    let errorTimer: ReturnType<typeof setTimeout> | null = null;

    // Switching runs reconnects the stream: the derived status below reads
    // "reconnecting" for the new run id instead of flickering to "off". Only a
    // persistent error (>1.5s) downgrades the connection to "off".
    es.onopen = () => {
      if (errorTimer) {
        clearTimeout(errorTimer);
        errorTimer = null;
      }
      setState((prev) =>
        prev.runId === normalizedRunId
          ? { ...prev, status: "live" }
          : { runId: normalizedRunId, events: [], status: "live" }
      );
    };
    es.onerror = () => {
      if (errorTimer) return;
      errorTimer = setTimeout(() => {
        setState((prev) => ({ ...prev, status: "off" }));
        errorTimer = null;
      }, 1500);
    };
    es.onmessage = (e) => {
      try {
        const parsed = JSON.parse(e.data) as TraceEvent;
        setState((prev) => {
          const events =
            prev.runId === normalizedRunId
              ? [...prev.events.slice(-40), parsed]
              : [parsed];
          return { runId: normalizedRunId, events, status: prev.status };
        });
        onEventRef.current?.(parsed);
      } catch {
        // Ignore malformed SSE frames
      }
    };

    return () => {
      if (errorTimer) clearTimeout(errorTimer);
      es.close();
    };
  }, [normalizedRunId]);

  // Derived values: a stale run's events/status never leak into a new run.
  const current =
    state.runId === normalizedRunId
      ? state
      : { runId: normalizedRunId, events: [], status: "reconnecting" as const };

  return {
    events: current.events,
    connected: current.status === "live",
    status: current.status,
  };
}
