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

const API_BASE =
  process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

export function useLiveTrace(
  onEvent?: (evt: TraceEvent) => void,
  runId?: string | null
) {
  const [events, setEvents] = useState<TraceEvent[]>([]);
  const [connected, setConnected] = useState(false);
  const onEventRef = useRef(onEvent);

  useEffect(() => {
    onEventRef.current = onEvent;
  }, [onEvent]);

  useEffect(() => {
    const normalizedRunId = (runId ?? "").trim();
    const query = normalizedRunId
      ? `?run_id=${encodeURIComponent(normalizedRunId)}`
      : "";
    const es = new EventSource(`${API_BASE}/api/stream${query}`);
    setEvents([]);
    setConnected(false);

    es.onopen = () => setConnected(true);
    es.onerror = () => setConnected(false);
    es.onmessage = (e) => {
      try {
        const parsed = JSON.parse(e.data) as TraceEvent;
        setEvents((prev) => [...prev.slice(-40), parsed]);
        onEventRef.current?.(parsed);
      } catch {
        // Ignore malformed SSE frames
      }
    };

    return () => es.close();
  }, [runId]);

  return { events, connected };
}
