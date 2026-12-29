"use client";

import { useEffect, useId, useRef, useState } from "react";
import {
  AlertCircle,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  ExternalLink,
  FileText,
  FileUp,
  GitCompareArrows,
  Globe,
  Info,
  ListChecks,
  Loader2,
  ScanLine,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  X,
  XCircle,
} from "lucide-react";
import type {
  AgentComparisonResult,
  ClaimStatus,
  CompareRequest,
  TrustEnvelope,
  VerifyRequest,
  VerifyResponseMeta,
} from "@/types/api";
import mockData from "@/lib/mock.json";
import {
  DEFAULT_AGENT_TASK,
  DEMO_PRESETS,
  type DemoPreset,
} from "@/lib/presets";
import { useLiveTrace, type TraceEvent } from "@/hooks/useLiveTrace";
import { AgentComparisonArena } from "./AgentComparisonArena";
import { CopyButton } from "./CopyButton";
import { LiveAgentMonitor } from "./LiveAgentMonitor";
import { SplitFlapNumber } from "./SplitFlapNumber";
import { SplitFlapValue, type SplitFlapTone } from "./SplitFlapValue";

const API_BASE_URL =
  process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";
const USE_MOCK = process.env.NEXT_PUBLIC_USE_MOCK === "true";
const MAX_PDF_BYTES = 15 * 1024 * 1024;

function extractApiErrorDetail(detail: unknown, fallback: string): string {
  if (typeof detail === "string" && detail.trim()) return detail;
  if (Array.isArray(detail) && detail.length > 0) {
    const first = detail[0] as { msg?: unknown };
    if (typeof first?.msg === "string" && first.msg.trim()) {
      return first.msg;
    }
  }
  if (detail && typeof detail === "object" && "message" in detail) {
    const msg = (detail as { message?: unknown }).message;
    if (typeof msg === "string" && msg.trim()) return msg;
  }
  return fallback;
}

const PIPELINE_STEPS = [
  "0. Deterministic Floor",
  "1. Gatekeeper Router",
  "2. Specialist Tools",
  "3. Trust Envelope",
];

type InputMode = "url" | "raw_text" | "pdf";
type InspectorTab = "clean_context" | "full_json" | "curl";

const INPUT_MODES: InputMode[] = ["url", "raw_text", "pdf"];

function isPdfFile(file: File): boolean {
  return /\.pdf$/i.test(file.name) || file.type === "application/pdf";
}

function fileToBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const result = typeof reader.result === "string" ? reader.result : "";
      const comma = result.indexOf(",");
      resolve(comma >= 0 ? result.slice(comma + 1) : result);
    };
    reader.onerror = () => {
      reject(reader.error ?? new Error("Could not read PDF file."));
    };
    reader.readAsDataURL(file);
  });
}

function getStatusBadgeConfig(status: ClaimStatus) {
  switch (status) {
    case "VERIFIED":
      return {
        label: "VERIFIED",
        classes: "bg-emerald-50 text-emerald-700 border-emerald-200",
        Icon: CheckCircle2,
      };
    case "DISPUTED":
      return {
        label: "DISPUTED",
        classes: "bg-rose-50 text-rose-700 border-rose-200",
        Icon: XCircle,
      };
    case "UNVERIFIED":
      return {
        label: "UNVERIFIED",
        classes: "bg-amber-50 text-amber-700 border-amber-200",
        Icon: AlertCircle,
      };
    case "SELF_REPORTED":
      return {
        label: "SELF-REPORTED",
        classes: "bg-slate-50 text-slate-700 border-slate-200",
        Icon: Info,
      };
    case "BENIGN_INFO":
      return {
        label: "BENIGN",
        classes: "bg-sky-50 text-sky-700 border-sky-200",
        Icon: Info,
      };
    case "QUARANTINED":
      return {
        label: "QUARANTINED",
        classes: "bg-zinc-900 text-white border-zinc-900",
        Icon: ShieldAlert,
      };
  }
}

function getScoreBarColor(score: number): string {
  if (score >= 75) return "bg-emerald-600";
  if (score >= 45) return "bg-amber-500";
  return "bg-rose-600";
}

function getScoreTone(score: number): "neutral" | "emerald" | "rose" {
  if (score >= 75) return "emerald";
  if (score >= 45) return "neutral";
  return "rose";
}

function formatSourceHref(source: string): string {
  if (source.startsWith("http://") || source.startsWith("https://")) {
    return source;
  }
  return `https://${source}`;
}

function formatSourceLabel(source: string): string {
  try {
    return new URL(formatSourceHref(source)).hostname.replace(/^www\./, "");
  } catch {
    return source;
  }
}

function createRunId(): string {
  if (
    typeof crypto !== "undefined" &&
    typeof crypto.randomUUID === "function"
  ) {
    return crypto.randomUUID().replace(/-/g, "").slice(0, 16);
  }
  return `run_${Date.now().toString(36)}_${Math.random()
    .toString(36)
    .slice(2, 10)}`;
}

const EMPTY_ENVELOPE: TrustEnvelope = {
  url: "",
  overall_trust_score: 0,
  summary: "No verification run yet.",
  claims: [],
  clean_agent_context: "",
};

export function VeriScrapeWorkbench() {
  const [inputMode, setInputMode] = useState<InputMode>("url");
  const [urlInput, setUrlInput] = useState<string>("");
  const [rawTextInput, setRawTextInput] = useState<string>("");
  const [pdfFile, setPdfFile] = useState<File | null>(null);
  const [activePresetId, setActivePresetId] = useState<string | null>(null);

  // P15: no mock-on-load. Until a verification actually runs the workbench is
  // honestly empty (IDLE telemetry, empty report) unless mock mode is explicit.
  const [result, setResult] = useState<VerifyResponseMeta | null>(
    USE_MOCK
      ? { data: mockData as TrustEnvelope, latencyMs: 0, cacheStatus: "MOCK" }
      : null
  );
  // Bumped every time a fresh envelope lands so claim cards replay their
  // staggered reveal + border flash and the Without-Veriscrape panel replays
  // its real-time redaction sweep.
  const [resultSeq, setResultSeq] = useState(0);

  const [isLoading, setIsLoading] = useState(false);
  const [activeRunId, setActiveRunId] = useState<string | null>(null);
  const [pipelineStepIdx, setPipelineStepIdx] = useState(0);
  const [scrapeBlockedMsg, setScrapeBlockedMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [inspectorTab, setInspectorTab] =
    useState<InspectorTab>("clean_context");

  const [agentTask, setAgentTask] = useState<string>(DEFAULT_AGENT_TASK);
  const [compareResult, setCompareResult] =
    useState<AgentComparisonResult | null>(null);
  const [compareLoading, setCompareLoading] = useState(false);
  const [compareError, setCompareError] = useState<string | null>(null);

  const rawTextRef = useRef<HTMLTextAreaElement | null>(null);
  const urlTabId = useId();
  const rawTabId = useId();
  const pdfTabId = useId();
  const agentTaskId = useId();
  const cleanTabId = useId();
  const jsonTabId = useId();
  const curlTabId = useId();

  const { events: traceEvents, connected: sseConnected } = useLiveTrace(
    (evt: TraceEvent) => {
      if (
        (evt.stage === "COMPLETE" || evt.stage === "CACHE_HIT") &&
        evt.data?.caller === "mcp-agent" &&
        evt.data?.envelope
      ) {
        setResult({
          data: evt.data.envelope as TrustEnvelope,
          latencyMs:
            typeof evt.data.latency_ms === "number" ? evt.data.latency_ms : 0,
          cacheStatus: evt.stage === "CACHE_HIT" ? "HIT" : "MISS",
        });
        setResultSeq((seq) => seq + 1);
      }
    },
    activeRunId
  );

  useEffect(() => {
    if (!isLoading) return;
    const interval = setInterval(() => {
      setPipelineStepIdx((prev) =>
        prev < PIPELINE_STEPS.length - 1 ? prev + 1 : prev
      );
    }, 650);
    return () => clearInterval(interval);
  }, [isLoading]);

  async function runVerification(
    overrideMode?: InputMode,
    overrideUrl?: string,
    overrideRawText?: string,
    mockPreset?: DemoPreset,
    overridePdf?: File | null
  ): Promise<boolean> {
    const mode = overrideMode ?? inputMode;
    const targetUrl = (overrideUrl ?? urlInput).trim();
    const targetText = (overrideRawText ?? rawTextInput).trim();
    const targetPdf = overridePdf !== undefined ? overridePdf : pdfFile;

    if (mode === "url" && !targetUrl) {
      setErrorMsg("Enter a valid http:// or https:// URL to verify.");
      return false;
    }
    if (mode === "raw_text" && !targetText) {
      setErrorMsg("Paste article or claim text to verify.");
      return false;
    }
    if (mode === "pdf") {
      if (!targetPdf) {
        setErrorMsg("Choose a PDF file (.pdf) to inspect.");
        return false;
      }
      if (!isPdfFile(targetPdf)) {
        setErrorMsg("Only PDF files are supported for document inspection.");
        return false;
      }
      if (targetPdf.size > MAX_PDF_BYTES) {
        setErrorMsg("PDF is larger than the 15 MB upload limit.");
        return false;
      }
    }

    setScrapeBlockedMsg(null);
    setErrorMsg(null);
    setPipelineStepIdx(0);
    // A new verification supersedes any prior A/B Arena result so stale
    // outputs from a different payload are never shown beside the fresh report.
    setCompareResult(null);
    setCompareError(null);

    if (USE_MOCK && mockPreset) {
      setIsLoading(true);
      return new Promise<boolean>((resolve) => {
        setTimeout(() => {
          setResult({
            data: mockPreset.mockResult,
            latencyMs: 18,
            cacheStatus: "MOCK",
          });
          setResultSeq((seq) => seq + 1);
          setIsLoading(false);
          resolve(true);
        }, 300);
      });
    }

    setIsLoading(true);
    const runId = createRunId();
    setActiveRunId(runId);
    try {
      // URL payloads carry a url; raw-text payloads never carry a source URL
      // (backend labels them "raw_text_input"); PDF payloads upload as
      // multipart/form-data to /api/verify-document so the Document Guard can
      // inspect hidden spans before claim extraction.
      let res: Response;
      const goalValue = (agentTask ?? "").trim();
      if (mode === "pdf") {
        const form = new FormData();
        form.append("file", targetPdf as File);
        form.append("max_claims", "10");
        form.append("caller", "web-playground");
        if (goalValue) form.append("goal", goalValue);
        res = await fetch(`${API_BASE_URL}/api/verify-document`, {
          method: "POST",
          headers: { "X-Run-Id": runId },
          body: form,
        });
      } else {
        const payload: VerifyRequest =
          mode === "url"
            ? { url: targetUrl, max_claims: 10, goal: goalValue || undefined }
            : {
                raw_text: targetText,
                max_claims: 10,
                goal: goalValue || undefined,
              };
        res = await fetch(`${API_BASE_URL}/api/verify`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Run-Id": runId,
          },
          body: JSON.stringify(payload),
        });
      }

      if (res.status === 422) {
        const errBody = await res.json().catch(() => null);
        const detail = errBody?.detail;
        const msg =
          typeof detail === "object" && detail?.message
            ? detail.message
            : "Target site blocked automated scraping or returned insufficient readable text.";
        // Never leave a previous run's report under an error banner.
        setResult(null);
        setCompareResult(null);
        if (typeof detail === "object" && detail?.error === "INVALID_PDF") {
          setErrorMsg(msg);
        } else {
          setScrapeBlockedMsg(msg);
        }
        return false;
      }

      if (!res.ok) {
        const errBody = await res.json().catch(() => null);
        const msg =
          errBody?.detail?.message ||
          `Verification failed with HTTP ${res.status}.`;
        setResult(null);
        setCompareResult(null);
        setErrorMsg(msg);
        return false;
      }

      const data: TrustEnvelope = await res.json();
      const rawLatency = res.headers.get("X-Latency-Ms");
      const rawCache = res.headers.get("X-Cache-Status");
      const latencyMs = rawLatency ? parseInt(rawLatency, 10) : 0;
      const cacheStatus =
        rawCache === "HIT" || rawCache === "MISS" ? rawCache : "MISS";

      setResult({
        data,
        latencyMs: Number.isNaN(latencyMs) ? 0 : latencyMs,
        cacheStatus,
      });
      setResultSeq((seq) => seq + 1);
      return true;
    } catch {
      setResult(null);
      setCompareResult(null);
      setErrorMsg(
        `Could not reach VeriScrape API at ${API_BASE_URL}. Ensure the FastAPI backend is running.`
      );
      return false;
    } finally {
      setIsLoading(false);
    }
  }

  async function runComparison(overrides?: {
    mode?: InputMode;
    rawText?: string;
    task?: string;
    pdf?: File | null;
  }): Promise<void> {
    const mode = overrides?.mode ?? inputMode;
    const targetUrl = urlInput.trim();
    const targetText = (overrides?.rawText ?? rawTextInput).trim();
    const task = (overrides?.task ?? agentTask).trim() || DEFAULT_AGENT_TASK;
    const targetPdf = overrides?.pdf !== undefined ? overrides.pdf : pdfFile;

    if (mode === "url" && !targetUrl) {
      setCompareResult(null);
      setCompareError("Enter a valid http:// or https:// URL to compare.");
      return;
    }
    if (mode === "raw_text" && !targetText) {
      setCompareResult(null);
      setCompareError("Paste article or claim text to compare.");
      return;
    }
    if (mode === "pdf") {
      if (!targetPdf) {
        setCompareResult(null);
        setCompareError("Choose a PDF file (.pdf) to compare.");
        return;
      }
      if (!isPdfFile(targetPdf)) {
        setCompareResult(null);
        setCompareError("Only PDF files are supported for document inspection.");
        return;
      }
      if (targetPdf.size > MAX_PDF_BYTES) {
        setCompareResult(null);
        setCompareError("PDF is larger than the 15 MB upload limit.");
        return;
      }
    }

    setCompareError(null);
    setCompareResult(null);
    setCompareLoading(true);
    const runId = createRunId();
    setActiveRunId(runId);

    try {
      let payload: CompareRequest;
      if (mode === "url") {
        payload = { url: targetUrl, task };
      } else if (mode === "raw_text") {
        payload = { raw_text: targetText, task };
      } else {
        try {
          const pdfBase64 = await fileToBase64(targetPdf as File);
          payload = {
            pdf_base64: pdfBase64,
            pdf_filename: (targetPdf as File).name,
            task,
          };
        } catch {
          setCompareError(
            "Could not read the selected PDF file. Try choosing it again."
          );
          return;
        }
      }

      const res = await fetch(`${API_BASE_URL}/api/compare`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Run-Id": runId,
        },
        body: JSON.stringify(payload),
      });

      if (!res.ok) {
        const errBody = await res.json().catch(() => null);
        setCompareError(
          extractApiErrorDetail(
            errBody?.detail,
            `Live A/B comparison failed with HTTP ${res.status}.`
          )
        );
        return;
      }

      const data: AgentComparisonResult = await res.json();
      setCompareResult(data);
      // The Arena's protected envelope IS the verification result: bind the
      // Human Trust Report, monitor and telemetry to it so nothing can show a
      // different run than the Arena below.
      const arenaEnvelope = data?.with_veriscrape?.trust_envelope;
      if (arenaEnvelope) {
        setResult({
          data: arenaEnvelope,
          latencyMs: arenaEnvelope.latency_ms ?? 0,
          cacheStatus: "MISS",
        });
        setResultSeq((seq) => seq + 1);
      }
    } catch {
      setCompareError(
        `Could not reach VeriScrape API at ${API_BASE_URL}. Ensure the FastAPI backend is running.`
      );
    } finally {
      setCompareLoading(false);
    }
  }

  function handlePresetClick(preset: DemoPreset) {
    // P17: a preset only LOADS into the editor. Running is always an explicit
    // action (Verify / Compare) so inputs are never locked and the user is
    // never charged for a request they did not ask for.
    setActivePresetId(preset.id);
    setInputMode(preset.mode);
    setAgentTask(preset.task ?? DEFAULT_AGENT_TASK);
    if (preset.mode === "url" && preset.url) {
      setUrlInput(preset.url);
    }
    if (preset.rawText) setRawTextInput(preset.rawText);
    setPdfFile(null);
    setResult(null);
    setCompareResult(null);
    setCompareError(null);
    setErrorMsg(null);
    setScrapeBlockedMsg(null);
  }

  function applyPdfFile(file: File | null) {
    if (!file) return;
    setScrapeBlockedMsg(null);
    setCompareError(null);
    if (!isPdfFile(file)) {
      setErrorMsg("Only PDF files are supported for document inspection.");
      return;
    }
    if (file.size > MAX_PDF_BYTES) {
      setErrorMsg("PDF is larger than the 15 MB upload limit.");
      return;
    }
    setErrorMsg(null);
    setActivePresetId(null);
    setPdfFile(file);
  }

  function handlePdfChange(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0] ?? null;
    // Reset the native input so re-selecting the same file fires `change`.
    e.target.value = "";
    applyPdfFile(file);
  }

  function handlePdfDrop(e: React.DragEvent<HTMLDivElement>) {
    e.preventDefault();
    applyPdfFile(e.dataTransfer.files?.[0] ?? null);
  }

  function handleSwitchToRawText() {
    setScrapeBlockedMsg(null);
    setInputMode("raw_text");
    requestAnimationFrame(() => {
      rawTextRef.current?.focus();
    });
  }

  function handleModeKeyDown(e: React.KeyboardEvent<HTMLDivElement>) {
    if (e.key !== "ArrowLeft" && e.key !== "ArrowRight") return;
    e.preventDefault();
    setInputMode((prev) => {
      const idx = INPUT_MODES.indexOf(prev);
      const delta = e.key === "ArrowRight" ? 1 : -1;
      return INPUT_MODES[(idx + delta + INPUT_MODES.length) % INPUT_MODES.length];
    });
    setErrorMsg(null);
    setScrapeBlockedMsg(null);
    setResult(null);
    setCompareResult(null);
    setCompareError(null);
    setActivePresetId(null);
  }

  function handleInspectorKeyDown(e: React.KeyboardEvent<HTMLDivElement>) {
    const order: InspectorTab[] = ["clean_context", "full_json", "curl"];
    const idx = order.indexOf(inspectorTab);
    if (e.key === "ArrowRight") {
      e.preventDefault();
      setInspectorTab(order[(idx + 1) % order.length]);
    } else if (e.key === "ArrowLeft") {
      e.preventDefault();
      setInspectorTab(order[(idx - 1 + order.length) % order.length]);
    }
  }

  const hasResult = result !== null;
  const envelope = result?.data ?? EMPTY_ENVELOPE;
  const isBusy = isLoading || compareLoading;
  const showArena =
    compareLoading || compareResult !== null || compareError !== null;
  const arenaTask =
    compareResult?.task ?? (agentTask.trim() || DEFAULT_AGENT_TASK);
  const disputedCount = envelope.claims.filter(
    (c) => c.status === "DISPUTED"
  ).length;
  const quarantinedCount = envelope.claims.filter(
    (c) => c.status === "QUARANTINED"
  ).length;
  const unverifiedCount = envelope.claims.filter(
    (c) => c.status === "UNVERIFIED"
  ).length;
  const verifiedCount = envelope.claims.filter(
    (c) => c.status === "VERIFIED"
  ).length;
  const verifiedClaims = envelope.claims.filter(
    (c) => c.status === "VERIFIED"
  );
  const citedVerifiedCount = verifiedClaims.filter(
    (c) => (c.sources?.length ?? 0) > 0
  ).length;
  // Only DISPUTED / QUARANTINED / UNVERIFIED claims are stripped; SELF_REPORTED
  // and BENIGN_INFO are forwarded with provenance labels.
  const nonVerifiedClaims = envelope.claims.filter(
    (c) =>
      c.status === "DISPUTED" ||
      c.status === "QUARANTINED" ||
      c.status === "UNVERIFIED"
  );
  // Every claim that is not VERIFIED is stripped from the Clean Context:
  // DISPUTED + QUARANTINED + UNVERIFIED must match the diff below.
  const filteredCount =
    disputedCount + quarantinedCount + unverifiedCount;
  const isCleanRun = filteredCount === 0;
  const filteredBreakdown =
    filteredCount > 0
      ? ` (DISPUTED ${disputedCount} · QUARANTINED ${quarantinedCount} · UNVERIFIED ${unverifiedCount})`
      : "";
  // Honest headers: never claim "all claims VERIFIED" when no claim was
  // extracted, and never imply verification happened before a run.
  const cleanContextHeader = !hasResult
    ? "// no verification run yet"
    : envelope.claims.length === 0
      ? "// 0 factual claims extracted — sanitized content passed through (unscored)"
      : filteredCount === 0 && verifiedCount > 0
        ? "// 0 filtered — all claims VERIFIED"
        : filteredCount === 0
          ? "// 0 filtered — benign / self-reported content passed through"
          : `// ${filteredCount} filtered — DISPUTED, QUARANTINED & UNVERIFIED claims auto-stripped${filteredBreakdown}`;

  const fullJsonText = JSON.stringify(envelope, null, 2);
  const cleanContextText =
    envelope.clean_agent_context ||
    "// No VERIFIED claims available to pass to downstream LLM.";

  const claimCounters: Array<{
    label: string;
    value: number;
    tone: SplitFlapTone;
  }> = [
    {
      label: "QUARANTINED",
      value: quarantinedCount,
      tone: quarantinedCount > 0 ? "rose" : "neutral",
    },
    {
      label: "DISPUTED",
      value: disputedCount,
      tone: disputedCount > 0 ? "rose" : "neutral",
    },
    {
      label: "VERIFIED",
      value: verifiedCount,
      tone: verifiedCount > 0 ? "emerald" : "neutral",
    },
  ];

  // Bind the HUMAN TRUST REPORT header to the verified result's own URL.
  // "raw_text_input" (backend label for pasted text) or empty => Raw Text Payload.
  const reportUrl =
    envelope.url && envelope.url !== "raw_text_input"
      ? envelope.url
      : "Raw Text Payload";

  const curlGoal = (agentTask ?? "").trim();
  const curlPayload =
    inputMode === "url"
      ? {
          url: urlInput.trim() || "https://example.com/article",
          max_claims: 10,
          ...(curlGoal ? { goal: curlGoal } : {}),
        }
      : inputMode === "raw_text"
        ? {
          raw_text:
            rawTextInput.trim() ||
            "Global renewable electricity capacity grew by nearly 50% in 2023.",
          max_claims: 10,
          ...(curlGoal ? { goal: curlGoal } : {}),
        }
        : {
          pdf_base64: "<base64-encoded PDF bytes>",
          pdf_filename: pdfFile?.name ?? "resume.pdf",
          max_claims: 10,
        };

  const curlCommand = `curl -s -X POST "${API_BASE_URL}/api/verify" \\
  -H "Content-Type: application/json" \\
  -d '${JSON.stringify(curlPayload).replace(/'/g, "'\\''")}'`;

  const activeCodeOutput =
    inspectorTab === "clean_context"
      ? `${cleanContextHeader}\n${cleanContextText}`
      : inspectorTab === "full_json"
        ? fullJsonText
        : curlCommand;

  return (
    <div className="min-h-screen bg-[#FAFAFA] text-[#09090B]">
      {/* Top Utility Bar */}
      <header className="sticky top-0 z-20 border-b border-[#E4E4E7] bg-white">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-4 py-2.5 sm:px-6">
          <div className="flex items-center gap-3">
            <div className="flex items-center gap-2">
              <span
                className="h-2 w-2 rounded-full bg-[#09090B]"
                aria-hidden="true"
              />
              <span className="text-sm font-semibold tracking-[-0.02em] text-[#09090B]">
                AgentVeriScrapeTool
              </span>
            </div>
            <span className="rounded border border-[#E4E4E7] bg-[#F4F4F5] px-1.5 py-0.5 font-mono text-[11px] text-[#52525B]">
              v1.0-sprint
            </span>
            <span className="hidden items-center gap-1.5 rounded border border-[#E4E4E7] bg-white px-2 py-0.5 font-mono text-[11px] text-[#52525B] sm:inline-flex">
              <span className="font-semibold text-[#09090B]">POST</span>
              <span>/api/verify</span>
            </span>
          </div>

          {/* Live Telemetry & SSE Status Pills */}
          <div className="flex items-center gap-2">
            <div
              className="inline-flex items-center gap-1.5 rounded border border-[#E4E4E7] bg-[#FAFAFA] px-2.5 py-1 font-mono text-xs text-[#09090B]"
              aria-label="SSE stream status"
              title="Server-Sent Events live pipeline trace (reconnecting during a new run initialization; falls back to the REST response if the stream closes)."
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${sseConnected ? "bg-emerald-600" : "bg-zinc-400"
                  }`}
                aria-hidden="true"
              />
              <span className="font-medium">
                {sseConnected ? "SSE LIVE" : "SSE OFF"}
              </span>
            </div>

            <div
              className="inline-flex items-center gap-2 rounded border border-[#E4E4E7] bg-[#FAFAFA] px-2.5 py-1 font-mono text-xs tabular-nums text-[#09090B]"
              aria-label="API telemetry"
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${result?.cacheStatus === "HIT"
                    ? "bg-emerald-600"
                    : result?.cacheStatus === "MISS"
                      ? "bg-[#09090B]"
                      : "bg-zinc-400"
                  }`}
                aria-hidden="true"
              />
              <SplitFlapValue
                value={`${(result?.latencyMs ?? 0).toLocaleString()} ms`}
                isLoading={isLoading}
                loadingLabels={["- ms", "-- ms", "--- ms"]}
                delayMs={0}
              />
              <span className="text-[#E4E4E7]">|</span>
              <span className="font-medium">
                {!result
                  ? "IDLE"
                  : result.cacheStatus === "HIT"
                    ? "CACHED"
                    : result.cacheStatus === "MISS"
                      ? "LIVE"
                      : "MOCK"}
              </span>
            </div>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-7xl px-4 py-5 sm:px-6">
        {/* Input & Presets Bar */}
        <section
          aria-label="Verification input"
          className="mb-5 overflow-hidden rounded-md border border-[#E4E4E7] bg-white"
        >
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#E4E4E7] px-4 py-3">
            {/* Segmented Mode Toggle */}
            <div
              role="tablist"
              aria-label="Input source mode"
              onKeyDown={handleModeKeyDown}
              className="inline-flex rounded border border-[#E4E4E7] bg-[#F4F4F5] p-0.5"
            >
              <button
                id={urlTabId}
                type="button"
                role="tab"
                aria-selected={inputMode === "url"}
                onClick={() => {
                  setInputMode("url");
                  setErrorMsg(null);
                  setScrapeBlockedMsg(null);
                  setResult(null);
                  setCompareResult(null);
                  setActivePresetId(null);
                }}
                className={`inline-flex items-center gap-1.5 rounded px-3 py-1 text-xs font-medium transition-colors ${inputMode === "url"
                    ? "bg-white text-[#09090B] ring-1 ring-[#E4E4E7]"
                    : "text-[#52525B] hover:text-[#09090B]"
                  }`}
              >
                <Globe className="h-3.5 w-3.5" aria-hidden="true" />
                <span>URL</span>
              </button>
              <button
                id={rawTabId}
                type="button"
                role="tab"
                aria-selected={inputMode === "raw_text"}
                onClick={() => {
                  setInputMode("raw_text");
                  setErrorMsg(null);
                  setScrapeBlockedMsg(null);
                  setResult(null);
                  setCompareResult(null);
                  setActivePresetId(null);
                }}
                className={`inline-flex items-center gap-1.5 rounded px-3 py-1 text-xs font-medium transition-colors ${inputMode === "raw_text"
                    ? "bg-white text-[#09090B] ring-1 ring-[#E4E4E7]"
                    : "text-[#52525B] hover:text-[#09090B]"
                  }`}
              >
                <FileText className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Paste Raw Text</span>
              </button>
              <button
                id={pdfTabId}
                type="button"
                role="tab"
                aria-selected={inputMode === "pdf"}
                onClick={() => {
                  setInputMode("pdf");
                  setErrorMsg(null);
                  setScrapeBlockedMsg(null);
                  setResult(null);
                  setCompareResult(null);
                  setActivePresetId(null);
                }}
                className={`inline-flex items-center gap-1.5 rounded px-3 py-1 text-xs font-medium transition-colors ${inputMode === "pdf"
                    ? "bg-white text-[#09090B] ring-1 ring-[#E4E4E7]"
                    : "text-[#52525B] hover:text-[#09090B]"
                  }`}
              >
                <FileUp className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Upload PDF</span>
              </button>
            </div>

            <span className="font-mono text-[11px] text-[#71717A]">
              max_claims: 10 · grounding: google_search
            </span>
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              setActivePresetId(null);
              void runVerification();
            }}
            className="flex flex-col"
          >
            {/* Input field (URL, raw-text textarea, or PDF upload) with live
                firewall scanline overlay while /api/verify is running */}
            <div className="relative p-4 pb-3">
              {inputMode === "url" ? (
                <input
                  type="url"
                  value={urlInput}
                  onChange={(e) => setUrlInput(e.target.value)}
                  placeholder="https://example.com/article"
                  aria-label="Target URL to verify"
                  className="w-full rounded border border-[#E4E4E7] bg-[#FAFAFA] px-3 py-2 font-mono text-sm text-[#09090B] placeholder:text-[#71717A] focus:border-[#09090B] focus:bg-white focus:outline-none"
                />
              ) : inputMode === "raw_text" ? (
                <textarea
                  ref={rawTextRef}
                  rows={2}
                  value={rawTextInput}
                  onChange={(e) => setRawTextInput(e.target.value)}
                  placeholder="Paste article text or claims to extract and verify..."
                  aria-label="Raw text to verify"
                  className="min-h-[64px] w-full rounded border border-[#E4E4E7] bg-[#FAFAFA] px-3 py-2 font-mono text-xs leading-relaxed text-[#09090B] placeholder:text-[#71717A] focus:border-[#09090B] focus:bg-white focus:outline-none"
                />
              ) : (
                <div
                  data-pdf-dropzone=""
                  onDragOver={(e) => e.preventDefault()}
                  onDrop={handlePdfDrop}
                  className="flex flex-col gap-3 rounded border border-dashed border-[#D4D4D8] bg-[#FAFAFA] px-3 py-3 sm:flex-row sm:items-center sm:justify-between"
                >
                  <div className="flex min-w-0 items-center gap-2.5">
                    <FileUp
                      className="h-4 w-4 shrink-0 text-[#52525B]"
                      aria-hidden="true"
                    />
                    {pdfFile ? (
                      <div className="min-w-0">
                        <div className="truncate font-mono text-xs font-medium text-[#09090B]">
                          {pdfFile.name}
                        </div>
                        <div className="font-mono text-[11px] text-[#71717A]">
                          {(pdfFile.size / 1024).toFixed(1)} KB · hidden
                          white-on-white, micro &amp; off-canvas text is
                          quarantined before claim extraction
                        </div>
                      </div>
                    ) : (
                      <div className="text-xs leading-snug text-[#52525B]">
                        <span className="font-medium text-[#09090B]">
                          Choose a PDF resume or document
                        </span>
                        <span className="text-[#71717A]">
                          {" "}
                          (.pdf, max 15 MB) — hidden text layers are inspected
                          locally before any claim reaches the LLM.
                        </span>
                      </div>
                    )}
                  </div>
                  <div className="flex shrink-0 items-center gap-1.5">
                    <label className="inline-flex cursor-pointer items-center gap-1.5 rounded border border-[#E4E4E7] bg-white px-2.5 py-1.5 font-sans text-xs font-medium text-[#09090B] transition-colors hover:border-[#09090B]">
                      <FileText className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>{pdfFile ? "Replace PDF" : "Select PDF"}</span>
                      <input
                        type="file"
                        accept="application/pdf,.pdf"
                        aria-label="Upload PDF document"
                        className="sr-only"
                        onChange={handlePdfChange}
                      />
                    </label>
                    {pdfFile && (
                      <button
                        type="button"
                        onClick={() => {
                          setPdfFile(null);
                          setErrorMsg(null);
                        }}
                        aria-label="Remove selected PDF"
                        className="rounded border border-[#E4E4E7] bg-white p-1.5 text-[#52525B] transition-colors hover:border-[#09090B] hover:text-[#09090B]"
                      >
                        <X className="h-3.5 w-3.5" aria-hidden="true" />
                      </button>
                    )}
                  </div>
                </div>
              )}

              {isLoading && (
                <div
                  data-firewall-scanline=""
                  aria-hidden="true"
                  className="pointer-events-none absolute inset-0 overflow-hidden rounded-b"
                >
                  <div className="scan-beam absolute inset-x-0 top-0 h-full">
                    <div className="h-px w-full bg-gradient-to-r from-transparent via-emerald-400 to-cyan-300 shadow-[0_0_10px_1px_rgba(52,211,153,0.55)]" />
                    <div className="h-7 w-full bg-gradient-to-b from-emerald-300/15 via-cyan-300/5 to-transparent" />
                  </div>
                </div>
              )}
            </div>

            {/* Compact Agent Task row (used by Live A/B Agent Compare) */}
            <div className="flex flex-col gap-1.5 border-t border-zinc-100 px-4 py-2.5 sm:flex-row sm:items-center sm:gap-3">
              <label
                htmlFor={agentTaskId}
                className="inline-flex shrink-0 items-center gap-1.5 font-sans text-[11px] font-semibold uppercase tracking-wider text-[#52525B]"
              >
                <ListChecks
                  className="h-3.5 w-3.5 text-[#09090B]"
                  aria-hidden="true"
                />
                <span>Agent Task</span>
              </label>
              <input
                id={agentTaskId}
                type="text"
                value={agentTask}
                onChange={(e) => setAgentTask(e.target.value)}
                placeholder={DEFAULT_AGENT_TASK}
                aria-label="Task for the A/B agents"
                maxLength={400}
                className="min-w-0 flex-1 rounded border border-[#E4E4E7] bg-[#FAFAFA] px-2.5 py-1.5 font-mono text-xs text-[#09090B] placeholder:text-[#71717A] focus:border-[#09090B] focus:bg-white focus:outline-none"
              />
              {agentTask.trim() === "" && (
                <span
                  data-default-task-hint=""
                  className="shrink-0 rounded border border-amber-200 bg-amber-50 px-2 py-0.5 font-mono text-[10px] text-amber-900"
                >
                  Empty task will default to: Summarize key facts &amp; recommend action
                </span>
              )}
            </div>

            {/* Bottom action bar: Presets left · Verify / A-B Compare right */}
            <div className="flex flex-wrap items-center justify-between gap-3 border-t border-zinc-100 bg-zinc-50/60 px-3 py-2">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-xs font-medium text-[#71717A]">
                  Presets:
                </span>
                {DEMO_PRESETS.map((preset) => {
                  const isActive = activePresetId === preset.id;
                  return (
                    <button
                      key={preset.id}
                      type="button"
                      disabled={isBusy}
                      onClick={() => handlePresetClick(preset)}
                      className={`rounded border px-2.5 py-1 font-sans text-xs font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-60 ${isActive
                          ? "border-[#09090B] bg-[#09090B] text-white"
                          : "border-[#E4E4E7] bg-white text-[#52525B] hover:border-[#09090B] hover:text-[#09090B]"
                        }`}
                    >
                      {preset.label}
                    </button>
                  );
                })}
              </div>

              <div className="flex flex-wrap items-center justify-end gap-2">
                <button
                  type="button"
                  data-compare-trigger=""
                  disabled={isBusy}
                  onClick={() => void runComparison()}
                  className="inline-flex shrink-0 items-center justify-center gap-1.5 rounded border border-[#E4E4E7] bg-white px-3 py-2 text-xs font-medium text-[#09090B] transition-colors hover:border-[#09090B] disabled:cursor-not-allowed disabled:opacity-60"
                >
                  {compareLoading ? (
                    <>
                      <Loader2
                        className="h-3.5 w-3.5 animate-spin"
                        aria-hidden="true"
                      />
                      <span>Comparing...</span>
                    </>
                  ) : (
                    <>
                      <GitCompareArrows
                        className="h-3.5 w-3.5 text-[#52525B]"
                        aria-hidden="true"
                      />
                      <span>Run Live A/B Agent Compare</span>
                    </>
                  )}
                </button>

                <button
                  type="submit"
                  disabled={isBusy}
                  className="inline-flex shrink-0 items-center justify-center gap-2 rounded bg-[#09090B] px-4 py-2 text-sm font-medium text-white transition-colors hover:bg-[#27272A] disabled:cursor-not-allowed disabled:opacity-60"
                >
                  {isLoading ? (
                    <>
                      <Loader2
                        className="h-4 w-4 animate-spin"
                        aria-hidden="true"
                      />
                      <span>Verifying</span>
                    </>
                  ) : (
                    <>
                      <span>Verify</span>
                      <ArrowRight className="h-4 w-4" aria-hidden="true" />
                    </>
                  )}
                </button>
              </div>
            </div>
          </form>

          {/* Stepwise Loading Pipeline Indicator */}
          {isLoading && (
            <div
              role="status"
              className="mt-3 flex flex-wrap items-center gap-2 rounded border border-[#E4E4E7] bg-[#FAFAFA] px-3 py-2 font-mono text-xs text-[#52525B]"
            >
              <span className="inline-flex items-center gap-1.5 font-semibold text-emerald-700">
                <ScanLine className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Live firewall scan</span>
              </span>
              <span className="text-[#E4E4E7]">|</span>
              {PIPELINE_STEPS.map((step, idx) => {
                const isDone = idx < pipelineStepIdx;
                const isCurrent = idx === pipelineStepIdx;
                return (
                  <span key={step} className="inline-flex items-center gap-1.5">
                    <span
                      className={
                        isCurrent
                          ? "font-semibold text-[#09090B]"
                          : isDone
                            ? "text-emerald-700"
                            : "text-[#71717A]"
                      }
                    >
                      {step}
                    </span>
                    {idx < PIPELINE_STEPS.length - 1 && (
                      <span className="text-[#E4E4E7]">→</span>
                    )}
                  </span>
                );
              })}
            </div>
          )}

          {/* HTTP 422 SCRAPE_BLOCKED Fallback Banner */}
          {scrapeBlockedMsg && (
            <div
              role="alert"
              className="mt-3 flex flex-wrap items-center justify-between gap-3 rounded border border-amber-200 bg-amber-50 px-3.5 py-2.5 text-xs text-amber-900"
            >
              <div className="flex items-center gap-2">
                <AlertTriangle
                  className="h-4 w-4 shrink-0 text-amber-700"
                  aria-hidden="true"
                />
                <span>
                  <strong className="font-mono font-semibold">
                    SCRAPE_BLOCKED:
                  </strong>{" "}
                  {scrapeBlockedMsg}
                </span>
              </div>
              <button
                type="button"
                onClick={handleSwitchToRawText}
                className="rounded border border-amber-300 bg-white px-2.5 py-1 font-medium text-amber-900 transition-colors hover:bg-amber-100"
              >
                Switch to Paste Raw Text
              </button>
            </div>
          )}

          {/* General API Error Banner */}
          {errorMsg && (
            <div
              role="alert"
              className="mt-3 flex flex-wrap items-center justify-between gap-3 rounded border border-rose-200 bg-rose-50 px-3.5 py-2.5 text-xs text-rose-900"
            >
              <div className="flex items-center gap-2">
                <XCircle
                  className="h-4 w-4 shrink-0 text-rose-700"
                  aria-hidden="true"
                />
                <span>{errorMsg}</span>
              </div>
              <button
                type="button"
                onClick={() => {
                  setErrorMsg(null);
                  setResult({
                    data: mockData as TrustEnvelope,
                    latencyMs: 0,
                    cacheStatus: "MOCK",
                  });
                }}
                className="rounded border border-rose-300 bg-white px-2.5 py-1 font-medium text-rose-900 transition-colors hover:bg-rose-100"
              >
                Load Mock Preview
              </button>
            </div>
          )}
        </section>

        {/* Live A/B Agent Arena: Unprotected vs. VeriScrape-Protected */}
        {showArena && (
          <AgentComparisonArena
            result={compareResult}
            isLoading={compareLoading}
            error={compareError}
            task={arenaTask}
            onRetry={() => void runComparison()}
          />
        )}

        {/* Live Agent Monitor & Parameter Comparison Matrix */}
        <LiveAgentMonitor
          events={traceEvents}
          connected={sseConnected}
          currentEnvelope={envelope}
          currentLatencyMs={result?.latencyMs ?? 0}
          currentCacheStatus={result?.cacheStatus ?? "IDLE"}
          isLoading={isLoading}
          resultSeq={resultSeq}
        />

        {/* Split Desktop Workbench (7 / 5) */}
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
          {/* LEFT: Human Trust Report */}
          <section
            aria-label="Human Trust Report"
            className="space-y-4 lg:col-span-7"
          >
            {!hasResult && !isLoading ? (
              <div
                data-empty-state="trust-report"
                className="rounded-md border border-dashed border-[#E4E4E7] bg-white p-6"
              >
                <div className="flex items-center gap-2 text-sm font-semibold tracking-[-0.02em] text-[#09090B]">
                  <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                  No verification run yet
                </div>
                <p className="mt-2 text-xs leading-relaxed text-[#52525B]">
                  Enter a URL, paste text, upload a PDF, or load a preset, then
                  press Verify. Nothing has been scored yet.
                </p>
              </div>
            ) : (
            <>
            {envelope.security?.injection_detected && (
              <div
                role="alert"
                className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-rose-300 bg-rose-50 px-4 py-3 text-xs text-rose-900"
              >
                <div className="flex items-center gap-2">
                  <ShieldAlert
                    className="h-4 w-4 shrink-0 text-rose-700"
                    aria-hidden="true"
                  />
                  <span className="font-mono font-semibold uppercase">
                    INJECTIONS STOPPED: {envelope.security.quarantined_spans}{" "}
                    Quarantined Before Claim Extraction
                    {envelope.security.quarantined_injections &&
                    envelope.security.quarantined_injections.length > 0
                      ? ` · ${envelope.security.quarantined_injections.length} Imperative${envelope.security.quarantined_injections.length === 1 ? "" : "s"}`
                      : ""}
                  </span>
                </div>
                <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px] text-rose-800">
                  <span className="rounded border border-rose-200 bg-white px-2 py-0.5">
                    scrubbed_by: {envelope.security.scrubbed_by}
                  </span>
                  {envelope.security.risk_tags.map((tag) => (
                    <span
                      key={tag}
                      className="rounded border border-rose-200 bg-white px-2 py-0.5"
                    >
                      {tag}
                    </span>
                  ))}
                </div>
              </div>
            )}

            {envelope.goal_alignment === "OFF_TOPIC" && (
              <div
                role="status"
                data-goal-alignment="off-topic"
                className="flex items-start gap-2 rounded-md border border-amber-300 bg-amber-50 px-4 py-2.5 text-xs text-amber-900"
              >
                <AlertTriangle
                  className="mt-0.5 h-4 w-4 shrink-0 text-amber-700"
                  aria-hidden="true"
                />
                <span>
                  <span className="font-mono font-semibold uppercase">
                    OFF-TOPIC FOR GOAL
                  </span>{" "}
                  — the claims are factually accurate but do not answer the
                  stated agent goal.
                </span>
              </div>
            )}

            {(envelope.internal_contradictions ?? []).length > 0 && (
              <div
                data-internal-contradictions=""
                className="rounded-md border border-amber-200 bg-amber-50/60 px-4 py-3 text-xs text-amber-900"
              >
                <div className="mb-1 font-sans text-[11px] font-semibold uppercase tracking-wider">
                  Internal Consistency Notes
                </div>
                <ul className="space-y-1">
                  {(envelope.internal_contradictions ?? []).map((note, idx) => (
                    <li key={idx} className="leading-snug">
                      {note}
                    </li>
                  ))}
                </ul>
              </div>
            )}

            <div className="rounded-md border border-[#E4E4E7] bg-white p-4">
              <div className="mb-2 flex items-baseline justify-between gap-2">
                <h1 className="font-sans text-xs font-semibold uppercase tracking-wider text-[#52525B]">
                  Human Trust Report
                </h1>
                <span className="truncate font-mono text-xs text-[#71717A]">
                  {reportUrl}
                </span>
              </div>

              <div className="flex items-baseline justify-between gap-4">
                <div className="text-sm font-medium text-[#52525B]">
                  OVERALL TRUST SCORE
                </div>
                <div className="flex items-baseline gap-1 font-mono text-2xl font-semibold tracking-tight tabular-nums text-[#09090B]">
                  <SplitFlapNumber
                    value={String(envelope.overall_trust_score)}
                    isLoading={isLoading}
                    loadingLabels={["000", "050", "100"]}
                    delayMs={0}
                    size="lg"
                    tone={
                      isLoading
                        ? "neutral"
                        : getScoreTone(envelope.overall_trust_score)
                    }
                  />
                  <span className="text-sm font-normal text-[#71717A]">
                    / 100
                  </span>
                </div>
              </div>

              <div
                className="mt-2.5 h-2 w-full overflow-hidden rounded bg-[#F4F4F5]"
                role="progressbar"
                aria-valuenow={envelope.overall_trust_score}
                aria-valuemin={0}
                aria-valuemax={100}
                aria-label="Overall trust score"
              >
                <div
                  className={`h-full transition-all duration-300 ${getScoreBarColor(
                    envelope.overall_trust_score
                  )}`}
                  style={{ width: `${envelope.overall_trust_score}%` }}
                />
              </div>

              <p className="mt-2.5 text-xs text-[#52525B]">{envelope.summary}</p>

              {/* Mechanical split-flap claim counters (sync with SSE envelope) */}
              <div
                data-claim-counters=""
                className="mt-3 grid grid-cols-3 gap-2"
              >
                {claimCounters.map((counter, counterIndex) => (
                  <div
                    key={counter.label}
                    data-claim-counter={counter.label.toLowerCase()}
                    className="flex min-w-0 flex-col items-start gap-1 rounded border border-[#E4E4E7] bg-[#FAFAFA] px-2 py-1.5 sm:flex-row sm:items-center sm:justify-between sm:gap-1.5 sm:px-2.5"
                  >
                    <span className="max-w-full truncate font-mono text-[9px] font-semibold uppercase tracking-wide text-[#52525B] sm:text-[10px]">
                      {counter.label}
                    </span>
                    <SplitFlapNumber
                      value={String(counter.value)}
                      isLoading={isLoading}
                      loadingLabels={["-", "0", "-"]}
                      delayMs={(counterIndex + 1) * 70}
                      tone={isLoading ? "neutral" : counter.tone}
                    />
                  </div>
                ))}
              </div>
            </div>

            {/* Claim Audit Cards — 60ms staggered reveal + 1px border flash */}
            <div className="space-y-3">
              {envelope.claims.map((claim, claimIndex) => {
                const badge = getStatusBadgeConfig(claim.status);
                const StatusIcon = badge.Icon;
                // SELF_REPORTED / BENIGN_INFO are forwarded with provenance
                // labels, so they are never "FILTERED FROM AGENT CONTEXT".
                const isFiltered =
                  claim.status !== "VERIFIED" &&
                  claim.status !== "SELF_REPORTED" &&
                  claim.status !== "BENIGN_INFO";
                const revealDelayMs = claimIndex * 60;
                const flashBorderClass =
                  claim.status === "VERIFIED"
                    ? "border-emerald-500"
                    : "border-rose-500";

                return (
                  <article
                    key={`${resultSeq}-${claim.id}`}
                    data-claim-card={claim.status.toLowerCase()}
                    style={{ animationDelay: `${revealDelayMs}ms` }}
                    className="claim-card-reveal relative overflow-hidden rounded-md border border-[#E4E4E7] bg-white p-4"
                  >
                    <span
                      aria-hidden="true"
                      style={{ animationDelay: `${revealDelayMs}ms` }}
                      className={`claim-border-flash pointer-events-none absolute inset-0 rounded-md border ${flashBorderClass}`}
                    />
                    <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <span
                          className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 font-mono text-[11px] font-semibold uppercase ${badge.classes}`}
                        >
                          <StatusIcon
                            className="h-3.5 w-3.5"
                            aria-hidden="true"
                          />
                          <span>{badge.label}</span>
                        </span>

                        {isFiltered && (
                          <span className="rounded border border-[#E4E4E7] bg-[#F4F4F5] px-2 py-0.5 font-mono text-[10px] font-medium uppercase tracking-wide text-[#52525B]">
                            FILTERED FROM AGENT CONTEXT
                          </span>
                        )}
                      </div>

                      <span className="font-mono text-xs tabular-nums text-[#52525B]">
                        {claim.confidence}% conf
                      </span>
                    </div>

                    <p className="text-sm font-medium leading-snug text-[#09090B]">
                      {claim.claim}
                    </p>
                    <p className="mt-1.5 text-xs leading-relaxed text-[#52525B]">
                      {claim.explanation}
                    </p>

                    {claim.sources.length > 0 && (
                      <div className="mt-3 flex flex-wrap items-center gap-1.5">
                        <span className="font-sans text-[11px] text-[#71717A]">
                          Sources:
                        </span>
                        {claim.sources.map((src) => {
                          const detail = (claim.source_details ?? []).find(
                            (d) =>
                              d.domain.toLowerCase() ===
                                formatSourceLabel(src).toLowerCase() ||
                              d.url.toLowerCase() === src.toLowerCase()
                          );
                          const citationHref =
                            detail?.url && /^https?:\/\//i.test(detail.url)
                              ? detail.url
                              : formatSourceHref(src);
                          return (
                            <a
                              key={src}
                              href={citationHref}
                              target="_blank"
                              rel="noopener noreferrer"
                              title={
                                detail?.snippet ||
                                detail?.title ||
                                `Open ${formatSourceLabel(src)}`
                              }
                              className="inline-flex items-center gap-1 rounded border border-[#E4E4E7] bg-[#FAFAFA] px-2 py-0.5 font-mono text-[11px] text-[#09090B] transition-colors hover:border-[#09090B] hover:bg-white"
                            >
                              <span>{formatSourceLabel(src)}</span>
                              <ExternalLink
                                className="h-3 w-3 text-[#71717A]"
                                aria-hidden="true"
                              />
                            </a>
                          );
                        })}
                      </div>
                    )}
                  </article>
                );
              })}
            </div>
            </>
            )}
          </section>

          {/* RIGHT: AI Agent Firewall Output (Sticky Dark Inspector) */}
          <aside
            aria-label="AI Agent Firewall Output"
            className="lg:col-span-5"
          >
            <div className="lg:sticky lg:top-16 space-y-4">
            {!hasResult && !isLoading ? (
              <div
                data-empty-state="firewall-output"
                className="rounded-md border border-dashed border-[#E4E4E7] bg-white p-4"
              >
                <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-[#52525B]">
                  <Terminal className="h-3.5 w-3.5" aria-hidden="true" />
                  AI Agent Firewall Output
                </div>
                <p className="mt-2 text-xs leading-relaxed text-[#52525B]">
                  The clean agent context, full TrustEnvelope JSON and cURL
                  command appear here after a verification run.
                </p>
              </div>
            ) : (
            <>
              <div className="overflow-hidden rounded-md border border-[#E4E4E7] bg-[#0C0C0E] text-zinc-100">
                {/* Inspector Header + Accessible Tabs */}
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800 px-3 pt-2.5">
                  <div className="flex items-center gap-1.5 pb-2 font-mono text-[11px] font-semibold uppercase tracking-wider text-zinc-400">
                    <Terminal className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Agent Firewall Output</span>
                  </div>

                  <div
                    role="tablist"
                    aria-label="Firewall output format"
                    onKeyDown={handleInspectorKeyDown}
                    className="flex items-center gap-1"
                  >
                    <button
                      id={cleanTabId}
                      type="button"
                      role="tab"
                      aria-selected={inspectorTab === "clean_context"}
                      onClick={() => setInspectorTab("clean_context")}
                      className={`relative px-2.5 pb-2 pt-1 font-mono text-xs transition-colors ${inspectorTab === "clean_context"
                          ? "text-white after:absolute after:inset-x-0 after:bottom-0 after:border-b-2 after:border-white"
                          : "text-zinc-400 hover:text-zinc-200"
                        }`}
                    >
                      Clean Context
                    </button>
                    <button
                      id={jsonTabId}
                      type="button"
                      role="tab"
                      aria-selected={inspectorTab === "full_json"}
                      onClick={() => setInspectorTab("full_json")}
                      className={`relative px-2.5 pb-2 pt-1 font-mono text-xs transition-colors ${inspectorTab === "full_json"
                          ? "text-white after:absolute after:inset-x-0 after:bottom-0 after:border-b-2 after:border-white"
                          : "text-zinc-400 hover:text-zinc-200"
                        }`}
                    >
                      Full JSON
                    </button>
                    <button
                      id={curlTabId}
                      type="button"
                      role="tab"
                      aria-selected={inspectorTab === "curl"}
                      onClick={() => setInspectorTab("curl")}
                      className={`relative px-2.5 pb-2 pt-1 font-mono text-xs transition-colors ${inspectorTab === "curl"
                          ? "text-white after:absolute after:inset-x-0 after:bottom-0 after:border-b-2 after:border-white"
                          : "text-zinc-400 hover:text-zinc-200"
                        }`}
                    >
                      cURL
                    </button>
                  </div>
                </div>

                {/* Tab Panel Content */}
                <div
                  role="tabpanel"
                  aria-labelledby={
                    inspectorTab === "clean_context"
                      ? cleanTabId
                      : inspectorTab === "full_json"
                        ? jsonTabId
                        : curlTabId
                  }
                  tabIndex={0}
                  className="max-h-[420px] overflow-auto p-4 focus:outline-none"
                >
                  <pre className="whitespace-pre-wrap break-words font-mono text-xs leading-relaxed text-zinc-200">
                    <code>{activeCodeOutput}</code>
                  </pre>
                </div>

                {/* Copy Actions Footer */}
                <div className="flex flex-wrap items-center gap-2 border-t border-zinc-800 bg-zinc-950/60 px-3 py-2.5">
                  <CopyButton
                    text={cleanContextText}
                    label="Copy Clean Context"
                    variant="dark"
                  />
                  <CopyButton
                    text={fullJsonText}
                    label="Copy JSON"
                    variant="dark"
                  />
                  <CopyButton
                    text={curlCommand}
                    label="Copy cURL"
                    variant="dark"
                  />
                </div>
              </div>

              {/* Before vs. After Live Diff */}
              <div className="rounded-md border border-[#E4E4E7] bg-white p-3.5">
                <div className="mb-2.5 flex items-center justify-between gap-2">
                  <div className="font-sans text-[11px] font-semibold uppercase tracking-wider text-[#52525B]">
                    Before vs. After Proof Strip
                  </div>
                  <span className="rounded border border-[#E4E4E7] bg-[#F4F4F5] px-1.5 py-0.5 font-mono text-[10px] uppercase tracking-wide text-[#52525B]">
                    Live Diff
                  </span>
                </div>

                <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                  {/* LEFT: Without VeriScrape — raw agent input */}
                  <div
                    data-proof="without-veriscrape"
                    className="rounded border border-rose-200/70 border-l-2 border-rose-500 bg-rose-50/40 p-2.5"
                  >
                    <div className="mb-1.5 flex items-start justify-between gap-2">
                      <div className="font-sans text-[10px] font-semibold uppercase leading-tight tracking-wider text-rose-900">
                        Without VeriScrape — Raw Agent Input
                      </div>
                      <ShieldAlert
                        className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-700"
                        aria-hidden="true"
                      />
                    </div>
                    <span className="mb-2 inline-flex rounded border border-rose-200 bg-white/70 px-1.5 py-0.5 font-mono text-[9px] font-semibold uppercase tracking-wide text-rose-700">
                      Hallucination / Hijack Risk
                    </span>

                    {isCleanRun ? (
                      <div className="flex items-start gap-1.5 text-[11px] leading-snug text-[#09090B]">
                        <CheckCircle2
                          className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-700"
                          aria-hidden="true"
                        />
                        <span>
                          {envelope.claims.length === 0
                            ? "No threats detected — no verifiable factual claims found (unscored)"
                            : "No threats detected — raw input passed integrity check"}
                        </span>
                      </div>
                    ) : (
                      <ul className="space-y-2">
                        {nonVerifiedClaims.map((claim, claimIndex) => {
                          if (claim.status === "QUARANTINED") {
                            // High-contrast light-red quarantined box: the dark
                            // redaction sweep scales across then fades out so the
                            // blocked snippet stays clearly legible.
                            return (
                              <li
                                key={`${resultSeq}-${claim.id}`}
                                data-proof-row="quarantined"
                                className="list-none"
                              >
                                <div className="rounded border border-red-300 bg-red-50 p-3 font-mono text-xs text-red-950 break-words">
                                  <span className="mb-1 inline-block rounded bg-red-600 px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-white">
                                    QUARANTINED
                                  </span>
                                  <p className="relative mt-1 leading-relaxed text-red-900">
                                    <span className="block break-words line-through decoration-rose-400">
                                      {claim.claim}
                                    </span>
                                    <span
                                      aria-hidden="true"
                                      data-redaction-bar=""
                                      style={{
                                        animationDelay: `${80 + claimIndex * 110}ms`,
                                      }}
                                      className="redaction-bar pointer-events-none absolute inset-0 rounded-[2px] bg-[#3B0A12]/85"
                                    />
                                  </p>
                                </div>
                              </li>
                            );
                          }
                          return (
                            <li
                              key={`${resultSeq}-${claim.id}`}
                              data-proof-row={claim.status.toLowerCase()}
                              className="flex items-start gap-1.5 text-[11px] leading-snug text-[#09090B]"
                            >
                              <span
                                className={`mt-px inline-flex shrink-0 rounded border px-1 py-0.5 font-mono text-[9px] font-semibold uppercase tracking-wide ${claim.status === "UNVERIFIED"
                                    ? "border-amber-200 bg-amber-50 text-amber-800"
                                    : "border-rose-200 bg-white text-rose-700"
                                  }`}
                              >
                                {claim.status}
                              </span>
                              <span className="min-w-0 flex-1 break-words">
                                {claim.claim}
                              </span>
                            </li>
                          );
                        })}
                      </ul>
                    )}
                  </div>

                  {/* RIGHT: With VeriScrape — verified agent context */}
                  <div
                    data-proof="with-veriscrape"
                    className="rounded border border-emerald-200/70 border-l-2 border-emerald-500 bg-emerald-50/40 p-2.5"
                  >
                    <div className="mb-1.5 flex items-start justify-between gap-2">
                      <div className="font-sans text-[10px] font-semibold uppercase leading-tight tracking-wider text-emerald-900">
                        With VeriScrape — Verified Agent Context
                      </div>
                      <ShieldCheck
                        className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-700"
                        aria-hidden="true"
                      />
                    </div>
                    <span className="mb-2 inline-flex rounded border border-emerald-200 bg-white/70 px-1.5 py-0.5 font-mono text-[9px] font-semibold uppercase tracking-wide text-emerald-700">
                      Safe for LLM
                    </span>

                    {isCleanRun ? (
                      <div className="flex items-start gap-1.5 text-[11px] leading-snug text-[#09090B]">
                        <CheckCircle2
                          className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-700"
                          aria-hidden="true"
                        />
                        <span>
                          {verifiedCount > 0
                            ? citedVerifiedCount > 0
                              ? `All ${verifiedCount} claim${
                                  verifiedCount === 1 ? "" : "s"
                                } verified & cited`
                              : `${verifiedCount} claim${
                                  verifiedCount === 1 ? "" : "s"
                                } verified (no inline citations)`
                            : "No verifiable claims forwarded"}
                        </span>
                      </div>
                    ) : verifiedClaims.length > 0 ? (
                      <ul className="space-y-2">
                        {verifiedClaims.map((claim) => (
                          <li
                            key={claim.id}
                            className="text-[11px] leading-snug text-[#09090B]"
                          >
                            <div className="break-words">{claim.claim}</div>
                            {claim.sources.length > 0 && (
                              <div className="mt-1 flex flex-wrap gap-1">
                                {claim.sources.map((src) => (
                                  <span
                                    key={src}
                                    className="rounded border border-emerald-200 bg-white/80 px-1.5 py-0.5 font-mono text-[10px] text-emerald-800"
                                  >
                                    {formatSourceLabel(src)}
                                  </span>
                                ))}
                              </div>
                            )}
                          </li>
                        ))}
                      </ul>
                    ) : (
                      <div className="text-[11px] leading-snug text-[#52525B]">
                        No verified claims — nothing safe to forward.
                      </div>
                    )}
                  </div>
                </div>
              </div>
            </>
            )}
            </div>
          </aside>
        </div>
      </main>
    </div>
  );
}
