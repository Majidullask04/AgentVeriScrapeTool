"use client";

import { Fragment, useEffect, useRef, useState } from "react";
import { Activity, ArrowRight, ChevronDown, ChevronRight } from "lucide-react";
import type { TraceEvent } from "@/hooks/useLiveTrace";
import type { TrustEnvelope } from "@/types/api";
import { SplitFlapValue, type SplitFlapTone } from "./SplitFlapValue";

interface LiveAgentMonitorProps {
  events: TraceEvent[];
  connected: boolean;
  currentEnvelope: TrustEnvelope;
  currentLatencyMs: number;
  currentCacheStatus: "HIT" | "MISS" | "MOCK" | "IDLE";
  isLoading: boolean;
  /** Increments on every fresh envelope so stages settle even without SSE. */
  resultSeq: number;
}

const MATRIX_LOADING_LABELS = {
  callerSize: {
    raw: ["READING...", "COUNTING...", "INGESTING..."],
    firewall: ["SCRUBBING...", "COUNTING...", "LOCKING..."],
  },
  injections: {
    raw: ["SCANNING...", "HUNTING...", "INSPECTING..."],
    firewall: ["QUARANTINING...", "STRIPPING...", "LOCKING..."],
  },
  pii: {
    raw: ["DETECTING...", "SCANNING...", "INSPECTING..."],
    firewall: ["REDACTING...", "MASKING...", "LOCKING..."],
  },
  claims: {
    raw: ["EXTRACTING...", "CLASSIFYING...", "COUNTING..."],
    firewall: ["VERIFYING...", "FILTERING...", "LOCKING..."],
  },
  trustMath: {
    raw: ["WEIGHING...", "UNSCORED...", "PENDING..."],
    firewall: ["SCORING...", "CALCULATING...", "LOCKING..."],
  },
  speed: {
    raw: ["TIMING...", "ESTIMATING...", "WAITING..."],
    firewall: ["MEASURING...", "BENCHMARKING...", "LOCKING..."],
  },
};

const ROW_STAGGER_MS = 90;
const FIREWALL_DELAY_MS = 120;

type StageState = "pending" | "active" | "emerald" | "rose";

const STAGE_BADGE_CLASSES: Record<StageState, string> = {
  pending: "border-[#E4E4E7] bg-white text-[#71717A]",
  active: "border-amber-300 bg-amber-50 text-amber-900",
  emerald: "border-emerald-200 bg-emerald-50 text-emerald-800",
  rose: "border-rose-200 bg-rose-50 text-rose-800",
};

const STAGE_DOT_CLASSES: Record<StageState, string> = {
  pending: "bg-zinc-300",
  active: "bg-amber-500 stage-dot-active",
  emerald: "bg-emerald-600",
  rose: "bg-rose-600",
};

interface MatrixRow {
  parameter: string;
  rawDisplay: string;
  firewallDisplay: string;
  rawLabels: string[];
  firewallLabels: string[];
  rawTone: SplitFlapTone;
  firewallTone: SplitFlapTone;
  neutralized: boolean;
}

export function LiveAgentMonitor({
  events,
  currentEnvelope,
  currentLatencyMs,
  currentCacheStatus,
  isLoading,
  resultSeq,
}: LiveAgentMonitorProps) {
  const [showMatrix, setShowMatrix] = useState(false);
  const wasLoadingRef = useRef(false);

  // Auto-open the Parameter Matrix when a verification starts and keep it open
  // for the whole request so both columns flip in sequence once results land.
  useEffect(() => {
    if (isLoading && !wasLoadingRef.current) {
      setShowMatrix(true);
    }
    wasLoadingRef.current = isLoading;
  }, [isLoading]);

  const isMatrixOpen = isLoading || showMatrix;

  const latestStart = [...events]
    .reverse()
    .find((e) => e.stage === "REQUEST_START");
  const activeTraceId = latestStart?.trace_id;
  const traceEvents = activeTraceId
    ? events.filter((e) => e.trace_id === activeTraceId)
    : events;

  const gatekeeperEvt = traceEvents.find(
    (e) => e.stage === "stage_gatekeeper"
  );
  const extractedEvt = traceEvents.find((e) => e.stage === "CLAIMS_EXTRACTED");
  const verifiedEvts = traceEvents.filter((e) => e.stage === "CLAIM_VERIFIED");
  const completeEvt = traceEvents.find(
    (e) => e.stage === "COMPLETE" || e.stage === "CACHE_HIT"
  );

  const startData = (latestStart?.data ?? {}) as Record<string, unknown>;
  const completeData = (completeEvt?.data ?? {}) as Record<string, unknown>;
  const secMeta = (startData.security_meta ?? {}) as Record<string, unknown>;

  const caller = String(
    completeData.caller ?? startData.caller ?? "web-playground"
  );
  const rawChars = Number(completeData.raw_chars ?? secMeta.raw_chars ?? 0);
  const cleanChars = Number(
    completeData.clean_context_chars ?? currentEnvelope.clean_agent_context.length
  );
  const noisePct =
    rawChars > 0
      ? Math.max(0, Math.round(((rawChars - cleanChars) / rawChars) * 100))
      : 0;

  const quarantinedSpans =
    currentEnvelope.security?.quarantined_spans ??
    Number(secMeta.quarantined_spans ?? 0);
  const piiRedacted = Number(
    currentEnvelope.security?.pii_redacted_count ??
      completeData.pii_redacted_count ??
      secMeta.pii_redacted_count ??
      0
  );

  const totalClaims = currentEnvelope.claims.length;
  const verifiedCount = currentEnvelope.claims.filter(
    (c) => c.status === "VERIFIED"
  ).length;
  const disputedCount = currentEnvelope.claims.filter(
    (c) => c.status === "DISPUTED"
  ).length;
  const unverifiedCount = currentEnvelope.claims.filter(
    (c) => c.status === "UNVERIFIED"
  ).length;
  const quarantinedClaimCount = currentEnvelope.claims.filter(
    (c) => c.status === "QUARANTINED"
  ).length;

  const injectionCount = Math.max(quarantinedSpans, quarantinedClaimCount);
  const blockedCount = Math.max(
    totalClaims - verifiedCount,
    disputedCount + unverifiedCount + injectionCount
  );

  const latencyDisplay =
    typeof completeData.latency_ms === "number"
      ? `${completeData.latency_ms.toLocaleString()} ms`
      : `${currentLatencyMs.toLocaleString()} ms (${currentCacheStatus})`;

  const citedVerifiedCount = currentEnvelope.claims.filter(
    (c) => c.status === "VERIFIED" && (c.sources?.length ?? 0) > 0
  ).length;
  const cleanCharsDisplay = `${cleanChars} chars${
    cleanChars < rawChars
      ? ` (${noisePct}% noise cut)`
      : citedVerifiedCount > 0
        ? " (verified + cited)"
        : verifiedCount > 0
          ? " (verified, uncited)"
          : " (sanitized)"
  }`;
  const trustMathDisplay = `Weighted formula = ${currentEnvelope.overall_trust_score} / 100`;
  const callerSizeRaw = `${caller} · ${
    rawChars > 0 ? `${rawChars} chars` : "raw_text"
  }`;

  const rawFlagParts: string[] = [];
  if (disputedCount > 0) rawFlagParts.push(`${disputedCount} DISPUTED`);
  if (injectionCount > 0) {
    rawFlagParts.push(
      `${injectionCount} INJECTION${injectionCount === 1 ? "" : "S"}`
    );
  }
  if (unverifiedCount > 0) {
    rawFlagParts.push(`${unverifiedCount} UNVERIFIED`);
  }
  const claimsRawDisplay =
    rawFlagParts.length > 0
      ? rawFlagParts.join(" · ")
      : `${totalClaims} CLAIM${totalClaims === 1 ? "" : "S"} · 0 FLAGGED`;
  const claimsFirewallDisplay =
    blockedCount > 0
      ? `${blockedCount} BLOCKED · ONLY VERIFIED KEPT`
      : `${verifiedCount} VERIFIED · ALL KEPT`;

  const matrixRows: MatrixRow[] = [
    {
      parameter: "Caller & Size",
      rawDisplay: callerSizeRaw,
      firewallDisplay: cleanCharsDisplay,
      rawLabels: MATRIX_LOADING_LABELS.callerSize.raw,
      firewallLabels: MATRIX_LOADING_LABELS.callerSize.firewall,
      rawTone: "neutral",
      firewallTone: "emerald",
      neutralized:
        quarantinedSpans > 0 || piiRedacted > 0 || blockedCount > 0,
    },
    {
      parameter: "Prompt Injections",
      rawDisplay: `${quarantinedSpans} hidden/override/imperative directive${
        quarantinedSpans === 1 ? "" : "s"
      }`,
      firewallDisplay:
        quarantinedSpans > 0
          ? `${quarantinedSpans} INJECTIONS STOPPED · 0 passed to LLM`
          : "0 passed to LLM (CLEAN)",
      rawLabels: MATRIX_LOADING_LABELS.injections.raw,
      firewallLabels: MATRIX_LOADING_LABELS.injections.firewall,
      rawTone: quarantinedSpans > 0 ? "rose" : "neutral",
      firewallTone: "emerald",
      neutralized: injectionCount > 0,
    },
    {
      parameter: "PII Exposure",
      rawDisplay: `${piiRedacted} detected identifier${
        piiRedacted === 1 ? "" : "s"
      }`,
      firewallDisplay:
        piiRedacted > 0
          ? "0 sent to cloud LLM (REDACTED)"
          : "0 sent to cloud LLM (CLEAN)",
      rawLabels: MATRIX_LOADING_LABELS.pii.raw,
      firewallLabels: MATRIX_LOADING_LABELS.pii.firewall,
      rawTone: piiRedacted > 0 ? "rose" : "neutral",
      firewallTone: "emerald",
      neutralized: piiRedacted > 0,
    },
    {
      parameter: "Claim Breakdown",
      rawDisplay: claimsRawDisplay,
      firewallDisplay: claimsFirewallDisplay,
      rawLabels: MATRIX_LOADING_LABELS.claims.raw,
      firewallLabels: MATRIX_LOADING_LABELS.claims.firewall,
      rawTone:
        disputedCount > 0 || injectionCount > 0 ? "rose" : "neutral",
      firewallTone: "emerald",
      neutralized: blockedCount > 0,
    },
    {
      parameter: "Trust Score Math",
      rawDisplay: "Unscored raw prose",
      firewallDisplay: trustMathDisplay,
      rawLabels: MATRIX_LOADING_LABELS.trustMath.raw,
      firewallLabels: MATRIX_LOADING_LABELS.trustMath.firewall,
      rawTone: "neutral",
      firewallTone: "neutral",
      neutralized: false,
    },
    {
      parameter: "Execution Speed",
      rawDisplay: "Serial estimate (~10–14s)",
      firewallDisplay: latencyDisplay,
      rawLabels: MATRIX_LOADING_LABELS.speed.raw,
      firewallLabels: MATRIX_LOADING_LABELS.speed.firewall,
      rawTone: "neutral",
      firewallTone: "emerald",
      neutralized: false,
    },
  ];

  const gatekeeperData = (gatekeeperEvt?.data ?? {}) as Record<string, unknown>;
  const specialistTools = Array.isArray(gatekeeperData.tools_to_open)
    ? gatekeeperData.tools_to_open.map((tool) => String(tool))
    : [];
  const gatekeeperContentType = String(gatekeeperData.content_type ?? "");
  const gatekeeperConfidence =
    typeof gatekeeperData.confidence === "number"
      ? gatekeeperData.confidence
      : null;
  const gatekeeperLatencyMs =
    typeof gatekeeperData.latency_ms === "number"
      ? gatekeeperData.latency_ms
      : null;
  const gatekeeperRisk = String(gatekeeperData.injection_risk ?? "none");

  // SSE-driven Gatekeeper pipeline stages:
  //   0. Deterministic Floor  — always runs first (REQUEST_START)
  //   1. Gatekeeper Router    — stage_gatekeeper routing manifest
  //   2. Specialist Tools     — CLAIMS_EXTRACTED / CLAIM_VERIFIED events
  //   3. Trust Envelope       — COMPLETE / CACHE_HIT
  const pipelineDone =
    Boolean(completeEvt) || (!isLoading && resultSeq > 0);
  const stages: Array<{
    key: string;
    label: string;
    detail: string;
    state: StageState;
  }> = [
    {
      key: "floor",
      label: "0. Deterministic Floor",
      detail: `${quarantinedSpans} quarantined`,
      state:
        latestStart || completeEvt || pipelineDone
          ? "emerald"
          : isLoading
            ? "active"
            : "pending",
    },
    {
      key: "gatekeeper",
      label: "1. Gatekeeper Router",
      detail: gatekeeperEvt
        ? `${gatekeeperContentType || "general"} · ${specialistTools.length} tool${
            specialistTools.length === 1 ? "" : "s"
          }`
        : `${quarantinedSpans} quarantined`,
      state:
        gatekeeperEvt || extractedEvt || pipelineDone
          ? quarantinedSpans > 0 || gatekeeperRisk === "high"
            ? "rose"
            : "emerald"
          : isLoading && latestStart
            ? "active"
            : "pending",
    },
    {
      key: "specialists",
      label: "2. Specialist Tools",
      detail: `${verifiedEvts.length || totalClaims} checked`,
      state:
        verifiedEvts.length > 0 || pipelineDone
          ? disputedCount > 0
            ? "rose"
            : "emerald"
          : gatekeeperEvt || extractedEvt
            ? "active"
            : "pending",
    },
    {
      key: "envelope",
      label: "3. Trust Envelope",
      detail: `${currentEnvelope.overall_trust_score}/100`,
      state: pipelineDone
        ? currentEnvelope.overall_trust_score >= 50
          ? "emerald"
          : "rose"
        : isLoading && verifiedEvts.length > 0
          ? "active"
          : "pending",
    },
  ];
  const SPECIALIST_LABELS: Record<string, string> = {
    injection_shield: "Injection Shield",
    secrets_and_pii_guard: "Secrets & PII Guard",
    document_guard: "Document Guard",
    source_trust: "Source Trust",
    claim_verifier: "Claim Verifier",
  };
  const activeStageIndex = isLoading
    ? stages.findIndex((stage) => stage.state === "active")
    : -1;
  // Traveling pulse sits on the connector leaving the active stage
  // (stages 3 and 4 share the final connector into the Trust Envelope).
  const pulseConnectorIndex =
    activeStageIndex >= 0
      ? Math.min(activeStageIndex, stages.length - 2)
      : -1;

  return (
    <section
      aria-label="Live Agent Monitor"
      className="mb-5 rounded-md border border-[#E4E4E7] bg-white"
    >
      <div className="flex items-center justify-between gap-3 px-4 py-2.5">
        <div className="flex items-center gap-2.5">
          <Activity className="h-4 w-4 text-[#09090B]" aria-hidden="true" />
          <span className="font-sans text-xs font-semibold uppercase tracking-wider text-[#09090B]">
            Live Agent Monitor
          </span>
          {activeTraceId && (
            <span className="rounded border border-[#E4E4E7] bg-[#F4F4F5] px-1.5 py-0.5 font-mono text-[11px] text-[#52525B]">
              trace:{activeTraceId}
            </span>
          )}
        </div>
      </div>

      <div className="space-y-4 border-t border-[#E4E4E7] p-4">
        {/* Live Stepper — SSE pipeline stages with traveling pulse */}
        <ol
          data-pipeline-stepper=""
          aria-label="SSE pipeline stages"
          className="flex flex-col rounded border border-[#E4E4E7] bg-[#FAFAFA] px-2 py-2 font-mono text-[11px] sm:flex-row sm:items-stretch sm:px-3"
        >
          {stages.map((stage, index) => {
            const isDone = stage.state === "emerald" || stage.state === "rose";
            // The connector rendered before stage `index` links the previous
            // stage to this one, so color it from those two neighbors.
            const prevStage = index > 0 ? stages[index - 1] : undefined;
            const prevDone =
              prevStage?.state === "emerald" || prevStage?.state === "rose";
            const connectorDone = prevDone && isDone;
            const connectorRose =
              connectorDone &&
              (prevStage?.state === "rose" || stage.state === "rose");

            return (
              <Fragment key={stage.key}>
                {index > 0 && (
                  <li
                    aria-hidden="true"
                    className="flex h-3 w-full shrink-0 items-center justify-center sm:h-auto sm:w-6"
                  >
                    <span
                      data-stepper-connector={index - 1}
                      data-pulsing={
                        pulseConnectorIndex === index - 1 ? "true" : "false"
                      }
                      className={`relative block h-3 w-px overflow-hidden rounded-full sm:h-px sm:w-full ${
                        connectorDone
                          ? connectorRose
                            ? "bg-rose-400/70"
                            : "bg-emerald-500/70"
                          : "bg-[#E4E4E7]"
                      }`}
                    >
                      {pulseConnectorIndex === index - 1 && (
                        <span
                          data-stepper-pulse=""
                          className="stepper-pulse absolute left-1/2 top-0 h-1/2 w-[3px] rounded-full bg-gradient-to-b from-transparent via-emerald-500 to-cyan-400 sm:left-0 sm:top-1/2 sm:h-[3px] sm:w-1/2 sm:bg-gradient-to-r"
                        />
                      )}
                    </span>
                  </li>
                )}
                <li
                  data-stepper-stage={stage.key}
                  data-stage-state={stage.state}
                  className="min-w-0 sm:flex-1"
                >
                  <div
                    key={`${stage.key}-${stage.state}`}
                    className={`stage-snap flex h-full flex-col gap-0.5 rounded border px-1.5 py-1.5 leading-[1.25] transition-colors duration-200 sm:px-2.5 ${STAGE_BADGE_CLASSES[stage.state]}`}
                  >
                    <span className="flex items-start gap-1.5">
                      <span
                        aria-hidden="true"
                        className={`mt-[3px] h-1.5 w-1.5 shrink-0 rounded-full ${STAGE_DOT_CLASSES[stage.state]}`}
                      />
                      <span className="min-w-0 break-words font-semibold uppercase tracking-wide">
                        {stage.label}
                      </span>
                    </span>
                    <span className="break-words text-[10px] tabular-nums opacity-80">
                      {stage.detail}
                    </span>
                  </div>
                </li>
              </Fragment>
            );
          })}
        </ol>

        {/* Gatekeeper routing manifest badges (opened specialist tools) */}
        {gatekeeperEvt && (
          <div
            data-gatekeeper-badges=""
            className="flex flex-wrap items-center gap-1.5 font-mono text-[10px]"
          >
            <span className="rounded border border-[#E4E4E7] bg-[#F4F4F5] px-1.5 py-0.5 uppercase tracking-wide text-[#52525B]">
              Gatekeeper: {gatekeeperContentType || "general"}
              {gatekeeperConfidence !== null
                ? ` · conf ${Math.round(gatekeeperConfidence * 100)}%`
                : ""}
              {gatekeeperLatencyMs !== null
                ? ` · ${gatekeeperLatencyMs}ms`
                : ""}
            </span>
            {specialistTools.length > 0 ? (
              specialistTools.map((tool) => (
                <span
                  key={tool}
                  data-specialist-badge={tool}
                  data-specialist-open="true"
                  className="rounded border border-cyan-200 bg-cyan-50 px-1.5 py-0.5 font-semibold text-cyan-800"
                >
                  [{SPECIALIST_LABELS[tool] ?? tool}]
                </span>
              ))
            ) : (
              <span
                data-specialist-badge="none"
                data-specialist-open="false"
                className="rounded border border-emerald-200 bg-emerald-50 px-1.5 py-0.5 font-semibold text-emerald-800"
              >
                [Fast-path · no tools opened]
              </span>
            )}
          </div>
        )}

        {/* Parameter Matrix toggle */}
        <div className="flex items-center justify-end">
          <button
            type="button"
            onClick={() => setShowMatrix((prev) => !prev)}
            disabled={isLoading}
            aria-expanded={isMatrixOpen}
            title={
              isLoading
                ? "Parameter Matrix stays open while verifying"
                : undefined
            }
            className="inline-flex items-center gap-1.5 rounded border border-[#E4E4E7] bg-white px-2.5 py-1.5 font-sans text-xs font-medium text-[#09090B] transition-colors hover:border-[#09090B] disabled:cursor-not-allowed disabled:opacity-60 disabled:hover:border-[#E4E4E7]"
          >
            {isMatrixOpen ? (
              <ChevronDown
                className="h-3.5 w-3.5 text-[#52525B]"
                aria-hidden="true"
              />
            ) : (
              <ChevronRight
                className="h-3.5 w-3.5 text-[#52525B]"
                aria-hidden="true"
              />
            )}
            <span>
              {isMatrixOpen
                ? "Hide Parameter Matrix"
                : "Show Parameter Matrix"}
            </span>
          </button>
        </div>

        {isMatrixOpen && (
          <div className="relative overflow-x-auto rounded border border-[#E4E4E7]">
            <table className="w-full min-w-[720px] table-fixed border-collapse text-left text-xs">
              <colgroup>
                <col className="w-[150px]" />
                <col />
                <col className="w-9" />
                <col />
              </colgroup>
              <thead>
                <tr className="border-b border-[#E4E4E7] bg-[#F4F4F5] font-sans text-[11px] uppercase text-[#52525B]">
                  <th scope="col" className="px-3 py-2 font-semibold">
                    Parameter
                  </th>
                  <th scope="col" className="px-3 py-2 font-semibold">
                    Raw Agent Input (Untrusted)
                  </th>
                  <th
                    scope="col"
                    aria-label="Firewall transformation"
                    className="px-1 py-2 text-center font-semibold"
                  >
                    <ArrowRight
                      className="mx-auto h-3 w-3"
                      aria-hidden="true"
                    />
                  </th>
                  <th scope="col" className="px-3 py-2 font-semibold">
                    After VeriScrape Firewall
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E4E4E7] font-mono text-[11px] tabular-nums">
                {matrixRows.map((row, rowIndex) => {
                  const rawDelay = rowIndex * ROW_STAGGER_MS;
                  const firewallDelay = rawDelay + FIREWALL_DELAY_MS;
                  const arrowNeutralized = !isLoading && row.neutralized;

                  return (
                    <tr key={row.parameter} data-parameter={row.parameter}>
                      <th
                        scope="row"
                        className="px-3 py-2 text-left font-sans font-semibold text-[#09090B]"
                      >
                        {row.parameter}
                      </th>
                      <td data-column="raw" className="px-3 py-2">
                        <SplitFlapValue
                          value={row.rawDisplay}
                          isLoading={isLoading}
                          loadingLabels={row.rawLabels}
                          delayMs={rawDelay}
                          tone={isLoading ? "neutral" : row.rawTone}
                        />
                      </td>
                      <td
                        data-column="delta"
                        data-neutralized={arrowNeutralized ? "true" : "false"}
                        title={
                          row.neutralized
                            ? "Threat neutralized"
                            : "Passed through"
                        }
                        className="px-1 py-2 text-center align-middle"
                      >
                        <ArrowRight
                          aria-hidden="true"
                          style={{
                            transitionDelay: isLoading
                              ? "0ms"
                              : `${firewallDelay}ms`,
                          }}
                          className={`mx-auto h-3.5 w-3.5 transition-colors duration-200 ${
                            arrowNeutralized
                              ? "text-emerald-600"
                              : "text-zinc-300"
                          }`}
                        />
                      </td>
                      <td data-column="firewall" className="px-3 py-2">
                        <SplitFlapValue
                          value={row.firewallDisplay}
                          isLoading={isLoading}
                          loadingLabels={row.firewallLabels}
                          delayMs={firewallDelay}
                          tone={isLoading ? "neutral" : row.firewallTone}
                        />
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
}
