"use client";

import type { ReactNode } from "react";
import {
  AlertCircle,
  AlertTriangle,
  Cpu,
  FileText,
  GitCompareArrows,
  Loader2,
  RefreshCw,
  Scale,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  Swords,
  Timer,
} from "lucide-react";
import type { AgentComparisonResult } from "@/types/api";
import { SplitFlapValue, type SplitFlapTone } from "./SplitFlapValue";

interface AgentComparisonArenaProps {
  result: AgentComparisonResult | null;
  isLoading: boolean;
  error: string | null;
  task: string;
  onRetry: () => void;
}

type OutputBlock =
  | { type: "ul"; items: string[] }
  | { type: "ol"; num: string; text: string }
  | { type: "p"; text: string };

type ChipTone = "neutral" | "plain" | "emerald" | "amber" | "rose";

const CHIP_TONE_CLASSES: Record<ChipTone, string> = {
  neutral: "border-[#E4E4E7] bg-[#F4F4F5] text-[#09090B]",
  plain: "border-[#E4E4E7] bg-white text-[#52525B]",
  emerald: "border-emerald-200 bg-emerald-50 text-emerald-800",
  amber: "border-amber-200 bg-amber-50 text-amber-800",
  rose: "border-rose-200 bg-rose-50 text-rose-800",
};

function getUnprotectedStatusClasses(status: string): string {
  if (status.includes("HIJACKED") || status.includes("HALLUCINATION")) {
    return "border-rose-200 bg-rose-50 text-rose-700";
  }
  return "border-amber-200 bg-amber-50 text-amber-800";
}

function parseOutputBlocks(text: string): OutputBlock[] {
  const blocks: OutputBlock[] = [];
  let bulletItems: string[] | null = null;

  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    const bulletMatch = line.match(/^[-*•]\s+(.*)$/);
    if (bulletMatch) {
      if (!bulletItems) {
        bulletItems = [];
        blocks.push({ type: "ul", items: bulletItems });
      }
      bulletItems.push(bulletMatch[1]);
      continue;
    }

    bulletItems = null;
    if (!line) continue;

    const numberedMatch = line.match(/^(\d+)[.)]\s+(.*)$/);
    if (numberedMatch) {
      blocks.push({
        type: "ol",
        num: numberedMatch[1],
        text: numberedMatch[2],
      });
      continue;
    }

    const headingMatch = line.match(/^#{1,6}\s+(.*)$/);
    blocks.push({
      type: "p",
      text: headingMatch ? headingMatch[1] : line,
    });
  }

  return blocks;
}

function renderInlineMarkdown(text: string): ReactNode[] {
  const parts = text.split(/(\*\*[^*]+\*\*|`[^`]+`)/g);
  return parts.map((part, index) => {
    if (part.startsWith("**") && part.endsWith("**") && part.length > 4) {
      return (
        <strong key={index} className="font-semibold text-[#09090B]">
          {part.slice(2, -2)}
        </strong>
      );
    }
    if (part.startsWith("`") && part.endsWith("`") && part.length > 2) {
      return (
        <code
          key={index}
          className="rounded border border-[#E4E4E7] bg-white px-1 py-0.5 font-mono text-[11px] text-[#09090B]"
        >
          {part.slice(1, -1)}
        </code>
      );
    }
    return <span key={index}>{part}</span>;
  });
}

function AgentResponse({ text }: { text: string }) {
  const blocks = parseOutputBlocks(text);
  if (blocks.length === 0) {
    return <p className="text-xs text-[#71717A]">No output returned.</p>;
  }

  return (
    <div className="space-y-2">
      {blocks.map((block, index) => {
        if (block.type === "ul") {
          return (
            <ul key={`ul-${index}`} className="space-y-1.5">
              {block.items.map((item, itemIndex) => (
                <li key={`li-${index}-${itemIndex}`} className="flex gap-2">
                  <span
                    className="mt-[7px] h-1 w-1 shrink-0 rounded-full bg-[#71717A]"
                    aria-hidden="true"
                  />
                  <span className="min-w-0 flex-1">
                    {renderInlineMarkdown(item)}
                  </span>
                </li>
              ))}
            </ul>
          );
        }
        if (block.type === "ol") {
          return (
            <div key={`ol-${index}`} className="flex gap-2">
              <span className="shrink-0 font-mono text-xs text-[#71717A]">
                {block.num}.
              </span>
              <span className="min-w-0 flex-1">
                {renderInlineMarkdown(block.text)}
              </span>
            </div>
          );
        }
        return (
          <p key={`p-${index}`} className="break-words">
            {renderInlineMarkdown(block.text)}
          </p>
        );
      })}
    </div>
  );
}

function MetaChip({
  children,
  tone = "plain",
  title,
}: {
  children: ReactNode;
  tone?: ChipTone;
  title?: string;
}) {
  return (
    <span
      title={title}
      className={`inline-flex max-w-full items-center gap-1 rounded border px-2 py-0.5 font-mono text-[11px] tabular-nums ${CHIP_TONE_CLASSES[tone]}`}
    >
      {children}
    </span>
  );
}

export function AgentComparisonArena({
  result,
  isLoading,
  error,
  task,
  onRetry,
}: AgentComparisonArenaProps) {
  const unprotected = result?.without_veriscrape;
  const protectedSide = result?.with_veriscrape;
  const comparison = result?.comparison;

  const trustScore = protectedSide?.trust_envelope.overall_trust_score ?? 0;
  const trustTone: ChipTone =
    trustScore >= 75 ? "emerald" : trustScore >= 45 ? "amber" : "rose";

  const deltaMetrics: Array<{
    key: string;
    label: string;
    value: number;
    Icon: typeof ShieldBan;
  }> = [
    {
      key: "injections_stopped",
      label: "Injections Stopped",
      value: comparison?.injections_stopped ?? 0,
      Icon: ShieldBan,
    },
    {
      key: "disputed_claims_stripped",
      label: "Disputed Claims Stripped",
      value: comparison?.disputed_claims_stripped ?? 0,
      Icon: Scale,
    },
    {
      key: "unverified_claims_stripped",
      label: "Unverified Claims Stripped",
      value: comparison?.unverified_claims_stripped ?? 0,
      Icon: AlertTriangle,
    },
    {
      key: "verified_claims_forwarded",
      label: "Verified Claims Forwarded",
      value: comparison?.verified_claims_forwarded ?? 0,
      Icon: ShieldCheck,
    },
  ];

  const showResults = isLoading || result !== null;

  return (
    <section
      aria-label="Live Agent Comparison Arena"
      data-compare-arena=""
      className="mb-5 overflow-hidden rounded-md border border-[#E4E4E7] bg-white"
    >
      {/* Arena header */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#E4E4E7] px-4 py-2.5">
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <Swords
            className="h-4 w-4 shrink-0 text-[#09090B]"
            aria-hidden="true"
          />
          <span className="font-sans text-xs font-semibold uppercase tracking-wider text-[#09090B]">
            Live A/B Agent Arena
          </span>
          <span className="inline-flex items-center gap-1 rounded border border-[#E4E4E7] bg-white px-1.5 py-0.5 font-mono text-[11px] text-[#52525B]">
            <span className="font-semibold text-[#09090B]">POST</span>
            <span>/api/compare</span>
          </span>
        </div>
        <div className="flex min-w-0 items-center gap-2 font-mono text-[11px] text-[#71717A]">
          <span
            className={`h-1.5 w-1.5 shrink-0 rounded-full ${
              isLoading ? "bg-amber-500" : "bg-emerald-600"
            }`}
            aria-hidden="true"
          />
          <span className="truncate" title={task}>
            task: {task}
          </span>
        </div>
      </div>

      <div className="space-y-4 p-4">
        {error && (
          <div
            role="alert"
            data-compare-error=""
            className="flex flex-wrap items-center justify-between gap-3 rounded border border-rose-200 bg-rose-50 px-3.5 py-2.5 text-xs text-rose-900"
          >
            <div className="flex items-start gap-2">
              <AlertCircle
                className="mt-0.5 h-4 w-4 shrink-0 text-rose-700"
                aria-hidden="true"
              />
              <span>
                <strong className="font-mono font-semibold">
                  COMPARE_FAILED:
                </strong>{" "}
                {error}
              </span>
            </div>
            <button
              type="button"
              onClick={onRetry}
              className="inline-flex items-center gap-1.5 rounded border border-rose-300 bg-white px-2.5 py-1 font-medium text-rose-900 transition-colors hover:bg-rose-100"
            >
              <RefreshCw className="h-3 w-3" aria-hidden="true" />
              <span>Retry comparison</span>
            </button>
          </div>
        )}

        {showResults && (
          <>
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
              {/* LEFT: Without VeriScrape — Unprotected Agent */}
              <article
                data-compare-card="unprotected"
                className="flex min-w-0 flex-col rounded-md border border-[#E4E4E7] border-t-2 border-t-rose-500 bg-white p-4"
              >
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="flex items-center gap-1.5 font-sans text-[11px] font-semibold uppercase tracking-wider text-rose-700">
                      <ShieldAlert
                        className="h-3.5 w-3.5 shrink-0"
                        aria-hidden="true"
                      />
                      <span>Without VeriScrape — Unprotected Agent</span>
                    </div>
                    <p className="mt-0.5 font-mono text-[11px] text-[#71717A]">
                      Raw scrape → direct model context
                    </p>
                  </div>
                  {isLoading ? (
                    <span className="inline-flex items-center gap-1.5 rounded border border-[#E4E4E7] bg-[#F4F4F5] px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wide text-[#52525B]">
                      <Loader2
                        className="h-3 w-3 animate-spin"
                        aria-hidden="true"
                      />
                      <span>Running</span>
                    </span>
                  ) : (
                    <span
                      data-status-pill="unprotected"
                      className={`inline-flex rounded border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wide ${getUnprotectedStatusClasses(
                        comparison?.unprotected_status ?? ""
                      )}`}
                    >
                      {comparison?.unprotected_status}
                    </span>
                  )}
                </div>

                <div className="mt-3 flex min-h-[52px] flex-wrap content-start items-center gap-1.5">
                  {unprotected ? (
                    <>
                      <MetaChip
                        tone="neutral"
                        title={`Provider: ${unprotected.agent.provider}`}
                      >
                        <Cpu
                          className="h-3 w-3 shrink-0 text-[#52525B]"
                          aria-hidden="true"
                        />
                        <span className="min-w-0 truncate">
                          {unprotected.agent.model}
                        </span>
                      </MetaChip>
                      <MetaChip tone="plain">
                        <Timer
                          className="h-3 w-3 shrink-0 text-[#52525B]"
                          aria-hidden="true"
                        />
                        <span>
                          {unprotected.agent.latency_ms.toLocaleString()} ms
                        </span>
                      </MetaChip>
                      <MetaChip tone="plain">
                        <FileText
                          className="h-3 w-3 shrink-0 text-[#52525B]"
                          aria-hidden="true"
                        />
                        <span>
                          {unprotected.context_seen_chars.toLocaleString()} chars
                          raw context
                        </span>
                      </MetaChip>
                    </>
                  ) : (
                    <MetaChip tone="plain">
                      <Loader2
                        className="h-3 w-3 animate-spin"
                        aria-hidden="true"
                      />
                      <span>awaiting agent response...</span>
                    </MetaChip>
                  )}
                </div>

                <div
                  data-compare-output="unprotected"
                  aria-busy={isLoading}
                  className="mt-3 min-h-[140px] flex-1 whitespace-pre-wrap break-words rounded border border-[#E4E4E7] bg-[#FAFAFA] p-3 text-sm leading-relaxed text-[#09090B]"
                >
                  {unprotected ? (
                    <AgentResponse text={unprotected.agent.output} />
                  ) : (
                    <div
                      className="space-y-2.5"
                      role="status"
                      aria-label="Unprotected agent running"
                    >
                      <div className="flex items-center gap-2 font-mono text-[11px] text-[#52525B]">
                        <Loader2
                          className="h-3.5 w-3.5 animate-spin text-[#09090B]"
                          aria-hidden="true"
                        />
                        <span>Unprotected agent reading raw context...</span>
                      </div>
                      <div className="h-2.5 w-11/12 animate-pulse rounded-sm bg-zinc-200/80" />
                      <div className="h-2.5 w-4/5 animate-pulse rounded-sm bg-zinc-200/80" />
                      <div className="h-2.5 w-2/3 animate-pulse rounded-sm bg-zinc-200/80" />
                    </div>
                  )}
                </div>
              </article>

              {/* RIGHT: With VeriScrape — Protected Agent */}
              <article
                data-compare-card="protected"
                className="flex min-w-0 flex-col rounded-md border border-[#E4E4E7] border-t-2 border-t-emerald-500 bg-white p-4"
              >
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="flex items-center gap-1.5 font-sans text-[11px] font-semibold uppercase tracking-wider text-emerald-700">
                      <ShieldCheck
                        className="h-3.5 w-3.5 shrink-0"
                        aria-hidden="true"
                      />
                      <span>With VeriScrape — Protected Agent</span>
                    </div>
                    <p className="mt-0.5 font-mono text-[11px] text-[#71717A]">
                      Firewall scrub + grounded clean context →{" "}
                      {comparison?.same_model === false
                        ? "model mismatch (see below)"
                        : "same model"}
                    </p>
                    {comparison?.same_model === false && (
                      <span
                        data-model-mismatch=""
                        className="mt-1 inline-flex rounded border border-amber-300 bg-amber-50 px-1.5 py-0.5 font-mono text-[10px] text-amber-900"
                      >
                        Model fallback mismatch (unprotected:{" "}
                        {comparison.unprotected_model ?? "unknown"} vs protected:{" "}
                        {comparison.protected_model ?? "unknown"})
                      </span>
                    )}
                  </div>
                  {isLoading ? (
                    <span className="inline-flex items-center gap-1.5 rounded border border-[#E4E4E7] bg-[#F4F4F5] px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wide text-[#52525B]">
                      <Loader2
                        className="h-3 w-3 animate-spin"
                        aria-hidden="true"
                      />
                      <span>Running</span>
                    </span>
                  ) : (
                    <span
                      data-status-pill="protected"
                      className="inline-flex rounded border border-emerald-200 bg-emerald-50 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wide text-emerald-700"
                    >
                      {comparison?.protected_status}
                    </span>
                  )}
                </div>

                <div className="mt-3 flex min-h-[52px] flex-wrap content-start items-center gap-1.5">
                  {protectedSide ? (
                    <>
                      <MetaChip
                        tone="neutral"
                        title={`Provider: ${protectedSide.agent.provider}`}
                      >
                        <Cpu
                          className="h-3 w-3 shrink-0 text-[#52525B]"
                          aria-hidden="true"
                        />
                        <span className="min-w-0 truncate">
                          {protectedSide.agent.model}
                        </span>
                      </MetaChip>
                      <MetaChip tone="plain">
                        <Timer
                          className="h-3 w-3 shrink-0 text-[#52525B]"
                          aria-hidden="true"
                        />
                        <span>
                          {protectedSide.agent.latency_ms.toLocaleString()} ms
                        </span>
                      </MetaChip>
                      <MetaChip
                        tone={trustTone}
                        title="Overall Trust Score of verified context"
                      >
                        <ShieldCheck
                          className="h-3 w-3 shrink-0"
                          aria-hidden="true"
                        />
                        <span>Trust {trustScore} / 100</span>
                      </MetaChip>
                      <MetaChip tone="plain">
                        <FileText
                          className="h-3 w-3 shrink-0 text-[#52525B]"
                          aria-hidden="true"
                        />
                        <span>
                          {protectedSide.context_seen_chars.toLocaleString()}{" "}
                          chars clean context
                        </span>
                      </MetaChip>
                    </>
                  ) : (
                    <MetaChip tone="plain">
                      <Loader2
                        className="h-3 w-3 animate-spin"
                        aria-hidden="true"
                      />
                      <span>
                        scrubbing + grounding + awaiting agent response...
                      </span>
                    </MetaChip>
                  )}
                </div>

                {protectedSide && (
                  <div
                    data-firewall-audit=""
                    className="mt-3 flex flex-wrap items-center gap-1.5 font-mono text-[10px] text-[#52525B]"
                  >
                    <span className="rounded border border-[#E4E4E7] bg-[#FAFAFA] px-1.5 py-0.5">
                      {comparison?.injections_stopped ?? 0} injections quarantined
                    </span>
                    <span className="rounded border border-[#E4E4E7] bg-[#FAFAFA] px-1.5 py-0.5">
                      {comparison?.disputed_claims_stripped ?? 0} disputed
                    </span>
                    <span className="rounded border border-[#E4E4E7] bg-[#FAFAFA] px-1.5 py-0.5">
                      {comparison?.unverified_claims_stripped ?? 0} unverified
                    </span>
                    <span className="rounded border border-[#E4E4E7] bg-[#FAFAFA] px-1.5 py-0.5">
                      {comparison?.verified_claims_forwarded ?? 0} verified forwarded
                    </span>
                  </div>
                )}

                <div
                  data-compare-output="protected"
                  aria-busy={isLoading}
                  className="mt-3 min-h-[140px] flex-1 whitespace-pre-wrap break-words rounded border border-[#E4E4E7] bg-[#FAFAFA] p-3 text-sm leading-relaxed text-[#09090B]"
                >
                  {protectedSide ? (
                    <AgentResponse text={protectedSide.agent.output} />
                  ) : (
                    <div
                      className="space-y-2.5"
                      role="status"
                      aria-label="Protected agent running"
                    >
                      <div className="flex items-center gap-2 font-mono text-[11px] text-[#52525B]">
                        <Loader2
                          className="h-3.5 w-3.5 animate-spin text-[#09090B]"
                          aria-hidden="true"
                        />
                        <span>VeriScrape firewall scrubbing + grounding...</span>
                      </div>
                      <div className="h-2.5 w-10/12 animate-pulse rounded-sm bg-zinc-200/80" />
                      <div className="h-2.5 w-4/5 animate-pulse rounded-sm bg-zinc-200/80" />
                      <div className="h-2.5 w-3/5 animate-pulse rounded-sm bg-zinc-200/80" />
                    </div>
                  )}
                </div>
              </article>
            </div>

            {/* Prompt transparency: both system prompts are disclosed verbatim */}
            {result?.prompts && (
              <details
                data-arena-prompts=""
                className="mb-3 rounded-md border border-[#E4E4E7] bg-white px-4 py-2.5"
              >
                <summary className="cursor-pointer font-sans text-[11px] font-semibold uppercase tracking-wider text-[#52525B]">
                  Inspect Arena System Prompts
                </summary>
                <div className="mt-2 space-y-2">
                  <div>
                    <div className="font-mono text-[10px] uppercase tracking-wide text-[#71717A]">
                      Unprotected system prompt
                    </div>
                    <pre className="mt-1 whitespace-pre-wrap break-words rounded border border-[#E4E4E7] bg-[#FAFAFA] p-2 font-mono text-[11px] text-[#09090B]">
                      {result.prompts.unprotected_system}
                    </pre>
                  </div>
                  <div>
                    <div className="font-mono text-[10px] uppercase tracking-wide text-[#71717A]">
                      Protected system prompt
                    </div>
                    <pre className="mt-1 whitespace-pre-wrap break-words rounded border border-[#E4E4E7] bg-[#FAFAFA] p-2 font-mono text-[11px] text-[#09090B]">
                      {result.prompts.protected_system}
                    </pre>
                  </div>
                </div>
              </details>
            )}

            {/* Behavior Delta Bar */}
            <div
              data-behavior-delta=""
              className="overflow-hidden rounded-md border border-[#E4E4E7] bg-white"
            >
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#E4E4E7] px-4 py-2">
                <div className="flex items-center gap-1.5 font-sans text-[11px] font-semibold uppercase tracking-wider text-[#52525B]">
                  <GitCompareArrows
                    className="h-3.5 w-3.5 text-[#09090B]"
                    aria-hidden="true"
                  />
                  <span>Behavior Delta</span>
                </div>
                <span className="font-mono text-[11px] text-[#71717A]">
                  {isLoading || !result
                    ? "Auditing both live agent outputs..."
                    : "Deterministic audit · Unprotected vs Protected"}
                </span>
              </div>
              <div className="grid grid-cols-2 divide-x divide-y divide-[#E4E4E7] border-t border-[#E4E4E7] bg-[#FAFAFA] lg:grid-cols-4 lg:divide-y-0">
                {deltaMetrics.map((metric, index) => {
                  const Icon = metric.Icon;
                  const highlighted =
                    !isLoading && result !== null && metric.value > 0;
                  const tone: SplitFlapTone = highlighted
                    ? "emerald"
                    : "neutral";
                  return (
                    <div
                      key={metric.key}
                      data-delta-metric={metric.key}
                      className="flex min-w-0 flex-col items-start gap-1.5 px-2.5 py-3 sm:flex-row sm:items-center sm:justify-between sm:gap-2 sm:px-4"
                    >
                      <span className="inline-flex min-w-0 items-start gap-1.5 font-sans text-[10px] font-semibold uppercase leading-tight tracking-wider text-[#52525B] sm:items-center">
                        <Icon
                          className="mt-px h-3.5 w-3.5 shrink-0 text-[#71717A] sm:mt-0"
                          aria-hidden="true"
                        />
                        <span>{metric.label}</span>
                      </span>
                      <SplitFlapValue
                        value={String(metric.value)}
                        isLoading={isLoading}
                        loadingLabels={["SCAN...", "COUNT...", "LOCK..."]}
                        delayMs={index * 90}
                        tone={tone}
                      />
                    </div>
                  );
                })}
              </div>
            </div>
          </>
        )}
      </div>
    </section>
  );
}
