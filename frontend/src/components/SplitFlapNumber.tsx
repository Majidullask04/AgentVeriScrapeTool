"use client";

import { useEffect, useState } from "react";
import type { SplitFlapTone } from "./SplitFlapValue";

interface SplitFlapNumberProps {
  value: string | number;
  isLoading: boolean;
  loadingLabels?: string[];
  delayMs?: number;
  tone?: SplitFlapTone;
  size?: "sm" | "lg";
  className?: string;
}

const DEFAULT_LOADING_LABELS = ["000", "050", "100"];
const LOADING_TICK_MS = 280;

const OUTER_BASE_CLASSES =
  "relative inline-flex items-center gap-0 overflow-hidden rounded-[4px] border font-mono tracking-tight transition-colors duration-200";

const SIZE_CLASSES: Record<"sm" | "lg", string> = {
  sm: "px-1.5 py-0.5 text-xs",
  lg: "px-2.5 py-1 text-2xl font-semibold",
};

const TONE_OUTER_CLASSES: Record<SplitFlapTone, string> = {
  neutral: "border-zinc-300 bg-zinc-50 text-zinc-900",
  emerald: "border-emerald-300 bg-emerald-50 text-emerald-800",
  rose: "border-rose-300 bg-rose-50 text-rose-800",
};

const TONE_DIGIT_CLASSES: Record<SplitFlapTone, string> = {
  neutral: "bg-zinc-50 text-zinc-900",
  emerald: "bg-emerald-50 text-emerald-800",
  rose: "bg-rose-50 text-rose-800",
};

/**
 * Mechanical split-flap digit counter.
 *
 * Each digit sits in its own tile with a 1px horizontal split-line across the
 * center and folds in with a 3D `rotateX(-90deg -> 0deg)` flip (220ms,
 * cubic-bezier(0.22, 1, 0.36, 1)). The outer element keeps the same
 * `data-split-flap` telemetry attributes as `SplitFlapValue` so tests and the
 * live monitor can observe phase + final value.
 */
export function SplitFlapNumber({
  value,
  isLoading,
  loadingLabels,
  delayMs = 0,
  tone = "neutral",
  size = "sm",
  className = "",
}: SplitFlapNumberProps) {
  const finalValue = String(value);
  const labels =
    loadingLabels && loadingLabels.length > 0
      ? loadingLabels
      : DEFAULT_LOADING_LABELS;

  const [loadingTick, setLoadingTick] = useState(0);
  const [lockedValue, setLockedValue] = useState(finalValue);
  const [lockSeq, setLockSeq] = useState(0);
  const [prevLoading, setPrevLoading] = useState(isLoading);
  const [holdingForLock, setHoldingForLock] = useState(false);

  if (isLoading !== prevLoading) {
    setPrevLoading(isLoading);
    if (isLoading) {
      setLoadingTick(0);
      setHoldingForLock(false);
    } else {
      setHoldingForLock(true);
    }
  }

  useEffect(() => {
    if (!isLoading) return;
    const interval = window.setInterval(() => {
      setLoadingTick((tick) => tick + 1);
    }, LOADING_TICK_MS);
    return () => window.clearInterval(interval);
  }, [isLoading]);

  useEffect(() => {
    if (isLoading) return;
    if (!holdingForLock && lockedValue === finalValue) return;
    const timer = window.setTimeout(() => {
      setLockedValue(finalValue);
      setLockSeq((seq) => seq + 1);
      setHoldingForLock(false);
    }, Math.max(0, delayMs));
    return () => window.clearTimeout(timer);
  }, [isLoading, holdingForLock, lockedValue, finalValue, delayMs]);

  const showingFlap = isLoading || holdingForLock;
  const displayValue = showingFlap
    ? labels[loadingTick % labels.length]
    : lockedValue;
  const digits = Array.from(displayValue);
  const faceKey = showingFlap ? `flap-${loadingTick}` : `locked-${lockSeq}`;

  return (
    <span
      data-split-flap=""
      data-split-flap-number=""
      data-loading={isLoading ? "true" : "false"}
      data-phase={isLoading ? "cycling" : holdingForLock ? "locking" : "locked"}
      data-tone={tone}
      data-value={finalValue}
      data-lock-seq={lockSeq}
      className={`${OUTER_BASE_CLASSES} ${SIZE_CLASSES[size]} ${TONE_OUTER_CLASSES[tone]} ${className}`}
    >
      {showingFlap ? (
        <span
          key={faceKey}
          aria-hidden="true"
          className="split-flap-face inline-block whitespace-nowrap"
        >
          {displayValue}
        </span>
      ) : (
        digits.map((digit, index) => (
          <span
            key={`${faceKey}-${index}-${digit}`}
            aria-hidden="true"
            className={`split-flap-digit inline-flex items-center justify-center overflow-hidden ${TONE_DIGIT_CLASSES[tone]}`}
          >
            <span className="split-flap-face inline-block leading-none">
              {digit}
            </span>
          </span>
        ))
      )}
    </span>
  );
}
