"use client";

import { useEffect, useState } from "react";

export type SplitFlapTone = "neutral" | "emerald" | "rose";

interface SplitFlapValueProps {
  value: string;
  isLoading: boolean;
  loadingLabels?: string[];
  delayMs?: number;
  tone?: SplitFlapTone;
  size?: "xs" | "lg";
  className?: string;
}

const DEFAULT_LOADING_LABELS = ["SCANNING...", "CHECKING...", "LOCKING..."];
const LOADING_TICK_MS = 280;

const TILE_BASE_CLASSES =
  "relative inline-flex items-center overflow-hidden rounded-[4px] border font-mono tracking-tight " +
  "transition-colors duration-200 " +
  "after:pointer-events-none after:absolute after:inset-x-0 after:top-1/2 after:h-px " +
  "after:-translate-y-1/2 after:bg-black/10 after:content-['']";

const SIZE_CLASSES: Record<"xs" | "lg", string> = {
  xs: "px-2 py-0.5 text-xs",
  lg: "px-2.5 py-1 text-2xl font-semibold",
};

const TONE_TILE_CLASSES: Record<SplitFlapTone, string> = {
  neutral: "border-zinc-300 bg-zinc-50 text-zinc-900",
  emerald: "border-emerald-300 bg-emerald-50 text-emerald-800",
  rose: "border-rose-300 bg-rose-50 text-rose-800",
};

/**
 * Mechanical split-flap / flipboard tile.
 * - While `isLoading`, cycles `loadingLabels` every 280ms inside a hardware
 *   flap tile with a center hinge line.
 * - The instant `isLoading` flips to false, the cycling interval is cleared
 *   and a cleanup-safe timer snaps the tile to `value` after `delayMs` with
 *   the 3D `flapDown` fold (even when the final text is unchanged), so tiles
 *   can never get stuck on a cycling label.
 */
export function SplitFlapValue({
  value,
  isLoading,
  loadingLabels,
  delayMs = 0,
  tone = "neutral",
  size = "xs",
  className = "",
}: SplitFlapValueProps) {
  const labels =
    loadingLabels && loadingLabels.length > 0
      ? loadingLabels
      : DEFAULT_LOADING_LABELS;

  const [loadingTick, setLoadingTick] = useState(0);
  const [lockedValue, setLockedValue] = useState(value);
  const [lockSeq, setLockSeq] = useState(0);
  const [prevLoading, setPrevLoading] = useState(isLoading);
  const [holdingForLock, setHoldingForLock] = useState(false);

  // Derived state adjusted during render so the effects below only schedule
  // async work (no synchronous setState inside effects).
  if (isLoading !== prevLoading) {
    setPrevLoading(isLoading);
    if (isLoading) {
      // New run: restart the label cycle from the first label.
      setLoadingTick(0);
      setHoldingForLock(false);
    } else {
      // Loading just settled: hold the last cycling label until this tile's
      // staggered lock timer snaps the final value in.
      setHoldingForLock(true);
    }
  }

  // While loading, cycle labels every 280ms. Cleanup clears the interval the
  // instant `isLoading` becomes false (or on unmount).
  useEffect(() => {
    if (!isLoading) return;

    const interval = window.setInterval(() => {
      setLoadingTick((tick) => tick + 1);
    }, LOADING_TICK_MS);

    return () => window.clearInterval(interval);
  }, [isLoading]);

  // When loading settles (or `value` changes while idle), always snap to the
  // final value after `delayMs` — even if the text looks the same — so no
  // tile can stay stuck on "DETECTING..." / "TIMING...".
  useEffect(() => {
    if (isLoading) return;
    if (!holdingForLock && lockedValue === value) return;

    const timer = window.setTimeout(() => {
      setLockedValue(value);
      setLockSeq((seq) => seq + 1);
      setHoldingForLock(false);
    }, Math.max(0, delayMs));

    return () => window.clearTimeout(timer);
  }, [isLoading, holdingForLock, lockedValue, value, delayMs]);

  const showingFlap = isLoading || holdingForLock;
  const displayValue = showingFlap
    ? labels[loadingTick % labels.length]
    : lockedValue;
  const faceKey = showingFlap ? `flap-${loadingTick}` : `locked-${lockSeq}`;

  return (
    <span
      data-split-flap=""
      data-loading={isLoading ? "true" : "false"}
      data-phase={isLoading ? "cycling" : holdingForLock ? "locking" : "locked"}
      data-tone={tone}
      data-value={value}
      data-lock-seq={lockSeq}
      className={`${TILE_BASE_CLASSES} ${SIZE_CLASSES[size]} ${TONE_TILE_CLASSES[tone]} ${className}`}
    >
      <span
        key={faceKey}
        aria-hidden={showingFlap ? "true" : undefined}
        className="split-flap-face inline-block whitespace-nowrap"
      >
        {displayValue}
      </span>
    </span>
  );
}
