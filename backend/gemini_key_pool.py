"""Centralized async-safe Gemini multi-key pool with bucketed cooldowns and failover."""
from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
import logging
import os
import re
import threading
import time
from typing import Awaitable, Callable, Literal, TypeVar

from google import genai
from google.genai import types
import httpx

from google_security import GeminiSafetyBlockedError, is_gemini_safety_block

logger = logging.getLogger(__name__)

T = TypeVar("T")
PoolBucket = Literal["standard", "grounding"]

DEFAULT_GEMINI_TIMEOUT_MS = 30_000
DEFAULT_COOLDOWN_SECONDS = 60.0
DEFAULT_TRANSIENT_COOLDOWN_SECONDS = 15.0

_RAW_KEY_PATTERN = re.compile(r"\b(?:AIza[0-9A-Za-z_-]{10,}|sk-[A-Za-z0-9_-]{10,})\b")

_PLACEHOLDER_KEYS = {
    "",
    "your_gemini_api_key_here",
    "your_google_api_key_here",
    "your_api_key_here",
    "changeme",
    "none",
    "null",
    "key1",
    "key2",
    "key3",
    "key4",
    "key5",
}


def _clean_key(value: str | None) -> str:
    cleaned = (value or "").strip()
    if cleaned.lower() in _PLACEHOLDER_KEYS:
        return ""
    return cleaned


def _cooldown_seconds() -> float:
    raw = os.getenv("GEMINI_KEY_COOLDOWN_SECONDS", str(DEFAULT_COOLDOWN_SECONDS))
    try:
        return max(1.0, float(raw))
    except ValueError:
        return DEFAULT_COOLDOWN_SECONDS


def _sanitize_error_text(text: str, keys: list[str] | None = None) -> str:
    sanitized = _RAW_KEY_PATTERN.sub("[REDACTED_KEY]", text or "")
    for k in keys or ():
        if k and k in sanitized:
            sanitized = sanitized.replace(k, "[REDACTED_KEY]")
    return sanitized.strip()[:240]


def load_gemini_api_keys() -> list[str]:
    """Load and deduplicate Gemini API keys from env vars while preserving order."""
    candidates: list[str] = []

    multi = os.getenv("GEMINI_API_KEYS", "")
    if multi:
        candidates.extend(part.strip() for part in multi.split(","))

    candidates.append(os.getenv("GEMINI_API_KEY", ""))
    for idx in range(1, 11):
        val = os.getenv(f"GEMINI_API_KEY_{idx}", "")
        if val:
            candidates.append(val)

    if not any(_clean_key(c) for c in candidates):
        candidates.append(os.getenv("GOOGLE_API_KEY", ""))

    deduped: list[str] = []
    seen: set[str] = set()
    for raw in candidates:
        key = _clean_key(raw)
        if key and key not in seen:
            seen.add(key)
            deduped.append(key)
    return deduped


def _classify_gemini_error(exc: BaseException) -> tuple[str, str]:
    """Classify an exception into (category, short_label)."""
    if isinstance(exc, GeminiSafetyBlockedError) or is_gemini_safety_block(exc):
        return "safety", "SAFETY"

    if isinstance(exc, (ValueError, TypeError, KeyError, LookupError)):
        return "non_retryable", type(exc).__name__

    status_code = getattr(exc, "code", None) or getattr(exc, "status_code", None)
    if status_code is None and hasattr(exc, "response"):
        status_code = getattr(exc.response, "status_code", None)

    msg = str(exc).lower()

    if status_code in (401, 403) or any(
        tok in msg
        for tok in (
            "401",
            "403",
            "api_key_invalid",
            "api key not valid",
            "permission_denied",
            "unauthorized",
        )
    ):
        return "auth", str(status_code or 403)

    if status_code == 429 or any(
        tok in msg
        for tok in ("429", "resource_exhausted", "quota", "rate limit", "too many requests")
    ):
        return "rate_limit", "429"

    if (
        isinstance(exc, (TimeoutError, asyncio.TimeoutError, httpx.HTTPError, ConnectionError))
        or status_code in (500, 502, 503, 504)
        or any(
            tok in msg
            for tok in ("503", "500", "502", "504", "unavailable", "timed out", "timeout")
        )
    ):
        return "transient", str(status_code or type(exc).__name__)

    return "non_retryable", type(exc).__name__


@dataclass
class _KeySlot:
    index: int  # 1-based: key#1 .. key#N
    api_key: str
    client: genai.Client | None = None
    client_timeout_ms: int = DEFAULT_GEMINI_TIMEOUT_MS
    cooldowns: dict[str, float] = field(
        default_factory=lambda: {"standard": 0.0, "grounding": 0.0}
    )
    disabled: bool = False

    def is_healthy(self, now: float, bucket: PoolBucket = "standard") -> bool:
        return not self.disabled and now >= self.cooldowns.get(bucket, 0.0)

    def cooldown_until(self, bucket: PoolBucket = "standard") -> float:
        return self.cooldowns.get(bucket, 0.0)

    def get_client(self, timeout_ms: int = DEFAULT_GEMINI_TIMEOUT_MS) -> genai.Client:
        if self.client is None or self.client_timeout_ms != timeout_ms:
            self.client = genai.Client(
                api_key=self.api_key,
                http_options=types.HttpOptions(timeout=timeout_ms),
            )
            self.client_timeout_ms = timeout_ms
        return self.client


def _env_keys_signature() -> tuple[str, ...]:
    return (
        os.getenv("GEMINI_API_KEYS", ""),
        os.getenv("GEMINI_API_KEY", ""),
        *(os.getenv(f"GEMINI_API_KEY_{i}", "") for i in range(1, 11)),
        os.getenv("GOOGLE_API_KEY", ""),
    )


class GeminiKeyPool:
    """Async-safe multi-key Gemini pool with per-bucket cooldowns and failover."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._slots: list[_KeySlot] = []
        self._rr_cursor: int = 0
        self._env_sig: tuple[str, ...] = ()
        self._last_error_summary: str = ""
        self.reload()

    def reload(self) -> None:
        """Reload keys from environment variables (safe at startup and in tests)."""
        sig = _env_keys_signature()
        keys = load_gemini_api_keys()
        with self._lock:
            self._slots = [_KeySlot(index=i + 1, api_key=k) for i, k in enumerate(keys)]
            self._rr_cursor = 0
            self._env_sig = sig
            self._last_error_summary = ""

    def _sync_if_env_changed(self) -> None:
        sig = _env_keys_signature()
        if sig != self._env_sig:
            self.reload()

    def has_keys(self) -> bool:
        self._sync_if_env_changed()
        with self._lock:
            return bool(self._slots)

    def get_primary_key(self) -> str:
        """Return the first healthy key (or first configured key)."""
        self._sync_if_env_changed()
        now = time.monotonic()
        with self._lock:
            for slot in self._slots:
                if slot.is_healthy(now, "standard"):
                    return slot.api_key
            return self._slots[0].api_key if self._slots else ""

    def get_client_for_key(
        self, api_key: str, timeout_ms: int = DEFAULT_GEMINI_TIMEOUT_MS
    ) -> genai.Client:
        """Return a cached client for an explicit key."""
        with self._lock:
            for slot in self._slots:
                if slot.api_key == api_key:
                    return slot.get_client(timeout_ms=timeout_ms)
            slot = _KeySlot(index=len(self._slots) + 1, api_key=api_key)
            self._slots.append(slot)
            return slot.get_client(timeout_ms=timeout_ms)

    def get_client(
        self,
        timeout_ms: int = DEFAULT_GEMINI_TIMEOUT_MS,
        bucket: PoolBucket = "standard",
    ) -> genai.Client:
        """Return a cached client for the next healthy key in ``bucket``."""
        self._sync_if_env_changed()
        now = time.monotonic()
        with self._lock:
            if not self._slots:
                raise RuntimeError(
                    "GEMINI_API_KEY / GEMINI_API_KEYS is not set in environment."
                )
            n = len(self._slots)
            for offset in range(n):
                slot = self._slots[(self._rr_cursor + offset) % n]
                if slot.is_healthy(now, bucket):
                    self._rr_cursor = (self._rr_cursor + offset + 1) % n
                    return slot.get_client(timeout_ms=timeout_ms)
            slot = self._slots[self._rr_cursor % n]
            self._rr_cursor = (self._rr_cursor + 1) % n
            return slot.get_client(timeout_ms=timeout_ms)

    def _ordered_candidates(
        self, bucket: PoolBucket
    ) -> tuple[list[_KeySlot], bool]:
        """Return ``(candidates, used_last_resort)``.

        When all non-disabled keys in ``bucket`` are in cooldown, returns the
        single non-disabled key with the shortest remaining cooldown as a
        ``last_resort`` instead of failing immediately at 0 ms.
        """
        now = time.monotonic()
        with self._lock:
            n = len(self._slots)
            if n == 0:
                return [], False
            start = self._rr_cursor % n
            ordered = [self._slots[(start + i) % n] for i in range(n)]
            healthy = [slot for slot in ordered if slot.is_healthy(now, bucket)]
            if healthy:
                self._rr_cursor = (start + 1) % n
                return healthy, False
            non_disabled = [slot for slot in ordered if not slot.disabled]
            if not non_disabled:
                return [], False
            shortest = min(non_disabled, key=lambda s: s.cooldown_until(bucket))
            return [shortest], True

    def _mark_failure(
        self,
        slot: _KeySlot,
        category: str,
        bucket: PoolBucket,
        operation_name: str,
        label: str,
        exc: BaseException,
    ) -> None:
        now = time.monotonic()
        with self._lock:
            keys = [s.api_key for s in self._slots]
            if category == "auth":
                slot.disabled = True
            elif category == "rate_limit":
                slot.cooldowns[bucket] = now + _cooldown_seconds()
            elif category == "transient":
                slot.cooldowns[bucket] = now + DEFAULT_TRANSIENT_COOLDOWN_SECONDS
            clean_msg = _sanitize_error_text(str(exc), keys)
            self._last_error_summary = (
                f"key#{slot.index} [{bucket}] {operation_name} ({label}): {clean_msg}"
            )[:240]

    def status(self) -> dict[str, object]:
        """Return safe diagnostics with zero raw key exposure."""
        self._sync_if_env_changed()
        now = time.monotonic()
        with self._lock:
            configured = len(self._slots)
            disabled = sum(1 for s in self._slots if s.disabled)
            in_cooldown = sum(
                1
                for s in self._slots
                if not s.disabled
                and (now < s.cooldowns["standard"] or now < s.cooldowns["grounding"])
            )
            standard_healthy = sum(
                1 for s in self._slots if s.is_healthy(now, "standard")
            )
            grounding_healthy = sum(
                1 for s in self._slots if s.is_healthy(now, "grounding")
            )
            healthy = standard_healthy
            return {
                "keys_configured": configured,
                "keys_healthy": healthy,
                "keys_in_cooldown": in_cooldown,
                "keys_disabled": disabled,
                "standard_keys_healthy": standard_healthy,
                "grounding_keys_healthy": grounding_healthy,
                "last_error_summary": self._last_error_summary,
            }

    async def execute_with_failover(
        self,
        call_fn: Callable[[genai.Client], Awaitable[T]],
        *,
        operation_name: str = "gemini_call",
        bucket: PoolBucket = "standard",
        timeout_ms: int = DEFAULT_GEMINI_TIMEOUT_MS,
    ) -> T:
        """Execute ``call_fn(client)`` with round-robin + bucketed instant failover."""
        if not self.has_keys():
            raise RuntimeError(
                "GEMINI_API_KEY / GEMINI_API_KEYS is not set in environment."
            )

        candidates, used_last_resort = self._ordered_candidates(bucket)
        if not candidates:
            raise RuntimeError(
                f"All configured Gemini keys are disabled during {operation_name}."
            )
        if used_last_resort:
            logger.warning(
                "[GeminiPool] All keys in cooldown for bucket=%s on %s -> trying key#%d as last_resort",
                bucket,
                operation_name,
                candidates[0].index,
            )

        last_exc: BaseException | None = None
        for idx, slot in enumerate(candidates):
            client = slot.get_client(timeout_ms=timeout_ms)
            try:
                return await call_fn(client)
            except BaseException as exc:
                category, label = _classify_gemini_error(exc)
                if category in ("safety", "non_retryable"):
                    raise

                last_exc = exc
                self._mark_failure(slot, category, bucket, operation_name, label, exc)
                next_slot = candidates[idx + 1] if idx + 1 < len(candidates) else None
                if next_slot is not None:
                    logger.warning(
                        "[GeminiPool] key#%d failed (%s) [%s] on %s -> failing over to key#%d",
                        slot.index,
                        label,
                        bucket,
                        operation_name,
                        next_slot.index,
                    )
                else:
                    logger.warning(
                        "[GeminiPool] key#%d failed (%s) [%s] on %s -> no healthy keys remaining",
                        slot.index,
                        label,
                        bucket,
                        operation_name,
                    )

        assert last_exc is not None
        raise last_exc


_POOL_LOCK = threading.Lock()
_POOL_INSTANCE: GeminiKeyPool | None = None


def get_gemini_key_pool() -> GeminiKeyPool:
    """Return the process-wide singleton GeminiKeyPool."""
    global _POOL_INSTANCE
    with _POOL_LOCK:
        if _POOL_INSTANCE is None:
            _POOL_INSTANCE = GeminiKeyPool()
        return _POOL_INSTANCE
