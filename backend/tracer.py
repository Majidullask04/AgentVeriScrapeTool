"""In-memory Server-Sent Events (SSE) broadcaster for live VeriScrape traces.

Subscribers and queues are scoped by ``run_id`` so concurrent browser tabs or
API clients only see events for their own verification run. A wildcard ``"*"``
subscription (``subscribe()`` with no run id) preserves the legacy global
stream behavior.
"""
from __future__ import annotations

import asyncio
import json
import time
from collections import deque
from typing import Any

WILDCARD_RUN_ID = "*"
MAX_RUN_HISTORIES = 128


class LiveTracer:
    def __init__(
        self, history_size: int = 30, subscriber_queue_size: int = 100
    ) -> None:
        self._subscribers: dict[str, set[asyncio.Queue[str]]] = {}
        self._history: deque[str] = deque(maxlen=history_size)
        self._run_history: dict[str, deque[str]] = {}
        self._history_size = max(1, history_size)
        self._subscriber_queue_size = max(1, subscriber_queue_size)

    def subscribe(self, run_id: str | None = None) -> asyncio.Queue[str]:
        key = (run_id or "").strip() or WILDCARD_RUN_ID
        q: asyncio.Queue[str] = asyncio.Queue(
            maxsize=self._subscriber_queue_size
        )
        self._subscribers.setdefault(key, set()).add(q)
        return q

    def unsubscribe(
        self, q: asyncio.Queue[str], run_id: str | None = None
    ) -> None:
        if run_id is not None:
            key = run_id.strip() or WILDCARD_RUN_ID
            queues = self._subscribers.get(key)
            if queues is not None:
                queues.discard(q)
                if not queues:
                    self._subscribers.pop(key, None)
            return
        # Legacy unsubscribe(q): remove from whichever run/global buckets hold it.
        for key in list(self._subscribers):
            queues = self._subscribers.get(key)
            if queues is None:
                continue
            queues.discard(q)
            if not queues:
                self._subscribers.pop(key, None)

    def cleanup_run(self, run_id: str | None) -> None:
        """Remove per-run history and any empty subscriber bucket."""
        key = (run_id or "").strip()
        if not key or key == WILDCARD_RUN_ID:
            return
        queues = self._subscribers.get(key)
        if queues is not None and not queues:
            self._subscribers.pop(key, None)
        self._run_history.pop(key, None)

    def get_history(self, run_id: str | None = None) -> list[str]:
        key = (run_id or "").strip()
        if key:
            return list(self._run_history.get(key, ()))
        return list(self._history)

    def _deliver(self, q: asyncio.Queue[str], payload: str) -> None:
        try:
            q.put_nowait(payload)
        except asyncio.QueueFull:
            # Slow/stalled SSE client: drop the oldest queued trace and keep
            # the newest one so memory stays bounded per subscriber.
            try:
                q.get_nowait()
            except asyncio.QueueEmpty:
                pass
            try:
                q.put_nowait(payload)
            except asyncio.QueueFull:
                pass

    async def emit(
        self,
        trace_id: str,
        stage: str,
        data: dict[str, Any],
        *,
        run_id: str | None = None,
    ) -> None:
        run_key = (run_id or trace_id or "").strip() or "global"
        payload = json.dumps(
            {
                "trace_id": trace_id,
                "run_id": run_key,
                "stage": stage,
                "ts_ms": int(time.time() * 1000),
                "data": data,
            }
        )
        self._history.append(payload)
        run_hist = self._run_history.get(run_key)
        if run_hist is None:
            if len(self._run_history) >= MAX_RUN_HISTORIES:
                oldest_key = next(iter(self._run_history))
                self._run_history.pop(oldest_key, None)
            run_hist = deque(maxlen=self._history_size)
            self._run_history[run_key] = run_hist
        run_hist.append(payload)

        target_queues: set[asyncio.Queue[str]] = set()
        if run_key == WILDCARD_RUN_ID:
            target_queues.update(self._subscribers.get(WILDCARD_RUN_ID, ()))
        else:
            target_queues.update(self._subscribers.get(run_key, ()))
            target_queues.update(self._subscribers.get(WILDCARD_RUN_ID, ()))
        for q in list(target_queues):
            self._deliver(q, payload)


tracer = LiveTracer()
