"""In-memory Server-Sent Events (SSE) broadcaster for live VeriScrape traces."""
import asyncio
import json
import time
from collections import deque
from typing import Any


class LiveTracer:
    def __init__(self, history_size: int = 30) -> None:
        self._subscribers: set[asyncio.Queue[str]] = set()
        self._history: deque[str] = deque(maxlen=history_size)

    def subscribe(self) -> asyncio.Queue[str]:
        q: asyncio.Queue[str] = asyncio.Queue()
        self._subscribers.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue[str]) -> None:
        self._subscribers.discard(q)

    def get_history(self) -> list[str]:
        return list(self._history)

    async def emit(self, trace_id: str, stage: str, data: dict[str, Any]) -> None:
        payload = json.dumps(
            {
                "trace_id": trace_id,
                "stage": stage,
                "ts_ms": int(time.time() * 1000),
                "data": data,
            }
        )
        self._history.append(payload)
        for q in list(self._subscribers):
            await q.put(payload)


tracer = LiveTracer()
