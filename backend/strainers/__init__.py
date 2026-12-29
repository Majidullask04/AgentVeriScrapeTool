"""Pluggable VeriScrape specialist strainers.

Stage 1 strainers are deterministic, synchronous, and run before any LLM call.
Stage 2 strainers are async semantic tools executed concurrently under a hard
timeout by the Gatekeeper orchestrator.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable


@dataclass
class StrainerResult:
    name: str
    stage: int
    status: str
    ms: int
    quarantined: list[dict[str, str]] = field(default_factory=list)
    dropped: list[dict[str, str]] = field(default_factory=list)
    risk_tags: list[str] = field(default_factory=list)
    sanitized_text: str | None = None
    data: dict[str, Any] = field(default_factory=dict)


STAGE1_STRAINERS: dict[str, Callable[..., Any]] = {}
STAGE2_STRAINERS: dict[str, Callable[..., Any]] = {}


def register_stage1(name: str):
    def decorator(fn: Callable[..., Any]):
        STAGE1_STRAINERS[name] = fn
        return fn

    return decorator


def register_stage2(name: str):
    def decorator(fn: Callable[..., Any]):
        STAGE2_STRAINERS[name] = fn
        return fn

    return decorator


# Import strainer modules so their decorators register them in one place.
from . import injection_shield as _injection_shield  # noqa: E402,F401
from . import secrets_pii_guard as _secrets_pii_guard  # noqa: E402,F401
from . import source_trust as _source_trust  # noqa: E402,F401
from . import claim_verifier as _claim_verifier  # noqa: E402,F401
