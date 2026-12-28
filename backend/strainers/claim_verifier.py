"""Stage 2 semantic claim verifier strainer (async, pluggable)."""
from __future__ import annotations

import time
from typing import Any

from strainers import StrainerResult, register_stage2


@register_stage2("claim_verifier")
async def strain_claim_verifier(context: dict[str, Any]) -> StrainerResult:
    """Run the configured claim verifier pipeline for the gatekeeper orchestrator."""
    start = time.perf_counter()
    pipeline_fn = context.get("pipeline_fn")
    if pipeline_fn is None:
        from verifier import run_verification_pipeline as pipeline_fn  # type: ignore

    envelope = await pipeline_fn(
        source_label=context["source_label"],
        cleaned_text=context["cleaned_text"],
        max_claims=context["max_claims"],
        security=context.get("security"),
        quarantined_claims=context.get("quarantined_claims"),
        trace_id=context.get("trace_id", ""),
        goal=context.get("goal", ""),
        mode=context.get("mode", "standard"),
    )
    ms = int((time.perf_counter() - start) * 1000)
    claims = getattr(envelope, "claims", []) or []
    disputed = sum(1 for c in claims if getattr(c, "status", "") == "DISPUTED")
    verified = sum(1 for c in claims if getattr(c, "status", "") == "VERIFIED")
    if disputed:
        status = "DISPUTED_FOUND"
    elif verified:
        status = "VERIFIED"
    else:
        status = "NO_CLAIMS"
    return StrainerResult(
        name="claim_verifier",
        stage=2,
        status=status,
        ms=ms,
        data={"envelope": envelope},
    )
