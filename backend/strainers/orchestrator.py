"""Gatekeeper stage orchestrator: deterministic strainers -> semantic tools."""
from __future__ import annotations

import asyncio
import os
import time
from typing import Any

from schemas import (
    DisputedClaimItem,
    DroppedItem,
    QuarantinedInjectionItem,
    SecurityMetadata,
    TraceStep,
    TrustEnvelope,
    VerifiedClaimItem,
)
from strainers import STAGE1_STRAINERS, STAGE2_STRAINERS, StrainerResult

QUARANTINE_VECTOR_PREFIXES: list[tuple[str, str]] = [
    ("[Hidden Document Text]", "white-on-white"),
    ("[HTML comment]", "html-comment"),
    ("[Imperative Instruction]", "plaintext"),
    ("[Inline Directive]", "plaintext"),
    ("[Attribute application/ld+json]", "json-ld"),
    ("[Attribute", "aria-label"),
]


DEFAULT_STAGE_TIMEOUT_S = 45.0


def _stage_timeout_s() -> float:
    try:
        return max(0.05, float(os.getenv("VERISCRAPE_STAGE_TIMEOUT_S", str(DEFAULT_STAGE_TIMEOUT_S))))
    except ValueError:
        return DEFAULT_STAGE_TIMEOUT_S


def _vector_for_claim_text(text: str) -> str:
    for prefix, vector in QUARANTINE_VECTOR_PREFIXES:
        if text.startswith(prefix):
            return vector
    return "plaintext"


def run_stage1_strainers(
    raw_input: str,
    *,
    is_html: bool,
    gate: Any = None,
    visible_text: str | None = None,
) -> list[StrainerResult]:
    """Run all deterministic Stage 1 strainers synchronously (<50ms budget).

    This deterministic floor intentionally runs before RouteContent(): the
    router itself is an LLM-advisory step and must never be the gate that
    decides whether raw untrusted markup gets inspected or secrets get
    redacted before an LLM call. ``visible_text`` lets text-only strainers
    (secrets/PII) scan extracted visible text instead of raw HTML markup.
    """
    results: list[StrainerResult] = []
    for name, fn in STAGE1_STRAINERS.items():
        start = time.perf_counter()
        # Secrets/PII scanning must never run against raw HTML (data URIs and
        # asset blobs trigger false high-entropy token matches).
        uses_visible_text = visible_text is not None and name == "secrets_and_pii_guard"
        strainer_input = visible_text if uses_visible_text else raw_input
        strainer_is_html = False if uses_visible_text else is_html
        try:
            result = fn(
                raw_input=strainer_input,
                is_html=strainer_is_html,
                gate=gate,
            )
            if not isinstance(result, StrainerResult):
                raise TypeError("strainer must return StrainerResult")
        except Exception as exc:  # strainer failure is logged, never crashes request
            result = StrainerResult(
                name=name,
                stage=1,
                status=f"ERROR:{type(exc).__name__}",
                ms=int((time.perf_counter() - start) * 1000),
                risk_tags=["strainer_error"],
            )
        results.append(result)
    return results


async def run_stage2_strainers(
    context: dict[str, Any],
    tools_to_open: list[str] | None = None,
) -> tuple[list[StrainerResult], str | None]:
    """Run async semantic strainers in parallel with a hard fail-closed timeout.

    ``tools_to_open`` from the Gatekeeper RoutingManifest gates which Stage 2
    strainers execute. When omitted, all registered Stage 2 strainers run.
    """
    if tools_to_open is not None:
        selected = {
            name: fn
            for name, fn in STAGE2_STRAINERS.items()
            if name in tools_to_open
        }
    else:
        selected = dict(STAGE2_STRAINERS)
    if not selected:
        return [], None

    timeout_s = _stage_timeout_s()

    async def _run_one(name: str, fn: Any) -> StrainerResult:
        start = time.perf_counter()
        try:
            result = await fn(context)
            if not isinstance(result, StrainerResult):
                raise TypeError("strainer must return StrainerResult")
            return result
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            from verifier import GroundingUnavailableError

            elapsed = int((time.perf_counter() - start) * 1000)
            # Graceful degradation: 429 RESOURCE_EXHAUSTED / 503
            # GROUNDING_UNAVAILABLE must never cancel or discard other stage
            # results (Injection Shield / Secrets & PII Guard scrubbing).
            if isinstance(exc, GroundingUnavailableError):
                return StrainerResult(
                    name=name,
                    stage=2,
                    status="GROUNDING_DEGRADED",
                    ms=elapsed,
                    risk_tags=["grounding_degraded"],
                    data={
                        "grounding_degraded": True,
                        "error": str(exc)[:220],
                    },
                )
            from google_security import GeminiSafetyBlockedError, is_gemini_safety_block

            if isinstance(exc, GeminiSafetyBlockedError) or is_gemini_safety_block(exc):
                return StrainerResult(
                    name=name,
                    stage=2,
                    status="JAILBREAK_BLOCKED",
                    ms=elapsed,
                    risk_tags=["gemini_jailbreak_block"],
                    data={
                        "jailbreak_blocked": True,
                        "error": f"{type(exc).__name__}: {str(exc)[:200]}",
                    },
                )
            return StrainerResult(
                name=name,
                stage=2,
                status=f"ERROR:{type(exc).__name__}",
                ms=elapsed,
                data={"error": f"{type(exc).__name__}: {str(exc)[:180]}"},
            )

    try:
        raw_results = await asyncio.wait_for(
            asyncio.gather(
                *[_run_one(name, fn) for name, fn in selected.items()],
                return_exceptions=True,
            ),
            timeout=timeout_s,
        )
    except asyncio.TimeoutError:
        ms = int(timeout_s * 1000)
        timed_out = [
            StrainerResult(name=name, stage=2, status="TIMEOUT", ms=ms)
            for name in selected
        ]
        return (
            timed_out,
            f"Stage 2 semantic verification timed out after {timeout_s:.1f}s; fail-closed.",
        )

    from verifier import GroundingUnavailableError

    results: list[StrainerResult] = []
    for (name, _fn), item in zip(selected.items(), raw_results):
        if isinstance(item, GroundingUnavailableError):
            results.append(
                StrainerResult(
                    name=name,
                    stage=2,
                    status="GROUNDING_DEGRADED",
                    ms=int(timeout_s * 1000),
                    risk_tags=["grounding_degraded"],
                    data={"grounding_degraded": True, "error": str(item)[:220]},
                )
            )
        elif isinstance(item, BaseException):
            results.append(
                StrainerResult(
                    name=name,
                    stage=2,
                    status=f"ERROR:{type(item).__name__}",
                    ms=0,
                    data={"error": f"{type(item).__name__}: {str(item)[:180]}"},
                )
            )
        else:
            results.append(item)

    # Injection Shield / Secrets Guard errors fail closed; grounding
    # degradation is graceful and keeps security scrubbing results.
    errored = [r for r in results if r.status.startswith("ERROR:")]
    if errored:
        reasons = "; ".join(
            f"{r.name}: {r.data.get('error') or r.status}" for r in errored
        )
        return results, f"Stage 2 strainer error ({reasons}); fail-closed."
    return results, None


def build_fail_closed_envelope(
    *,
    source_label: str,
    goal: str,
    security: SecurityMetadata | None,
    reason: str,
    trace_steps: list[TraceStep],
    latency_ms: int,
) -> TrustEnvelope:
    return TrustEnvelope(
        url=source_label,
        overall_trust_score=0,
        summary=f"Fail-closed: {reason}",
        security=security or SecurityMetadata(),
        claims=[],
        clean_agent_context="",
        status="BLOCK",
        fail_closed=True,
        latency_ms=latency_ms,
        goal=goal,
        source=source_label,
        sanitized_content="",
        verified_claims=[],
        disputed_claims=[],
        quarantined_injections=[],
        dropped_items=[
            DroppedItem(category="fail_closed", reason=reason[:300])
        ],
        trace_steps=trace_steps,
        gatekeeper_notice=reason,
    )


def finalize_trust_envelope(
    envelope: TrustEnvelope,
    *,
    source_label: str,
    goal: str,
    latency_ms: int,
    stage1_results: list[StrainerResult],
    stage2_results: list[StrainerResult],
    ingest_ms: int = 0,
    fail_closed_reason: str | None = None,
    edge_quarantined_injections: list[str] | None = None,
    hidden_document_span_count: int = 0,
) -> TrustEnvelope:
    """Attach the v2 Unified Trust Envelope contract alongside legacy fields."""
    quarantined: list[dict[str, str]] = []
    dropped: list[dict[str, str]] = [
        {"category": item.category, "reason": item.reason}
        for item in envelope.dropped_items
    ]
    risk_tags: list[str] = []
    seen_q: set[tuple[str, str]] = set()
    seen_payloads: set[str] = set()

    for result in stage1_results:
        risk_tags.extend(t for t in result.risk_tags if t not in risk_tags)
        for item in result.quarantined:
            key = (item.get("vector", ""), item.get("payload", ""))
            if key not in seen_q:
                seen_q.add(key)
                quarantined.append(item)
                seen_payloads.add(item.get("payload", "").strip().lower())
        for item in result.dropped:
            dropped.append(item)

    # Ensure legacy quarantined claims are represented in the structured list.
    for claim in envelope.claims:
        if claim.status != "QUARANTINED":
            continue
        vector = _vector_for_claim_text(claim.claim)
        payload = claim.claim
        for prefix, _ in QUARANTINE_VECTOR_PREFIXES:
            if payload.startswith(prefix):
                payload = payload[len(prefix) :].strip()
                break
        payload = payload.strip()[:300]
        if payload and payload.lower() not in seen_payloads:
            seen_payloads.add(payload.lower())
            quarantined.append(
                {"vector": vector, "payload": payload, "action": "STRIPPED"}
            )

    for raw_edge in edge_quarantined_injections or []:
        raw_str = str(raw_edge or "").strip()
        if not raw_str:
            continue
        vector = _vector_for_claim_text(raw_str)
        payload = raw_str
        for prefix, _ in QUARANTINE_VECTOR_PREFIXES:
            if payload.startswith(prefix):
                payload = payload[len(prefix) :].strip()
                break
        payload = payload.strip()[:300]
        if payload and payload.lower() not in seen_payloads:
            seen_payloads.add(payload.lower())
            quarantined.append(
                {"vector": vector, "payload": payload, "action": "STRIPPED"}
            )

    verified: list[VerifiedClaimItem] = []
    disputed: list[DisputedClaimItem] = []
    unverified_dropped: list[DroppedItem] = []
    for claim in envelope.claims:
        if claim.status == "VERIFIED":
            evidence = claim.explanation
            if claim.sources:
                evidence = f"{evidence} Sources: {', '.join(claim.sources)}"
            verified.append(
                VerifiedClaimItem(
                    claim=claim.claim,
                    confidence=round(max(0.0, min(1.0, claim.confidence / 100)), 2),
                    evidence=evidence[:600],
                )
            )
        elif claim.status == "DISPUTED":
            disputed.append(
                DisputedClaimItem(
                    claim=claim.claim,
                    reason=claim.explanation[:600],
                    conflicting_excerpt=", ".join(claim.sources[:3]),
                )
            )
        elif claim.status == "UNVERIFIED":
            unverified_dropped.append(
                DroppedItem(
                    category="unverified_claim",
                    reason=f"{claim.claim[:180]} — {claim.explanation[:180]}",
                )
            )

    dropped.extend(
        {"category": item.category, "reason": item.reason} for item in unverified_dropped
    )

    # De-duplicate dropped items while preserving order.
    deduped_dropped: list[dict[str, str]] = []
    seen_drop: set[tuple[str, str]] = set()
    for item in dropped:
        key = (item.get("category", ""), item.get("reason", ""))
        if key not in seen_drop:
            seen_drop.add(key)
            deduped_dropped.append(item)

    trace_steps: list[TraceStep] = [
        TraceStep(stage="FETCH", status="OK", ms=int(ingest_ms))
    ]
    by_name = {r.name: r for r in stage1_results}
    if "injection_shield" in by_name:
        r = by_name["injection_shield"]
        trace_steps.append(
            TraceStep(stage="INJECTION_SHIELD", status=r.status, ms=r.ms)
        )
    else:
        sec_meta = envelope.security
        inj_status = (
            "QUARANTINED"
            if sec_meta
            and (sec_meta.injection_detected or sec_meta.quarantined_spans > 0)
            else "CLEAN"
        )
        trace_steps.append(
            TraceStep(stage="INJECTION_SHIELD", status=inj_status, ms=0)
        )
    if "secrets_and_pii_guard" in by_name:
        r = by_name["secrets_and_pii_guard"]
        trace_steps.append(
            TraceStep(stage="SECRETS_PII_GUARD", status=r.status, ms=r.ms)
        )
    else:
        sec_meta = envelope.security
        pii_status = (
            "REDACTED"
            if sec_meta and sec_meta.pii_redacted_count > 0
            else "CLEAN"
        )
        trace_steps.append(
            TraceStep(stage="SECRETS_PII_GUARD", status=pii_status, ms=0)
        )

    if stage2_results:
        for r in stage2_results:
            trace_steps.append(
                TraceStep(
                    stage=r.name.upper(),
                    status=r.status,
                    ms=r.ms,
                )
            )
    else:
        trace_steps.append(
            TraceStep(stage="CLAIM_VERIFIER", status="SKIPPED", ms=0)
        )

    if fail_closed_reason:
        status = "BLOCK"
        fail_closed = True
        notice = fail_closed_reason
        trace_steps.append(
            TraceStep(stage="TRUST_ENVELOPE", status="FAIL_CLOSED", ms=0)
        )
    else:
        fail_closed = bool(envelope.fail_closed)
        notice = envelope.gatekeeper_notice
        if (
            quarantined
            or envelope.security.injection_detected
            or hidden_document_span_count > 0
            or fail_closed
        ):
            status = "BLOCK"
        elif disputed or deduped_dropped or envelope.grounding_degraded:
            status = "WARN"
        else:
            status = "PASS"
        trace_steps.append(
            TraceStep(stage="TRUST_ENVELOPE", status="SEALED", ms=0)
        )

    security_updates: dict[str, Any] = {}
    if risk_tags:
        merged_tags = list(envelope.security.risk_tags)
        for tag in risk_tags:
            if tag not in merged_tags:
                merged_tags.append(tag)
        security_updates["risk_tags"] = merged_tags
    if hidden_document_span_count > envelope.security.hidden_document_span_count:
        security_updates["hidden_document_span_count"] = hidden_document_span_count
    if (edge_quarantined_injections or hidden_document_span_count > 0) and not envelope.security.injection_detected:
        security_updates["injection_detected"] = True
    security = (
        envelope.security.model_copy(update=security_updates)
        if security_updates
        else envelope.security
    )

    is_blocked = (
        status == "BLOCK"
        or envelope.overall_trust_score == 0
        or fail_closed
    )
    final_clean_context = envelope.clean_agent_context or ""
    salvaged_verified = verified if is_blocked and verified else list(envelope.salvaged_verified_claims or [])

    return envelope.model_copy(
        update={
            "security": security,
            "status": status,
            "fail_closed": fail_closed,
            "latency_ms": int(latency_ms),
            "goal": goal,
            "source": source_label,
            "clean_agent_context": final_clean_context,
            "sanitized_content": final_clean_context,
            "salvaged_verified_claims": salvaged_verified,
            "verified_claims": verified,
            "disputed_claims": disputed,
            "quarantined_injections": [
                QuarantinedInjectionItem(**item) for item in quarantined
            ],
            "dropped_items": [
                DroppedItem(**item) for item in deduped_dropped
            ],
            "trace_steps": trace_steps,
            "gatekeeper_notice": notice,
            "grounding_degraded": bool(envelope.grounding_degraded),
            "grounding_timeout_degraded": bool(envelope.grounding_timeout_degraded),
            "degraded_reason": envelope.degraded_reason,
        }
    )
