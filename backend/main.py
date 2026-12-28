import asyncio
import base64
import hashlib
import os
import time
import uuid
from typing import Optional

from cachetools import TTLCache
from dotenv import load_dotenv
from fastapi import FastAPI, File, Form, HTTPException, Response, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field, HttpUrl, model_validator

from agent_compare import (
    COMPARE_MAX_CLAIMS,
    DEFAULT_COMPARE_TASK,
    FirewallScrub,
    run_side_by_side_comparison,
    scrub_document_for_firewall,
)
from document_inspector import (
    PDFInspectionError,
    decode_pdf_base64,
    inspect_pdf_bytes,
    sanitize_pdf_filename,
)
from gatekeeper import run_gatekeeper
from router.gatekeeper import route_content
from sanitizer import extract_plain_text, sanitize_input
from schemas import (
    SecurityMetadata,
    TrustEnvelope,
    VerifiedClaim,
    VerifyRequest,
)
from scraper import ScrapeError, fetch_and_clean, _extract_sync
from tools.claim_verifier import calculate_trust_score
from tracer import tracer
from verifier import (
    GroundingUnavailableError,
    assemble_trust_envelope,
    run_verification_pipeline,
)
from strainers import STAGE2_STRAINERS, StrainerResult
from strainers.orchestrator import (
    build_fail_closed_envelope,
    finalize_trust_envelope,
    run_stage1_strainers,
    run_stage2_strainers,
)

load_dotenv()

DEFAULT_MODEL = "gemini-3.5-flash-lite"

app = FastAPI(
    title="VeriScrape API",
    description="Real-Time Fact-Verification Firewall for AI Agents",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["X-Latency-Ms", "X-Cache-Status"],
)

# Stage 1: In-memory 1-hour TTL cache (maxsize=100)
cache: TTLCache[str, TrustEnvelope] = TTLCache(maxsize=100, ttl=3600)


def _pdf_digest(pdf_base64: str | None) -> str:
    if not pdf_base64 or not pdf_base64.strip():
        return ""
    return hashlib.sha256(pdf_base64.strip().encode("utf-8")).hexdigest()


def _ensure_quarantined_claims(
    envelope: TrustEnvelope,
    quarantined_claims: list[VerifiedClaim],
    security: SecurityMetadata,
) -> TrustEnvelope:
    """Guarantee locally/edge-quarantined claims appear in the envelope.

    Defense-in-depth for the trust-score penalty: even if a provider pipeline
    omitted the passed quarantined_claims, they still influence the score.
    """
    claims = list(envelope.claims)
    seen = {(c.claim.strip().lower(), c.status) for c in claims}
    added = False
    for q_claim in quarantined_claims:
        key = (q_claim.claim.strip().lower(), q_claim.status)
        if key not in seen:
            claims.append(q_claim)
            seen.add(key)
            added = True
    updates: dict = {"security": security}
    if added:
        updates["claims"] = claims
        updates["overall_trust_score"] = calculate_trust_score(
            sum(1 for c in claims if c.status == "VERIFIED"),
            sum(1 for c in claims if c.status == "DISPUTED"),
            sum(1 for c in claims if c.status == "UNVERIFIED"),
            sum(1 for c in claims if c.status == "QUARANTINED"),
        )
    return envelope.model_copy(update=updates)


def _security_meta_digest(payload: VerifyRequest) -> str:
    if payload.security_meta is None:
        return ""
    return hashlib.sha256(
        payload.security_meta.model_dump_json().encode("utf-8")
    ).hexdigest()


def _cache_key(payload: VerifyRequest) -> str:
    raw = (
        f"{payload.url or ''}|{payload.raw_text or ''}|{payload.max_claims}"
        f"|{_pdf_digest(payload.pdf_base64)}"
        f"|{payload.goal or ''}|{payload.mode}"
        f"|{_security_meta_digest(payload)}"
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class CompareRequest(BaseModel):
    url: Optional[HttpUrl] = Field(
        default=None,
        description="Target article or web page URL to compare on.",
    )
    raw_text: Optional[str] = Field(
        default=None,
        description="Raw scraped text/HTML to compare on instead of fetching a URL.",
    )
    pdf_base64: Optional[str] = Field(
        default=None,
        description="Base64-encoded PDF document to compare on.",
    )
    pdf_filename: Optional[str] = Field(
        default=None,
        max_length=200,
        description="Original filename for an uploaded PDF (display label only).",
    )
    task: str = Field(
        default=DEFAULT_COMPARE_TASK,
        description="The task both the unprotected and protected agents must answer.",
    )

    @model_validator(mode="after")
    def validate_source(self) -> "CompareRequest":
        has_url = self.url is not None
        has_text = bool(self.raw_text and self.raw_text.strip())
        has_pdf = bool(self.pdf_base64 and self.pdf_base64.strip())
        if not has_url and not has_text and not has_pdf:
            raise ValueError("Provide either 'url', 'raw_text', or 'pdf_base64'.")
        return self


def _compare_cache_key(payload: CompareRequest) -> str:
    # Namespaced separately from /api/verify: compare Path B receives already
    # scrubbed text and must never share/invalidate verify's cache entries.
    raw = (
        f"compare|{payload.url or ''}|{payload.raw_text or ''}"
        f"|{COMPARE_MAX_CLAIMS}|{_pdf_digest(payload.pdf_base64)}"
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


@app.get("/health")
async def health():
    return {
        "status": "ok",
        "service": "veriscrape-api",
        "model": os.getenv("GEMINI_MODEL") or DEFAULT_MODEL,
    }


@app.get("/api/stream")
async def stream_traces():
    queue = tracer.subscribe()

    async def event_generator():
        try:
            for past in tracer.get_history():
                yield f"data: {past}\n\n"
            while True:
                msg = await queue.get()
                yield f"data: {msg}\n\n"
        finally:
            tracer.unsubscribe(queue)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@app.post("/api/verify", response_model=TrustEnvelope)
async def verify_endpoint(payload: VerifyRequest, response: Response):
    start = time.perf_counter()
    trace_id = uuid.uuid4().hex[:8]
    key = _cache_key(payload)

    await tracer.emit(
        trace_id,
        "REQUEST_START",
        {
            "caller": payload.caller,
            "url": str(payload.url)
            if payload.url
            else (
                sanitize_pdf_filename(payload.pdf_filename)
                if payload.pdf_base64 and payload.pdf_base64.strip()
                else "raw_text_input"
            ),
            "security_meta": payload.security_meta.model_dump()
            if payload.security_meta
            else None,
        },
    )

    # Stage 1: Cache Gate
    if key in cache:
        elapsed_ms = int((time.perf_counter() - start) * 1000)
        cached_env = cache[key]
        response.headers["X-Cache-Status"] = "HIT"
        response.headers["X-Latency-Ms"] = str(elapsed_ms)
        await tracer.emit(
            trace_id,
            "CACHE_HIT",
            {
                "latency_ms": elapsed_ms,
                "caller": payload.caller,
                "overall_trust_score": cached_env.overall_trust_score,
                "envelope": cached_env.model_dump(),
            },
        )
        return cached_env

    # Stage 2: Ingestion, Sanitization & Local Gatekeeper
    raw_chars = len(payload.raw_text) if payload.raw_text else 0
    if payload.pdf_base64 and payload.pdf_base64.strip():
        # PDF upload: split hidden spans (white text, micro-text, off-canvas)
        # from visible text so hidden doc text is quarantined before the LLM.
        try:
            pdf_bytes = decode_pdf_base64(payload.pdf_base64)
            pdf_res = await asyncio.to_thread(inspect_pdf_bytes, pdf_bytes)
        except PDFInspectionError as exc:
            raise HTTPException(
                status_code=422,
                detail={"error": "INVALID_PDF", "message": str(exc)},
            ) from exc
        source_label = sanitize_pdf_filename(payload.pdf_filename)
        raw_chars = len(pdf_res.raw_text)
        gate = run_gatekeeper(
            pdf_res.visible_text[:7500],
            hidden_document_spans=pdf_res.hidden_texts,
        )
        cleaned_text = gate.scrubbed_text
        raw_for_shield = pdf_res.visible_text
        is_html_for_shield = False
    elif payload.raw_text and payload.raw_text.strip():
        source_label = str(payload.url) if payload.url else "raw_text_input"
        sanitized = sanitize_input(payload.raw_text.strip()[:7500])
        visible_text = (
            (_extract_sync(sanitized.cleaned_html_or_text) or extract_plain_text(sanitized.cleaned_html_or_text))
            if sanitized.is_html
            else sanitized.cleaned_html_or_text
        )
        gate = run_gatekeeper(
            visible_text,
            hidden_payloads=sanitized.hidden_payloads,
            invisible_unicode_count=sanitized.invisible_unicode_count,
            attribute_payloads=sanitized.attribute_payloads,
            hidden_document_spans=sanitized.hidden_document_spans,
        )
        cleaned_text = gate.scrubbed_text
        raw_for_shield = payload.raw_text.strip()[:7500]
        is_html_for_shield = sanitized.is_html
    else:
        source_label = str(payload.url)
        try:
            scrape_res = await fetch_and_clean(source_label)
        except ScrapeError as exc:
            raise HTTPException(
                status_code=422,
                detail={
                    "error": "SCRAPE_BLOCKED",
                    "message": str(exc),
                    "hint": "Switch to the 'Paste Raw Text' tab to verify this content directly.",
                },
            ) from exc
        raw_chars = len(scrape_res.cleaned_text)
        gate = run_gatekeeper(
            scrape_res.cleaned_text,
            hidden_payloads=scrape_res.hidden_payloads,
            invisible_unicode_count=scrape_res.invisible_unicode_count,
            attribute_payloads=scrape_res.attribute_payloads,
        )
        cleaned_text = gate.scrubbed_text
        raw_for_shield = scrape_res.raw_html or scrape_res.cleaned_text
        is_html_for_shield = bool(scrape_res.raw_html)
        # Hidden document spans in scraped HTML are already carried inside
        # hidden_payloads with the [Hidden Document Text] prefix.

    # Merge edge-reported security_meta when caller already scrubbed locally
    # (e.g. mcp-agent). Edge-quarantined injections must become QUARANTINED
    # claims so deterministic trust-score penalties still apply.
    effective_security = gate.security
    quarantined_claims = list(gate.quarantined_claims)
    if payload.security_meta is not None:
        meta = payload.security_meta
        raw_chars = meta.raw_chars or raw_chars
        if meta.risk_tags:
            merged_tags = list(effective_security.risk_tags)
            for tag in meta.risk_tags:
                if tag and tag not in merged_tags:
                    merged_tags.append(tag)
            effective_security.risk_tags = merged_tags
        effective_security.hidden_document_span_count = max(
            effective_security.hidden_document_span_count,
            meta.hidden_document_span_count,
        )
        if (
            meta.injection_detected
            or meta.quarantined_injections
            or meta.hidden_document_span_count > 0
        ):
            effective_security.injection_detected = True
            effective_security.scrubbed_by = (
                meta.scrubbed_by or effective_security.scrubbed_by
            )
            effective_security.quarantined_spans = max(
                effective_security.quarantined_spans,
                meta.quarantined_spans,
                len(meta.quarantined_injections),
                meta.hidden_document_span_count,
            )
        if meta.quarantined_injections:
            existing_injections = {
                item.strip().lower()
                for item in effective_security.quarantined_injections
                if item and item.strip()
            }
            merged_injections = list(effective_security.quarantined_injections)
            existing_claim_texts = {
                c.claim.strip().lower() for c in quarantined_claims
            }
            next_id = len(quarantined_claims) + 1
            for injection in meta.quarantined_injections:
                snippet = str(injection).strip()
                if not snippet:
                    continue
                already_in_cloud = snippet.lower() in existing_injections
                if not already_in_cloud:
                    merged_injections.append(snippet)
                    existing_injections.add(snippet.lower())
                if (
                    not already_in_cloud
                    and snippet.lower() not in existing_claim_texts
                ):
                    quarantined_claims.append(
                        VerifiedClaim(
                            id=next_id,
                            claim=snippet[:300],
                            status="QUARANTINED",
                            confidence=99,
                            explanation=(
                                "Adversarial payload quarantined by the local edge "
                                "scrubber before cloud verification."
                            ),
                            sources=[],
                        )
                    )
                    next_id += 1
                    existing_claim_texts.add(snippet.lower())
            effective_security.quarantined_injections = merged_injections
        if meta.hidden_document_span_count > 0 and not quarantined_claims:
            next_id = len(quarantined_claims) + 1
            for idx in range(meta.hidden_document_span_count):
                quarantined_claims.append(
                    VerifiedClaim(
                        id=next_id,
                        claim=(
                            "[Hidden Document Text] Hidden document span "
                            f"quarantined by local edge scrubber (#{idx + 1})"
                        ),
                        status="QUARANTINED",
                        confidence=99,
                        explanation=(
                            "Hidden document span quarantined by the local edge "
                            "scrubber before cloud verification."
                        ),
                        sources=[],
                    )
                )
                next_id += 1

    # Stage 1: Deterministic floor (injection shield + secrets/PII guard).
    # Runs before routing by design: the router is advisory and must never be
    # the gate deciding whether raw markup is inspected or secrets redacted.
    ingest_ms = int((time.perf_counter() - start) * 1000)
    stage1_results = run_stage1_strainers(
        raw_for_shield,
        is_html=is_html_for_shield,
        gate=gate,
        visible_text=cleaned_text,
    )
    secret_guard = next(
        (r for r in stage1_results if r.name == "secrets_and_pii_guard"), None
    )
    if secret_guard is not None and secret_guard.sanitized_text is not None:
        # Redact secrets/commands from the cleaned text that reaches Stage 2.
        cleaned_text = secret_guard.sanitized_text

    # Stage 1.5: Gatekeeper Router — decides which specialist tools to open.
    # Deterministic floor already ran; the router is advisory and fail-closed.
    is_pdf_input = bool(payload.pdf_base64 and payload.pdf_base64.strip())
    pre_quarantined = list(effective_security.quarantined_injections) or list(
        effective_security.quarantined_snippets
    )
    goal = payload.goal or ""
    routing_manifest, gatekeeper_latency_ms = await route_content(
        cleaned_text,
        pre_quarantined=pre_quarantined,
        is_pdf=is_pdf_input,
        goal=goal,
        mode=payload.mode,
    )
    routing_payload = {
        "content_type": routing_manifest.content_type,
        "injection_risk": routing_manifest.injection_risk,
        "has_factual_claims": routing_manifest.has_factual_claims,
        "confidence": routing_manifest.confidence,
        "tools_to_open": routing_manifest.tools_to_open,
        "routing_reason": routing_manifest.routing_reason,
        "latency_ms": gatekeeper_latency_ms,
    }
    await tracer.emit(trace_id, "stage_gatekeeper", routing_payload)

    # Stage 2 & 3: Parallel semantic strainers under a hard fail-closed timeout.
    stage2_results = []
    fail_closed_reason: str | None = None
    selected_stage2 = [
        tool for tool in routing_manifest.tools_to_open if tool in STAGE2_STRAINERS
    ]
    if selected_stage2:
        stage2_context = {
            "pipeline_fn": run_verification_pipeline,
            "source_label": source_label,
            "cleaned_text": cleaned_text,
            "max_claims": payload.max_claims,
            "security": effective_security,
            "quarantined_claims": quarantined_claims,
            "trace_id": trace_id,
            "goal": goal,
            "mode": payload.mode,
        }
        try:
            stage2_results, fail_closed_reason = await run_stage2_strainers(
                stage2_context,
                tools_to_open=routing_manifest.tools_to_open,
            )
        except GroundingUnavailableError as exc:
            raise HTTPException(
                status_code=503,
                detail={
                    "error": "GROUNDING_UNAVAILABLE",
                    "message": str(exc),
                    "hint": "This is a Gemini API tier limit, not a local server issue. Enable billing / Paid Tier in Google AI Studio and retry, or use an API key with Search grounding quota.",
                },
            ) from exc
        if fail_closed_reason:
            envelope = build_fail_closed_envelope(
                source_label=source_label,
                goal=goal,
                security=effective_security,
                reason=fail_closed_reason,
                trace_steps=[],
                latency_ms=int((time.perf_counter() - start) * 1000),
            )
        else:
            claim_stage = next(
                (r for r in stage2_results if r.name == "claim_verifier"), None
            )
            if claim_stage is None:
                claim_stage = next(
                    (
                        r
                        for r in stage2_results
                        if r.data and r.data.get("envelope") is not None
                    ),
                    None,
                )
            envelope = (
                claim_stage.data.get("envelope")
                if claim_stage is not None and claim_stage.data
                else None
            )
            if envelope is None:
                fail_closed_reason = (
                    "Claim verifier returned no trust envelope; fail-closed."
                )
                envelope = build_fail_closed_envelope(
                    source_label=source_label,
                    goal=goal,
                    security=effective_security,
                    reason=fail_closed_reason,
                    trace_steps=[],
                    latency_ms=int((time.perf_counter() - start) * 1000),
                )
    else:
        # Clean fast path (no specialist tools needed): pass the scrubbed safe
        # text through instead of blanking clean_agent_context/sanitized_content.
        envelope = assemble_trust_envelope(
            source_label=source_label,
            claims=[],
            security=effective_security,
            quarantined_claims=quarantined_claims,
        )
        if cleaned_text.strip() and not effective_security.injection_detected:
            envelope = envelope.model_copy(
                update={
                    "clean_agent_context": cleaned_text,
                    "summary": (
                        "No verifiable factual claims were detected; "
                        "clean sanitized content passed through."
                    ),
                }
            )
    if not envelope.fail_closed:
        envelope = _ensure_quarantined_claims(
            envelope, quarantined_claims, effective_security
        )
    envelope = finalize_trust_envelope(
        envelope,
        source_label=source_label,
        goal=goal,
        latency_ms=int((time.perf_counter() - start) * 1000),
        stage1_results=stage1_results,
        stage2_results=stage2_results,
        ingest_ms=ingest_ms,
        fail_closed_reason=fail_closed_reason,
    )
    envelope = envelope.model_copy(update={"gatekeeper": routing_payload})

    # Never cache fail-closed envelopes: they are transient (e.g. timeout or
    # upstream outage) and caching them would pin a false BLOCK for an hour.
    if not envelope.fail_closed:
        cache[key] = envelope
    elapsed_ms = int((time.perf_counter() - start) * 1000)
    response.headers["X-Cache-Status"] = "MISS"
    response.headers["X-Latency-Ms"] = str(elapsed_ms)

    await tracer.emit(
        trace_id,
        "COMPLETE",
        {
            "caller": payload.caller,
            "latency_ms": elapsed_ms,
            "raw_chars": raw_chars,
            "clean_context_chars": len(envelope.clean_agent_context),
            "pii_redacted_count": payload.security_meta.pii_redacted_count
            if payload.security_meta
            else 0,
            "overall_trust_score": envelope.overall_trust_score,
            "envelope": envelope.model_dump(),
        },
    )
    return envelope


@app.post("/api/verify-document", response_model=TrustEnvelope)
async def verify_document_endpoint(
    response: Response,
    file: UploadFile = File(..., description="PDF document to verify"),
    max_claims: int = Form(10),
    caller: str = Form("web-playground"),
):
    """Multipart PDF upload endpoint wired into the unified verification pipeline."""
    data = await file.read()
    if not data:
        raise HTTPException(
            status_code=422,
            detail={"error": "INVALID_PDF", "message": "Uploaded PDF file is empty."},
        )
    if len(data) > 10 * 1024 * 1024:
        raise HTTPException(
            status_code=422,
            detail={"error": "INVALID_PDF", "message": "PDF is larger than the 10 MB upload limit."},
        )
    b64 = base64.b64encode(data).decode("ascii")
    payload = VerifyRequest(
        pdf_base64=f"data:application/pdf;base64,{b64}",
        pdf_filename=file.filename or "document.pdf",
        max_claims=max(1, min(12, int(max_claims))),
        caller=caller,
    )
    return await verify_endpoint(payload, response)


@app.post("/api/compare")
async def compare_agents_endpoint(payload: CompareRequest):
    """Run Unprotected vs. VeriScrape-Protected agents in parallel on the same input and task."""
    prepared_scrub: FirewallScrub | None = None
    unprotected_input: str | None = None
    if payload.pdf_base64 and payload.pdf_base64.strip():
        # PDF upload: Path A sees every extracted span (incl. hidden text);
        # Path B gets visible-only text + hidden spans routed to quarantine.
        try:
            pdf_bytes = decode_pdf_base64(payload.pdf_base64)
            pdf_res = await asyncio.to_thread(inspect_pdf_bytes, pdf_bytes)
        except PDFInspectionError as exc:
            raise HTTPException(
                status_code=422,
                detail={"error": "INVALID_PDF", "message": str(exc)},
            ) from exc
        source_label = sanitize_pdf_filename(payload.pdf_filename)
        raw_content = pdf_res.raw_text
        prepared_scrub = scrub_document_for_firewall(
            pdf_res.visible_text, pdf_res.hidden_texts
        )
    elif payload.raw_text and payload.raw_text.strip():
        source_label = str(payload.url) if payload.url else "raw_text_input"
        raw_content = payload.raw_text.strip()
        if sanitize_input(raw_content).is_html:
            # Path A simulates a naive scraper that strips markup but never
            # inspects styles: white-on-white hidden text reaches the
            # unprotected agent as ordinary plain text.
            unprotected_input = extract_plain_text(raw_content)
    elif payload.url:
        source_label = str(payload.url)
        try:
            scrape_res = await fetch_and_clean(source_label)
        except ScrapeError as exc:
            raise HTTPException(
                status_code=422,
                detail={
                    "error": "SCRAPE_BLOCKED",
                    "message": str(exc),
                    "hint": "Switch to the 'Paste Raw Text' tab to compare pasted content directly.",
                },
            ) from exc
        raw_content = scrape_res.raw_html or scrape_res.cleaned_text
        if scrape_res.raw_html:
            unprotected_input = extract_plain_text(scrape_res.raw_html)
    else:
        raise HTTPException(
            status_code=422, detail="Provide either url, raw_text, or pdf_base64."
        )

    cache_key = _compare_cache_key(payload)

    async def verify_with_cache(
        source_label: str,
        cleaned_text: str,
        max_claims: int = COMPARE_MAX_CLAIMS,
        *,
        security: SecurityMetadata | None = None,
        quarantined_claims: list[VerifiedClaim] | None = None,
        trace_id: str = "",
    ) -> TrustEnvelope:
        cached = cache.get(cache_key)
        if cached is not None:
            return cached
        envelope = await run_verification_pipeline(
            source_label=source_label,
            cleaned_text=cleaned_text,
            max_claims=max_claims,
            security=security,
            quarantined_claims=quarantined_claims,
            trace_id=trace_id,
        )
        if security is not None:
            envelope = envelope.model_copy(update={"security": security})
        # Finalize through the same trust-envelope sealing as /api/verify so
        # raw (unfinalized) pipeline envelopes never enter any shared cache.
        claims = list(getattr(envelope, "claims", []) or [])
        if any(c.status == "DISPUTED" for c in claims):
            claim_status = "DISPUTED_FOUND"
        elif any(c.status == "VERIFIED" for c in claims):
            claim_status = "VERIFIED"
        else:
            claim_status = "NO_CLAIMS"
        envelope = finalize_trust_envelope(
            envelope,
            source_label=source_label,
            goal="",
            latency_ms=int(getattr(envelope, "latency_ms", 0) or 0),
            stage1_results=[],
            stage2_results=[
                StrainerResult(
                    name="claim_verifier",
                    stage=2,
                    status=claim_status,
                    ms=int(getattr(envelope, "latency_ms", 0) or 0),
                )
            ],
            ingest_ms=0,
            fail_closed_reason=None,
        )
        if not envelope.fail_closed:
            cache[cache_key] = envelope
        return envelope

    try:
        return await run_side_by_side_comparison(
            raw_input=raw_content,
            task=payload.task,
            source_label=source_label,
            verify_fn=verify_with_cache,
            prepared_scrub=prepared_scrub,
            unprotected_input=unprotected_input,
        )
    except GroundingUnavailableError as exc:
        raise HTTPException(
            status_code=503,
            detail={
                "error": "GROUNDING_UNAVAILABLE",
                "message": str(exc),
                "hint": "This is a Gemini API tier limit, not a local server issue. Enable billing / Paid Tier in Google AI Studio and retry, or use an API key with Search grounding quota.",
            },
        ) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail={
                "error": "COMPARISON_FAILED",
                "message": f"Live A/B comparison failed: {exc}",
            },
        ) from exc
