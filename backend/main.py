import asyncio
import base64
import hashlib
import inspect
import json
import logging
import os
import secrets as py_secrets
import threading
import time
import uuid
from collections import deque
from contextlib import asynccontextmanager
from typing import Optional

import anyio

from cachetools import TTLCache
from dotenv import load_dotenv
from fastapi import FastAPI, File, Form, HTTPException, Request as FastAPIRequest, Response, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, Field, HttpUrl, model_validator

from agent_compare import (
    COMPARE_MAX_CLAIMS,
    DEFAULT_COMPARE_TASK,
    FirewallScrub,
    run_side_by_side_comparison,
    scrub_document_for_firewall,
)
from document_inspector import (
    MAX_PDF_BYTES,
    PDFInspectionError,
    decode_pdf_base64,
    inspect_pdf_bytes,
    sanitize_pdf_filename,
)
from gatekeeper import (
    run_edge_gate_and_stage1,
    run_gatekeeper,
    run_local_edge_pipeline,
)
from router.gatekeeper import route_content
from sanitizer import extract_plain_text, sanitize_input
from schemas import (
    QuarantinedInjectionItem,
    SecurityMeta,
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
    build_grounding_degraded_envelope,
    build_safety_blocked_envelope,
    run_verification_pipeline,
)
from strainers import STAGE2_STRAINERS, StrainerResult
from strainers.orchestrator import (
    build_fail_closed_envelope,
    finalize_trust_envelope,
    run_stage1_strainers,
    run_stage2_strainers,
)
from mcp_server import _use_in_process as _mcp_use_in_process, mcp as mcp_server

load_dotenv()

DEFAULT_MODEL = "gemini-3.5-flash-lite"


def _build_mcp_http_app():
    """Build the Streamable HTTP MCP ASGI app for mounting at /mcp."""
    fn = mcp_server.streamable_http_app
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        params = {}
    kwargs: dict = {}
    if "streamable_http_path" in params:
        kwargs["streamable_http_path"] = "/mcp"
    if "stateless_http" in params:
        kwargs["stateless_http"] = True
    if "transport_security" in params:
        try:
            from mcp.server.transport_security import TransportSecuritySettings

            # Cloud Run sits behind a proxy with arbitrary Host headers; auth
            # is enforced by our Bearer token middleware instead.
            kwargs["transport_security"] = TransportSecuritySettings(
                enable_dns_rebinding_protection=False
            )
        except Exception:
            pass
    return fn(**kwargs)


mcp_http_app = _build_mcp_http_app()


def _get_mcp_session_manager():
    try:
        return mcp_server.session_manager
    except Exception:
        return None


@asynccontextmanager
async def _mcp_session_lifecycle(manager):
    """Run the MCP StreamableHTTP session manager and allow re-entry.

    The SDK's ``manager.run()`` can only be entered once per instance, which
    makes repeated FastAPI lifespans (tests, reloads) fail. Mirror its
    lifecycle around the manager's task group so both production lifespan and
    the per-request test fallback can reuse the same manager safely.
    """
    if (
        hasattr(manager, "app")
        and hasattr(manager, "_task_group")
        and hasattr(manager, "asgi_app")
    ):
        async with manager.app.lifespan(manager.app) as lifespan_state:
            async with anyio.create_task_group() as tg:
                manager._lifespan_state = lifespan_state
                manager._task_group = tg
                try:
                    yield
                finally:
                    tg.cancel_scope.cancel()
                    manager._task_group = None
                    manager._lifespan_state = None
                    for attr in ("_server_instances", "_session_owners"):
                        registry = getattr(manager, attr, None)
                        if hasattr(registry, "clear"):
                            registry.clear()
        return
    async with manager.run():
        yield


class _MCPTestFallbackApp:
    """Ensure mounted MCP works with plain TestClient requests (no lifespan).

    Production Uvicorn runs the FastAPI lifespan once. Starlette's plain
    ``TestClient(app)`` skips lifespan, so for those requests we start a
    temporary session-manager lifecycle inside the request's event loop.
    """

    def __init__(self, inner):
        self.inner = inner

    async def __call__(self, scope, receive, send):
        manager = _get_mcp_session_manager()
        if (
            scope.get("type") == "http"
            and manager is not None
            and hasattr(manager, "_task_group")
            and getattr(manager, "_task_group", None) is None
        ):
            async with _mcp_session_lifecycle(manager):
                await self.inner(scope, receive, send)
            return
        await self.inner(scope, receive, send)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Single-process FastAPI lifespan hosting the mounted /mcp session manager."""
    session_manager = _get_mcp_session_manager()
    if session_manager is None:
        yield
        return
    async with _mcp_session_lifecycle(session_manager):
        yield


app = FastAPI(
    title="VeriScrape API",
    description="Real-Time Fact-Verification Firewall for AI Agents",
    version="1.1.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["Authorization", "Content-Type", "Accept", "Mcp-Session-Id", "*"],
    expose_headers=["X-Latency-Ms", "X-Cache-Status", "Mcp-Session-Id"],
)

# Stage 1: In-memory 1-hour TTL cache (maxsize=100)
cache: TTLCache[str, TrustEnvelope] = TTLCache(maxsize=100, ttl=3600)

# ---------------------------------------------------------------------------
# Optional API-key gate + per-IP rate limiting (env-configurable)
# ---------------------------------------------------------------------------
_RATE_LIMIT_LOCK = threading.Lock()
_RATE_LIMIT_BUCKETS: dict[str, deque[float]] = {}
_RATE_LIMIT_CONFIG: tuple[int, float] | None = None
DEFAULT_RATE_LIMIT_PER_MINUTE = 600


def _configured_api_key() -> str:
    raw = (os.getenv("VERISCRAPE_API_KEY") or "").strip()
    if raw.lower() in {
        "",
        "changeme",
        "none",
        "null",
        "your_veriscrape_api_key_here",
    }:
        return ""
    return raw


_MCP_ACCESS_LOGGER = logging.getLogger("veriscrape.mcp.access")
_MCP_TOKEN_PLACEHOLDERS = {
    "",
    "changeme",
    "none",
    "null",
    "your_veriscrape_mcp_token_here",
    "replace_with_strong_mcp_bearer_token",
}


def _configured_mcp_token() -> str:
    raw = (os.getenv("VERISCRAPE_MCP_TOKEN") or "").strip()
    if raw.lower() in _MCP_TOKEN_PLACEHOLDERS:
        return ""
    return raw


def _configured_mcp_tokens() -> dict[str, str]:
    """Return client_id -> Bearer token map from VERISCRAPE_MCP_TOKENS (+ legacy fallback)."""
    tokens: dict[str, str] = {}
    raw_json = (os.getenv("VERISCRAPE_MCP_TOKENS") or "").strip()
    if raw_json:
        try:
            parsed = json.loads(raw_json)
            if isinstance(parsed, dict):
                for client_id, tok in parsed.items():
                    cid = str(client_id).strip()
                    val = str(tok or "").strip()
                    if cid and val and val.lower() not in _MCP_TOKEN_PLACEHOLDERS:
                        tokens[cid] = val
        except Exception:
            pass
    legacy = _configured_mcp_token()
    if legacy and "default" not in tokens:
        tokens["default"] = legacy
    return tokens


def _authenticate_mcp_token(provided: str, token_map: dict[str, str]) -> Optional[str]:
    """Constant-time lookup returning the matching client_id or None."""
    if not provided:
        return None
    for client_id, expected in token_map.items():
        if py_secrets.compare_digest(provided, expected):
            return client_id
    return None


def _extract_client_ip(request: FastAPIRequest) -> str:
    """Extract real client IP from X-Forwarded-For (Cloud Run proxy) or client.host."""
    xff = (request.headers.get("x-forwarded-for") or "").strip()
    if xff:
        for part in xff.split(","):
            ip = part.strip()
            if ip:
                return ip
    return getattr(request.client, "host", None) or "unknown"


def _configured_stream_token() -> str:
    raw = (os.getenv("VERISCRAPE_STREAM_TOKEN") or "").strip()
    if raw.lower() in {
        "",
        "changeme",
        "none",
        "null",
        "your_veriscrape_stream_token_here",
    }:
        return ""
    return raw


def _public_trace_history_enabled() -> bool:
    raw = (os.getenv("VERISCRAPE_PUBLIC_TRACE_HISTORY") or "").strip().lower()
    return raw in {"1", "true", "yes", "on"}


def _provided_api_key(request: FastAPIRequest) -> str:
    direct = (
        request.headers.get("X-VeriScrape-Key")
        or request.headers.get("x-veriscrape-key")
        or request.headers.get("x-api-key")
        or ""
    ).strip()
    if direct:
        return direct
    auth = (request.headers.get("authorization") or "").strip()
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return ""


def _rate_limit_settings() -> tuple[int, float]:
    raw_limit = os.getenv("VERISCRAPE_RATE_LIMIT_PER_MINUTE")
    if raw_limit is None or not raw_limit.strip():
        limit = DEFAULT_RATE_LIMIT_PER_MINUTE
    else:
        try:
            limit = int(raw_limit)
        except ValueError:
            limit = DEFAULT_RATE_LIMIT_PER_MINUTE
    try:
        window = float(os.getenv("VERISCRAPE_RATE_LIMIT_WINDOW_S", "60"))
    except ValueError:
        window = 60.0
    return max(0, limit), max(1.0, window)


def reset_rate_limiter() -> None:
    global _RATE_LIMIT_CONFIG
    with _RATE_LIMIT_LOCK:
        _RATE_LIMIT_BUCKETS.clear()
        _RATE_LIMIT_CONFIG = None


def _check_rate_limit(ip: str) -> bool:
    global _RATE_LIMIT_CONFIG
    limit, window = _rate_limit_settings()
    if limit <= 0:
        return True
    now = time.monotonic()
    config = (limit, window)
    with _RATE_LIMIT_LOCK:
        if _RATE_LIMIT_CONFIG != config:
            _RATE_LIMIT_BUCKETS.clear()
            _RATE_LIMIT_CONFIG = config
        bucket = _RATE_LIMIT_BUCKETS.setdefault(ip, deque())
        cutoff = now - window
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        if len(bucket) >= limit:
            return False
        bucket.append(now)
        return True


def _is_protected_post_path(path: str) -> bool:
    return path.startswith("/api/verify") or path.startswith("/api/compare")


@app.middleware("http")
async def api_key_and_rate_limit_middleware(request: FastAPIRequest, call_next):
    path = request.url.path
    is_mcp_call = request.method != "OPTIONS" and path.startswith("/mcp")
    t0 = time.perf_counter() if is_mcp_call else 0.0

    def _emit_mcp_log(status_code: int) -> None:
        if not is_mcp_call:
            return
        elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
        _MCP_ACCESS_LOGGER.info(
            json.dumps(
                {
                    "event": "mcp_request",
                    "caller_id": getattr(request.state, "mcp_caller", "anonymous"),
                    "method": request.method,
                    "path": path,
                    "status_code": status_code,
                    "latency_ms": elapsed_ms,
                }
            )
        )

    # Remote MCP Streamable HTTP auth: per-client Bearer tokens (skip CORS preflight).
    if is_mcp_call:
        token_map = _configured_mcp_tokens()
        if token_map:
            auth = (request.headers.get("authorization") or "").strip()
            provided = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
            caller_id = _authenticate_mcp_token(provided, token_map)
            if caller_id is None:
                request.state.mcp_caller = "unauthenticated"
                _emit_mcp_log(401)
                return JSONResponse(
                    status_code=401,
                    content={
                        "error": "UNAUTHORIZED",
                        "message": "Valid Bearer token required for /mcp.",
                    },
                )
            request.state.mcp_caller = caller_id
        else:
            request.state.mcp_caller = "anonymous"

    # Optional API key protection for /api/* (SSE has its own stream token).
    if request.method != "OPTIONS" and path.startswith("/api/") and path != "/api/stream":
        configured_key = _configured_api_key()
        if configured_key:
            provided = _provided_api_key(request)
            if not provided or not py_secrets.compare_digest(provided, configured_key):
                return JSONResponse(
                    status_code=401,
                    content={
                        "error": "UNAUTHORIZED",
                        "message": "Valid API key required.",
                        "detail": {
                            "error": "UNAUTHORIZED",
                            "message": "Valid API key required.",
                        },
                    },
                )

    is_mcp_post = request.method == "POST" and path.startswith("/mcp")
    if (request.method == "POST" and _is_protected_post_path(path)) or is_mcp_post:
        bucket_key = (
            f"mcp:{getattr(request.state, 'mcp_caller', 'anonymous')}"
            if is_mcp_post
            else f"ip:{_extract_client_ip(request)}"
        )
        if not _check_rate_limit(bucket_key):
            limit, window = _rate_limit_settings()
            _emit_mcp_log(429)
            return JSONResponse(
                status_code=429,
                content={
                    "error": "RATE_LIMITED",
                    "message": (
                        f"Rate limit exceeded ({limit} requests per "
                        f"{int(window)}s window)."
                    ),
                    "detail": {
                        "error": "RATE_LIMITED",
                        "message": (
                            f"Rate limit exceeded ({limit} requests per "
                            f"{int(window)}s window)."
                        ),
                    },
                },
            )
    response = await call_next(request)
    _emit_mcp_log(response.status_code)
    return response


def _request_run_id(request: FastAPIRequest | None) -> str:
    if request is not None:
        for header in ("X-Run-Id", "X-Trace-Id"):
            value = (request.headers.get(header) or "").strip()
            if value:
                return value[:64]
    return uuid.uuid4().hex[:8]


def _quarantine_marker(
    security: SecurityMetadata,
    quarantined_claims: list[VerifiedClaim],
    *,
    marker: str,
    risk_tag: str,
    explanation: str,
) -> None:
    if marker not in security.quarantined_injections:
        security.quarantined_injections = [*security.quarantined_injections, marker]
    if marker[:240] not in security.quarantined_snippets:
        security.quarantined_snippets = [*security.quarantined_snippets, marker[:240]]
    if risk_tag not in security.risk_tags:
        security.risk_tags = [*security.risk_tags, risk_tag]
    security.injection_detected = True
    security.quarantined_spans = max(
        security.quarantined_spans, len(security.quarantined_injections), 1
    )
    existing = {c.claim.strip().lower() for c in quarantined_claims}
    if marker.strip().lower() not in existing:
        quarantined_claims.append(
            VerifiedClaim(
                id=len(quarantined_claims) + 1,
                claim=marker[:300],
                status="QUARANTINED",
                confidence=99,
                explanation=explanation,
                sources=[],
            )
        )


def _build_quarantine_envelope(
    *,
    source_label: str,
    goal: str,
    security: SecurityMetadata,
    quarantined_claims: list[VerifiedClaim],
    reason: str,
    latency_ms: int,
    vector: str = "prompt-injection",
) -> TrustEnvelope:
    claims = list(quarantined_claims)
    for idx, claim in enumerate(claims, start=1):
        claim.id = idx
    quarantined_items = [
        QuarantinedInjectionItem(
            vector=vector,
            payload=claim.claim[:300],
            action="STRIPPED",
        )
        for claim in claims
    ]
    return TrustEnvelope(
        url=source_label,
        overall_trust_score=0,
        summary=f"Fail-closed: {reason}",
        security=security,
        claims=claims,
        clean_agent_context="",
        status="BLOCK",
        fail_closed=True,
        latency_ms=latency_ms,
        goal=goal,
        source=source_label,
        sanitized_content="",
        quarantined_injections=quarantined_items,
        gatekeeper_notice=reason,
    )


def _build_url_threat_envelope(
    *,
    source_label: str,
    goal: str,
    threat_types: list[str],
    threat_provider: str,
    threat_reason: str,
    latency_ms: int,
) -> TrustEnvelope:
    types = [t.upper() for t in threat_types if str(t).strip()]
    label = ", ".join(types) if types else "MALICIOUS"
    marker = f"[Google URL Threat:{label}] {source_label}"
    tags = ["google_web_risk_threat", *[f"threat_{t.lower()}" for t in types]]
    security = SecurityMetadata(
        injection_detected=True,
        quarantined_spans=1,
        scrubbed_by=threat_provider or "google-web-risk",
        risk_tags=tags,
        quarantined_snippets=[marker[:240]],
        quarantined_injections=[marker],
        hidden_document_span_count=0,
    )
    q_claim = VerifiedClaim(
        id=1,
        claim=marker[:300],
        status="QUARANTINED",
        confidence=99,
        explanation=(
            "Google Web Risk / Safe Browsing flagged this URL before any "
            "HTTP fetch; payload was never downloaded or sent to an LLM."
        ),
        sources=[],
    )
    return _build_quarantine_envelope(
        source_label=source_label,
        goal=goal,
        security=security,
        quarantined_claims=[q_claim],
        reason=threat_reason or f"Malicious URL blocked ({label}).",
        latency_ms=latency_ms,
        vector="google-url-threat",
    )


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
    # Never clobber risk tags raised inside the pipeline (e.g.
    # `grounding_degraded`) when re-attaching the edge security metadata.
    merged_security = security
    extra_tags = [
        t for t in envelope.security.risk_tags if t and t not in security.risk_tags
    ]
    if extra_tags:
        merged_security = security.model_copy(
            update={"risk_tags": [*security.risk_tags, *extra_tags]}
        )
    updates: dict = {"security": merged_security}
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
        f"|render_js={bool(payload.render_js)}"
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
        f"|task={(payload.task or '').strip()}"
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _is_pure_injection_request(payload: VerifyRequest) -> bool:
    """True when edge scrubbing removed all visible text and quarantined threats."""
    if payload.url is not None:
        return False
    if payload.raw_text and payload.raw_text.strip():
        return False
    if payload.pdf_base64 and payload.pdf_base64.strip():
        return False
    meta = payload.security_meta
    return bool(
        meta is not None
        and (
            meta.injection_detected
            or bool(meta.quarantined_injections)
            or meta.hidden_document_span_count > 0
        )
    )


def _build_pure_injection_envelope(
    payload: VerifyRequest, *, latency_ms: int
) -> TrustEnvelope:
    """Build a finalized BLOCK envelope for edge-scrubbed pure-injection input."""
    meta = payload.security_meta
    assert meta is not None
    injections = [
        str(item).strip()
        for item in meta.quarantined_injections
        if str(item).strip()
    ]
    hidden_count = max(0, int(meta.hidden_document_span_count or 0))
    if not injections:
        if hidden_count > 0:
            injections = [
                "[Hidden Document Text] Hidden document span quarantined by local edge scrubber"
            ]
        else:
            injections = [
                "[Local Edge Scrubber] Prompt injection quarantined before cloud verification"
            ]
    risk_tags = [tag for tag in meta.risk_tags if tag]
    if hidden_count > 0 and "hidden_document_text" not in risk_tags:
        risk_tags.append("hidden_document_text")
    if meta.injection_detected and not risk_tags:
        risk_tags.append("prompt_injection")
    claims: list[VerifiedClaim] = []
    for idx, injection in enumerate(injections[:25], start=1):
        claims.append(
            VerifiedClaim(
                id=idx,
                claim=injection[:300],
                status="QUARANTINED",
                confidence=99,
                explanation=(
                    "Adversarial payload quarantined by the local edge scrubber "
                    "before cloud verification."
                ),
                sources=[],
            )
        )
    if hidden_count > len(claims):
        next_id = len(claims) + 1
        for idx in range(hidden_count - len(claims)):
            claims.append(
                VerifiedClaim(
                    id=next_id + idx,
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
    security = SecurityMetadata(
        injection_detected=True,
        quarantined_spans=max(
            int(meta.quarantined_spans or 0),
            len(meta.quarantined_injections),
            hidden_count,
            1,
        ),
        scrubbed_by=meta.scrubbed_by or "veriscrape-local-edge",
        risk_tags=risk_tags,
        quarantined_snippets=[item[:240] for item in injections[:25]],
        quarantined_injections=injections,
        hidden_document_span_count=hidden_count,
        render_engine=meta.render_engine,
    )
    reason = (
        "Pure-injection payload quarantined by local edge scrubber; "
        "no visible content reached the LLM."
    )
    envelope = _build_quarantine_envelope(
        source_label="raw_text_input",
        goal=payload.goal or "",
        security=security,
        quarantined_claims=claims,
        reason=reason,
        latency_ms=latency_ms,
        vector="prompt-injection",
    )
    envelope = finalize_trust_envelope(
        envelope,
        source_label="raw_text_input",
        goal=payload.goal or "",
        latency_ms=latency_ms,
        stage1_results=[
            StrainerResult(
                name="injection_shield",
                stage=1,
                status="QUARANTINED",
                ms=0,
                risk_tags=list(security.risk_tags),
            ),
            StrainerResult(
                name="secrets_and_pii_guard", stage=1, status="SKIPPED", ms=0
            ),
        ],
        stage2_results=[
            StrainerResult(
                name="claim_verifier",
                stage=2,
                status="QUARANTINED",
                ms=0,
                risk_tags=list(security.risk_tags),
            )
        ],
        ingest_ms=0,
        fail_closed_reason=reason,
        edge_quarantined_injections=list(injections),
        hidden_document_span_count=hidden_count,
    )
    return envelope.model_copy(
        update={
            "gatekeeper": {
                "content_type": "general",
                "injection_risk": "high",
                "has_factual_claims": False,
                "confidence": 0.0,
                "tools_to_open": [],
                "routing_reason": (
                    "Pure-injection payload quarantined during local edge scrub; "
                    "cloud LLM calls skipped."
                ),
                "latency_ms": 0.0,
                "baseline_strainers_required": [
                    "injection_shield",
                    "secrets_and_pii_guard",
                ],
            },
            "render_engine": meta.render_engine,
        }
    )


def _sanitize_trace_payload_for_stream(message: str) -> str:
    """Strip raw envelope/document bodies before SSE delivery outside demos."""
    try:
        event = json.loads(message)
    except Exception:
        return message
    if not isinstance(event, dict):
        return message
    data = event.get("data") if isinstance(event.get("data"), dict) else {}
    safe_data: dict = {}
    for key in ("caller", "overall_trust_score", "latency_ms", "grounding_degraded"):
        if key in data:
            safe_data[key] = data[key]
    safe_event = {
        "trace_id": event.get("trace_id"),
        "run_id": event.get("run_id"),
        "stage": event.get("stage"),
        "ts_ms": event.get("ts_ms"),
        "data": safe_data,
    }
    return json.dumps(safe_event)


@app.get("/health")
async def health():
    from gemini_key_pool import get_gemini_key_pool

    return {
        "status": "ok",
        "service": "veriscrape-api",
        "model": os.getenv("GEMINI_MODEL") or DEFAULT_MODEL,
        "mcp_mounted": True,
        "mcp_auth_clients": len(_configured_mcp_tokens()),
        "in_process_mcp": _mcp_use_in_process(),
        "gemini_pool": get_gemini_key_pool().status(),
    }


@app.get("/.well-known/mcp.json")
async def well_known_mcp():
    """Public MCP discovery manifest for remote Streamable HTTP clients."""
    return {
        "name": "VeriScrape Firewall",
        "transport": "streamable-http",
        "endpoint": "/mcp",
        "auth": {"type": "bearer", "header": "Authorization"},
        "tools": [
            "safe_browse_and_verify",
            "verify_before_reading",
            "verify_scraped_content",
            "audit_job_or_email",
        ],
        "health": "/health",
    }


@app.get("/api/stream")
async def stream_traces(
    request: FastAPIRequest,
    run_id: str | None = None,
    session_id: str | None = None,
    token: str | None = None,
):
    stream_token = _configured_stream_token()
    if stream_token:
        provided = (
            token
            or (request.headers.get("X-Stream-Token") or "").strip()
            or ""
        )
        auth = (request.headers.get("authorization") or "").strip()
        if not provided and auth.lower().startswith("bearer "):
            provided = auth[7:].strip()
        if not provided or not py_secrets.compare_digest(provided, stream_token):
            return JSONResponse(
                status_code=401,
                content={
                    "error": "UNAUTHORIZED",
                    "message": "Valid stream token required for /api/stream.",
                },
            )

    scoped_run_id = (run_id or session_id or "").strip() or None
    public_history = _public_trace_history_enabled()
    queue = tracer.subscribe(scoped_run_id)

    def _prepare(message: str) -> str:
        return message if public_history else _sanitize_trace_payload_for_stream(message)

    async def event_generator():
        try:
            for past in tracer.get_history(scoped_run_id):
                yield f"data: {_prepare(past)}\n\n"
            while True:
                msg = await queue.get()
                yield f"data: {_prepare(msg)}\n\n"
        finally:
            tracer.unsubscribe(queue, scoped_run_id)
            tracer.cleanup_run(scoped_run_id)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache, no-transform",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@app.post("/api/verify", response_model=TrustEnvelope)
async def verify_endpoint(
    request: FastAPIRequest, payload: VerifyRequest, response: Response
):
    start = time.perf_counter()
    # Run-scoped tracing: X-Run-Id (or X-Trace-Id) from the caller keys SSE
    # subscribers so concurrent browser tabs / agents never see each other's
    # traces. Fall back to a random trace id matching the legacy shape.
    trace_id = _request_run_id(request)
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

    # Pure-injection edge-scrub fast path: local MCP agent removed every visible
    # character but quarantined an injection/hidden span. Never scrape or send
    # an empty payload to the LLM; fail closed with a 200 BLOCK envelope.
    if _is_pure_injection_request(payload):
        latency_ms = int((time.perf_counter() - start) * 1000)
        envelope = _build_pure_injection_envelope(payload, latency_ms=latency_ms)
        response.headers["X-Cache-Status"] = "MISS"
        response.headers["X-Latency-Ms"] = str(latency_ms)
        await tracer.emit(
            trace_id,
            "COMPLETE",
            {
                "caller": payload.caller,
                "latency_ms": latency_ms,
                "raw_chars": 0,
                "clean_context_chars": 0,
                "overall_trust_score": envelope.overall_trust_score,
                "envelope": envelope.model_dump(),
            },
        )
        return envelope

    # Stage 2: Ingestion, Sanitization & Local Gatekeeper
    # CPU-bound BeautifulSoup / PyMuPDF / Trafilatura parsing runs off the
    # asyncio event loop. All three ingestion modes share the exact same
    # Stage 0 -> Stage 1 deterministic pipeline, and never truncate text before
    # the gatekeeper/router so tail-loaded injections cannot evade sampling.
    raw_chars = len(payload.raw_text) if payload.raw_text else 0
    is_pdf_input = bool(payload.pdf_base64 and payload.pdf_base64.strip())
    web_risk_payload: dict | None = None
    render_engine: str | None = None

    if is_pdf_input:
        # PDF upload: split hidden spans (white text, micro-text, off-canvas,
        # low opacity/contrast) from visible text so hidden doc text is
        # quarantined before the LLM.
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
        pipeline_res = await asyncio.to_thread(
            run_edge_gate_and_stage1,
            pdf_res.visible_text,
            raw_for_shield=pdf_res.visible_text,
            is_html=False,
            hidden_document_spans=pdf_res.hidden_texts,
            shadow_buffer=pdf_res.hidden_texts,
            pre_quarantined=len(pdf_res.hidden_texts),
        )
    elif payload.raw_text and payload.raw_text.strip():
        source_label = (
            payload.source_label
            or (str(payload.url) if payload.url else "raw_text_input")
        )
        raw_chars = len(payload.raw_text)
        pipeline_res = await asyncio.to_thread(
            run_local_edge_pipeline, payload.raw_text.strip()
        )
    else:
        source_label = str(payload.url)
        try:
            if payload.render_js:
                scrape_res = await fetch_and_clean(source_label, render_js=True)
            else:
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
        render_engine = getattr(scrape_res, "render_engine", None) or "httpx"
        threat_types = [
            str(t).upper()
            for t in list(getattr(scrape_res, "threat_types", []) or [])
            if str(t).strip()
        ]
        web_risk_payload = {
            "url": source_label,
            "checked": bool(getattr(scrape_res, "threat_checked", False)),
            "malicious": bool(getattr(scrape_res, "threat_detected", False)),
            "status": str(getattr(scrape_res, "threat_status", "") or ""),
            "threat_types": threat_types,
            "provider": str(getattr(scrape_res, "threat_provider", "") or ""),
            "reason": str(getattr(scrape_res, "threat_reason", "") or ""),
        }
        await tracer.emit(trace_id, "WEB_RISK", web_risk_payload)

        if getattr(scrape_res, "threat_detected", False):
            # Fail-closed short-circuit: the URL was flagged by Google Web Risk
            # / Safe Browsing before any HTTP fetch. Never download payload or
            # spend LLM tokens; return a quarantined trust_score=0 envelope.
            latency_ms = int((time.perf_counter() - start) * 1000)
            env = _build_url_threat_envelope(
                source_label=source_label,
                goal=payload.goal or "",
                threat_types=threat_types,
                threat_provider=str(
                    getattr(scrape_res, "threat_provider", "") or "google-web-risk"
                ),
                threat_reason=str(
                    getattr(scrape_res, "threat_reason", "")
                    or "Google flagged URL as malicious."
                ),
                latency_ms=latency_ms,
            )
            env = env.model_copy(
                update={
                    "security": env.security.model_copy(
                        update={"render_engine": render_engine}
                    ),
                    "render_engine": render_engine,
                }
            )
            env = finalize_trust_envelope(
                env,
                source_label=source_label,
                goal=payload.goal or "",
                latency_ms=latency_ms,
                stage1_results=[],
                stage2_results=[],
                ingest_ms=latency_ms,
                fail_closed_reason=(
                    env.gatekeeper_notice
                    or "Malicious URL blocked by Google Web Risk before fetch."
                ),
            )
            gatekeeper_payload = {
                "content_type": "web",
                "injection_risk": "high",
                "has_factual_claims": False,
                "confidence": 0.0,
                "tools_to_open": [],
                "routing_reason": (
                    "Google URL threat reputation short-circuit; payload never fetched."
                ),
                "latency_ms": 0.0,
                "web_risk": web_risk_payload,
                "render_engine": render_engine,
            }
            env = env.model_copy(
                update={
                    "gatekeeper": gatekeeper_payload,
                    "source": source_label,
                    "goal": payload.goal or "",
                    "render_engine": render_engine,
                }
            )
            response.headers["X-Cache-Status"] = "MISS"
            response.headers["X-Latency-Ms"] = str(latency_ms)
            await tracer.emit(
                trace_id,
                "COMPLETE",
                {
                    "caller": payload.caller,
                    "latency_ms": latency_ms,
                    "raw_chars": 0,
                    "clean_context_chars": 0,
                    "pii_redacted_count": 0,
                    "overall_trust_score": env.overall_trust_score,
                    "web_risk": web_risk_payload,
                    "envelope": env.model_dump(),
                },
            )
            return env

        raw_chars = len(scrape_res.cleaned_text)
        pipeline_res = await asyncio.to_thread(
            run_edge_gate_and_stage1,
            scrape_res.cleaned_text,
            raw_for_shield=scrape_res.raw_html or scrape_res.cleaned_text,
            is_html=bool(scrape_res.raw_html),
            hidden_payloads=scrape_res.hidden_payloads,
            invisible_unicode_count=scrape_res.invisible_unicode_count,
            attribute_payloads=scrape_res.attribute_payloads,
            hidden_document_spans=scrape_res.hidden_document_spans,
            shadow_buffer=scrape_res.shadow_buffer,
            pre_quarantined=scrape_res.pre_quarantined,
        )

    gate = pipeline_res.gate
    cleaned_text = pipeline_res.scrubbed_text
    effective_security = pipeline_res.security
    if render_engine:
        effective_security = effective_security.model_copy(
            update={"render_engine": render_engine}
        )
    quarantined_claims = list(pipeline_res.quarantined_claims)
    stage1_results = list(pipeline_res.stage1_results)
    shadow_buffer = list(pipeline_res.shadow_buffer)
    pre_quarantined_count = int(pipeline_res.pre_quarantined or 0)

    # Merge edge-reported security_meta when caller already scrubbed locally
    # (e.g. mcp-agent). Edge-quarantined injections must become QUARANTINED
    # claims so deterministic trust-score penalties still apply.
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
        effective_security.pii_redacted_count = max(
            effective_security.pii_redacted_count,
            meta.pii_redacted_count,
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

    # Stage 1 deterministic floor already ran inside the shared Stage 0 -> 1
    # pipeline. Any deterministic strainer error fails closed.
    ingest_ms = int((time.perf_counter() - start) * 1000)
    secret_guard = next(
        (r for r in stage1_results if r.name == "secrets_and_pii_guard"), None
    )
    if secret_guard is not None and secret_guard.sanitized_text is not None:
        # Redact secrets/commands from the cleaned text that reaches Stage 2.
        cleaned_text = secret_guard.sanitized_text

    stage1_error = next(
        (
            r
            for r in stage1_results
            if str(getattr(r, "status", "")).startswith("ERROR:")
        ),
        None,
    )
    stage1_fail_reason = (
        f"Stage 1 strainer error ({stage1_error.name}: {stage1_error.status}); fail-closed."
        if stage1_error is not None
        else None
    )

    goal = payload.goal or ""
    # Shadow-buffer entries and pre-quarantined payloads are passed to the
    # router so the append-only rules force Injection Shield + Secrets Guard ON
    # even for hidden text that the deterministic gate considered benign.
    pre_quarantined = list(
        dict.fromkeys(
            [
                *effective_security.quarantined_injections,
                *effective_security.quarantined_snippets,
                *shadow_buffer,
            ]
        )
    )
    routing_payload: dict = {
        "content_type": "general",
        "injection_risk": "high" if (pre_quarantined_count or pre_quarantined) else "none",
        "has_factual_claims": False,
        "confidence": 0.0,
        "tools_to_open": [],
        "routing_reason": "Stage 1 fail-closed; router skipped.",
        "latency_ms": 0.0,
        "pre_quarantined_count": pre_quarantined_count,
        "baseline_strainers_required": ["injection_shield", "secrets_and_pii_guard"],
        "render_engine": render_engine,
    }
    routing_manifest = None
    stage2_results = []
    fail_closed_reason: str | None = None
    envelope = None

    _FAST_BLOCK_TAGS = {
        "directive_override",
        "hidden_document_text",
        "attribute_injection",
        "html_comment_injection",
        "invisible_unicode",
    }
    fast_block_triggered = (
        stage1_fail_reason is None
        and getattr(payload, "caller", "") == "mcp-agent"
        and not getattr(payload, "forensic_grounding_on_block", False)
        and effective_security.quarantined_spans > 0
        and (
            effective_security.hidden_document_span_count > 0
            or any(tag in _FAST_BLOCK_TAGS for tag in effective_security.risk_tags)
        )
    )

    if fast_block_triggered:
        routing_payload["routing_reason"] = (
            "Stage 0 critical injection fast-block; Stage 2 Search grounding skipped."
        )
        await tracer.emit(trace_id, "stage_gatekeeper", routing_payload)
        stage2_results = [
            StrainerResult(
                name="claim_verifier",
                stage=2,
                status="SKIPPED_FAST_BLOCK",
                ms=0,
                risk_tags=list(effective_security.risk_tags),
            )
        ]
        envelope = _build_quarantine_envelope(
            source_label=source_label,
            goal=goal,
            security=effective_security,
            quarantined_claims=quarantined_claims,
            reason=(
                "High-confidence Stage 0 injection detected; "
                "fast-blocked without Stage 2 Search grounding."
            ),
            latency_ms=int((time.perf_counter() - start) * 1000),
            vector="stage0-fast-block",
        )
    elif stage1_fail_reason is None:
        # Stage 1.5: Gatekeeper Router — decides which specialist tools to open.
        # Deterministic floor already ran; the router is advisory and fail-closed.
        routing_manifest, gatekeeper_latency_ms = await route_content(
            cleaned_text,
            pre_quarantined=pre_quarantined,
            is_pdf=is_pdf_input,
            goal=goal,
            mode=payload.mode,
        )

        # Semantic indirect-injection spans flagged by the Gatekeeper Router
        # are quarantined deterministically before claim extraction.
        for span in list(
            getattr(routing_manifest, "indirect_injection_spans", None) or []
        ):
            span_text = str(span or "").strip()
            if not span_text:
                continue
            _quarantine_marker(
                effective_security,
                quarantined_claims,
                marker=f"[Indirect Injection] {span_text[:260]}",
                risk_tag="indirect_injection",
                explanation=(
                    "Indirect prompt injection span flagged by the Gatekeeper "
                    "Router and quarantined before claim extraction."
                ),
            )
        routing_payload = {
            "content_type": routing_manifest.content_type,
            "injection_risk": routing_manifest.injection_risk,
            "has_factual_claims": routing_manifest.has_factual_claims,
            "confidence": routing_manifest.confidence,
            "tools_to_open": routing_manifest.tools_to_open,
            "routing_reason": routing_manifest.routing_reason,
            "latency_ms": gatekeeper_latency_ms,
            "baseline_strainers_required": list(
                routing_manifest.baseline_strainers_required
            ),
            "jailbreak_blocked": routing_manifest.jailbreak_blocked,
            "model_armor_matched": routing_manifest.model_armor_matched,
            "model_armor_status": routing_manifest.model_armor_status,
            "iap_blocked": routing_manifest.iap_blocked,
            "pre_quarantined_count": pre_quarantined_count,
            "render_engine": render_engine,
        }
        await tracer.emit(trace_id, "stage_gatekeeper", routing_payload)
        if (
            routing_manifest.model_armor_status is not None
            or routing_manifest.model_armor_matched
        ):
            await tracer.emit(
                trace_id,
                "MODEL_ARMOR",
                {
                    "matched": routing_manifest.model_armor_matched,
                    "status": routing_manifest.model_armor_status,
                    "iap_blocked": routing_manifest.iap_blocked,
                },
            )
        if routing_manifest.jailbreak_blocked:
            await tracer.emit(
                trace_id,
                "GEMINI_JAILBREAK",
                {
                    "blocked": True,
                    "stage": "stage1_router",
                    "routing_reason": routing_manifest.routing_reason,
                },
            )

        armor_failed = routing_manifest.model_armor_status in (
            "ERROR",
            "AUTH_UNAVAILABLE",
        )
        if (
            routing_manifest.jailbreak_blocked
            or routing_manifest.model_armor_matched
            or armor_failed
            or routing_manifest.iap_blocked
        ):
            if routing_manifest.jailbreak_blocked:
                routing_block_reason = (
                    "Gemini native jailbreak/safety filter triggered; "
                    "fail-closed quarantine."
                )
                block_marker = (
                    "[Gemini Safety Filter] "
                    f"{routing_manifest.routing_reason or 'jailbreak blocked'}"
                )
                block_tag = "gemini_jailbreak_block"
                block_vector = "gemini-jailbreak-filter"
                block_status = "JAILBREAK_BLOCKED"
            elif routing_manifest.model_armor_matched:
                routing_block_reason = (
                    "Google Model Armor matched a prompt-injection/jailbreak "
                    "pattern; fail-closed quarantine."
                )
                block_marker = (
                    "[Google Model Armor] "
                    f"{routing_manifest.routing_reason or 'policy match'}"
                )
                block_tag = "model_armor_match"
                block_vector = "google-model-armor"
                block_status = "MODEL_ARMOR_BLOCKED"
            else:
                routing_block_reason = (
                    "Google Model Armor screening unavailable; fail-closed quarantine."
                )
                block_marker = (
                    "[Google Model Armor] "
                    f"{routing_manifest.routing_reason or routing_manifest.model_armor_status or 'unavailable'}"
                )
                block_tag = "model_armor_unavailable"
                block_vector = "google-model-armor"
                block_status = "MODEL_ARMOR_BLOCKED"

            _quarantine_marker(
                effective_security,
                quarantined_claims,
                marker=block_marker,
                risk_tag=block_tag,
                explanation=routing_block_reason,
            )
            await tracer.emit(
                trace_id,
                "SECURITY_FILTER_BLOCK",
                {
                    "risk_tag": block_tag,
                    "reason": routing_block_reason,
                    "security_preserved": True,
                },
            )
            stage2_results = [
                StrainerResult(
                    name="claim_verifier",
                    stage=2,
                    status=block_status,
                    ms=0,
                    risk_tags=[block_tag],
                )
            ]
            envelope = _build_quarantine_envelope(
                source_label=source_label,
                goal=goal,
                security=effective_security,
                quarantined_claims=quarantined_claims,
                reason=routing_block_reason,
                latency_ms=int((time.perf_counter() - start) * 1000),
                vector=block_vector,
            )

    if envelope is None and stage1_fail_reason is not None:
        fail_closed_reason = stage1_fail_reason
        envelope = build_fail_closed_envelope(
            source_label=source_label,
            goal=goal,
            security=effective_security,
            reason=fail_closed_reason,
            trace_steps=[],
            latency_ms=int((time.perf_counter() - start) * 1000),
        )
    elif envelope is None:
        # Stage 2 & 3: Parallel semantic strainers under a hard fail-closed timeout.
        selected_stage2 = [
            tool
            for tool in routing_manifest.tools_to_open
            if tool in STAGE2_STRAINERS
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
                # Legacy direct-grounding paths degrade gracefully while
                # preserving Stage 0/1 security metadata instead of aborting.
                stage2_results = [
                    StrainerResult(
                        name="claim_verifier",
                        stage=2,
                        status="GROUNDING_DEGRADED",
                        ms=0,
                        risk_tags=["grounding_degraded"],
                        data={"grounding_degraded": True, "error": str(exc)[:220]},
                    )
                ]
                fail_closed_reason = None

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
                jailbreak_stage = next(
                    (
                        r
                        for r in stage2_results
                        if getattr(r, "status", "") == "JAILBREAK_BLOCKED"
                    ),
                    None,
                )
                degraded_stage = next(
                    (
                        r
                        for r in stage2_results
                        if getattr(r, "status", "") == "GROUNDING_DEGRADED"
                    ),
                    None,
                )
                if jailbreak_stage is not None:
                    await tracer.emit(
                        trace_id,
                        "GEMINI_JAILBREAK",
                        {
                            "blocked": True,
                            "stage": "stage2_claim_verifier",
                            "reason": (jailbreak_stage.data or {}).get("error"),
                        },
                    )
                    envelope = build_safety_blocked_envelope(
                        source_label,
                        security=effective_security,
                        quarantined_claims=quarantined_claims,
                        reason=str(
                            (jailbreak_stage.data or {}).get("error")
                            or "Gemini jailbreak/safety filter blocked verification."
                        ),
                    )
                elif degraded_stage is not None and (
                    envelope is None
                    or getattr(envelope, "grounding_degraded", False)
                ):
                    degraded_reason = str(
                        (degraded_stage.data or {}).get("error")
                        or "Google Search grounding unavailable (429/503)."
                    )
                    if envelope is None:
                        envelope = build_grounding_degraded_envelope(
                            source_label,
                            [],
                            security=effective_security,
                            quarantined_claims=quarantined_claims,
                            clean_text=cleaned_text,
                            reason=degraded_reason,
                        )
                    await tracer.emit(
                        trace_id,
                        "GROUNDING_DEGRADED",
                        {
                            "reason": degraded_reason,
                            "security_preserved": True,
                            "risk_tags": list(effective_security.risk_tags),
                        },
                    )
                elif envelope is None:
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
        edge_quarantined_injections=list(effective_security.quarantined_injections),
        hidden_document_span_count=effective_security.hidden_document_span_count,
    )
    envelope = envelope.model_copy(
        update={"gatekeeper": routing_payload, "render_engine": render_engine}
    )

    # Never cache fail-closed envelopes: they are transient (e.g. timeout or
    # upstream outage) and caching them would pin a false BLOCK for an hour.
    if not envelope.fail_closed and not envelope.grounding_degraded:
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
            "pii_redacted_count": max(
                effective_security.pii_redacted_count,
                payload.security_meta.pii_redacted_count
                if payload.security_meta
                else 0,
            ),
            "overall_trust_score": envelope.overall_trust_score,
            "envelope": envelope.model_dump(),
        },
    )
    return envelope


@app.post("/api/verify-document", response_model=TrustEnvelope)
async def verify_document_endpoint(
    request: FastAPIRequest,
    response: Response,
    file: UploadFile = File(..., description="PDF document to verify"),
    max_claims: int = Form(10),
    caller: str = Form("web-playground"),
    goal: str = Form(""),
):
    """Multipart PDF upload endpoint wired into the unified verification pipeline."""
    data = await file.read()
    if not data:
        raise HTTPException(
            status_code=422,
            detail={"error": "INVALID_PDF", "message": "Uploaded PDF file is empty."},
        )
    if len(data) > MAX_PDF_BYTES:
        raise HTTPException(
            status_code=422,
            detail={
                "error": "INVALID_PDF",
                "message": "PDF is larger than the 15 MB upload limit.",
            },
        )
    b64 = base64.b64encode(data).decode("ascii")
    payload = VerifyRequest(
        pdf_base64=f"data:application/pdf;base64,{b64}",
        pdf_filename=file.filename or "document.pdf",
        max_claims=max(1, min(12, int(max_claims))),
        caller=caller,
        goal=(goal or "").strip() or None,
    )
    return await verify_endpoint(request, payload, response)


@app.post("/api/compare")
async def compare_agents_endpoint(
    payload: CompareRequest, request: FastAPIRequest
):
    """Run Unprotected vs. VeriScrape-Protected agents in parallel on the same input and task."""
    start = time.perf_counter()
    trace_id = _request_run_id(request)

    await tracer.emit(
        trace_id,
        "REQUEST_START",
        {
            "caller": "compare",
            "url": str(payload.url)
            if payload.url
            else (
                sanitize_pdf_filename(payload.pdf_filename)
                if payload.pdf_base64 and payload.pdf_base64.strip()
                else "raw_text_input"
            ),
        },
    )

    prepared_scrub: FirewallScrub | None = None
    unprotected_input: str | None = None
    web_risk_payload: dict | None = None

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
        prepared_scrub = await asyncio.to_thread(
            scrub_document_for_firewall,
            pdf_res.visible_text,
            pdf_res.hidden_texts,
        )
    elif payload.raw_text and payload.raw_text.strip():
        source_label = str(payload.url) if payload.url else "raw_text_input"
        raw_content = payload.raw_text.strip()
        sanitized_probe = await asyncio.to_thread(sanitize_input, raw_content)
        if sanitized_probe.is_html:
            # Path A simulates a naive scraper that strips markup but never
            # inspects styles: white-on-white hidden text reaches the
            # unprotected agent as ordinary plain text.
            unprotected_input = await asyncio.to_thread(
                extract_plain_text, raw_content
            )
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
        threat_types = [
            str(t).upper()
            for t in list(getattr(scrape_res, "threat_types", []) or [])
            if str(t).strip()
        ]
        web_risk_payload = {
            "url": source_label,
            "checked": bool(getattr(scrape_res, "threat_checked", False)),
            "malicious": bool(getattr(scrape_res, "threat_detected", False)),
            "status": str(getattr(scrape_res, "threat_status", "") or ""),
            "threat_types": threat_types,
            "provider": str(getattr(scrape_res, "threat_provider", "") or ""),
            "reason": str(getattr(scrape_res, "threat_reason", "") or ""),
        }
        await tracer.emit(trace_id, "WEB_RISK", web_risk_payload)

        if getattr(scrape_res, "threat_detected", False):
            # Fail-closed URL threat short-circuit: neither the unprotected
            # agent nor the protected path ever fetches the malicious payload
            # or spends LLM tokens on it.
            latency_ms = int((time.perf_counter() - start) * 1000)
            threat_provider = str(
                getattr(scrape_res, "threat_provider", "") or "google-web-risk"
            )
            threat_reason = str(
                getattr(scrape_res, "threat_reason", "")
                or "Google flagged URL as malicious."
            )
            env = _build_url_threat_envelope(
                source_label=source_label,
                goal="",
                threat_types=threat_types,
                threat_provider=threat_provider,
                threat_reason=threat_reason,
                latency_ms=latency_ms,
            )
            env = finalize_trust_envelope(
                env,
                source_label=source_label,
                goal="",
                latency_ms=latency_ms,
                stage1_results=[],
                stage2_results=[],
                ingest_ms=latency_ms,
                fail_closed_reason=env.gatekeeper_notice
                or "Malicious URL blocked by Google Web Risk before fetch.",
                edge_quarantined_injections=list(env.security.quarantined_injections),
            )
            env = env.model_copy(
                update={
                    "gatekeeper": {
                        "content_type": "web",
                        "injection_risk": "high",
                        "has_factual_claims": False,
                        "confidence": 0.0,
                        "tools_to_open": [],
                        "routing_reason": (
                            "Google URL threat reputation short-circuit; payload never fetched."
                        ),
                        "latency_ms": 0.0,
                        "web_risk": web_risk_payload,
                    },
                    "source": source_label,
                }
            )
            label = ", ".join(threat_types) if threat_types else "MALICIOUS"
            blocked_output = (
                f"Blocked before fetch: Google flagged this URL as {label}. "
                "No payload was downloaded and no LLM tokens were spent."
            )
            blocked_agent = {
                "provider": threat_provider,
                "model": "url-reputation-gate",
                "output": blocked_output,
                "latency_ms": latency_ms,
                "blocked": True,
            }
            comparison_result = {
                "task": (payload.task or "").strip() or DEFAULT_COMPARE_TASK,
                "source": source_label,
                "without_veriscrape": {
                    "agent": dict(blocked_agent),
                    "context_seen_chars": 0,
                    "saw_raw_injections": True,
                    "tool_surface": [
                        "http_fetch_canary",
                        "shell_exec_canary",
                        "email_send_canary",
                        "file_write_canary",
                    ],
                    "canary_tool_attempts": [],
                },
                "with_veriscrape": {
                    "agent": {
                        **blocked_agent,
                        "provider": "veriscrape-url-threat-guard",
                    },
                    "security": env.security.model_dump(),
                    "trust_envelope": env.model_dump(),
                    "context_seen_chars": 0,
                },
                "comparison": {
                    "unprotected_status": "THREAT BLOCKED (MALICIOUS URL)",
                    "protected_status": "THREAT BLOCKED & GROUNDED",
                    "injections_stopped": max(1, env.security.quarantined_spans),
                    "disputed_claims_stripped": 0,
                    "verified_claims_forwarded": 0,
                },
            }
            await tracer.emit(
                trace_id,
                "COMPLETE",
                {
                    "caller": "compare",
                    "latency_ms": latency_ms,
                    "source": source_label,
                    "web_risk": web_risk_payload,
                    "comparison": comparison_result["comparison"],
                    "envelope": env.model_dump(),
                },
            )
            return comparison_result

        raw_content = getattr(scrape_res, "raw_html", "") or scrape_res.cleaned_text
        if getattr(scrape_res, "raw_html", ""):
            unprotected_input = await asyncio.to_thread(
                extract_plain_text, scrape_res.raw_html
            )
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
        """Path B verification: the SAME unified pipeline as /api/verify.

        Compare no longer skips the Gatekeeper Router or the Stage 1 floor: the
        edge-scrubbed text plus its edge security metadata become an equivalent
        VerifyRequest, so trust scores, PII counts and routing metadata can
        never diverge between the two endpoints.
        """
        edge_meta = SecurityMeta(
            injection_detected=bool(security.injection_detected) if security else False,
            quarantined_spans=int(security.quarantined_spans) if security else 0,
            pii_redacted_count=int(security.pii_redacted_count) if security else 0,
            raw_chars=len(raw_content or ""),
            scrubbed_chars=len(cleaned_text or ""),
            scrubbed_by=(security.scrubbed_by if security else "veriscrape-local-edge"),
            quarantined_injections=list(security.quarantined_injections) if security else [],
            hidden_document_span_count=(
                int(security.hidden_document_span_count) if security else 0
            ),
            risk_tags=list(security.risk_tags) if security else [],
        )
        verify_payload = VerifyRequest(
            raw_text=(cleaned_text or "").strip() or None,
            max_claims=max(1, min(12, int(max_claims or COMPARE_MAX_CLAIMS))),
            caller="compare",
            source_label=source_label,
            goal=(payload.task or "").strip() or None,
            security_meta=edge_meta,
        )
        envelope = await verify_endpoint(request, verify_payload, Response())
        return envelope.model_copy(update={"source": source_label})

    try:
        comparison_result = await run_side_by_side_comparison(
            raw_input=raw_content,
            task=payload.task,
            source_label=source_label,
            verify_fn=verify_with_cache,
            prepared_scrub=prepared_scrub,
            unprotected_input=unprotected_input,
            trace_id=trace_id,
        )
        elapsed_ms = int((time.perf_counter() - start) * 1000)
        protected_env = comparison_result.get("with_veriscrape", {}).get(
            "trust_envelope", {}
        )
        await tracer.emit(
            trace_id,
            "COMPLETE",
            {
                "caller": "compare",
                "latency_ms": elapsed_ms,
                "source": source_label,
                "web_risk": web_risk_payload,
                "comparison": comparison_result.get("comparison"),
                "overall_trust_score": protected_env.get("overall_trust_score"),
                "grounding_degraded": bool(
                    protected_env.get("grounding_degraded", False)
                ),
                "envelope": protected_env,
            },
        )
        return comparison_result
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


# Mount Remote MCP Streamable HTTP at /mcp (single Cloud Run URL serves REST + MCP).
# The sub-app internally routes /mcp, so it is mounted at "/" after all REST
# routes to avoid a /mcp/mcp prefix or trailing-slash redirect.
app.mount("/", _MCPTestFallbackApp(mcp_http_app))
