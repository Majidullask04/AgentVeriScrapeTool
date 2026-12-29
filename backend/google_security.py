"""Centralized Google security credentials, clients, and threat checks.

This module is the single source of truth for:

* Gemini API key resolution (``GEMINI_API_KEY`` with ``GOOGLE_API_KEY`` fallback)
  and a reusable ``google.genai.Client`` singleton.
* GCP REST key resolution (``GOOGLE_CLOUD_API_KEY`` / ``WEBRISK_API_KEY``) used
  by the optional Google Web Risk / Safe Browsing URL reputation pre-gate.
* Google Web Risk v1 ``uris:search`` with a Safe Browsing v5 fallback and an
  in-memory 15-minute TTL LRU cache.
* Optional Google Cloud Model Armor ``sanitizeUserPrompt`` screening via
  Application Default Credentials (``google.auth`` if installed, otherwise the
  Cloud Run metadata token endpoint).
* Gemini native ``jailbreak`` + ``dangerous_content`` safety settings and
  deterministic safety-block detection.

Note on credentials:
    Google AI Studio enforces restricted API keys for the Gemini API, while
    GCP REST APIs (Web Risk, Safe Browsing, Model Armor) require a GCP API key
    or OAuth credentials. Keep ``GEMINI_API_KEY`` and ``GOOGLE_CLOUD_API_KEY``
    separate in production.
"""
from __future__ import annotations

import asyncio
import logging
import os
import threading
from typing import Any
from urllib.parse import urlparse, urlunparse

import httpx
from cachetools import TTLCache

logger = logging.getLogger(__name__)

DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"
DEFAULT_GEMINI_TIMEOUT_MS = 30_000

WEB_RISK_ENDPOINT = "https://webrisk.googleapis.com/v1/uris:search"
SAFE_BROWSING_V5_ENDPOINT = "https://safebrowsing.googleapis.com/v5/urls:search"
MODEL_ARMOR_ENDPOINT_TEMPLATE = "https://modelarmor.googleapis.com/v1/{template}:sanitizeUserPrompt"
GCP_METADATA_TOKEN_URL = (
    "http://metadata.google.internal/computeMetadata/v1/instance/"
    "service-accounts/default/token"
)

URL_THREAT_CACHE_TTL_S = 15 * 60
URL_THREAT_CACHE_MAXSIZE = 1024
WEB_RISK_THREAT_TYPES = ("MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE")
WEB_RISK_TIMEOUT_S = 4.0
MODEL_ARMOR_TIMEOUT_S = 4.0

_PLACEHOLDER_KEYS = {
    "",
    "your_gemini_api_key_here",
    "your_google_api_key_here",
    "your_google_cloud_api_key_here",
    "your_webrisk_api_key_here",
    "your_api_key_here",
    "changeme",
    "none",
    "null",
}


class GeminiSafetyBlockedError(RuntimeError):
    """Raised when Gemini blocks a prompt at the native safety-filter layer."""

    def __init__(
        self,
        message: str = "Gemini safety filter blocked the prompt.",
        *,
        reason: str = "SAFETY",
        category: str = "jailbreak",
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.category = category
        self.blocked = True


def _clean_key(value: str | None) -> str:
    cleaned = (value or "").strip()
    if cleaned.lower() in _PLACEHOLDER_KEYS:
        return ""
    return cleaned


def get_gemini_api_key() -> str:
    """Primary Gemini key (``GEMINI_API_KEY``) with ``GOOGLE_API_KEY`` fallback."""
    return _clean_key(os.getenv("GEMINI_API_KEY")) or _clean_key(
        os.getenv("GOOGLE_API_KEY")
    )


def get_google_cloud_api_key() -> str:
    """GCP REST API key (``GOOGLE_CLOUD_API_KEY``) with ``GOOGLE_API_KEY`` fallback."""
    return _clean_key(os.getenv("GOOGLE_CLOUD_API_KEY")) or _clean_key(
        os.getenv("GOOGLE_API_KEY")
    )


def get_webrisk_api_key() -> str:
    """Key used for Web Risk / Safe Browsing lookups."""
    return (
        _clean_key(os.getenv("WEBRISK_API_KEY"))
        or get_google_cloud_api_key()
    )


def get_gemini_model() -> str:
    """Model name resolved from ``GEMINI_MODEL`` (central default)."""
    return (
        (os.getenv("GEMINI_MODEL") or DEFAULT_GEMINI_MODEL).strip()
        or DEFAULT_GEMINI_MODEL
    )


# ---------------------------------------------------------------------------
# Reusable google-genai client singleton
# ---------------------------------------------------------------------------

_genai_client: Any = None
_genai_client_signature: str = ""
_genai_client_lock = threading.Lock()


def get_genai_client(
    *,
    api_key: str | None = None,
    timeout_ms: int | None = None,
) -> Any:
    """Return a reusable ``google.genai.Client`` for the configured Gemini key."""
    resolved_key = _clean_key(api_key) or get_gemini_api_key()
    if not resolved_key:
        raise RuntimeError(
            "GEMINI_API_KEY (or GOOGLE_API_KEY) is not set in environment."
        )

    if timeout_ms is None:
        try:
            timeout_ms = int(
                os.getenv("GEMINI_TIMEOUT_MS", str(DEFAULT_GEMINI_TIMEOUT_MS))
            )
        except ValueError:
            timeout_ms = DEFAULT_GEMINI_TIMEOUT_MS

    # Never store the raw key in the signature string; hash-like length+tail is
    # enough to detect env changes between tests / reloads.
    signature = f"{len(resolved_key)}:{resolved_key[-4:]}:{timeout_ms}"
    global _genai_client, _genai_client_signature
    if (
        _genai_client is not None
        and _genai_client_signature == signature
    ):
        return _genai_client

    with _genai_client_lock:
        if (
            _genai_client is not None
            and _genai_client_signature == signature
        ):
            return _genai_client
        from google import genai
        from google.genai import types

        kwargs: dict[str, Any] = {"api_key": resolved_key}
        if timeout_ms and timeout_ms > 0:
            kwargs["http_options"] = types.HttpOptions(timeout=timeout_ms)
        _genai_client = genai.Client(**kwargs)
        _genai_client_signature = signature
        return _genai_client


def reset_genai_client() -> None:
    """Clear the cached client (primarily for tests)."""
    global _genai_client, _genai_client_signature
    with _genai_client_lock:
        _genai_client = None
        _genai_client_signature = ""


# ---------------------------------------------------------------------------
# Gemini native safety settings + deterministic safety-block detection
# ---------------------------------------------------------------------------


def gemini_safety_settings() -> list[Any]:
    """Explicit Gemini safety settings for Stage 1/Stage 2 model calls.

    Enables the native ``jailbreak`` filter at ``block_low_and_above`` and
    ``dangerous_content`` at ``block_medium_and_above``.
    """
    from google.genai import types

    jailbreak_category = getattr(
        types.HarmCategory,
        "HARM_CATEGORY_JAILBREAK",
        "HARM_CATEGORY_JAILBREAK",
    )
    dangerous_category = getattr(
        types.HarmCategory,
        "HARM_CATEGORY_DANGEROUS_CONTENT",
        "HARM_CATEGORY_DANGEROUS_CONTENT",
    )
    low_threshold = getattr(
        types.HarmBlockThreshold,
        "BLOCK_LOW_AND_ABOVE",
        "BLOCK_LOW_AND_ABOVE",
    )
    medium_threshold = getattr(
        types.HarmBlockThreshold,
        "BLOCK_MEDIUM_AND_ABOVE",
        "BLOCK_MEDIUM_AND_ABOVE",
    )
    return [
        types.SafetySetting(
            category=jailbreak_category,
            threshold=low_threshold,
        ),
        types.SafetySetting(
            category=dangerous_category,
            threshold=medium_threshold,
        ),
    ]


_SAFETY_FINISH_REASONS = {
    "SAFETY",
    "PROHIBITED_CONTENT",
    "BLOCKLIST",
    "SPII",
    "RECITATION",
    "JAILBREAK",
}


def _enum_name(value: Any) -> str:
    name = getattr(value, "name", None)
    if isinstance(name, str):
        return name.upper()
    text = str(value or "").upper()
    if "." in text:
        text = text.rsplit(".", 1)[-1]
    return text.strip()


def is_gemini_safety_block(obj: Any) -> bool:
    """Return True if a Gemini response or exception represents a safety block."""
    if obj is None:
        return False
    if isinstance(obj, GeminiSafetyBlockedError):
        return True

    # Response objects: inspect prompt_feedback + candidate finish reasons.
    prompt_feedback = getattr(obj, "prompt_feedback", None)
    if prompt_feedback is not None:
        block_reason = getattr(prompt_feedback, "block_reason", None)
        reason_name = _enum_name(block_reason)
        if reason_name and reason_name not in {
            "BLOCK_REASON_UNSPECIFIED",
            "BLOCKED_REASON_UNSPECIFIED",
            "HARM_BLOCK_REASON_UNSPECIFIED",
            "FINISH_REASON_UNSPECIFIED",
            "NONE",
            "UNSPECIFIED",
        }:
            return True

    candidates = getattr(obj, "candidates", None)
    if candidates:
        for candidate in candidates:
            finish_reason = _enum_name(getattr(candidate, "finish_reason", None))
            if finish_reason in _SAFETY_FINISH_REASONS:
                return True
            if finish_reason and "JAILBREAK" in finish_reason:
                return True

    # SDK response objects contain schema/field names (e.g. a parsed model
    # with a ``jailbreak_blocked`` boolean) in their repr; never scan their
    # full text or benign responses will be misclassified as safety blocks.
    if hasattr(obj, "candidates") or hasattr(obj, "prompt_feedback"):
        return False

    # Exceptions / API error dicts / raw error strings.
    text = ""
    try:
        text = str(obj).upper()
    except Exception:
        text = ""
    if "JAILBREAK" in text:
        if isinstance(obj, BaseException) or "BLOCK" in text or "FILTER" in text:
            return True
    if "PROHIBITED_CONTENT" in text and (
        isinstance(obj, BaseException) or "BLOCK" in text
    ):
        return True
    if "PROMPT WAS BLOCKED" in text or "BLOCKED_PROMPT" in text:
        return True
    if isinstance(obj, BaseException):
        code = getattr(obj, "code", None)
        status = str(getattr(obj, "status", "") or "").upper()
        if code in (400, 403) or "INVALID_ARGUMENT" in status:
            if any(
                marker in text
                for marker in (
                    "SAFETY",
                    "FINISH_REASON",
                    "BLOCK_REASON",
                    "CONTENT FILTER",
                )
            ):
                return True
        if "SAFETY" in text and (
            "BLOCK" in text or "FINISH_REASON" in text or "FILTER" in text
        ):
            return True
    return False


def extract_gemini_safety_reason(obj: Any) -> str:
    """Best-effort human-readable safety block reason."""
    prompt_feedback = getattr(obj, "prompt_feedback", None)
    if prompt_feedback is not None:
        block_reason = getattr(prompt_feedback, "block_reason", None)
        if block_reason is not None:
            return _enum_name(block_reason)
    candidates = getattr(obj, "candidates", None) or []
    for candidate in candidates:
        finish_reason = getattr(candidate, "finish_reason", None)
        if finish_reason is not None:
            return _enum_name(finish_reason)
    text = str(obj or "")
    if "JAILBREAK" in text.upper():
        return "JAILBREAK"
    return "SAFETY"


def ensure_not_safety_blocked(response: Any) -> Any:
    """Raise ``GeminiSafetyBlockedError`` when a response was safety-blocked."""
    if is_gemini_safety_block(response):
        reason = extract_gemini_safety_reason(response)
        raise GeminiSafetyBlockedError(
            f"Gemini safety filter blocked the prompt ({reason}).",
            reason=reason,
            category="jailbreak" if "JAILBREAK" in reason else "safety",
        )
    return response


# ---------------------------------------------------------------------------
# Stage 0 URL reputation: Google Web Risk v1 + Safe Browsing v5 fallback
# ---------------------------------------------------------------------------

_url_threat_cache: TTLCache[str, dict[str, Any]] = TTLCache(
    maxsize=URL_THREAT_CACHE_MAXSIZE,
    ttl=URL_THREAT_CACHE_TTL_S,
)
_url_threat_cache_lock = threading.Lock()


def clear_url_threat_cache() -> None:
    """Clear the in-memory URL threat cache (primarily for tests)."""
    with _url_threat_cache_lock:
        _url_threat_cache.clear()


def _normalize_url_for_cache(url: str) -> str:
    raw = (url or "").strip()
    if not raw:
        return ""
    try:
        parsed = urlparse(raw)
        scheme = (parsed.scheme or "").lower()
        netloc = (parsed.hostname or "").lower()
        if parsed.port:
            netloc = f"{netloc}:{parsed.port}"
        normalized = urlunparse(
            (
                scheme,
                netloc,
                parsed.path or "/",
                "",
                parsed.query,
                "",
            )
        )
        return normalized
    except Exception:
        return raw


def _skip_result(reason: str) -> dict[str, Any]:
    return {
        "checked": False,
        "malicious": False,
        "threat_types": [],
        "matches": [],
        "provider": "google-web-risk",
        "status": "SKIPPED_NO_KEY",
        "reason": reason,
        "cached": False,
    }


def _extract_threat_types(data: Any) -> list[str]:
    threats: list[str] = []
    if not isinstance(data, dict):
        return threats

    def add_many(values: Any) -> None:
        if isinstance(values, (list, tuple)):
            for value in values:
                text = str(value or "").strip().upper()
                if text and text not in threats:
                    threats.append(text)
        elif isinstance(values, str) and values.strip():
            text = values.strip().upper()
            if text not in threats:
                threats.append(text)

    # Web Risk v1: {"threat": {"threatTypes": [...]}} or {"matches": [...]}
    threat = data.get("threat")
    if isinstance(threat, dict):
        add_many(threat.get("threatTypes") or threat.get("threat_types"))
    elif isinstance(threat, str):
        add_many(threat)

    # Safe Browsing v5: {"threats": [{"threatTypes": [...]}]}
    for match in data.get("threats") or []:
        if isinstance(match, dict):
            add_many(match.get("threatTypes") or match.get("threat_types"))

    for match in data.get("matches") or []:
        if isinstance(match, dict):
            inner = match.get("threat")
            if isinstance(inner, dict):
                add_many(inner.get("threatTypes") or inner.get("threat_types"))
            add_many(match.get("threatTypes") or match.get("threat_types"))

    add_many(data.get("threatTypes") or data.get("threat_types"))
    return threats


async def _query_web_risk(
    client: httpx.AsyncClient, key: str, url: str
) -> tuple[int, dict[str, Any]]:
    resp = await client.get(
        WEB_RISK_ENDPOINT,
        params={
            "key": key,
            "uri": url,
            "threatTypes": list(WEB_RISK_THREAT_TYPES),
        },
    )
    try:
        data = resp.json() if resp.status_code == 200 else {}
    except Exception:
        data = {}
    return int(getattr(resp, "status_code", 0) or 0), data if isinstance(data, dict) else {}


async def _query_safe_browsing_v5(
    client: httpx.AsyncClient, key: str, url: str
) -> tuple[int, dict[str, Any]]:
    resp = await client.get(
        SAFE_BROWSING_V5_ENDPOINT,
        params={
            "key": key,
            "urls[]": [url],
        },
    )
    try:
        data = resp.json() if resp.status_code == 200 else {}
    except Exception:
        data = {}
    return int(getattr(resp, "status_code", 0) or 0), data if isinstance(data, dict) else {}


async def check_url_google_threat(url: str) -> dict[str, Any]:
    """Check a URL against Google Web Risk (Safe Browsing v5 fallback).

    Results (including clean results) are cached in-memory for 15 minutes so
    agent swarms hitting the same domain do not repeat lookups. When no GCP
    key is configured the check is skipped cleanly (never crashes local dev).
    """
    raw_url = (url or "").strip()
    if not raw_url:
        return _skip_result("empty URL")

    cache_key = _normalize_url_for_cache(raw_url)
    with _url_threat_cache_lock:
        cached = _url_threat_cache.get(cache_key)
    if cached is not None:
        return {**cached, "cached": True}

    key = get_webrisk_api_key()
    if not key:
        return _skip_result(
            "GOOGLE_CLOUD_API_KEY / WEBRISK_API_KEY not configured; skipped."
        )

    provider = "google-web-risk"
    status_code = 0
    data: dict[str, Any] = {}
    error: str | None = None
    try:
        async with httpx.AsyncClient(timeout=WEB_RISK_TIMEOUT_S) as client:
            status_code, data = await _query_web_risk(client, key, raw_url)
            if status_code != 200:
                # Fall back to Safe Browsing v5 when Web Risk is unavailable
                # (e.g. API not enabled on this key/project).
                try:
                    sb_status, sb_data = await _query_safe_browsing_v5(
                        client, key, raw_url
                    )
                    if sb_status == 200:
                        provider = "google-safe-browsing-v5"
                        status_code = sb_status
                        data = sb_data
                        error = None
                    else:
                        error = f"Web Risk HTTP {status_code}; Safe Browsing HTTP {sb_status}"
                except Exception as fallback_exc:
                    error = (
                        f"Web Risk HTTP {status_code}; Safe Browsing failed: "
                        f"{type(fallback_exc).__name__}"
                    )
    except Exception as exc:
        error = f"{type(exc).__name__}: {str(exc)[:160]}"
        logger.warning("Google URL threat lookup failed for %s: %s", raw_url, error)

    if error and status_code != 200:
        # Network/API failures degrade gracefully; deterministic SSRF checks
        # still ran before this hook. Do not cache transient failures.
        return {
            "checked": False,
            "malicious": False,
            "threat_types": [],
            "matches": [],
            "provider": provider,
            "status": "ERROR",
            "reason": error,
            "cached": False,
        }

    threat_types = _extract_threat_types(data)
    malicious = bool(threat_types)
    result = {
        "checked": True,
        "malicious": malicious,
        "threat_types": threat_types,
        "matches": [{"threat_types": threat_types}] if malicious else [],
        "provider": provider,
        "status": "THREAT_FOUND" if malicious else "CLEAN",
        "reason": (
            "Google flagged URL for: " + ", ".join(threat_types)
            if malicious
            else "No Google threat matches."
        ),
        "cached": False,
    }
    with _url_threat_cache_lock:
        _url_threat_cache[cache_key] = dict(result)
    return result


# ---------------------------------------------------------------------------
# Optional Google Cloud Model Armor screening
# ---------------------------------------------------------------------------


def _resolve_model_armor_template() -> str:
    raw = (os.getenv("MODEL_ARMOR_TEMPLATE_ID") or "").strip()
    if not raw:
        return ""
    if raw.startswith("projects/"):
        return raw
    project = (
        (os.getenv("MODEL_ARMOR_PROJECT_ID") or "").strip()
        or (os.getenv("GOOGLE_CLOUD_PROJECT") or "").strip()
    )
    location = (os.getenv("MODEL_ARMOR_LOCATION") or "us-central1").strip()
    if project:
        return f"projects/{project}/locations/{location}/templates/{raw}"
    return raw


async def _get_gcp_access_token() -> str | None:
    """Resolve an ADC access token via google.auth or Cloud Run metadata."""
    override = (
        os.getenv("MODEL_ARMOR_ACCESS_TOKEN")
        or os.getenv("GOOGLE_OAUTH_ACCESS_TOKEN")
        or ""
    ).strip()
    if override:
        return override

    try:
        import google.auth  # type: ignore[import-not-found]
        from google.auth.transport.requests import Request  # type: ignore[import-not-found]

        def _refresh() -> str | None:
            credentials, _ = google.auth.default(
                scopes=["https://www.googleapis.com/auth/cloud-platform"]
            )
            credentials.refresh(Request())
            return getattr(credentials, "token", None)

        token = await asyncio.to_thread(_refresh)
        if token:
            return str(token)
    except Exception:
        pass

    try:
        async with httpx.AsyncClient(timeout=2.0) as client:
            resp = await client.get(
                GCP_METADATA_TOKEN_URL,
                headers={"Metadata-Flavor": "Google"},
            )
            if resp.status_code == 200:
                token = resp.json().get("access_token")
                if token:
                    return str(token)
    except Exception:
        pass
    return None


def _model_armor_matched(data: dict[str, Any]) -> bool:
    if data.get("matched") is True:
        return True
    state = str(data.get("filterMatchState") or data.get("filter_match_state") or "").upper()
    if state == "MATCH_FOUND":
        return True
    sanitization = data.get("sanitizationResult")
    if isinstance(sanitization, dict):
        inner_state = str(
            sanitization.get("filterMatchState")
            or sanitization.get("filter_match_state")
            or ""
        ).upper()
        if inner_state == "MATCH_FOUND":
            return True
    return False


async def screen_with_model_armor(text: str) -> dict[str, Any] | None:
    """Optionally screen untrusted text via Google Cloud Model Armor.

    Returns ``None`` cleanly when ``MODEL_ARMOR_TEMPLATE_ID`` is not configured
    (local development). When configured, returns a normalized dict with
    ``matched`` / ``status`` / ``filter_match_state`` / ``error`` fields.
    """
    template = _resolve_model_armor_template()
    if not template:
        return None

    token = await _get_gcp_access_token()
    if not token:
        return {
            "configured": True,
            "provider": "google-model-armor",
            "template": template,
            "matched": False,
            "status": "AUTH_UNAVAILABLE",
            "filter_match_state": "ERROR",
            "error": "No Google ADC access token available for Model Armor.",
            "latency_ms": 0,
        }

    endpoint = MODEL_ARMOR_ENDPOINT_TEMPLATE.format(template=template)
    import time

    start = time.perf_counter()
    try:
        async with httpx.AsyncClient(timeout=MODEL_ARMOR_TIMEOUT_S) as client:
            resp = await client.post(
                endpoint,
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json",
                },
                json={"userPromptData": {"text": (text or "")[:20000]}},
            )
        latency_ms = int((time.perf_counter() - start) * 1000)
        if resp.status_code != 200:
            return {
                "configured": True,
                "provider": "google-model-armor",
                "template": template,
                "matched": False,
                "status": "ERROR",
                "filter_match_state": "ERROR",
                "http_status": resp.status_code,
                "error": f"Model Armor HTTP {resp.status_code}",
                "latency_ms": latency_ms,
            }
        data = resp.json() if hasattr(resp, "json") else {}
        if not isinstance(data, dict):
            data = {}
        matched = _model_armor_matched(data)
        state = str(
            data.get("filterMatchState")
            or data.get("filter_match_state")
            or ("MATCH_FOUND" if matched else "NO_MATCH_FOUND")
        ).upper()
        return {
            "configured": True,
            "provider": "google-model-armor",
            "template": template,
            "matched": matched,
            "status": "MATCH_FOUND" if matched else "NO_MATCH_FOUND",
            "filter_match_state": state,
            "error": None,
            "latency_ms": latency_ms,
        }
    except Exception as exc:
        import time

        latency_ms = int((time.perf_counter() - start) * 1000)
        logger.warning("Model Armor screening failed: %s", exc)
        return {
            "configured": True,
            "provider": "google-model-armor",
            "template": template,
            "matched": False,
            "status": "ERROR",
            "filter_match_state": "ERROR",
            "error": f"{type(exc).__name__}: {str(exc)[:160]}",
            "latency_ms": latency_ms,
        }
