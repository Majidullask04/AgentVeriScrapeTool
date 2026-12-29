import asyncio
from dataclasses import dataclass, field
import ipaddress
import os
import re
import socket
from urllib.parse import urlparse

import httpx
import trafilatura
from bs4 import BeautifulSoup

from google_security import check_url_google_threat
from sanitizer import sanitize_input

POLICY_KEYWORDS_RE = re.compile(
    r"\b(refund|refunds|terms|policy|policies|liability|warranty|return|returns|"
    r"cancellation|guarantee|compliance|privacy|trial|subscription)\b",
    re.IGNORECASE,
)

DEFAULT_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/131.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}


class ScrapeError(Exception):
    """Raised when a URL cannot be fetched or produces no usable article text."""


DEFAULT_BLOOD_BROWSER_TIMEOUT_S = 10.0

# Client-rendered SPA empty-shell heuristics. Tier 2 (Blood Browser) is only
# invoked when Tier 1 httpx extraction looks like an empty JS shell.
_SPA_SHELL_RE = re.compile(
    r'(<div\s+id=["\'](?:__next|root|app)["\']\s*>\s*</div>'
    r'|__NEXT_DATA__|enable\s+javascript\s+to\s+run\s+this\s+app|<noscript\b)',
    re.IGNORECASE,
)


def _blood_browser_url() -> str:
    return os.getenv("BLOOD_BROWSER_URL", "").strip().rstrip("/")


def _blood_browser_token() -> str:
    return os.getenv("BLOOD_BROWSER_TOKEN", "").strip()


def _blood_browser_timeout_s() -> float:
    raw = os.getenv("BLOOD_BROWSER_TIMEOUT_S")
    if raw is None or not raw.strip():
        return DEFAULT_BLOOD_BROWSER_TIMEOUT_S
    try:
        return max(0.5, float(raw))
    except ValueError:
        return DEFAULT_BLOOD_BROWSER_TIMEOUT_S


def _needs_js_render(raw_html: str, cleaned_text: str) -> bool:
    """Return True when Tier 1 output looks like an empty/JS-rendered shell."""
    visible = (cleaned_text or "").strip()
    if len(visible) < 80:
        return True
    if len(visible) < 250 and _SPA_SHELL_RE.search(raw_html or ""):
        return True
    return False


@dataclass
class ScrapeResult:
    cleaned_text: str
    hidden_payloads: list[str] = field(default_factory=list)
    invisible_unicode_count: int = 0
    raw_html: str = ""
    attribute_payloads: list[tuple[str, str]] = field(default_factory=list)
    hidden_document_spans: list[str] = field(default_factory=list)
    shadow_buffer: list[str] = field(default_factory=list)
    pre_quarantined: int = 0
    # Stage 0 URL reputation short-circuit (Google Web Risk / Safe Browsing).
    threat_detected: bool = False
    threat_types: list[str] = field(default_factory=list)
    threat_provider: str = ""
    threat_reason: str = ""
    threat_checked: bool = False
    threat_status: str = ""
    # Telemetry: "httpx" (Tier 1 fast path) or "blood-browser" (Tier 2 JS render).
    render_engine: str = "httpx"


def _extract_policy_footer_text(html: str) -> str:
    """Keep policy/terms text in <footer>/<small> that trafilatura may drop."""
    try:
        soup = BeautifulSoup(html or "", "html.parser")
    except Exception:
        return ""
    parts: list[str] = []
    for tag in soup.find_all(["footer", "small"]):
        text = re.sub(r"\s+", " ", tag.get_text(" ", strip=True)).strip()
        if text and POLICY_KEYWORDS_RE.search(text) and text not in parts:
            parts.append(text)
    return "\n".join(parts)


def _extract_sync(html: str) -> str:
    extracted = trafilatura.extract(
        html,
        include_comments=False,
        include_tables=True,
        no_fallback=False,
    )
    cleaned = (extracted or "").strip()
    footer_text = _extract_policy_footer_text(html)
    if footer_text:
        # Append only policy/footer lines not already present in the body.
        missing_lines = [
            line for line in footer_text.splitlines() if line.strip() and line.strip() not in cleaned
        ]
        if missing_lines:
            cleaned = (cleaned + "\n" + "\n".join(missing_lines)).strip()
    return cleaned


_inflight_scrapes: dict[tuple[str, int, bool], asyncio.Task[ScrapeResult]] = {}


def _is_blocked_ip(ip_str: str) -> bool:
    """Return True if the IP is loopback, private, link-local, or otherwise non-public."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


async def validate_public_url(url: str) -> None:
    """Reject non-HTTP(S) schemes, local hostnames, and private/metadata IPs (SSRF guard)."""
    parsed = urlparse((url or "").strip())
    if parsed.scheme not in ("http", "https"):
        raise ScrapeError(f"Unsupported URL scheme: {parsed.scheme or 'none'}.")

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise ScrapeError("URL is missing a valid hostname.")

    if (
        hostname in (
            "localhost",
            "localhost.localdomain",
            "metadata.google.internal",
            "metadata.goog",
        )
        or hostname.endswith(".localhost")
        or hostname.endswith(".local")
        or hostname.endswith(".internal")
    ):
        raise ScrapeError(f"Blocked internal hostname: {hostname}.")

    # Fast check if hostname is already an IP literal
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        if _is_blocked_ip(hostname):
            raise ScrapeError(f"Blocked non-public IP address: {hostname}.")
        return

    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        addr_info = await asyncio.to_thread(
            socket.getaddrinfo, hostname, port, type=socket.SOCK_STREAM
        )
    except socket.gaierror as exc:
        raise ScrapeError(f"Could not resolve target host: {hostname}.") from exc

    if not addr_info:
        raise ScrapeError(f"Could not resolve target host: {hostname}.")

    for entry in addr_info:
        ip_str = entry[4][0]
        if _is_blocked_ip(ip_str):
            raise ScrapeError(
                f"Blocked non-public IP address resolved for host {hostname}."
            )


async def _validate_httpx_request(request: httpx.Request) -> None:
    """Event hook to validate every outbound request and redirect hop against SSRF."""
    await validate_public_url(str(request.url))


def _threat_short_circuit_result(
    url: str, threat: dict
) -> ScrapeResult:
    threat_types = [
        str(item).upper()
        for item in (threat.get("threat_types") or [])
        if str(item).strip()
    ]
    provider = str(threat.get("provider") or "google-web-risk")
    reason = str(threat.get("reason") or "Google flagged URL as malicious.")
    label = ", ".join(threat_types) if threat_types else "MALICIOUS"
    payload = f"[Google URL Threat:{label}] {url}"
    return ScrapeResult(
        cleaned_text="",
        hidden_payloads=[payload],
        raw_html="",
        hidden_document_spans=[payload],
        shadow_buffer=[payload],
        pre_quarantined=1,
        threat_detected=True,
        threat_types=threat_types,
        threat_provider=provider,
        threat_reason=reason,
        threat_checked=bool(threat.get("checked", True)),
        threat_status=str(threat.get("status") or "THREAT_FOUND"),
    )


async def _fetch_html_httpx(url: str) -> str:
    """Tier 1 fast path: static HTTP fetch with per-hop SSRF validation."""
    try:
        async with httpx.AsyncClient(
            timeout=5.0,
            follow_redirects=True,
            headers=DEFAULT_HEADERS,
            event_hooks={"request": [_validate_httpx_request]},
        ) as client:
            resp = await client.get(url)
            if resp.status_code in (401, 403, 429):
                raise ScrapeError(
                    f"Target site blocked automated access (HTTP {resp.status_code})."
                )
            resp.raise_for_status()
            return resp.text
    except ScrapeError:
        raise
    except httpx.TimeoutException as exc:
        raise ScrapeError("Target site timed out after 5 seconds.") from exc
    except httpx.HTTPError as exc:
        raise ScrapeError(f"Failed to fetch URL: {exc}") from exc


async def _fetch_via_blood_browser(url: str) -> str:
    """Tier 2 fallback: fetch JS-rendered HTML from the isolated Blood Browser sidecar.

    HTML only (never Markdown) so Stage 0 sanitizer can inspect hidden CSS/DOM
    payloads injected by client-side JavaScript. Credentials are read
    dynamically from the environment so tests can monkeypatch them cleanly.
    """
    base_url = _blood_browser_url()
    if not base_url:
        raise ScrapeError("Blood Browser fallback is not configured.")
    # Re-verify public URL right before delegating to the browser sidecar.
    await validate_public_url(url)

    headers = {"Content-Type": "application/json"}
    token = _blood_browser_token()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    timeout_s = _blood_browser_timeout_s()

    try:
        async with httpx.AsyncClient(timeout=timeout_s) as client:
            resp = await client.post(
                f"{base_url}/v1/html",
                headers=headers,
                json={"url": url},
            )
            resp.raise_for_status()
            content_type = (resp.headers.get("content-type") or "").lower()
            if "application/json" in content_type:
                body = resp.json()
                html = body.get("html") or body.get("content") or ""
            else:
                html = resp.text
            if not html or not html.strip():
                raise ScrapeError("Blood Browser returned empty HTML.")
            return html
    except ScrapeError:
        raise
    except httpx.TimeoutException as exc:
        raise ScrapeError(
            f"Blood Browser timed out after {timeout_s:.0f}s."
        ) from exc
    except httpx.HTTPError as exc:
        raise ScrapeError(f"Blood Browser fetch failed: {exc}") from exc


async def _fetch_and_clean_impl(
    url: str, max_chars: int = 7500, render_js: bool = False
) -> ScrapeResult:
    """Internal 2-tier fetch + SSRF validation + DOM sanitizer + trafilatura."""
    # Stage 0 URL reputation gate: check before opening any connection so a
    # flagged URL never downloads a payload or consumes LLM tokens.
    threat = await check_url_google_threat(url)
    if threat.get("malicious"):
        return _threat_short_circuit_result(url, threat)

    html = ""
    render_engine = "httpx"
    sanitized = None
    cleaned = ""

    if not render_js:
        html = await _fetch_html_httpx(url)
        sanitized = await asyncio.to_thread(sanitize_input, html)
        cleaned = await asyncio.to_thread(
            _extract_sync, sanitized.cleaned_html_or_text
        )
        if _blood_browser_url() and _needs_js_render(html, cleaned):
            try:
                rendered = await _fetch_via_blood_browser(url)
            except ScrapeError:
                # Resilient fallback: if Tier 1 already produced usable article
                # text, serve it rather than failing the verification.
                if len(cleaned.strip()) < 80:
                    raise
            else:
                html = rendered
                render_engine = "blood-browser"
                sanitized = await asyncio.to_thread(sanitize_input, html)
                cleaned = await asyncio.to_thread(
                    _extract_sync, sanitized.cleaned_html_or_text
                )
    else:
        if not _blood_browser_url():
            raise ScrapeError(
                "JavaScript rendering was requested but BLOOD_BROWSER_URL is not configured."
            )
        html = await _fetch_via_blood_browser(url)
        render_engine = "blood-browser"
        sanitized = await asyncio.to_thread(sanitize_input, html)
        cleaned = await asyncio.to_thread(
            _extract_sync, sanitized.cleaned_html_or_text
        )

    if len(cleaned.strip()) < 80:
        raise ScrapeError(
            "Could not extract enough readable article text (page may be JS-rendered or paywalled)."
        )

    assert sanitized is not None
    return ScrapeResult(
        cleaned_text=cleaned[:max_chars],
        hidden_payloads=sanitized.hidden_payloads,
        invisible_unicode_count=sanitized.invisible_unicode_count,
        raw_html=html,
        attribute_payloads=sanitized.attribute_payloads,
        hidden_document_spans=sanitized.hidden_document_spans,
        shadow_buffer=sanitized.shadow_buffer,
        pre_quarantined=sanitized.pre_quarantined,
        threat_checked=bool(threat.get("checked")),
        threat_status=str(threat.get("status") or ""),
        render_engine=render_engine,
    )


async def fetch_and_clean(
    url: str, max_chars: int = 7500, render_js: bool = False
) -> ScrapeResult:
    """Async 2-tier fetch: SSRF guard -> Web Risk -> httpx -> Blood Browser fallback."""
    await validate_public_url(url)
    key = (url, max_chars, bool(render_js))
    task = _inflight_scrapes.get(key)
    if task is None or task.done():
        if render_js:
            task = asyncio.create_task(
                _fetch_and_clean_impl(url, max_chars, render_js=True)
            )
        else:
            # Call with the 2-arg signature so embedders/tests that patch
            # _fetch_and_clean_impl(url, max_chars=...) stay compatible.
            task = asyncio.create_task(_fetch_and_clean_impl(url, max_chars))
        _inflight_scrapes[key] = task
        task.add_done_callback(lambda t, k=key: _inflight_scrapes.pop(k, None) if _inflight_scrapes.get(k) is t else None)
    return await asyncio.shield(task)
