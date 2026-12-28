import asyncio
from dataclasses import dataclass, field
import ipaddress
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


_inflight_scrapes: dict[tuple[str, int], asyncio.Task[ScrapeResult]] = {}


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


async def _fetch_and_clean_impl(url: str, max_chars: int = 50_000) -> ScrapeResult:
    """Internal fetch + SSRF redirect validation + DOM sanitizer + trafilatura extraction."""
    # Stage 0 URL reputation gate: check before opening any connection so a
    # flagged URL never downloads a payload or consumes LLM tokens.
    threat = await check_url_google_threat(url)
    if threat.get("malicious"):
        return _threat_short_circuit_result(url, threat)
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
            html = resp.text
    except ScrapeError:
        raise
    except httpx.TimeoutException as exc:
        raise ScrapeError("Target site timed out after 5 seconds.") from exc
    except httpx.HTTPError as exc:
        raise ScrapeError(f"Failed to fetch URL: {exc}") from exc

    sanitized = await asyncio.to_thread(sanitize_input, html)
    cleaned = await asyncio.to_thread(_extract_sync, sanitized.cleaned_html_or_text)
    if len(cleaned) < 80:
        raise ScrapeError(
            "Could not extract enough readable article text (page may be JS-rendered or paywalled)."
        )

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
    )


async def fetch_and_clean(url: str, max_chars: int = 50_000) -> ScrapeResult:
    """Async fetch + SSRF guard + in-flight coalescing + DOM sanitizer + trafilatura."""
    await validate_public_url(url)
    key = (url, max_chars)
    task = _inflight_scrapes.get(key)
    if task is None or task.done():
        task = asyncio.create_task(_fetch_and_clean_impl(url, max_chars))
        _inflight_scrapes[key] = task
        task.add_done_callback(lambda t, k=key: _inflight_scrapes.pop(k, None) if _inflight_scrapes.get(k) is t else None)
    return await asyncio.shield(task)
