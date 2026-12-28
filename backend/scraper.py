import asyncio
from dataclasses import dataclass, field

import re

import httpx
import trafilatura
from bs4 import BeautifulSoup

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


async def fetch_and_clean(url: str, max_chars: int = 7500) -> ScrapeResult:
    """Async fetch + DOM sanitizer + trafilatura boilerplate removal."""
    try:
        async with httpx.AsyncClient(
            timeout=5.0,
            follow_redirects=True,
            headers=DEFAULT_HEADERS,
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

    sanitized = sanitize_input(html)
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
    )
