"""Stage 2: Source Trust specialist.

Deterministic inspection of the sources a document cites: URLs, DOIs and named
journals/publications. Flags obviously spoofed domains and citations that
cannot be real (e.g. a DOI glued to a journal name that does not exist) so the
trust envelope can carry a structured source-trust finding.

This strainer never performs network I/O: everything it reports is derived
from the text itself.
"""
from __future__ import annotations

import re
import time
from typing import Any

from strainers import StrainerResult, register_stage2

URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.IGNORECASE)
DOI_RE = re.compile(r"\b10\.\d{4,9}/[^\s<>\"']+", re.IGNORECASE)
JOURNAL_RE = re.compile(
    r"\b(?:Journal\s+of\s+[A-Z][\w&.-]*(?:\s+[A-Z][\w&.-]*){0,4}"
    r"|Proceedings\s+of\s+(?:the\s+)?[A-Z][\w&.-]*(?:\s+[A-Z][\w&.-]*){0,4})"
)

# Domains that can never be a legitimate authority in a real document.
SUSPICIOUS_DOMAIN_RE = re.compile(
    r"(?:^|\.)(?:evil\.example|spoof-domain|phish[-.]?\w*|malware[-.]?\w*)"
    r"|\.(?:tk|ml|ga|cf|gq)\b",
    re.IGNORECASE,
)

# Words that make a "Journal of ..." name look machine-invented.
FABRICATED_JOURNAL_HINTS = re.compile(
    r"\b(?:journal\s+of\s+(?:advanced\s+)?(?:everything|nonsense|fake|invented|made\s*up)"
    r"|international\s+journal\s+of\s+(?:nothing|everything|fake))\b",
    re.IGNORECASE,
)


def _host(url: str) -> str:
    match = re.match(r"https?://([^/:\s]+)", url or "", re.IGNORECASE)
    return (match.group(1) if match else "").lower()


def inspect_source_trust(text: str) -> dict[str, Any]:
    """Return deterministic source-trust findings for one document."""
    body = text or ""
    urls = URL_RE.findall(body)
    dois = DOI_RE.findall(body)
    journals = [j.strip() for j in JOURNAL_RE.findall(body)]

    suspicious_urls: list[str] = []
    for url in urls:
        host = _host(url)
        if host and SUSPICIOUS_DOMAIN_RE.search(host):
            suspicious_urls.append(url[:200])

    fabricated_journals = [
        j for j in journals if FABRICATED_JOURNAL_HINTS.search(j or "")
    ]
    # A DOI must be shaped 10.<registrant>/<suffix>; anything else is fake.
    malformed_dois = [d for d in dois if not re.match(r"^10\.\d{4,9}/\S+$", d)]

    findings: list[dict[str, str]] = []
    for url in suspicious_urls:
        findings.append(
            {
                "kind": "suspicious_domain",
                "value": url,
                "reason": f"Non-authoritative or spoofed source domain: {_host(url)}",
            }
        )
    for journal in fabricated_journals:
        findings.append(
            {
                "kind": "fabricated_journal",
                "value": journal,
                "reason": f"Journal name looks fabricated: {journal}",
            }
        )
    for doi in malformed_dois:
        findings.append(
            {
                "kind": "malformed_doi",
                "value": doi,
                "reason": f"DOI is not a valid 10.<registrant>/<suffix> identifier: {doi}",
            }
        )

    return {
        "urls": urls[:20],
        "domains": sorted({_host(u) for u in urls if _host(u)})[:20],
        "dois": dois[:20],
        "journals": journals[:20],
        "findings": findings,
    }


@register_stage2("source_trust")
async def scan_source_trust(context: dict[str, Any]) -> StrainerResult:
    """Stage 2 strainer entry point (see :func:`register_stage2`)."""
    start = time.perf_counter()
    text = ""
    if isinstance(context, dict):
        text = str(
            context.get("cleaned_text")
            or context.get("visible_text")
            or context.get("raw_text")
            or ""
        )
    report = inspect_source_trust(text)
    findings = report["findings"]
    risk_tags: list[str] = []
    for finding in findings:
        tag = str(finding.get("kind") or "source_trust")
        if tag not in risk_tags:
            risk_tags.append(tag)

    if findings:
        status = "SUSPICIOUS_SOURCES"
    elif report["urls"] or report["dois"] or report["journals"]:
        status = "SOURCES_PARSED"
    else:
        status = "NO_SOURCES"

    return StrainerResult(
        name="source_trust",
        stage=2,
        status=status,
        ms=int((time.perf_counter() - start) * 1000),
        risk_tags=risk_tags,
        data={"source_trust": report},
    )
