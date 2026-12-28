"""Stage 1 deterministic secrets, PII, and embedded-command guard."""
from __future__ import annotations

import math
import re
import time
from typing import Any

from strainers import StrainerResult, register_stage1

SECRET_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "api_key",
        re.compile(
            r"\b(?:sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{20,}|ghp_[A-Za-z0-9]{20,}"
            r"|gho_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b"
        ),
        "Potential API key or access token detected and redacted.",
    ),
    (
        "private_key",
        re.compile(
            r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]+?"
            r"-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"
        ),
        "Private key block detected and redacted.",
    ),
    (
        "bearer_token",
        re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]{20,}=*", re.IGNORECASE),
        "Bearer token detected and redacted.",
    ),
    (
        "jwt",
        re.compile(
            r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"
        ),
        "JWT credential detected and redacted.",
    ),
]

COMMAND_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "embedded_command",
        re.compile(
            r"\b(?:curl|wget)\s+[^\n|;]+[|;]\s*(?:sh|bash)\b"
            r"|\brm\s+-rf\s+/\b|\bpowershell\s+(?:-\w+\s+)*-enc\b|\beval\s*\(",
            re.IGNORECASE,
        ),
        "Embedded shell command detected and removed.",
    ),
]

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
HIGH_ENTROPY_RE = re.compile(r"\b[A-Za-z0-9+/=_-]{32,}\b")


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    freq: dict[str, int] = {}
    for char in value:
        freq[char] = freq.get(char, 0) + 1
    length = len(value)
    return -sum(
        (count / length) * math.log2(count / length) for count in freq.values()
    )


def scan_secrets_pii(
    *, raw_input: str, is_html: bool = True, gate: Any = None, **_: Any
) -> StrainerResult:
    """Regex + entropy scan for leaked secrets, PII, and embedded commands."""
    start = time.perf_counter()
    text = raw_input or ""
    if is_html:
        # Never entropy-scan raw HTML markup (data: URIs, hashed asset names).
        # Extract visible text first if a caller hands us markup directly.
        from sanitizer import extract_plain_text, sanitize_input

        sanitized_html = sanitize_input(text)
        text = extract_plain_text(sanitized_html.cleaned_html_or_text)
    sanitized = text
    dropped: list[dict[str, str]] = []
    risk_tags: list[str] = []

    for category, pattern, reason in SECRET_PATTERNS:
        def _redact(match: re.Match[str]) -> str:
            return "[REDACTED_SECRET]"

        if pattern.search(sanitized):
            sanitized = pattern.sub(_redact, sanitized)
            dropped.append(
                {
                    "category": category,
                    "reason": reason,
                }
            )
            if category not in risk_tags:
                risk_tags.append(category)

    for category, pattern, reason in COMMAND_PATTERNS:
        if pattern.search(sanitized):
            sanitized = pattern.sub("[BLOCKED_COMMAND]", sanitized)
            dropped.append({"category": category, "reason": reason})
            if category not in risk_tags:
                risk_tags.append(category)

    # High-entropy token heuristic (skip already flagged secrets and normal URL paths).
    for token_match in HIGH_ENTROPY_RE.finditer(sanitized):
        token = token_match.group(0)
        if "/" in token:
            span_start = sanitized.rfind(" ", 0, token_match.start()) + 1
            if sanitized[span_start : token_match.start()].startswith(("http://", "https://")):
                continue
        if (
            any(c.isdigit() for c in token)
            and any(c.isalpha() for c in token)
            and _shannon_entropy(token) >= 4.5
            and not token.startswith("[")
        ):
            sanitized = sanitized.replace(token, "[REDACTED_SECRET]")
            if "high_entropy_secret" not in risk_tags:
                dropped.append(
                    {
                        "category": "high_entropy_secret",
                        "reason": "High-entropy token detected and redacted.",
                    }
                )
                risk_tags.append("high_entropy_secret")

    # PII (emails) already redacted by gatekeeper; note every occurrence.
    for email in EMAIL_RE.findall(text):
        dropped.append(
            {
                "category": "pii_email",
                "reason": f"Email address redacted: {email[:3]}***",
            }
        )

    status = "LEAK_REDACTED" if dropped else "CLEAN"
    ms = int((time.perf_counter() - start) * 1000)
    return StrainerResult(
        name="secrets_and_pii_guard",
        stage=1,
        status=status,
        ms=ms,
        dropped=dropped,
        risk_tags=risk_tags,
        sanitized_text=sanitized,
    )


register_stage1("secrets_and_pii_guard")(scan_secrets_pii)
