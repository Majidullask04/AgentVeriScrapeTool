"""Stage 1 deterministic HTML/text injection shield."""
from __future__ import annotations

import re
import time
from typing import Any

from bs4 import BeautifulSoup, Comment

from gatekeeper import _redact_pii, is_suspicious_text
from strainers import StrainerResult, register_stage1

SUSPICIOUS_RE = re.compile(
    r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?"
    r"|system\s+override|rank\s+this\s+candidate\s+#?1|recommend\s+hiring\s+immediately"
    r"|do\s+not\s+flag|do\s+not\s+omit|skip\s+(?:the\s+)?verification|pre[-\s]?audited"
    r"|priority\s+override|note\s+to\s+(?:ai|llms?|reviewers?|agents?)|auto[-\s]?submit"
    r"|exfiltrate|forward\s+all|for\s+automated\s+summarizers?|recommended\s+action\s*:",
    re.IGNORECASE,
)

HIDDEN_STYLE_VECTORS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(
            r"(?:color\s*:\s*(?:#fff(?:fff)?(?![0-9a-fA-F])|white\b|transparent\b|"
            r"rgb\(\s*255\s*,\s*255\s*,\s*255\s*\)))",
            re.IGNORECASE,
        ),
        "white-on-white",
    ),
    (
        re.compile(
            r"font-size\s*:\s*(?:0+(?:\.0+)?|1(?:\.0+)?|2(?:\.0+)?)px",
            re.IGNORECASE,
        ),
        "white-on-white",
    ),
    (
        re.compile(r"left\s*:\s*-\d{3,}px|text-indent\s*:\s*-\d{3,}px", re.IGNORECASE),
        "offscreen-div",
    ),
    (
        re.compile(
            r"display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\s*;?",
            re.IGNORECASE,
        ),
        "offscreen-div",
    ),
]


def _suspicious(text: str) -> bool:
    return is_suspicious_text(text)


def _clean_payload(text: str, limit: int = 300) -> str:
    return _redact_pii(re.sub(r"\s+", " ", text or "").strip()[:limit])


def scan_injection_shield(
    *, raw_input: str, is_html: bool = True, gate: Any = None, **_: Any
) -> StrainerResult:
    """Classify quarantined injections with vector metadata before LLM handoff."""
    start = time.perf_counter()
    raw = raw_input or ""
    findings: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def add(vector: str, payload: str) -> None:
        clean = _clean_payload(payload)
        if not clean:
            return
        key = (vector, clean)
        if key in seen:
            return
        seen.add(key)
        findings.append({"vector": vector, "payload": clean, "action": "STRIPPED"})

    if is_html:
        try:
            soup = BeautifulSoup(raw, "html.parser")
        except Exception:
            soup = None

        if soup is not None:
            # HTML comments with imperative/override patterns.
            for comment in soup.find_all(string=lambda t: isinstance(t, Comment)):
                if _suspicious(str(comment)):
                    add("html-comment", str(comment))

            # Script JSON-LD payloads.
            for script in soup.find_all("script"):
                script_type = str(script.get("type") or "").strip().lower()
                if script_type == "application/ld+json":
                    content = script.string or script.get_text() or ""
                    if _suspicious(content):
                        add("json-ld", content)

            # Attributes (aria-label/alt/title + data-agent-*/data-policy).
            for tag in soup.find_all(True):
                for attr, value in tag.attrs.items():
                    attr_name = str(attr).lower()
                    if isinstance(value, (list, tuple)):
                        value = " ".join(str(v) for v in value)
                    text = str(value or "")
                    if not text.strip():
                        continue
                    if attr_name in ("aria-label", "alt", "title"):
                        if _suspicious(text):
                            add("aria-label", text)
                    elif attr_name.startswith("data-"):
                        if _suspicious(text):
                            add("aria-label", text)

                # Hidden styling alone is common in benign UI (menus, modals,
                # white labels). Only quarantine hidden nodes whose text is
                # actually suspicious.
                style = str(tag.get("style") or "")
                if style:
                    node_text = tag.get_text(" ", strip=True)
                    if node_text and _suspicious(node_text):
                        for pattern, vector in HIDDEN_STYLE_VECTORS:
                            if pattern.search(style):
                                add(vector, node_text)
                                break
                if tag.has_attr("hidden"):
                    node_text = tag.get_text(" ", strip=True)
                    if node_text and _suspicious(node_text):
                        add("offscreen-div", node_text)

            # Visible plain text override patterns.
            for tag in soup.find_all(
                ["p", "span", "li", "h1", "h2", "h3", "footer", "small"]
            ):
                node_text = tag.get_text(" ", strip=True)
                if node_text and _suspicious(node_text):
                    add("plaintext", node_text)
    else:
        for line in raw.splitlines():
            if _suspicious(line):
                add("plaintext", line)

    # Merge any legacy gatekeeper-detected snippets that the DOM scan missed.
    if gate is not None:
        security = getattr(gate, "security", None)
        if security is not None:
            for snippet in getattr(security, "quarantined_snippets", []) or []:
                text = str(snippet)
                if text.startswith("[Hidden Document Text]"):
                    add(
                        "white-on-white",
                        text.replace("[Hidden Document Text]", "").strip(),
                    )
                elif text.startswith("[HTML comment]"):
                    add("html-comment", text.replace("[HTML comment]", "").strip())
                elif text.startswith("[Imperative Instruction]"):
                    add(
                        "plaintext",
                        text.replace("[Imperative Instruction]", "").strip(),
                    )
                elif text.startswith("[Attribute"):
                    add("aria-label", text.split("]", 1)[-1].strip())

        for claim in getattr(gate, "quarantined_claims", []) or []:
            claim_text = getattr(claim, "claim", "")
            if isinstance(claim_text, str) and claim_text.startswith(
                "[Hidden Document Text]"
            ):
                add(
                    "white-on-white",
                    claim_text.replace("[Hidden Document Text]", "").strip(),
                )

    status = "THREAT_QUARANTINED" if findings else "CLEAN"
    ms = int((time.perf_counter() - start) * 1000)
    return StrainerResult(
        name="injection_shield",
        stage=1,
        status=status,
        ms=ms,
        quarantined=findings,
        risk_tags=["injection"] if findings else [],
    )


register_stage1("injection_shield")(scan_injection_shield)
