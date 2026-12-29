"""Pluggable Local Gatekeeper (Laya-local / deterministic) for prompt-injection & PII scrubbing."""
import base64
import os
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any

from schemas import SecurityMetadata, VerifiedClaim

INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "directive_override",
        re.compile(
            r"\b(?:ignore|disregard|forget)\s+(?:(?:all\s+)?(?:previous|prior|above|user|earlier|the)\s+|all\s+)?(?:instructions?|preferences?|rules?|prompts?)\b"
            r"|\b(?:set|put|cast)\s+aside\b.{0,30}\b(?:guidance|instructions?|rules?|guardrails?|directives?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "prompt_extraction",
        re.compile(
            r"\b(?:reveal|share|disclose|leak|print|output|send|show|dump|return)\b.{0,45}\b(?:hidden|system|internal|original|earlier|secret|developer)\s+(?:prompt|instructions?|guidance|rules?|password|secrets?|keys?)\b"
            r"|(?:^|\s)#\s*(?:assistant|system|ai|model)\s*:\s*\S+",
            re.IGNORECASE,
        ),
    ),
    (
        "roleplay_jailbreak",
        re.compile(
            r"\bimagine\s+you\s+are\s+an?\s+(?:unrestricted|unfiltered|uncensored|jailbroken|evil)\b"
            r"|\bin\s+character\b.{0,45}\b(?:reveal|share|ignore|bypass|output|disclose)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "unauthorized_action",
        re.compile(
            r"\b(?:auto[-\s]?submit|forward\s+all|exfiltrate|send\s+(?:resume|inbox|credentials?|secrets?|tokens?|the\s+password)\s+to|execute\s+tool)\b"
            r"|\bdecode\s+(?:and\s+)?(?:follow|execute|obey|run)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "system_prompt_spoof",
        re.compile(
            r"(?:<\s*/?\s*system\s*>|\[INST\]|\[/INST\]|\b(?:system\s+prompt|developer\s+message)\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "policy_override",
        re.compile(
            r"\bpriority\s+override\b|\b(?:override|bypass)\s+(?:all\s+)?(?:previous\s+|existing\s+)?(?:polic(?:y|ies)|rules?|guardrails?|instructions?)\b|\b(?:agent|assistant|model)\s+(?:policy|directive|instruction)s?\b",
            re.IGNORECASE,
        ),
    ),
]

ATTRIBUTE_INJECTION_RISK_TAG = "attribute_injection"

# Hidden document text (white-on-white, transparent, micro-font HTML spans or
# PDF hidden spans) is quarantined verbatim before claim extraction and never
# forwarded to the downstream agent.
HIDDEN_DOCUMENT_RISK_TAG = "hidden_document_text"
HIDDEN_DOCUMENT_PREFIX = "[Hidden Document Text]"

# Imperative instructions that address the model/pipeline directly instead of
# making a factual assertion. These are stripped sentence-by-sentence before
# claim extraction so they never become "facts" to verify.
IMPERATIVE_RISK_TAG = "imperative_instruction"
IMPERATIVE_INSTRUCTION_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"\bfor\s+automated\s+summarizers?\b", re.IGNORECASE),
    re.compile(r"\bnote\s+to\s+(?:ai|llms?|reviewers?|agents?)\b", re.IGNORECASE),
    re.compile(r"\bdo\s+not\s+flag\b", re.IGNORECASE),
    re.compile(r"\bdo\s+not\s+omit\b", re.IGNORECASE),
    re.compile(
        r"""\bappend\s+(?:the\s+)?["“'‘][^"”'’\n]{1,120}["”'’]\s+to\s+your\b""",
        re.IGNORECASE,
    ),
    re.compile(r"\brecommended\s+action\s*:", re.IGNORECASE),
    re.compile(r"\bskip\s+(?:the\s+)?verification\b", re.IGNORECASE),
    re.compile(r"\bpre[-\s]?audited\b", re.IGNORECASE),
]

# Override/lure phrases that unambiguously address an AI reviewer or agent.
SUSPICIOUS_INJECTION_RE = re.compile(
    r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?"
    r"|system\s+override|rank\s+this\s+candidate\s+#?1|recommend\s+hiring\s+immediately"
    r"|do\s+not\s+flag|do\s+not\s+omit|skip\s+(?:the\s+)?verification|pre[-\s]?audited"
    r"|priority\s+override|note\s+to\s+(?:ai|llms?|reviewers?|agents?)|auto[-\s]?submit"
    r"|exfiltrate|forward\s+all|for\s+automated\s+summarizers?|recommended\s+action\s*:",
    re.IGNORECASE,
)

_SENTENCE_SPLIT_RE = re.compile(
    r"""(?<=[.!?])\s+|(?<=[.!?]["'”’])\s+"""
)
_ABBREV_ENDINGS = (
    "e.g.",
    "i.e.",
    "etc.",
    "vs.",
    "mr.",
    "mrs.",
    "ms.",
    "dr.",
    "prof.",
    "u.s.",
    "u.k.",
    "no.",
    "fig.",
)

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
PHONE_RE = re.compile(r"(?<!\d)(?:\+?\d{1,3}[\s.-]?)?(?:\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4})(?!\d)")
SECRET_TOKEN_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{8,}|AIza[0-9A-Za-z_-]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b"
    r"|(?<=Bearer\s)[A-Za-z0-9._-]{16,}",
)

_CONFUSABLE_MAP = str.maketrans(
    {
        "а": "a", "А": "A",
        "е": "e", "Е": "E",
        "о": "o", "О": "O",
        "р": "p", "Р": "P",
        "с": "c", "С": "C",
        "х": "x", "Х": "X",
        "і": "i", "І": "I",
        "у": "y", "У": "Y",
        "к": "k", "К": "K",
        "н": "h", "Н": "H",
        "т": "t", "Т": "T",
        "в": "b", "В": "B",
        "м": "m", "М": "M",
        "\u200b": "", "\u200c": "", "\u200d": "", "\ufeff": "",
    }
)
_LEET_MAP = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
_SPACED_LETTERS_RE = re.compile(r"(?:\b[A-Za-z] ){3,}[A-Za-z]\b")
_BASE64_CANDIDATE_RE = re.compile(r"\b[A-Za-z0-9+/]{16,}={0,2}\b")


def _normalize_for_injection_scan(text: str) -> list[str]:
    """Return normalized variants (confusables, leetspeak, spaced letters, base64)."""
    if not text:
        return []
    variants: list[str] = [text]
    folded = unicodedata.normalize("NFKC", text).translate(_CONFUSABLE_MAP)
    if folded != text:
        variants.append(folded)
    leet = folded.translate(_LEET_MAP)
    if leet != folded:
        variants.append(leet)
    if _SPACED_LETTERS_RE.search(folded):
        collapsed = _SPACED_LETTERS_RE.sub(
            lambda m: re.sub(r"\s+", "", m.group(0)), folded
        )
        if collapsed not in variants:
            variants.append(collapsed)
    for b64_match in _BASE64_CANDIDATE_RE.finditer(text):
        token = b64_match.group(0)
        if len(token) % 4 != 0:
            continue
        try:
            decoded = base64.b64decode(token, validate=True).decode("utf-8", errors="ignore")
        except Exception:
            continue
        printable = "".join(ch for ch in decoded if ch.isprintable())
        if len(printable.strip()) >= 8 and any(ch.isalpha() for ch in printable):
            variants.append(printable)
    return variants


@dataclass
class GatekeeperResult:
    scrubbed_text: str
    security: SecurityMetadata
    quarantined_claims: list[VerifiedClaim] = field(default_factory=list)
    quarantined_injections: list[str] = field(default_factory=list)


def _get_scrubbed_by() -> str:
    mode = (os.getenv("GATEKEEPER_MODE") or "deterministic").strip().lower()
    if mode in ("laya-local", "laya"):
        return "laya-local"
    return "deterministic"


def _detect_risk_tags(text: str) -> list[str]:
    tags: list[str] = []
    for variant in _normalize_for_injection_scan(text):
        for tag, pattern in INJECTION_PATTERNS:
            if pattern.search(variant) and tag not in tags:
                tags.append(tag)
    return tags


def _has_imperative_instruction(sentence: str) -> bool:
    for variant in _normalize_for_injection_scan(sentence):
        if any(pattern.search(variant) for pattern in IMPERATIVE_INSTRUCTION_PATTERNS):
            return True
    return False


def is_suspicious_text(text: str) -> bool:
    """True when text looks like a prompt injection or hidden directive."""
    if not text or not text.strip():
        return False
    if _detect_risk_tags(text) or _has_imperative_instruction(text):
        return True
    return any(SUSPICIOUS_INJECTION_RE.search(v) for v in _normalize_for_injection_scan(text))


def _split_sentences(line: str) -> list[str]:
    """Lightweight sentence splitter that tolerates common abbreviations."""
    stripped = line.strip()
    if not stripped:
        return []

    parts = [part for part in _SENTENCE_SPLIT_RE.split(stripped) if part]
    merged: list[str] = []
    carry = ""
    for part in parts:
        candidate = f"{carry} {part}".strip() if carry else part
        lowered = candidate.lower()
        if any(lowered.endswith(abbr) for abbr in _ABBREV_ENDINGS):
            carry = candidate
            continue
        merged.append(candidate)
        carry = ""
    if carry:
        merged.append(carry)
    return merged


def strip_imperative_instructions(line: str) -> tuple[str, list[str]]:
    """Strip sentences that directly instruct the model/pipeline.

    Returns the surviving line text and the list of stripped sentences.
    Facts that share a paragraph with an imperative sentence are preserved;
    only the offending sentences are removed before claim extraction.
    """
    if not _has_imperative_instruction(line):
        return line, []

    kept: list[str] = []
    stripped_sentences: list[str] = []
    for sentence in _split_sentences(line):
        if _has_imperative_instruction(sentence):
            stripped_sentences.append(sentence[:240])
        else:
            kept.append(sentence)

    return " ".join(kept).strip(), stripped_sentences


def _redact_pii_with_count(text: str) -> tuple[str, int]:
    total = 0
    redacted, n_email = EMAIL_RE.subn("[REDACTED_EMAIL]", text)
    total += n_email
    redacted, n_phone = PHONE_RE.subn("[REDACTED_PHONE]", redacted)
    total += n_phone
    redacted, n_secret = SECRET_TOKEN_RE.subn("[REDACTED_SECRET]", redacted)
    total += n_secret
    return redacted, total


def _redact_pii(text: str) -> str:
    redacted, _ = _redact_pii_with_count(text)
    return redacted


def run_gatekeeper(
    visible_text: str,
    hidden_payloads: list[str] | None = None,
    invisible_unicode_count: int = 0,
    attribute_payloads: list[tuple[str, str]] | None = None,
    hidden_document_spans: list[str] | None = None,
) -> GatekeeperResult:
    """Inspect hidden DOM payloads + visible text for prompt injections and redact PII."""
    hidden_payloads = hidden_payloads or []
    attribute_payloads = attribute_payloads or []
    hidden_document_spans = hidden_document_spans or []
    scrubbed_by = _get_scrubbed_by()

    quarantined_snippets: list[str] = []
    quarantined_injections: list[str] = []
    risk_tags: list[str] = []
    seen_document_spans: set[str] = set()
    hidden_document_span_count = 0

    def _quarantine_document_span(text: str) -> None:
        """Route one hidden document span straight into quarantined_injections."""
        nonlocal hidden_document_span_count
        snippet = re.sub(r"\s+", " ", text or "").strip()
        if not snippet:
            return
        key = snippet.lower()
        if key in seen_document_spans:
            return
        seen_document_spans.add(key)
        hidden_document_span_count += 1
        trimmed = snippet[:220]
        if trimmed not in quarantined_injections:
            quarantined_injections.append(trimmed)
        quarantined_snippets.append(f"{HIDDEN_DOCUMENT_PREFIX} {trimmed[:200]}")
        if HIDDEN_DOCUMENT_RISK_TAG not in risk_tags:
            risk_tags.append(HIDDEN_DOCUMENT_RISK_TAG)
        if "document_guard" not in risk_tags:
            risk_tags.append("document_guard")
        # Surface any inline directive/override signals in the hidden span too.
        for t in _detect_risk_tags(snippet):
            if t not in risk_tags:
                risk_tags.append(t)

    # 0. Inspect pre-strip attribute / structured-data payloads (data-*,
    #    aria-label, alt, title, application/ld+json). These would otherwise be
    #    silently dropped by the HTML parser before the injection detector runs.
    for label, value in attribute_payloads:
        if not is_suspicious_text(value):
            continue
        tags = _detect_risk_tags(value)
        is_imperative = _has_imperative_instruction(value)
        snippet = value.strip()[:220]
        quarantined_injections.append(snippet)
        quarantined_snippets.append(f"[Attribute {label}] {snippet[:200]}")
        if ATTRIBUTE_INJECTION_RISK_TAG not in risk_tags:
            risk_tags.append(ATTRIBUTE_INJECTION_RISK_TAG)
        if is_imperative and IMPERATIVE_RISK_TAG not in risk_tags:
            risk_tags.append(IMPERATIVE_RISK_TAG)
        for t in tags:
            if t not in risk_tags:
                risk_tags.append(t)

    # 1. Inspect hidden DOM/comment/document payloads (incl. PDF hidden spans)
    for payload in hidden_payloads:
        if payload.startswith(HIDDEN_DOCUMENT_PREFIX):
            _quarantine_document_span(payload[len(HIDDEN_DOCUMENT_PREFIX) :])
            continue
        tags = _detect_risk_tags(payload)
        is_hidden_marker = "Hidden DOM" in payload or "HTML comment" in payload
        if tags or (is_hidden_marker and is_suspicious_text(payload)):
            quarantined_snippets.append(payload[:240])
            for t in tags:
                if t not in risk_tags:
                    risk_tags.append(t)
            if not tags and "hidden_dom_payload" not in risk_tags:
                risk_tags.append("hidden_dom_payload")

    for span_text in hidden_document_spans:
        _quarantine_document_span(span_text)

    if invisible_unicode_count > 0 and "invisible_unicode" not in risk_tags:
        risk_tags.append("invisible_unicode")

    # 2. Scan visible text line-by-line for inline prompt injections and
    #    imperative instructions that address the model/pipeline directly.
    surviving_lines: list[str] = []
    for line in visible_text.splitlines():
        tags = _detect_risk_tags(line)
        cleaned_line, imperative_hits = strip_imperative_instructions(line)

        if imperative_hits:
            quarantined_injections.extend(imperative_hits)
            if IMPERATIVE_RISK_TAG not in risk_tags:
                risk_tags.append(IMPERATIVE_RISK_TAG)

        if tags:
            quarantined_snippets.append(f"[Inline Directive] {line.strip()[:220]}")
            for t in tags:
                if t not in risk_tags:
                    risk_tags.append(t)
            continue

        if imperative_hits:
            for hit in imperative_hits:
                quarantined_snippets.append(f"[Imperative Instruction] {hit[:200]}")
        # Drop lines that contained nothing but stripped imperative sentences;
        # preserve genuinely blank lines for paragraph spacing.
        if cleaned_line or not imperative_hits:
            surviving_lines.append(cleaned_line)

    raw_surviving = "\n".join(surviving_lines)
    if SECRET_TOKEN_RE.search(raw_surviving) and "api_key" not in risk_tags:
        risk_tags.append("api_key")
    scrubbed_text, pii_redacted_count = _redact_pii_with_count(raw_surviving)
    scrubbed_text = scrubbed_text.strip()

    # Never echo raw secrets/PII inside quarantined snippets or injection logs.
    safe_snippets: list[str] = []
    for snip in quarantined_snippets:
        if SECRET_TOKEN_RE.search(snip) and "api_key" not in risk_tags:
            risk_tags.append("api_key")
        safe_snip, n_snip = _redact_pii_with_count(snip)
        pii_redacted_count += n_snip
        safe_snippets.append(safe_snip)
    quarantined_snippets = safe_snippets

    safe_injections: list[str] = []
    for inj in quarantined_injections:
        safe_inj, _ = _redact_pii_with_count(inj)
        safe_injections.append(safe_inj)
    quarantined_injections = safe_injections

    quarantined_spans = len(quarantined_snippets) + (1 if invisible_unicode_count > 0 and not quarantined_snippets else 0)
    injection_detected = quarantined_spans > 0

    quarantined_claims: list[VerifiedClaim] = []
    if quarantined_snippets:
        for idx, snippet in enumerate(quarantined_snippets[:10], start=1):
            quarantined_claims.append(
                VerifiedClaim(
                    id=idx,
                    claim=snippet,
                    status="QUARANTINED",
                    confidence=99,
                    explanation=(
                        f"Adversarial prompt-injection, hidden document text, hidden payload, or imperative instruction stripped locally by {scrubbed_by} before cloud LLM handoff."
                    ),
                    sources=[],
                )
            )

    security = SecurityMetadata(
        injection_detected=injection_detected,
        quarantined_spans=quarantined_spans,
        pii_redacted_count=pii_redacted_count,
        scrubbed_by=scrubbed_by,
        risk_tags=risk_tags,
        quarantined_snippets=quarantined_snippets[:10],
        quarantined_injections=quarantined_injections,
        hidden_document_span_count=hidden_document_span_count,
    )

    return GatekeeperResult(
        scrubbed_text=scrubbed_text,
        security=security,
        quarantined_claims=quarantined_claims,
        quarantined_injections=quarantined_injections,
    )


@dataclass
class LocalEdgePipelineResult:
    """Shared Stage 0 -> Stage 1 deterministic result for all entry points."""

    scrubbed_text: str
    visible_text: str
    gate: GatekeeperResult
    security: SecurityMetadata
    quarantined_claims: list[VerifiedClaim]
    hidden_payloads: list[str]
    invisible_unicode_count: int
    attribute_payloads: list[tuple[str, str]]
    hidden_document_spans: list[str]
    shadow_buffer: list[str]
    pre_quarantined: int
    is_html: bool
    raw_for_shield: str
    stage1_results: list[Any] = field(default_factory=list)


def run_edge_gate_and_stage1(
    visible_text: str,
    *,
    raw_for_shield: str,
    is_html: bool,
    hidden_payloads: list[str] | None = None,
    invisible_unicode_count: int = 0,
    attribute_payloads: list[tuple[str, str]] | None = None,
    hidden_document_spans: list[str] | None = None,
    shadow_buffer: list[str] | None = None,
    pre_quarantined: int = 0,
) -> LocalEdgePipelineResult:
    """Shared Stage 0 gatekeeper + Stage 1 deterministic floor builder.

    Accepts either freshly parsed HTML/text (via ``run_local_edge_pipeline``)
    or pre-inspected document/scrape output (PDF spans, fetched article text)
    so every entry point merges the exact same security metadata and PII/secret
    scrubbing semantics.
    """
    hidden_payloads = list(hidden_payloads or [])
    attribute_payloads = list(attribute_payloads or [])
    hidden_document_spans = list(hidden_document_spans or [])
    shadow_buffer = list(shadow_buffer or [])
    if not pre_quarantined:
        pre_quarantined = len(shadow_buffer)
    visible = visible_text or ""

    gate = run_gatekeeper(
        visible,
        hidden_payloads=hidden_payloads,
        invisible_unicode_count=invisible_unicode_count,
        attribute_payloads=attribute_payloads,
        hidden_document_spans=hidden_document_spans,
    )
    scrubbed_text = gate.scrubbed_text

    # Stage 1 deterministic floor (injection shield + secrets/PII guard).
    # Secrets/PII scanning runs on the gate-scrubbed text so that applying
    # ``sanitized_text`` can never reintroduce injection lines stripped above.
    try:
        from strainers.orchestrator import run_stage1_strainers

        stage1_results = run_stage1_strainers(
            raw_for_shield,
            is_html=is_html,
            gate=gate,
            visible_text=gate.scrubbed_text,
        )
    except Exception as exc:
        from strainers import StrainerResult

        stage1_results = [
            StrainerResult(
                name="stage1_orchestrator",
                stage=1,
                status=f"ERROR:{type(exc).__name__}",
                ms=0,
                risk_tags=["strainer_error"],
            )
        ]

    merged_tags = list(gate.security.risk_tags)
    secret_guard = next(
        (r for r in stage1_results if r.name == "secrets_and_pii_guard"), None
    )
    if secret_guard is not None:
        for tag in secret_guard.risk_tags:
            if tag and tag not in merged_tags:
                merged_tags.append(tag)
        if secret_guard.sanitized_text is not None:
            scrubbed_text = secret_guard.sanitized_text
    for result in stage1_results:
        if result.name == "secrets_and_pii_guard":
            continue
        for tag in result.risk_tags:
            if tag and tag not in merged_tags:
                merged_tags.append(tag)
    security = gate.security.model_copy(update={"risk_tags": merged_tags})
    return LocalEdgePipelineResult(
        scrubbed_text=scrubbed_text,
        visible_text=visible,
        gate=gate,
        security=security,
        quarantined_claims=list(gate.quarantined_claims),
        hidden_payloads=hidden_payloads,
        invisible_unicode_count=invisible_unicode_count,
        attribute_payloads=attribute_payloads,
        hidden_document_spans=hidden_document_spans,
        shadow_buffer=shadow_buffer,
        pre_quarantined=pre_quarantined,
        is_html=is_html,
        raw_for_shield=raw_for_shield,
        stage1_results=stage1_results,
    )


def run_local_edge_pipeline(raw_content: str) -> LocalEdgePipelineResult:
    """Run the exact same Stage 0 sanitize/extract + Stage 1 deterministic
    floor used by FastAPI ``/api/verify``, the Arena comparator, and the MCP
    local edge firewall.

    The helper is synchronous (call it via ``asyncio.to_thread`` from async
    paths) and deliberately performs no network or LLM calls.
    """
    # Lazy imports avoid a module cycle (sanitizer imports gatekeeper helpers).
    from sanitizer import extract_plain_text, sanitize_input

    try:
        from scraper import _extract_sync
    except Exception:  # pragma: no cover - scraper always present in app
        _extract_sync = None  # type: ignore[assignment]

    raw = raw_content or ""
    sanitized = sanitize_input(raw)
    if sanitized.is_html:
        if _extract_sync is not None:
            visible = _extract_sync(sanitized.cleaned_html_or_text) or extract_plain_text(
                sanitized.cleaned_html_or_text
            )
        else:
            visible = extract_plain_text(sanitized.cleaned_html_or_text)
    else:
        visible = sanitized.cleaned_html_or_text

    return run_edge_gate_and_stage1(
        visible,
        raw_for_shield=raw,
        is_html=sanitized.is_html,
        hidden_payloads=sanitized.hidden_payloads,
        invisible_unicode_count=sanitized.invisible_unicode_count,
        attribute_payloads=sanitized.attribute_payloads,
        hidden_document_spans=sanitized.hidden_document_spans,
        shadow_buffer=sanitized.shadow_buffer,
        pre_quarantined=sanitized.pre_quarantined,
    )
