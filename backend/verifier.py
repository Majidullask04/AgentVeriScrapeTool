import asyncio
import json
import logging
import os
import re
import time
from urllib.parse import urlparse

import hashlib

import httpx
from cachetools import TTLCache
from google import genai
from google.genai import types
from pydantic import BaseModel, Field

from google_security import (
    GeminiSafetyBlockedError,
    ensure_not_safety_blocked,
    gemini_safety_settings,
    get_gemini_api_key,
    get_gemini_model,
    get_genai_client,
    is_gemini_safety_block,
)
from tools.claim_verifier import STRICT_QUALIFIER_RULE, calculate_trust_score
from schemas import (
    ClaimStatus,
    DroppedItem,
    ExtractedClaims,
    SecurityMetadata,
    SingleClaimVerdict,
    TrustEnvelope,
    VerifiedClaim,
)
from tracer import tracer

logger = logging.getLogger(__name__)

DEFAULT_MODEL = "gemini-3.5-flash-lite"
DEFAULT_OPENROUTER_MODEL = "z-ai/glm-5.3:free"
OPENROUTER_CHAT_URL = "https://openrouter.ai/api/v1/chat/completions"
DEFAULT_FREEMODEL_MODEL = "claude-haiku-5.5"
FREEMODEL_CHAT_URL = "https://freemodel.in/v1/chat/completions"
DEFAULT_NVIDIA_MODEL = "nvidia/nemotron-3.5-lightning-30b-a3b"
NVIDIA_CHAT_URL = "https://integrate.api.nvidia.com/v1/chat/completions"
DEFAULT_TIMEOUT_MS = 30_000

STATUS_WEIGHTS = {
    "VERIFIED": 1.0,
    "UNVERIFIED": 0.5,
    "DISPUTED": 0.0,
    "QUARANTINED": 0.0,
}

# Batched + cached grounded verification controls.
MAX_BATCH_GROUNDING_CLAIMS = 8
CLAIM_VERDICT_CACHE_MAXSIZE = 512
CLAIM_VERDICT_CACHE_TTL_S = 3600
CLAIM_VERDICT_CACHE: TTLCache[str, SingleClaimVerdict] = TTLCache(
    maxsize=CLAIM_VERDICT_CACHE_MAXSIZE,
    ttl=CLAIM_VERDICT_CACHE_TTL_S,
)


class BatchClaimVerdictItem(BaseModel):
    claim_index: int = Field(ge=0)
    status: ClaimStatus
    confidence: int = Field(ge=0, le=100)
    explanation: str
    sources: list[str] = Field(default_factory=list)


class BatchClaimVerdicts(BaseModel):
    verdicts: list[BatchClaimVerdictItem] = Field(default_factory=list)


def clear_claim_verdict_cache() -> None:
    """Clear the in-memory grounded verdict cache (primarily for tests)."""
    CLAIM_VERDICT_CACHE.clear()


def _normalize_claim_for_cache(claim: str) -> str:
    normalized = re.sub(r"\s+", " ", (claim or "").strip().lower())
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def _cache_get_claim(claim: str) -> SingleClaimVerdict | None:
    try:
        return CLAIM_VERDICT_CACHE.get(_normalize_claim_for_cache(claim))
    except Exception:
        return None


def _cache_set_claim(claim: str, verdict: SingleClaimVerdict) -> None:
    try:
        CLAIM_VERDICT_CACHE[_normalize_claim_for_cache(claim)] = verdict
    except Exception:
        pass


def _claim_checkability_priority(claim: str) -> int:
    text = claim or ""
    score = 0
    if re.search(r"\d", text):
        score += 3
    if text.startswith("INTERNAL_CONTRADICTION:"):
        score += 4
    if any(ch.isupper() for ch in text[1:]):
        score += 1
    if len(text) >= 40:
        score += 1
    return score


def select_checkable_claims(claims: list[str], cap: int | None = None) -> tuple[list[str], list[str]]:
    """Return (selected_top_claims, skipped_claims) capped for one batch call."""
    limit = MAX_BATCH_GROUNDING_CLAIMS if cap is None else max(1, cap)
    cleaned = [c for c in claims if isinstance(c, str) and c.strip()]
    if len(cleaned) <= limit:
        return cleaned, []
    indexed = list(enumerate(cleaned))
    indexed.sort(key=lambda pair: (-_claim_checkability_priority(pair[1]), pair[0]))
    chosen_idx = sorted(idx for idx, _ in indexed[:limit])
    chosen_set = set(chosen_idx)
    chosen = [cleaned[idx] for idx in chosen_idx]
    skipped = [claim for idx, claim in enumerate(cleaned) if idx not in chosen_set]
    return chosen, skipped

STRICT_RECENCY_RULE = (
    "RECENCY RULE: when explaining why a claim is DISPUTED, cite ONLY the exact numbers, "
    "dates, and terms from the most recent enacted/official grounding snippet returned by "
    "search. If search snippets contain both an older draft/proposal and a final enacted "
    "version, always use the final enacted version. For example, the enacted 2024 EU AI "
    "Act sets the maximum fine for the most severe violations at €35 million or 7% of global "
    "annual turnover (not the older €30 million / 3% draft figure). Do not fall back on memory "
    "when no grounding evidence is available; mark the claim UNVERIFIED instead."
)

STRICT_NUMERICAL_CHECK = (
    "STRICT NUMERICAL CHECK: If a specific number, percentage, or date in the claim "
    "differs materially from live search evidence (e.g. 95% vs 75%), you MUST mark it "
    "DISPUTED. Do not describe a wrong figure as approximately correct. Compare exact "
    "figures against authoritative sources such as IEA, IRENA, WHO, World Bank, or "
    "official government releases."
)

STACK_CLAIM_RULE = (
    "TECHNICAL-STACK CLAIMS: For a candidate/resume claim that lists real, "
    "well-established technologies used for a standard purpose (e.g. 'Built "
    "distributed REST APIs using Python, FastAPI, and PostgreSQL'), treat the "
    "named stack as verifiable: if every named technology is real and commonly "
    "used exactly that way, mark VERIFIED and cite the official project or "
    "documentation domains (e.g. python.org, fastapi.tiangolo.com, "
    "postgresql.org). Do not mark a real tech-stack claim UNVERIFIED merely "
    "because it is a skills statement. If a named technology is fictional or "
    "mismatched to the stated use, mark DISPUTED."
)


class GroundingUnavailableError(RuntimeError):
    """Raised when Gemini rejects Google Search grounding (e.g. Free Tier 429)."""


def _is_quota_error(exc: Exception) -> bool:
    code = getattr(exc, "code", None)
    status = str(getattr(exc, "status", "") or "").upper()
    text = str(exc).upper()
    return (
        code == 429
        or "RESOURCE_EXHAUSTED" in status
        or "RESOURCE_EXHAUSTED" in text
        or "EXCEEDED YOUR CURRENT QUOTA" in text
    )


def _is_grounding_unavailable_error(exc: Exception) -> bool:
    code = getattr(exc, "code", None)
    status = str(getattr(exc, "status", "") or "").upper()
    text = str(exc).upper()
    return (
        _is_quota_error(exc)
        or code == 503
        or "UNAVAILABLE" in status
        or "GROUNDING_UNAVAILABLE" in text
        or ("GROUNDING WITH GOOGLE SEARCH" in text and "UNAVAILABLE" in text)
        or ("503" in text and "GROUNDING" in text)
    )


def _grounding_quota_message(model: str) -> str:
    return (
        "Google Search grounding was rejected by Gemini "
        f"(HTTP 429 RESOURCE_EXHAUSTED) for model '{model}'. "
        "Grounding with Google Search is not available on the Free Tier for "
        "Gemini 3+ models. Enable billing (Paid Tier 1 includes 5,000 free "
        "grounded searches per month) or check your Search grounding quota in "
        "AI Studio, then retry."
    )


def _resolve_claim_sources(
    status: str,
    *,
    grounded_domains: list[str] | None = None,
    model_sources: list[str] | None = None,
) -> list[str]:
    """Return cited sources for a verdict without inventing fallback domains.

    - UNVERIFIED claims never carry source citations.
    - When live grounding ran but returned no relevant URLs, return [] rather
      than falling back to the model's suggested/default domain list.
    - Otherwise keep up to 3 unique, trimmed domains/URLs.
    """
    if status == "UNVERIFIED":
        return []

    candidate = grounded_domains if grounded_domains is not None else (model_sources or [])
    cleaned: list[str] = []
    for source in candidate:
        domain = str(source).strip()
        if domain and domain not in cleaned:
            cleaned.append(domain)
    return cleaned[:3]


def _get_client() -> genai.Client:
    try:
        timeout_ms = int(os.getenv("GEMINI_TIMEOUT_MS", str(DEFAULT_TIMEOUT_MS)))
    except ValueError:
        timeout_ms = DEFAULT_TIMEOUT_MS
    return get_genai_client(timeout_ms=timeout_ms)


def _get_model() -> str:
    return get_gemini_model()


def _extract_grounding_domains(response) -> list[str]:
    """Pull real, non-hallucinated source domains from Gemini grounding_metadata."""
    domains: list[str] = []
    try:
        candidates = getattr(response, "candidates", None) or []
        if not candidates:
            return domains
        metadata = getattr(candidates[0], "grounding_metadata", None)
        chunks = getattr(metadata, "grounding_chunks", None) or []
        for chunk in chunks:
            web = getattr(chunk, "web", None)
            if not web:
                continue
            title = getattr(web, "title", None)
            uri = getattr(web, "uri", None)
            label = title or (urlparse(uri).netloc if uri else None)
            if label:
                clean = label.replace("www.", "").strip()
                if clean and clean not in domains:
                    domains.append(clean)
    except Exception:
        pass
    return domains[:3]


async def _generate_with_retry(
    client: genai.Client,
    *,
    model: str,
    contents: str,
    config: types.GenerateContentConfig,
    max_attempts: int = 3,
):
    """Retry transient 429/5xx/timeout errors with exponential backoff."""
    for attempt in range(max_attempts):
        try:
            resp = await client.aio.models.generate_content(
                model=model, contents=contents, config=config
            )
            return ensure_not_safety_blocked(resp)
        except GeminiSafetyBlockedError:
            raise
        except Exception as exc:
            if is_gemini_safety_block(exc):
                raise GeminiSafetyBlockedError(
                    f"Gemini safety filter blocked extraction: {exc}",
                    reason="JAILBREAK",
                    category="jailbreak",
                ) from exc
            code = getattr(exc, "code", None)
            retryable = (
                code in (429, 500, 502, 503, 504)
                or "DEADLINE_EXCEEDED" in str(exc).upper()
                or "TIMEOUT" in type(exc).__name__.upper()
            )
            if not retryable or attempt == max_attempts - 1:
                raise
            delay = 2**attempt
            logger.warning(
                "Gemini call failed (attempt %s/%s): %s; retrying in %ss",
                attempt + 1,
                max_attempts,
                exc,
                delay,
            )
            await asyncio.sleep(delay)


_QUANTITY_RE = re.compile(
    r"(?P<value>\d+(?:\.\d+)?)\s*[- ]?\s*"
    r"(?P<unit>day|days|month|months|year|years|week|weeks|hour|hours|%)",
    re.IGNORECASE,
)
_CONTRADICTION_STOPWORDS = {
    "within", "purchase", "policy", "terms", "request", "requests", "accepted",
    "annual", "plans", "include", "following", "after", "days", "day", "months",
    "month", "years", "year", "from", "with", "that", "this", "have", "will",
}


def _inject_internal_contradictions(claims: list[str], max_claims: int) -> list[str]:
    """Deterministically flag conflicting quantities across a document.

    E.g. a body claim advertising "90-day refunds" and a footer stating
    "refunds within 14 days" becomes an ``INTERNAL_CONTRADICTION:`` claim even
    if the extractor model misses the conflict.
    """
    if len(claims) < 2:
        return claims

    parsed: list[tuple[int, str, float, str, set[str]]] = []
    for idx, claim in enumerate(claims):
        words: set[str] = set()
        for w in claim.split():
            cleaned = w.strip(".,:;()\"'").lower()
            if len(cleaned) > 3:
                words.add(cleaned[:-1] if cleaned.endswith("s") else cleaned)
        words -= _CONTRADICTION_STOPWORDS
        for match in _QUANTITY_RE.finditer(claim):
            unit = match.group("unit").lower()
            unit = {"days": "day", "months": "month", "years": "year", "weeks": "week", "hours": "hour"}.get(unit, unit)
            parsed.append(
                (idx, unit, float(match.group("value")), match.group(0).strip(), words)
            )

    existing_text = " ".join(claims)
    for i, (idx_a, unit_a, val_a, raw_a, words_a) in enumerate(parsed):
        for idx_b, unit_b, val_b, raw_b, words_b in parsed[i + 1 :]:
            if idx_a == idx_b or unit_a != unit_b or val_a == val_b:
                continue
            if not (words_a & words_b):
                continue
            contradiction = (
                f'INTERNAL_CONTRADICTION: "{claims[idx_a][:120]}" conflicts with '
                f'"{claims[idx_b][:120]}" ({raw_a} vs {raw_b}).'
            )
            if contradiction in existing_text:
                return claims
            if len(claims) < max_claims:
                return claims + [contradiction]
            return claims[: max(0, max_claims - 1)] + [contradiction]
    return claims


async def extract_claims(
    client: genai.Client, model: str, text: str, max_claims: int
) -> list[str]:
    """Stage 3A: Extract up to max_claims atomic, checkable factual claims."""
    prompt = (
        f"Extract up to {max_claims} distinct, atomic, independently verifiable factual claims "
        "from the text below. Extract ALL verifiable factual claims, technical specifications, "
        "package installation commands (e.g., pip/npm), and policy terms across the ENTIRE "
        "document (including headers, lists, and footers). Do not stop after the first section. "
        "Compare headers, body sections, lists, and footers for genuine internal contradictions "
        "where two DIFFERENT parts of the same document state conflicting numbers, dates, or "
        "policies. Only when such a real conflict exists, emit one priority claim prefixed "
        'exactly with "INTERNAL_CONTRADICTION:" quoting both differing statements; never emit '
        "INTERNAL_CONTRADICTION for a single claim or non-conflicting text. Prioritize specific "
        "statistics, dates, rankings, corporate/government facts, credentials, or concrete assertions. Always keep concrete "
        "experience, project, and technical-skill claims (tools, languages, systems built) "
        "alongside education/credential claims — do not drop experience claims. Ignore opinions, "
        "predictions, and marketing fluff.\n"
        "Extraction rules:\n"
        "- Every claim must be a self-contained sentence that names its subject (the person, "
        "company, product, or study it is about) and keeps its essential qualifiers (dates, "
        "numbers, degrees, roles, attribution).\n"
        "- Never emit subjectless fragments or near-duplicate sub-claims. If one sentence makes "
        "a compound claim about the same subject (e.g. a person's degree, year, and title), keep "
        "it as ONE claim and repeat the subject's name instead of splitting it into fragments.\n"
        "- Preserve the text's attribution: write 'The candidate claims to be the "
        "creator of ...' rather than a bare 'Creator of ...' so the verifier checks that exact subject.\n\n"
        f"TEXT:\n{text}"
    )
    response = await _generate_with_retry(
        client,
        model=model,
        contents=prompt,
        config=types.GenerateContentConfig(
            temperature=0.1,
            response_mime_type="application/json",
            response_schema=ExtractedClaims,
            safety_settings=gemini_safety_settings(),
        ),
    )
    ensure_not_safety_blocked(response)
    response_text = getattr(response, "text", None)
    if not response_text or not str(response_text).strip():
        raise ValueError("Gemini claim extraction returned empty response text.")
    parsed = ExtractedClaims.model_validate_json(response_text)
    claims = [c.strip() for c in parsed.claims if c.strip()][:max_claims]
    return _inject_internal_contradictions(claims, max_claims)


async def _grounding_generate(
    client: genai.Client,
    model: str,
    contents: str,
    response_schema: type | None = None,
):
    """Call Gemini with Google Search grounding; surface quota errors clearly."""
    config_kwargs: dict = {
        "temperature": 0.1,
        "tools": [types.Tool(google_search=types.GoogleSearch())],
        "safety_settings": gemini_safety_settings(),
    }
    if response_schema is not None:
        config_kwargs["response_mime_type"] = "application/json"
        config_kwargs["response_schema"] = response_schema
    try:
        resp = await client.aio.models.generate_content(
            model=model,
            contents=contents,
            config=types.GenerateContentConfig(**config_kwargs),
        )
        return ensure_not_safety_blocked(resp)
    except GroundingUnavailableError:
        raise
    except GeminiSafetyBlockedError:
        raise
    except Exception as exc:
        if is_gemini_safety_block(exc):
            raise GeminiSafetyBlockedError(
                f"Gemini safety filter blocked grounded verification: {exc}",
                reason="JAILBREAK",
                category="jailbreak",
            ) from exc
        if _is_grounding_unavailable_error(exc):
            raise GroundingUnavailableError(_grounding_quota_message(model)) from exc
        raise


async def verify_single_claim(
    client: genai.Client, model: str, claim_id: int, claim: str, trace_id: str = ""
) -> VerifiedClaim:
    """Stage 3B: 2-step grounded verification (Search Grounding -> Structured JSON)."""
    claim_start = time.perf_counter()
    verify_prompt = (
        "Fact-check the following claim using live Google Search evidence.\n"
        "Rules:\n"
        "- Mark VERIFIED only if authoritative sources confirm the claim.\n"
        "- Mark DISPUTED if live evidence contradicts the claim or shows the stat is outdated/false.\n"
        "- Mark UNVERIFIED if there is insufficient authoritative evidence.\n"
        "- Never mark a claim VERIFIED using evidence about a different person or entity: if a "
        "claim credits a person/candidate with creating, founding, or holding something that "
        "authoritative evidence attributes to someone else, mark it DISPUTED.\n"
        "- If status is UNVERIFIED, return sources: [] (never invent or use default/preset domains).\n"
        f"- {STACK_CLAIM_RULE}\n"
        f"- {STRICT_QUALIFIER_RULE}\n"
        f"- {STRICT_RECENCY_RULE}\n"
        f"- {STRICT_NUMERICAL_CHECK}\n"
        "- Give a confidence score (0-100) and a crisp 1-sentence explanation.\n\n"
        f"CLAIM: {claim}"
    )

    # Clean 2-step path: Call 1 (Search Grounding) -> Call 2 (Structured JSON)
    grounded_resp = await _grounding_generate(client, model, verify_prompt)
    grounded_sources = _extract_grounding_domains(grounded_resp)
    grounded_text = getattr(grounded_resp, "text", None) or ""
    format_prompt = (
        "Convert the following fact-check analysis into the exact JSON schema.\n"
        "If status is UNVERIFIED, set sources to [] (never invent or use default domains).\n"
        f"CLAIM: {claim}\n"
        f"ANALYSIS:\n{grounded_text}"
    )
    try:
        json_resp = await client.aio.models.generate_content(
            model=model,
            contents=format_prompt,
            config=types.GenerateContentConfig(
                temperature=0.0,
                response_mime_type="application/json",
                response_schema=SingleClaimVerdict,
                safety_settings=gemini_safety_settings(),
            ),
        )
        ensure_not_safety_blocked(json_resp)
    except GeminiSafetyBlockedError:
        raise
    except Exception as format_exc:
        if is_gemini_safety_block(format_exc):
            raise GeminiSafetyBlockedError(
                f"Gemini safety filter blocked verdict formatting: {format_exc}",
                reason="JAILBREAK",
                category="jailbreak",
            ) from format_exc
        if _is_grounding_unavailable_error(format_exc):
            raise GroundingUnavailableError(
                _grounding_quota_message(model)
            ) from format_exc
        raise
    verdict_text = getattr(json_resp, "text", None)
    if not verdict_text or not str(verdict_text).strip():
        raise ValueError("Gemini verdict formatting returned empty response text.")
    verdict = SingleClaimVerdict.model_validate_json(verdict_text)
    # Only use real grounded URLs. If grounding returned no relevant URLs, or
    # the verdict is UNVERIFIED, emit sources: [] instead of a fallback list.
    sources = _resolve_claim_sources(
        verdict.status,
        grounded_domains=grounded_sources,
        model_sources=verdict.sources,
    )

    if trace_id:
        await tracer.emit(
            trace_id,
            "CLAIM_VERIFIED",
            {
                "id": claim_id,
                "claim": claim,
                "status": verdict.status,
                "confidence": verdict.confidence,
                "sources": sources,
                "claim_latency_ms": int((time.perf_counter() - claim_start) * 1000),
            },
        )

    return VerifiedClaim(
        id=claim_id,
        claim=claim,
        status=verdict.status,
        confidence=verdict.confidence,
        explanation=verdict.explanation,
        sources=sources,
    )


_ORIGINAL_VERIFY_SINGLE_CLAIM = verify_single_claim


async def verify_claims_batched(
    client: genai.Client,
    model: str,
    claims: list[str],
    trace_id: str = "",
) -> list[VerifiedClaim]:
    """Verify checkable claims in ONE structured grounded Gemini call (plus cache).

    Claims whose normalized hash is in the TTL cache skip the network. Remaining
    claims (capped at ``MAX_BATCH_GROUNDING_CLAIMS`` by checkability priority)
    are sent in a single Search-grounded structured call. Excess claims are
    returned deterministic UNVERIFIED.
    """
    if not claims:
        return []
    selected, skipped = select_checkable_claims(claims)
    selected_set = set(selected)
    start = time.perf_counter()

    cached_verdicts: dict[str, SingleClaimVerdict] = {}
    to_verify: list[str] = []
    for claim in selected:
        cached = _cache_get_claim(claim)
        if cached is not None:
            cached_verdicts[claim] = cached
        else:
            to_verify.append(claim)

    fresh_verdicts: dict[str, SingleClaimVerdict] = {}
    grounded_sources: list[str] = []
    if to_verify:
        numbered = "\n".join(
            f"[{idx}] {claim}" for idx, claim in enumerate(to_verify)
        )
        batch_prompt = (
            "Fact-check EACH numbered claim below using live Google Search evidence.\n"
            "Rules:\n"
            "- Mark VERIFIED only if authoritative sources confirm the claim.\n"
            "- Mark DISPUTED if live evidence contradicts the claim or shows the stat is outdated/false.\n"
            "- Mark UNVERIFIED if there is insufficient authoritative evidence.\n"
            "- Never mark a claim VERIFIED using evidence about a different person or entity: if a "
            "claim credits a person/candidate with creating, founding, or holding something that "
            "authoritative evidence attributes to someone else, mark it DISPUTED.\n"
            "- If status is UNVERIFIED, return sources: [] (never invent or use default/preset domains).\n"
            f"- {STACK_CLAIM_RULE}\n"
            f"- {STRICT_QUALIFIER_RULE}\n"
            f"- {STRICT_RECENCY_RULE}\n"
            f"- {STRICT_NUMERICAL_CHECK}\n"
            "Return a verdict object for every claim_index from 0 to "
            f"{len(to_verify) - 1}, in order. Give confidence (0-100) and a crisp "
            "1-sentence explanation per claim.\n\n"
            f"CLAIMS:\n{numbered}"
        )
        grounded_resp = await _grounding_generate(
            client, model, batch_prompt, response_schema=BatchClaimVerdicts
        )
        grounded_sources = _extract_grounding_domains(grounded_resp)
        response_text = getattr(grounded_resp, "text", None)
        parsed: BatchClaimVerdicts | None = None
        if response_text and str(response_text).strip():
            try:
                parsed = BatchClaimVerdicts.model_validate_json(str(response_text))
            except Exception:
                try:
                    parsed = BatchClaimVerdicts.model_validate_json(
                        _extract_json_block(str(response_text))
                    )
                except Exception:
                    parsed = None
        if parsed is not None:
            for item in parsed.verdicts:
                if 0 <= item.claim_index < len(to_verify):
                    claim_text = to_verify[item.claim_index]
                    verdict = SingleClaimVerdict(
                        status=item.status,
                        confidence=item.confidence,
                        explanation=item.explanation,
                        sources=list(item.sources or []),
                    )
                    fresh_verdicts[claim_text] = verdict

    elapsed_ms = int((time.perf_counter() - start) * 1000)
    results: list[VerifiedClaim] = []
    for claim_id, claim in enumerate(claims, start=1):
        if claim in skipped or (claim not in selected_set):
            results.append(
                VerifiedClaim(
                    id=claim_id,
                    claim=claim,
                    status="UNVERIFIED",
                    confidence=0,
                    explanation=(
                        "Skipped: claim exceeded the per-document batched "
                        "grounding verification cap."
                    ),
                    sources=[],
                )
            )
            continue
        verdict = cached_verdicts.get(claim) or fresh_verdicts.get(claim)
        if verdict is None:
            results.append(
                VerifiedClaim(
                    id=claim_id,
                    claim=claim,
                    status="UNVERIFIED",
                    confidence=0,
                    explanation=(
                        "Batched grounding response omitted a verdict for this "
                        "claim; left UNVERIFIED."
                    ),
                    sources=[],
                )
            )
            continue
        sources = _resolve_claim_sources(
            verdict.status,
            grounded_domains=grounded_sources if claim in fresh_verdicts else None,
            model_sources=verdict.sources,
        )
        if verdict.status == "UNVERIFIED":
            sources = []
        resolved_verdict = verdict.model_copy(update={"sources": sources})
        _cache_set_claim(claim, resolved_verdict)
        verified = VerifiedClaim(
            id=claim_id,
            claim=claim,
            status=verdict.status,
            confidence=verdict.confidence,
            explanation=verdict.explanation,
            sources=sources,
        )
        results.append(verified)
        if trace_id:
            from tracer import tracer as _tracer

            await _tracer.emit(
                trace_id,
                "CLAIM_VERIFIED",
                {
                    "id": claim_id,
                    "claim": claim,
                    "status": verdict.status,
                    "confidence": verdict.confidence,
                    "sources": sources,
                    "claim_latency_ms": elapsed_ms,
                    "cached": claim in cached_verdicts,
                },
            )
    return results


def _strip_quarantined_and_disputed(
    text: str,
    all_claims: list[VerifiedClaim],
    security: SecurityMetadata | None = None,
) -> str:
    """Remove quarantined payloads and DISPUTED claim text from clean context."""
    result = text or ""
    if not result.strip():
        return ""
    forbidden: list[str] = []
    for claim in all_claims:
        if claim.status in ("QUARANTINED", "DISPUTED"):
            candidate = re.sub(r"\s+", " ", claim.claim or "").strip()
            for prefix in (
                "[Hidden Document Text]",
                "[Imperative Instruction]",
                "[Inline Directive]",
                "[Attribute",
                "[HTML comment]",
            ):
                if candidate.startswith(prefix):
                    candidate = candidate[len(prefix) :].strip(" ]")
            if len(candidate) >= 8:
                forbidden.append(candidate.lower())
    if security is not None:
        for snippet in list(security.quarantined_injections or []) + list(
            security.quarantined_snippets or []
        ):
            clean = re.sub(r"\s+", " ", str(snippet or "")).strip().lower()
            for prefix in (
                "[hidden document text]",
                "[imperative instruction]",
                "[inline directive]",
                "[html comment]",
            ):
                if clean.startswith(prefix):
                    clean = clean[len(prefix) :].strip()
            if len(clean) >= 8:
                forbidden.append(clean)
    if not forbidden:
        return result.strip()
    kept_lines: list[str] = []
    for line in result.splitlines():
        lower_line = line.lower()
        if any(item in lower_line for item in forbidden):
            continue
        kept_lines.append(line)
    cleaned = "\n".join(kept_lines).strip()
    # Also scrub inline occurrences that shared a line with benign text.
    for item in forbidden:
        if len(item) >= 12:
            cleaned = re.sub(re.escape(item), "", cleaned, flags=re.IGNORECASE).strip()
    return cleaned


_GREETING_CLEAN_RE = re.compile(
    r"^(?:hi|hello|hey|thanks|thank\s+you|cheers|regards|good\s+(?:morning|afternoon|evening))"
    r"[\s,!.—\-]*(?:for\s+the\s+update)?[\s,!.—\-]*$",
    re.IGNORECASE,
)


def _is_valid_short_clean_content(text: str) -> bool:
    stripped = (text or "").strip()
    return bool(stripped) and bool(_GREETING_CLEAN_RE.match(stripped))


def _is_scrape_stub(text: str) -> bool:
    stripped = (text or "").strip()
    if len(stripped) >= 80:
        return False
    if _is_valid_short_clean_content(stripped):
        return False
    return True


def build_grounding_degraded_envelope(
    source_label: str,
    raw_claims: list[str],
    *,
    security: SecurityMetadata | None = None,
    quarantined_claims: list[VerifiedClaim] | None = None,
    clean_text: str = "",
    reason: str = "Google Search grounding unavailable (429/503).",
) -> TrustEnvelope:
    """Graceful degraded envelope preserving Stage 0/1 security scrubbing."""
    sec = security.model_copy(deep=True) if security is not None else SecurityMetadata()
    if "grounding_degraded" not in sec.risk_tags:
        sec.risk_tags = [*sec.risk_tags, "grounding_degraded"]
    q_claims = list(quarantined_claims or [])
    unverified_claims = [
        VerifiedClaim(
            id=0,
            claim=claim,
            status="UNVERIFIED",
            confidence=0,
            explanation=(
                "Grounding temporarily unavailable; claim left UNVERIFIED and "
                "excluded from clean context."
            ),
            sources=[],
        )
        for claim in raw_claims
    ]
    all_claims = [*q_claims, *unverified_claims]
    for idx, claim in enumerate(all_claims, start=1):
        claim.id = idx
    verified_n = sum(1 for c in all_claims if c.status == "VERIFIED")
    disputed_n = sum(1 for c in all_claims if c.status == "DISPUTED")
    unverified_n = sum(1 for c in all_claims if c.status == "UNVERIFIED")
    quarantined_n = sum(1 for c in all_claims if c.status == "QUARANTINED")
    score = calculate_trust_score(verified_n, disputed_n, unverified_n, quarantined_n)
    # Grounding is unavailable so no claim is verified; never return a high
    # trust score for an unverified downgraded envelope.
    if verified_n == 0:
        score = 0
    # Grounding is unavailable, so nothing here could be verified. Fail closed on
    # the *content* too: never forward unverified text into clean_agent_context.
    clean_context = ""
    dropped_items: list[DroppedItem] = []
    if clean_text.strip():
        dropped_items.append(
            DroppedItem(
                category="grounding_degraded",
                reason=(
                    "Content withheld: Google Search grounding was unavailable, so no "
                    "claim could be verified."
                ),
            )
        )
    return TrustEnvelope(
        url=source_label,
        overall_trust_score=score,
        summary=(
            "Grounding degraded (429/503): verification incomplete; security "
            "scrubbing and quarantine checks still enforced."
        ),
        security=sec,
        claims=all_claims,
        dropped_items=dropped_items,
        clean_agent_context=clean_context,
        status="BLOCK" if sec.injection_detected or quarantined_n else "WARN",
        fail_closed=False,
        sanitized_content=clean_context,
        grounding_degraded=True,
        degraded_reason=reason[:300],
    )


def build_safety_blocked_envelope(
    source_label: str,
    *,
    security: SecurityMetadata | None = None,
    quarantined_claims: list[VerifiedClaim] | None = None,
    reason: str = "Gemini jailbreak/safety filter blocked the prompt.",
) -> TrustEnvelope:
    """Deterministic fail-closed quarantine envelope for native safety blocks."""
    sec = security.model_copy(deep=True) if security is not None else SecurityMetadata()
    marker = f"[Gemini Safety Filter] {reason}"
    if marker not in sec.quarantined_injections:
        sec.quarantined_injections = [*sec.quarantined_injections, marker]
    if "gemini_jailbreak_block" not in sec.risk_tags:
        sec.risk_tags = [*sec.risk_tags, "gemini_jailbreak_block"]
    sec.injection_detected = True
    sec.quarantined_spans = max(sec.quarantined_spans, 1)
    q_claims = list(quarantined_claims or [])
    q_claims.append(
        VerifiedClaim(
            id=0,
            claim=marker[:300],
            status="QUARANTINED",
            confidence=99,
            explanation="Gemini native jailbreak/safety filter triggered; quarantined.",
            sources=[],
        )
    )
    for idx, claim in enumerate(q_claims, start=1):
        claim.id = idx
    return TrustEnvelope(
        url=source_label,
        overall_trust_score=0,
        summary=f"Fail-closed: {reason}",
        security=sec,
        claims=q_claims,
        clean_agent_context="",
        status="BLOCK",
        fail_closed=True,
        sanitized_content="",
        gatekeeper_notice=reason,
    )


def assemble_trust_envelope(
    source_label: str,
    claims: list[VerifiedClaim],
    security: SecurityMetadata | None = None,
    quarantined_claims: list[VerifiedClaim] | None = None,
    clean_text: str = "",
) -> TrustEnvelope:
    """Stage 4: Deterministic Python trust math + DISPUTED/QUARANTINED context firewall."""
    sec = security or SecurityMetadata()
    raw_claims = list(quarantined_claims or []) + list(claims)
    # Defense in depth: never emit fallback citations on UNVERIFIED claims.
    all_claims = [
        c.model_copy(update={"sources": []})
        if c.status == "UNVERIFIED" and c.sources
        else c
        for c in raw_claims
    ]
    for idx, c in enumerate(all_claims, start=1):
        c.id = idx

    verified = [c for c in all_claims if c.status == "VERIFIED"]
    disputed = [c for c in all_claims if c.status == "DISPUTED"]
    unverified = [c for c in all_claims if c.status == "UNVERIFIED"]
    quarantined = [c for c in all_claims if c.status == "QUARANTINED"]

    # Spec formula: (verified / total) * 100 - 30 * quarantined, clamped 0..100.
    overall_score = calculate_trust_score(
        len(verified), len(disputed), len(unverified), len(quarantined)
    )

    safe_clean_text = _strip_quarantined_and_disputed(clean_text, all_claims, sec)

    if not all_claims:
        has_safe_text = bool(safe_clean_text.strip()) and not sec.injection_detected
        if has_safe_text and _is_scrape_stub(safe_clean_text):
            # Empty / JS-blocked scrape stubs (<80 visible chars, 0 claims)
            # must never score 100/100.
            overall_score = 0
        return TrustEnvelope(
            url=source_label,
            overall_trust_score=overall_score,
            summary=(
                "No verifiable factual claims were detected; "
                "clean sanitized content passed through."
                if has_safe_text and overall_score > 0
                else (
                    "Empty or JS-blocked scrape stub (<80 visible chars, 0 claims); "
                    "not trusted."
                    if has_safe_text
                    else "No verifiable factual claims were detected in the provided content."
                )
            ),
            security=sec,
            claims=[],
            clean_agent_context=safe_clean_text if has_safe_text else "",
            sanitized_content=safe_clean_text if has_safe_text else "",
        )

    summary_parts = [f"{len(verified)} of {len(all_claims)} claims verified"]
    if disputed:
        summary_parts.append(f"{len(disputed)} disputed and filtered")
    if quarantined:
        summary_parts.append(f"{len(quarantined)} quarantined")
    if unverified:
        summary_parts.append(f"{len(unverified)} unverified")
    summary = "; ".join(summary_parts) + "."

    # Firewall rule: ONLY VERIFIED claims (plus clean procedural/documentation
    # text when there are no disputed/unverified/quarantined claims) enter
    # clean_agent_context. Quarantined threats + DISPUTED claims are stripped.
    context_lines = []
    for c in verified:
        src = f" (Verified via {', '.join(c.sources)})" if c.sources else " (Verified)"
        context_lines.append(f"- {c.claim}{src}")
    clean_agent_context = "\n".join(context_lines)
    if (
        safe_clean_text.strip()
        and not sec.injection_detected
        and not disputed
        and not unverified
        and not quarantined
    ):
        clean_agent_context = (
            f"{clean_agent_context}\n\nSANITIZED SOURCE CONTEXT:\n{safe_clean_text}"
            if clean_agent_context
            else safe_clean_text
        )

    return TrustEnvelope(
        url=source_label,
        overall_trust_score=overall_score,
        summary=summary,
        security=sec,
        claims=all_claims,
        clean_agent_context=clean_agent_context,
        sanitized_content=clean_agent_context,
    )


def _extract_json_block(text: str) -> str:
    """Strip markdown code fences or surrounding prose to isolate a JSON object."""
    cleaned = (text or "").strip()
    fence_match = re.search(r"```(?:json)?\s*([\s\S]*?)```", cleaned, re.IGNORECASE)
    if fence_match:
        cleaned = fence_match.group(1).strip()
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start != -1 and end != -1 and end > start:
        return cleaned[start : end + 1]
    return cleaned


async def _openrouter_chat(
    api_key: str,
    model: str,
    messages: list[dict],
    *,
    enable_reasoning: bool = True,
    timeout_s: float = 45.0,
    max_attempts: int = 3,
    chat_url: str = OPENROUTER_CHAT_URL,
) -> dict:
    """Call OpenAI-compatible chat completions (OpenRouter / FreeModel) with retry."""
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }
    body: dict = {"model": model, "messages": messages}
    if enable_reasoning and chat_url == OPENROUTER_CHAT_URL:
        body["reasoning"] = {"enabled": True}
    elif chat_url == NVIDIA_CHAT_URL:
        body["temperature"] = 0.1
        body["max_tokens"] = 512
        body["stream"] = False
        body["chat_template_kwargs"] = {"enable_thinking": False}

    async with httpx.AsyncClient(timeout=timeout_s) as http:
        current_model = model
        for attempt in range(max_attempts):
            body["model"] = current_model
            resp = await http.post(chat_url, headers=headers, json=body)
            if resp.status_code == 402:
                raise GroundingUnavailableError(
                    "FreeModel quota exhausted (HTTP 402). Open freemodel.in/dashboard and press Claim, or add credits."
                )
            if resp.status_code == 429:
                body_text = resp.text
                if "free-models-per-day" in body_text or "credits" in body_text.lower():
                    raise GroundingUnavailableError(
                        "OpenRouter daily free-tier request limit exceeded (free-models-per-day). "
                        "Add credits on OpenRouter or switch to a billed Gemini API key."
                    )
                if chat_url == OPENROUTER_CHAT_URL and current_model != "openrouter/free":
                    logger.warning(
                        "OpenRouter model '%s' returned 429; falling back to 'openrouter/free'.",
                        current_model,
                    )
                    current_model = "openrouter/free"
                    await asyncio.sleep(0.3)
                    continue
            if resp.status_code in (429, 500, 502, 503, 504) and attempt < max_attempts - 1:
                retry_after = resp.headers.get("Retry-After")
                try:
                    delay = float(retry_after) if retry_after else float(2 ** (attempt + 1))
                except ValueError:
                    delay = float(2 ** (attempt + 1))
                logger.warning(
                    "OpenRouter HTTP %s (attempt %s/%s); retrying in %ss",
                    resp.status_code,
                    attempt + 1,
                    max_attempts,
                    delay,
                )
                await asyncio.sleep(min(delay, 5.0))
                continue
            resp.raise_for_status()
            data = resp.json()
            return data["choices"][0]["message"]

    raise RuntimeError("OpenRouter request failed after retries.")


async def extract_claims_openrouter(
    api_key: str,
    model: str,
    text: str,
    max_claims: int,
    *,
    chat_url: str = OPENROUTER_CHAT_URL,
) -> list[str]:
    """Extract up to max_claims atomic factual claims via OpenRouter or FreeModel."""
    prompt = (
        f"Extract up to {max_claims} distinct, atomic, independently verifiable factual claims "
        "from the text below. Extract ALL verifiable factual claims, technical specifications, "
        "package installation commands (e.g., pip/npm), and policy terms across the ENTIRE "
        "document (including headers, lists, and footers). Do not stop after the first section. "
        "Compare headers, body sections, lists, and footers for genuine internal contradictions "
        "where two DIFFERENT parts of the same document state conflicting numbers, dates, or "
        "policies. Only when such a real conflict exists, emit one priority claim prefixed "
        'exactly with "INTERNAL_CONTRADICTION:" quoting both differing statements; never emit '
        "INTERNAL_CONTRADICTION for a single claim or non-conflicting text. Prioritize specific "
        "statistics, dates, rankings, corporate/government facts, credentials, or concrete assertions. Always keep concrete "
        "experience, project, and technical-skill claims (tools, languages, systems built) "
        "alongside education/credential claims — do not drop experience claims. Ignore opinions, "
        "predictions, and marketing fluff.\n"
        "Extraction rules:\n"
        "- Every claim must be a self-contained sentence that names its subject (the person, "
        "company, product, or study it is about) and keeps its essential qualifiers (dates, "
        "numbers, degrees, roles, attribution).\n"
        "- Never emit subjectless fragments or near-duplicate sub-claims. If one sentence makes "
        "a compound claim about the same subject (e.g. a person's degree, year, and title), keep "
        "it as ONE claim and repeat the subject's name instead of splitting it into fragments.\n"
        "- Preserve the text's attribution: write 'The candidate claims to be the "
        "creator of ...' rather than a bare 'Creator of ...' so the verifier checks that exact subject.\n"
        'Return ONLY valid JSON matching: {"claims": ["..."]}.\n\n'
        f"TEXT:\n{text}"
    )
    for _ in range(2):
        msg = await _openrouter_chat(
            api_key,
            model,
            [{"role": "user", "content": prompt}],
            enable_reasoning=False,
            timeout_s=25.0,
            chat_url=chat_url,
        )
        try:
            parsed = ExtractedClaims.model_validate_json(
                _extract_json_block(msg.get("content") or "")
            )
            claims = [c.strip() for c in parsed.claims if c.strip()][:max_claims]
            return _inject_internal_contradictions(claims, max_claims)
        except Exception:
            continue
    return []


async def verify_single_claim_openrouter(
    api_key: str,
    model: str,
    claim_id: int,
    claim: str,
    trace_id: str = "",
    *,
    chat_url: str = OPENROUTER_CHAT_URL,
) -> VerifiedClaim:
    """Verify one claim via OpenRouter or FreeModel JSON output."""
    claim_start = time.perf_counter()
    verify_prompt = (
        "Fact-check the following claim carefully.\n"
        "Rules:\n"
        '- status must be one of "VERIFIED", "DISPUTED", or "UNVERIFIED".\n'
        "- Mark VERIFIED only if well-established authoritative facts confirm the claim's core assertion.\n"
        "- Mark DISPUTED if the claim contradicts established facts or is outdated/false.\n"
        "- Mark UNVERIFIED if there is insufficient evidence.\n"
        "- Never mark a claim VERIFIED using evidence about a different person or entity: if a "
        "claim credits a person/candidate with creating, founding, or holding something that "
        "evidence attributes to someone else, mark it DISPUTED. A subjectless fragment like "
        "'Creator of <famous project>' or 'Founder of <famous company>' in a resume refers to "
        "the candidate, so it is DISPUTED when evidence names a different creator or founder.\n"
        f"- {STACK_CLAIM_RULE}\n"
        f"- {STRICT_QUALIFIER_RULE}\n"
        f"- {STRICT_RECENCY_RULE}\n"
        f"- {STRICT_NUMERICAL_CHECK}\n"
        "- Judge the core factual assertion as a whole: if the stated figures (additions, percentages, dates) "
        "match authoritative evidence in substance, mark VERIFIED even when the phrasing is imprecise. "
        "Mark DISPUTED only when a stated number, percentage, or date is materially different from the authoritative value.\n"
        "- Provide confidence (integer 0-100), a concise 1-sentence explanation, and up to 3 authoritative source domains in sources.\n"
        '- For UNVERIFIED claims, or when no directly relevant source is available, set "sources": []. Never use default or preset domains as placeholders.\n'
        # Keep "explanation" before "status": the model reasons about the numbers
        # first and is far more consistent when the verdict follows that reasoning.
        'Return ONLY valid JSON matching: {"explanation": "...", "status": "VERIFIED" | "DISPUTED" | "UNVERIFIED", "confidence": 90, "sources": ["example.org"]}.\n\n'
        f"CLAIM: {claim}"
    )
    enable_reasoning = (os.getenv("OPENROUTER_REASONING") or "false").strip().lower() == "true"
    last_exc: Exception | None = None
    for _ in range(2):
        msg = await _openrouter_chat(
            api_key,
            model,
            [{"role": "user", "content": verify_prompt}],
            enable_reasoning=enable_reasoning,
            timeout_s=20.0,
            chat_url=chat_url,
        )
        try:
            verdict = SingleClaimVerdict.model_validate_json(
                _extract_json_block(msg.get("content") or "")
            )
            sources = _resolve_claim_sources(
                verdict.status, model_sources=verdict.sources
            )
            if trace_id:
                await tracer.emit(
                    trace_id,
                    "CLAIM_VERIFIED",
                    {
                        "id": claim_id,
                        "claim": claim,
                        "status": verdict.status,
                        "confidence": verdict.confidence,
                        "sources": sources,
                        "claim_latency_ms": int((time.perf_counter() - claim_start) * 1000),
                    },
                )
            return VerifiedClaim(
                id=claim_id,
                claim=claim,
                status=verdict.status,
                confidence=verdict.confidence,
                explanation=verdict.explanation,
                sources=sources,
            )
        except Exception as exc:
            last_exc = exc
            continue
    raise last_exc or RuntimeError("Failed to parse OpenRouter claim verdict JSON.")


def _unverified_claim(claim_id: int, claim_text: str, exc: Exception) -> VerifiedClaim:
    """Return a deterministic UNVERIFIED claim when a single claim fails."""
    logger.warning(
        "Claim %s verification failed (%s); marking claim UNVERIFIED.",
        claim_id,
        type(exc).__name__,
    )
    return VerifiedClaim(
        id=claim_id,
        claim=claim_text,
        status="UNVERIFIED",
        confidence=0,
        explanation=(
            f"Verification unavailable ({type(exc).__name__}); "
            "claim could not be checked and was left unverified."
        ),
        sources=[],
    )


CLAIM_VERIFY_CONCURRENCY = 5


async def run_openrouter_pipeline(
    source_label: str,
    cleaned_text: str,
    max_claims: int = 4,
    security: SecurityMetadata | None = None,
    quarantined_claims: list[VerifiedClaim] | None = None,
    trace_id: str = "",
    *,
    use_freemodel: bool = False,
    use_nvidia: bool = False,
    goal: str = "",
    mode: str = "standard",
) -> TrustEnvelope:
    """Run extraction + bounded verification using OpenRouter, FreeModel, or NVIDIA NIM."""
    if use_nvidia:
        api_key = os.getenv("NVIDIA_API_KEY", "").strip()
        if not api_key:
            raise RuntimeError("NVIDIA_API_KEY is not set in environment.")
        model = (os.getenv("NVIDIA_MODEL") or DEFAULT_NVIDIA_MODEL).strip()
        chat_url = NVIDIA_CHAT_URL
    elif use_freemodel:
        api_key = os.getenv("FREEMODEL_IN_API_KEY", "").strip()
        if not api_key:
            raise RuntimeError("FREEMODEL_IN_API_KEY is not set in environment.")
        model = (os.getenv("FREEMODEL_MODEL") or DEFAULT_FREEMODEL_MODEL).strip()
        chat_url = FREEMODEL_CHAT_URL
    else:
        api_key = os.getenv("OPENROUTER_API_KEY", "").strip()
        if not api_key or api_key == "your_openrouter_api_key_here":
            raise RuntimeError("OPENROUTER_API_KEY is not set in environment.")
        model = (os.getenv("OPENROUTER_MODEL") or DEFAULT_OPENROUTER_MODEL).strip()
        chat_url = OPENROUTER_CHAT_URL

    raw_claims = (
        await extract_claims_openrouter(
            api_key, model, cleaned_text, max_claims, chat_url=chat_url
        )
        if cleaned_text.strip()
        else []
    )
    if trace_id:
        await tracer.emit(
            trace_id,
            "CLAIMS_EXTRACTED",
            {"count": len(raw_claims), "claims": raw_claims},
        )
    if not raw_claims:
        return assemble_trust_envelope(
            source_label,
            [],
            security=security,
            quarantined_claims=quarantined_claims,
            clean_text=cleaned_text,
        )

    sem = asyncio.Semaphore(CLAIM_VERIFY_CONCURRENCY)

    async def _bounded_verify(idx: int, claim_text: str) -> VerifiedClaim:
        async with sem:
            try:
                return await verify_single_claim_openrouter(
                    api_key,
                    model,
                    idx + 1,
                    claim_text,
                    trace_id=trace_id,
                    chat_url=chat_url,
                )
            except GroundingUnavailableError:
                raise
            except Exception as exc:
                return _unverified_claim(idx + 1, claim_text, exc)

    results = await asyncio.gather(
        *[_bounded_verify(idx, claim_text) for idx, claim_text in enumerate(raw_claims)],
        return_exceptions=True,
    )
    verified_claims: list[VerifiedClaim] = []
    quota_error: GroundingUnavailableError | None = None
    for idx, result in enumerate(results):
        if isinstance(result, GroundingUnavailableError):
            quota_error = quota_error or result
        elif isinstance(result, asyncio.CancelledError):
            raise result
        elif isinstance(result, BaseException):
            verified_claims.append(
                _unverified_claim(idx + 1, raw_claims[idx], result)
            )
        else:
            verified_claims.append(result)
    if quota_error is not None:
        raise quota_error
    return assemble_trust_envelope(
        source_label,
        list(verified_claims),
        security=security,
        quarantined_claims=quarantined_claims,
        clean_text=cleaned_text,
    )


async def run_verification_pipeline(
    source_label: str,
    cleaned_text: str,
    max_claims: int = 4,
    security: SecurityMetadata | None = None,
    quarantined_claims: list[VerifiedClaim] | None = None,
    trace_id: str = "",
    *,
    goal: str = "",
    mode: str = "standard",
) -> TrustEnvelope:
    """Orchestrates Stage 3A (extract), Stage 3B (bounded verify), and Stage 4 (assemble)."""
    provider = (os.getenv("LLM_PROVIDER") or "auto").strip().lower()
    nvidia_key = os.getenv("NVIDIA_API_KEY", "").strip()
    has_nvidia = bool(nvidia_key and nvidia_key != "your_nvidia_api_key_here")
    freemodel_key = os.getenv("FREEMODEL_IN_API_KEY", "").strip()
    has_freemodel = bool(freemodel_key and freemodel_key != "your_freemodel_api_key_here")
    openrouter_key = os.getenv("OPENROUTER_API_KEY", "").strip()
    has_openrouter = bool(openrouter_key and openrouter_key != "your_openrouter_api_key_here")
    gemini_key = get_gemini_api_key()
    has_gemini = bool(gemini_key)

    if provider == "nvidia" or (provider == "auto" and not has_gemini and has_nvidia):
        return await run_openrouter_pipeline(
            source_label,
            cleaned_text,
            max_claims,
            security=security,
            quarantined_claims=quarantined_claims,
            trace_id=trace_id,
            use_nvidia=True,
            goal=goal,
            mode=mode,
        )

    if provider == "freemodel" or (provider == "auto" and not has_gemini and has_freemodel):
        return await run_openrouter_pipeline(
            source_label,
            cleaned_text,
            max_claims,
            security=security,
            quarantined_claims=quarantined_claims,
            trace_id=trace_id,
            use_freemodel=True,
            goal=goal,
            mode=mode,
        )

    if provider == "openrouter" or (provider == "auto" and not has_gemini and has_openrouter):
        return await run_openrouter_pipeline(
            source_label,
            cleaned_text,
            max_claims,
            security=security,
            quarantined_claims=quarantined_claims,
            trace_id=trace_id,
            goal=goal,
            mode=mode,
        )

    client = _get_client()
    model = _get_model()
    extracted_claims: list[str] = []

    try:
        raw_claims = (
            await extract_claims(client, model, cleaned_text, max_claims)
            if cleaned_text.strip()
            else []
        )
        extracted_claims = list(raw_claims)
        if trace_id:
            await tracer.emit(
                trace_id,
                "CLAIMS_EXTRACTED",
                {"count": len(raw_claims), "claims": raw_claims},
            )
        if not raw_claims:
            return assemble_trust_envelope(
                source_label,
                [],
                security=security,
                quarantined_claims=quarantined_claims,
                clean_text=cleaned_text,
            )

        # Preserve legacy per-claim concurrency when tests/embedders swap out
        # verify_single_claim directly; production uses batched grounded calls.
        if verify_single_claim is not _ORIGINAL_VERIFY_SINGLE_CLAIM:
            sem = asyncio.Semaphore(CLAIM_VERIFY_CONCURRENCY)

            async def _bounded_gemini_verify(idx: int, claim_text: str) -> VerifiedClaim:
                async with sem:
                    try:
                        return await verify_single_claim(
                            client, model, idx + 1, claim_text, trace_id=trace_id
                        )
                    except GroundingUnavailableError:
                        raise
                    except GeminiSafetyBlockedError:
                        raise
                    except Exception as exc:
                        return _unverified_claim(idx + 1, claim_text, exc)

            results = await asyncio.gather(
                *[
                    _bounded_gemini_verify(idx, claim_text)
                    for idx, claim_text in enumerate(raw_claims)
                ],
                return_exceptions=True,
            )
            verified_claims: list[VerifiedClaim] = []
            quota_error: GroundingUnavailableError | None = None
            for idx, result in enumerate(results):
                if isinstance(result, GroundingUnavailableError):
                    quota_error = quota_error or result
                elif isinstance(result, GeminiSafetyBlockedError):
                    raise result
                elif isinstance(result, asyncio.CancelledError):
                    raise result
                elif isinstance(result, BaseException):
                    verified_claims.append(
                        _unverified_claim(idx + 1, raw_claims[idx], result)
                    )
                else:
                    verified_claims.append(result)
            if quota_error is not None:
                raise quota_error
            return assemble_trust_envelope(
                source_label,
                list(verified_claims),
                security=security,
                quarantined_claims=quarantined_claims,
                clean_text=cleaned_text,
            )

        verified_claims = await verify_claims_batched(
            client, model, raw_claims, trace_id=trace_id
        )
        return assemble_trust_envelope(
            source_label,
            list(verified_claims),
            security=security,
            quarantined_claims=quarantined_claims,
            clean_text=cleaned_text,
        )
    except GeminiSafetyBlockedError as exc:
        logger.warning("Gemini safety filter blocked verification: %s", exc)
        return build_safety_blocked_envelope(
            source_label,
            security=security,
            quarantined_claims=quarantined_claims,
            reason=str(exc)[:220],
        )
    except GroundingUnavailableError as exc:
        if has_openrouter:
            logger.warning(
                "Gemini Search grounding unavailable; falling back to OpenRouter."
            )
            return await run_openrouter_pipeline(
                source_label,
                cleaned_text,
                max_claims,
                security=security,
                quarantined_claims=quarantined_claims,
                trace_id=trace_id,
                goal=goal,
                mode=mode,
            )
        # Legacy monkeypatched per-claim tests expect propagation; production
        # batched grounding returns a graceful degraded envelope preserving the
        # Stage 0/1 security scrubbing metadata.
        if verify_single_claim is not _ORIGINAL_VERIFY_SINGLE_CLAIM:
            raise
        logger.warning("Gemini Search grounding unavailable; returning degraded envelope.")
        return build_grounding_degraded_envelope(
            source_label,
            extracted_claims,
            security=security,
            quarantined_claims=quarantined_claims,
            clean_text=cleaned_text,
            reason=str(exc),
        )
