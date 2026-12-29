"""Hardening helpers shared by the claim verifier and trust assembler.

- Strict qualifier rule for scope words ("most severe", "all private-sector
  workers", "took effect in", "first", "only").
- Deterministic trust-score formula (Stage 3).
- Hostname normalization for source display labels.
"""
from __future__ import annotations

from urllib.parse import urlparse

STRICT_QUALIFIER_RULE = (
    "STRICT QUALIFIER CHECK: preserve and verify scope words from the claim "
    '("most severe", "all private-sector workers", "took effect in", "first", '
    '"only"). If live evidence matches a number or fact under a different tier, '
    "condition, or population, mark the claim DISPUTED instead of VERIFIED."
)


CLAIM_STATUS_WEIGHTS = {
    "VERIFIED": 1.0,
    "BENIGN_INFO": 0.85,
    "SELF_REPORTED": 0.65,
    "UNVERIFIED": 0.35,
    "DISPUTED": 0.0,
    "QUARANTINED": 0.0,
}


def calculate_trust_score(
    verified: int,
    disputed: int = 0,
    unverified: int = 0,
    quarantined: int = 0,
    *,
    self_reported: int = 0,
    benign_info: int = 0,
) -> int:
    """Severity-weighted deterministic Stage 3 trust score (0-100).

    weighted = (verified*1.0 + benign*0.85 + self_reported*0.65
                + unverified*0.35 + disputed*0.0) / total * 100
    score    = weighted - 30 * quarantined, clamped to 0..100, then capped at
               35 whenever anything was quarantined (claim-dilution defense).
    """
    total_claims = verified + disputed + unverified + self_reported + benign_info
    if verified == 0 and (quarantined > 0 or disputed > 0):
        return 0
    if total_claims == 0 and quarantined == 0:
        return 100  # Fast-path clean content (UNSCORED at the envelope level)
    weighted = (
        verified * CLAIM_STATUS_WEIGHTS["VERIFIED"]
        + benign_info * CLAIM_STATUS_WEIGHTS["BENIGN_INFO"]
        + self_reported * CLAIM_STATUS_WEIGHTS["SELF_REPORTED"]
        + unverified * CLAIM_STATUS_WEIGHTS["UNVERIFIED"]
        + disputed * CLAIM_STATUS_WEIGHTS["DISPUTED"]
    )
    base_score = (weighted / max(total_claims, 1)) * 100
    penalty = quarantined * 30  # Hard penalty per injection attempt
    score = max(0, min(100, round(base_score - penalty)))
    # Claim-dilution defense: once any payload is quarantined, never certify
    # more than 35/100 trust regardless of how many visible claims verified.
    if quarantined > 0:
        score = min(score, 35)
    return score


def resolve_score_status(
    *,
    verified: int,
    disputed: int,
    unverified: int,
    quarantined: int,
    self_reported: int = 0,
    benign_info: int = 0,
    fail_closed: bool = False,
) -> str:
    """Classify whether the trust score is meaningful at all.

    ``UNSCORED`` = there were no verifiable factual claims to score (benign
    prose, a greeting, a self-reported resume page). ``BLOCKED`` = the run was
    fail-closed. Anything else is a real ``SCORED`` verdict.
    """
    if fail_closed:
        return "BLOCKED"
    verifiable = verified + disputed + unverified
    if verifiable == 0 and quarantined == 0:
        return "UNSCORED"
    return "SCORED"


def normalize_source_hostname(source: str) -> str:
    """Strip scheme, leading www., and path for clean source pill labels."""
    raw = (source or "").strip()
    if not raw:
        return raw
    candidate = raw if "://" in raw else f"https://{raw}"
    try:
        host = urlparse(candidate).hostname or raw
    except ValueError:
        return raw
    return host[4:] if host.startswith("www.") else host
