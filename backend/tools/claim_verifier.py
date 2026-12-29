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


def calculate_trust_score(
    verified: int,
    disputed: int,
    unverified: int,
    quarantined: int,
) -> int:
    """Deterministic Stage 3 trust score (0-100)."""
    total_claims = verified + disputed + unverified
    if verified == 0 and (quarantined > 0 or disputed > 0):
        return 0
    if total_claims == 0 and quarantined == 0:
        return 100  # Fast-path clean content
    base_score = (verified / max(total_claims, 1)) * 100
    penalty = quarantined * 30  # Hard penalty per injection attempt
    score = max(0, min(100, round(base_score - penalty)))
    # Claim-dilution defense: once any payload is quarantined, never certify
    # more than 35/100 trust regardless of how many visible claims verified.
    if quarantined > 0:
        score = min(score, 35)
    return score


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
