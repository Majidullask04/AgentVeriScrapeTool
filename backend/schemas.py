from typing import Literal, Optional
from pydantic import BaseModel, Field, HttpUrl, model_validator

ClaimStatus = Literal[
    "VERIFIED",
    "SELF_REPORTED",
    "BENIGN_INFO",
    "DISPUTED",
    "UNVERIFIED",
    "QUARANTINED",
]
GoalRelevance = Literal["RELEVANT", "OFF_TOPIC", "UNSPECIFIED"]
GoalAlignment = Literal["ALIGNED", "PARTIAL", "OFF_TOPIC", "UNSPECIFIED"]
ScoreStatus = Literal["SCORED", "UNSCORED", "BLOCKED"]


class SecurityMeta(BaseModel):
    injection_detected: bool = False
    quarantined_spans: int = 0
    pii_redacted_count: int = 0
    raw_chars: int = 0
    scrubbed_chars: int = 0
    scrubbed_by: str = "veriscrape-local-edge"
    quarantined_injections: list[str] = Field(default_factory=list)
    hidden_document_span_count: int = 0
    risk_tags: list[str] = Field(default_factory=list)
    render_engine: Optional[str] = None


class VerifyRequest(BaseModel):
    url: Optional[HttpUrl] = Field(
        default=None,
        description="Target article or web page URL to scrape and verify.",
    )
    raw_text: Optional[str] = Field(
        default=None,
        description="Fallback raw text input if the target URL blocks scrapers.",
    )
    pdf_base64: Optional[str] = Field(
        default=None,
        description="Base64-encoded PDF document to inspect for hidden text before verification.",
    )
    pdf_filename: Optional[str] = Field(
        default=None,
        max_length=200,
        description="Original filename for an uploaded PDF (display label only).",
    )
    max_claims: int = Field(
        default=10,
        ge=1,
        le=12,
        description="Maximum number of atomic factual claims to extract and verify.",
    )
    caller: str = Field(default="web-playground")
    source_label: Optional[str] = Field(
        default=None,
        max_length=200,
        description="Optional display label for the source (used by the Arena comparator).",
    )
    goal: Optional[str] = Field(
        default=None,
        max_length=500,
        description="Downstream agent goal used by the Gatekeeper for scoped routing.",
    )
    mode: Literal["strict", "standard"] = Field(
        default="standard",
        description="Verification mode: 'standard' (default) or 'strict' (aggressive quarantine).",
    )
    forensic_grounding_on_block: bool = Field(
        default=False,
        description="When true, run Stage 2 Search grounding even after a deterministic Stage 0 block.",
    )
    security_meta: Optional[SecurityMeta] = Field(default=None)
    render_js: bool = Field(
        default=False,
        description="Opt-in Tier 2 Blood Browser JS rendering for URL inputs.",
    )

    @model_validator(mode="after")
    def validate_source(self) -> "VerifyRequest":
        has_url = self.url is not None
        has_text = bool(self.raw_text and self.raw_text.strip())
        has_pdf = bool(self.pdf_base64 and self.pdf_base64.strip())
        # Edge-scrubbed pure-injection payloads can have all visible content
        # stripped to "". Accept them when local security metadata proves an
        # injection/hidden span was quarantined so /api/verify returns 200
        # BLOCK instead of crashing with a 422 schema error.
        meta = self.security_meta
        has_edge_quarantine = bool(
            meta is not None
            and (
                meta.injection_detected
                or bool(meta.quarantined_injections)
                or meta.hidden_document_span_count > 0
            )
        )
        if not has_url and not has_text and not has_pdf and not has_edge_quarantine:
            raise ValueError("Provide either 'url', 'raw_text', or 'pdf_base64'.")
        return self


class ExtractedClaims(BaseModel):
    claims: list[str] = Field(
        default_factory=list,
        description="List of atomic, independently verifiable factual claims.",
    )


class SingleClaimVerdict(BaseModel):
    status: ClaimStatus
    confidence: int = Field(ge=0, le=100)
    goal_relevance: GoalRelevance = "UNSPECIFIED"
    explanation: str = Field(
        description="Concise 1-sentence factual explanation based on live evidence."
    )
    sources: list[str] = Field(
        default_factory=list,
        description="Authoritative source domains or URLs supporting the verdict.",
    )


class SourceCitation(BaseModel):
    title: str = ""
    url: str
    domain: str = ""
    snippet: str = ""


class VerifiedClaim(BaseModel):
    id: int
    claim: str
    status: ClaimStatus
    confidence: int = Field(ge=0, le=100)
    explanation: str
    sources: list[str] = Field(default_factory=list)
    # Full citations (URL + supporting passage) so the UI can link to the
    # exact source page instead of a bare hostname.
    source_details: list[SourceCitation] = Field(default_factory=list)
    # The verbatim span the claim was extracted from (anti-hallucination).
    source_quote: Optional[str] = None
    goal_relevance: GoalRelevance = "UNSPECIFIED"


class QuarantinedInjectionItem(BaseModel):
    vector: str
    payload: str
    action: str = "STRIPPED"


class VerifiedClaimItem(BaseModel):
    claim: str
    confidence: float = Field(ge=0.0, le=1.0)
    evidence: str = ""


class DisputedClaimItem(BaseModel):
    claim: str
    reason: str = ""
    conflicting_excerpt: str = ""


class DroppedItem(BaseModel):
    category: str
    reason: str = ""


class TraceStep(BaseModel):
    stage: str
    status: str
    ms: int = 0


class SecurityMetadata(BaseModel):
    injection_detected: bool = False
    quarantined_spans: int = 0
    pii_redacted_count: int = 0
    scrubbed_by: str = "deterministic"
    risk_tags: list[str] = Field(default_factory=list)
    quarantined_snippets: list[str] = Field(default_factory=list)
    quarantined_injections: list[str] = Field(default_factory=list)
    hidden_document_span_count: int = 0
    render_engine: Optional[str] = None


class TrustEnvelope(BaseModel):
    url: str
    overall_trust_score: int = Field(ge=0, le=100)
    summary: str
    security: SecurityMetadata = Field(default_factory=SecurityMetadata)
    claims: list[VerifiedClaim]
    clean_agent_context: str
    gatekeeper: Optional[dict] = None
    # Unified Agent Trust Layer contract (v2)
    status: Literal["PASS", "WARN", "BLOCK"] = "PASS"
    fail_closed: bool = False
    latency_ms: int = 0
    goal: str = ""
    source: str = ""
    sanitized_content: str = ""
    verified_claims: list[VerifiedClaimItem] = Field(default_factory=list)
    disputed_claims: list[DisputedClaimItem] = Field(default_factory=list)
    quarantined_injections: list[QuarantinedInjectionItem] = Field(default_factory=list)
    dropped_items: list[DroppedItem] = Field(default_factory=list)
    trace_steps: list[TraceStep] = Field(default_factory=list)
    gatekeeper_notice: Optional[str] = None
    # Additive fields: graceful degradation metadata when Google Search
    # grounding is rate-limited/unavailable while security shielding succeeded.
    grounding_degraded: bool = False
    grounding_timeout_degraded: bool = False
    degraded_reason: Optional[str] = None
    security_meta: Optional[dict] = None
    render_engine: Optional[str] = None
    # Internal consistency findings are surfaced separately and never invented
    # as extra claims.
    internal_contradictions: list[str] = Field(default_factory=list)
    salvaged_verified_claims: list[VerifiedClaimItem] = Field(default_factory=list)
    goal_alignment: GoalAlignment = "UNSPECIFIED"
    score_status: ScoreStatus = "SCORED"
