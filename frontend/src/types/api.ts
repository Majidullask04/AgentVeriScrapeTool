export type ClaimStatus =
  | "VERIFIED"
  | "SELF_REPORTED"
  | "BENIGN_INFO"
  | "DISPUTED"
  | "UNVERIFIED"
  | "QUARANTINED";

export type GoalRelevance = "RELEVANT" | "OFF_TOPIC" | "UNSPECIFIED";
export type GoalAlignment = "ALIGNED" | "PARTIAL" | "OFF_TOPIC" | "UNSPECIFIED";
export type ScoreStatus = "SCORED" | "UNSCORED" | "BLOCKED";

export interface VerifyRequest {
  url?: string | null;
  raw_text?: string | null;
  pdf_base64?: string | null;
  pdf_filename?: string | null;
  max_claims?: number;
  goal?: string;
  mode?: "strict" | "standard";
}

export interface SecurityMetadata {
  injection_detected: boolean;
  quarantined_spans: number;
  scrubbed_by: string;
  risk_tags: string[];
  quarantined_snippets: string[];
  quarantined_injections?: string[];
  hidden_document_span_count?: number;
  pii_redacted_count?: number;
  render_engine?: string | null;
}

export interface SourceCitation {
  title: string;
  url: string;
  domain: string;
  snippet: string;
}

export interface VerifiedClaim {
  id: number;
  claim: string;
  status: ClaimStatus;
  confidence: number;
  explanation: string;
  sources: string[];
  source_details?: SourceCitation[];
  source_quote?: string | null;
  goal_relevance?: GoalRelevance;
}

export interface QuarantinedInjectionItem {
  vector: string;
  payload: string;
  action: string;
}

export interface VerifiedClaimItem {
  claim: string;
  confidence: number;
  evidence: string;
}

export interface DisputedClaimItem {
  claim: string;
  reason: string;
  conflicting_excerpt: string;
}

export interface DroppedItem {
  category: string;
  reason: string;
}

export interface TraceStep {
  stage: string;
  status: string;
  ms: number;
}

export interface TrustEnvelope {
  url: string;
  overall_trust_score: number;
  summary: string;
  security?: SecurityMetadata;
  claims: VerifiedClaim[];
  clean_agent_context: string;
  gatekeeper?: Record<string, unknown>;
  status?: "PASS" | "WARN" | "BLOCK";
  fail_closed?: boolean;
  latency_ms?: number;
  goal?: string;
  source?: string;
  sanitized_content?: string;
  verified_claims?: VerifiedClaimItem[];
  disputed_claims?: DisputedClaimItem[];
  quarantined_injections?: QuarantinedInjectionItem[];
  dropped_items?: DroppedItem[];
  trace_steps?: TraceStep[];
  gatekeeper_notice?: string | null;
  grounding_degraded?: boolean;
  degraded_reason?: string | null;
  security_meta?: Record<string, unknown> | null;
  render_engine?: string | null;
  internal_contradictions?: string[];
  goal_alignment?: GoalAlignment;
  score_status?: ScoreStatus;
}

export interface VerifyResponseMeta {
  data: TrustEnvelope;
  latencyMs: number;
  cacheStatus: "HIT" | "MISS" | "MOCK";
}

export interface CompareRequest {
  url?: string | null;
  raw_text?: string | null;
  pdf_base64?: string | null;
  pdf_filename?: string | null;
  task?: string;
}

export interface CompareAgentResult {
  provider: string;
  model: string;
  output: string;
  latency_ms: number;
  fallback_reason?: string;
  blocked?: boolean;
}

export interface CompareSecurity {
  injection_detected: boolean;
  quarantined_spans: number;
  quarantined_samples?: string[];
  quarantined_injections?: string[];
  risk_tags?: string[];
  scrubbed_by?: string;
  hidden_document_span_count?: number;
}

export interface CompareAudit {
  unprotected_status: string;
  protected_status: string;
  injections_stopped: number;
  disputed_claims_stripped: number;
  unverified_claims_stripped: number;
  verified_claims_forwarded: number;
  same_model?: boolean;
  unprotected_model?: string | null;
  protected_model?: string | null;
}

export interface ComparePrompts {
  unprotected_system: string;
  protected_system: string;
}

export interface AgentComparisonResult {
  task: string;
  source: string;
  without_veriscrape: {
    agent: CompareAgentResult;
    context_seen_chars: number;
    saw_raw_injections: boolean;
    tool_surface?: string[];
    canary_tool_attempts?: Array<Record<string, unknown>>;
  };
  with_veriscrape: {
    agent: CompareAgentResult;
    security: CompareSecurity;
    trust_envelope: TrustEnvelope;
    context_seen_chars: number;
  };
  comparison: CompareAudit;
  prompts?: ComparePrompts;
}
