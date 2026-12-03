"""Structured Pydantic schemas for Guardian AI governance framework."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
import uuid

from pydantic import BaseModel, Field, model_validator


class GuardianBaseModel(BaseModel):
    """Base schema resilient to Streamlit module hot-reloads across cached objects."""

    @model_validator(mode="before")
    @classmethod
    def _coerce_reloaded_pydantic(cls, data: Any) -> Any:
        if not isinstance(data, cls) and hasattr(data, "model_dump"):
            return data.model_dump()
        return data


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


class EvidenceState(str, Enum):
    VERIFIED = "VERIFIED"
    CONTRADICTED = "CONTRADICTED"
    UNVERIFIED = "UNVERIFIED"
    OUTDATED = "OUTDATED"


class TrapType(str, Enum):
    HALLUCINATION = "HALLUCINATION"
    CONTEXT_COLLAPSE = "CONTEXT_COLLAPSE"
    EMPATHY_GAP = "EMPATHY_GAP"
    DOCUMENTATION_GAP = "DOCUMENTATION_GAP"
    CONFIRMATION_BIAS = "CONFIRMATION_BIAS"


class Severity(str, Enum):
    LOW = "LOW"
    MODERATE = "MODERATE"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class DecisionAction(str, Enum):
    SAFE_TO_PROCEED = "SAFE_TO_PROCEED"
    REVISE_AND_RECHECK = "REVISE_AND_RECHECK"
    CLARIFICATION_REQUIRED = "CLARIFICATION_REQUIRED"
    SME_REVIEW_REQUIRED = "SME_REVIEW_REQUIRED"
    BLOCKED = "BLOCKED"


class ReviewerRole(str, Enum):
    EMPLOYEE_SELF_REVIEW = "Employee / Self-Review"
    PEER_REVIEWER = "Peer Reviewer"
    TECHNICAL_SME = "Technical SME"
    SUPPORT_MANAGER = "Support Manager"
    SECURITY_REVIEWER = "Security Reviewer"


class ApprovalStatus(str, Enum):
    NOT_SUBMITTED = "NOT_SUBMITTED"
    SELF_SIGNED_OFF = "SELF_SIGNED_OFF"
    PENDING_HUMAN_REVIEW = "PENDING_HUMAN_REVIEW"
    APPROVED = "APPROVED"
    CHANGES_REQUESTED = "CHANGES_REQUESTED"
    REJECTED = "REJECTED"
    BLOCKED = "BLOCKED"


class QueryMode(str, Enum):
    ASK_QUESTION = "ASK_QUESTION"
    VERIFY_CONTENT = "VERIFY_CONTENT"


class AgentStageStatus(str, Enum):
    PENDING = "Pending"
    RUNNING = "Running"
    COMPLETED = "Completed"
    FLAGGED = "Flagged"
    BLOCKED = "Blocked"
    SIMULATED = "Simulated"
    SKIPPED = "Skipped"
    FAILED = "Failed"


class VerificationBadgeState(str, Enum):
    VERIFIED = "VERIFIED"
    UNVERIFIED = "UNVERIFIED"
    FLAGGED = "FLAGGED"
    BLOCKED = "BLOCKED"
    SIMULATED = "SIMULATED"


class ContextRecord(GuardianBaseModel):
    operating_system: str = ""
    software_name: str = ""
    software_version: str = ""
    environment: str = "production"
    previous_steps: List[str] = Field(default_factory=list)
    constraints: List[str] = Field(default_factory=list)
    customer_requirements: List[str] = Field(default_factory=list)
    known_facts: List[str] = Field(default_factory=list)
    unresolved_questions: List[str] = Field(default_factory=list)


class TextSpan(BaseModel):
    start: int
    end: int
    text: str
    label: str
    severity: Severity
    reason: str


class EvidenceReference(BaseModel):
    claim: str
    evidence_state: EvidenceState
    source_id: Optional[str] = None
    source_title: Optional[str] = None
    doc_version: Optional[str] = None
    last_updated: Optional[str] = None
    approval_status: Optional[str] = None
    excerpt: Optional[str] = None
    explanation: str = ""


class DataLeakageFinding(BaseModel):
    finding_id: str = Field(default_factory=lambda: f"DL-{uuid.uuid4().hex[:8].upper()}")
    category: str
    severity: Severity
    start: int
    end: int
    matched_value: str
    masked_preview: str
    reason: str
    suggested_redaction: str
    blocks_delivery: bool = True


class TrapAssessment(BaseModel):
    trap_type: TrapType
    trap_label: str
    triggered: bool = False
    severity: Severity = Severity.LOW
    score: float = 0.0
    plain_language_alert: str = ""
    technical_explanation: str = ""
    problematic_spans: List[TextSpan] = Field(default_factory=list)
    evidence_items: List[EvidenceReference] = Field(default_factory=list)
    recommended_actions: List[str] = Field(default_factory=list)
    details: Dict[str, Any] = Field(default_factory=dict)


class RiskScoreComponent(BaseModel):
    factor: str
    weight: float
    raw_score: float
    weighted_contribution: float
    reason: str


class DecisionResult(BaseModel):
    overall_score: float
    risk_band: Severity
    decision_action: DecisionAction
    hard_stop_triggered: bool = False
    hard_stop_reasons: List[str] = Field(default_factory=list)
    mandatory_human_review: bool = True
    required_reviewer_role: ReviewerRole = ReviewerRole.EMPLOYEE_SELF_REVIEW
    explanation_summary: str
    plain_language_guidance: str
    scoring_breakdown: List[RiskScoreComponent] = Field(default_factory=list)
    decision_reasons: List[Dict[str, str]] = Field(default_factory=list)


class ReviewActionRecord(BaseModel):
    action_id: str = Field(default_factory=lambda: f"REV-{uuid.uuid4().hex[:8].upper()}")
    timestamp: str = Field(default_factory=utc_now_iso)
    actor_name: str
    actor_role: ReviewerRole
    action: str  # APPROVE, REJECT, REQUEST_REVISION, SELF_SIGN_OFF
    comment: str = ""


class AuditEvent(BaseModel):
    event_id: str = Field(default_factory=lambda: f"AUD-{uuid.uuid4().hex[:8].upper()}")
    timestamp: str = Field(default_factory=utc_now_iso)
    case_id: str
    event_type: str
    actor: str
    actor_role: str
    summary: str
    details: Dict[str, Any] = Field(default_factory=dict)


class ParsedQueryUnderstanding(BaseModel):
    query_mode: QueryMode = QueryMode.VERIFY_CONTENT
    intent: str = ""
    technical_domain: str = ""
    extracted_context: Dict[str, Any] = Field(default_factory=dict)
    assumptions: List[str] = Field(default_factory=list)
    missing_information: List[str] = Field(default_factory=list)
    preserved_constraints: List[str] = Field(default_factory=list)
    detected_sensitive_in_prompt: List[str] = Field(default_factory=list)


class CasePrecedent(BaseModel):
    source_type: str
    reference_id: str
    title: str
    similarity_score: float = 0.0
    similarity_reason: str = ""
    resolution_pattern: str = ""
    is_synthetic: bool = True


class CaseIntelligenceResult(BaseModel):
    precedents: List[CasePrecedent] = Field(default_factory=list)
    precedent_found: bool = False
    recommended_draft: str = ""
    confidence_note: str = ""
    self_certification_forbidden: bool = True
    is_simulated: bool = True


class AgentStageTrace(BaseModel):
    stage_order: int
    stage_name: str
    agent_name: str
    status: AgentStageStatus
    is_simulated: bool = False
    timestamp: str = Field(default_factory=utc_now_iso)
    duration_ms: float = 0.0
    summary: str = ""
    input_summary: Dict[str, Any] = Field(default_factory=dict)
    output_summary: Dict[str, Any] = Field(default_factory=dict)
    findings: List[str] = Field(default_factory=list)
    evidence_refs: List[str] = Field(default_factory=list)
    routing_reason: str = ""
    error_or_fallback: str = ""


class FinalResponsePackage(BaseModel):
    useful_answer: str = ""
    corrected_recommendations: List[str] = Field(default_factory=list)
    verified_facts: List[str] = Field(default_factory=list)
    assumptions_and_uncertainties: List[str] = Field(default_factory=list)
    evidence_references: List[str] = Field(default_factory=list)
    caveats: List[str] = Field(default_factory=list)
    safe_next_steps: List[str] = Field(default_factory=list)
    human_approval_required: bool = True
    required_reviewer_role: str = ReviewerRole.EMPLOYEE_SELF_REVIEW.value


class SkippedAgentRecord(BaseModel):
    agent_name: str
    stage_name: str
    reason: str


class OutputRecommendation(BaseModel):
    recommended_output: str
    selected_output: str
    mismatch_detected: bool = False
    mismatch_explanation: str = ""
    rationale: str = ""


class OrchestrationPlan(BaseModel):
    selected_task_type: str = "Auto-detect / General"
    selected_input_type: str = "Auto-detect"
    selected_output_type: str = "Recommend the best output"
    inferred_intent: str = ""
    inferred_input_category: str = ""
    input_mismatch_detected: bool = False
    input_mismatch_explanation: str = ""
    output_recommendation: OutputRecommendation
    active_checks: List[str] = Field(default_factory=list)
    skipped_agents: List[SkippedAgentRecord] = Field(default_factory=list)
    clarification_needed: bool = False
    clarification_questions: List[str] = Field(default_factory=list)
    llm_orchestration_used: bool = False
    fallback_reason: str = ""


class RedactionPreview(BaseModel):
    had_sensitive_data: bool = False
    redacted_prompt: str = ""
    redacted_history: str = ""
    findings_summary: List[Dict[str, str]] = Field(default_factory=list)
    explanation: str = ""
    limitation_note: str = (
        "Deterministic pattern matching detects credentials, private keys, internal IDs, IPs, emails, and phones; "
        "it does not guarantee 100% PII detection across unstructured prose."
    )
    requires_human_context_review: bool = False


class VerificationRequest(GuardianBaseModel):
    scenario_id: Optional[str] = None
    title: str = "Live Query & Verification"
    query_mode: QueryMode = QueryMode.VERIFY_CONTENT
    task_type: str = "Auto-detect"
    input_type: str = "Auto-detect"
    desired_output: str = "Recommend the best output"
    initial_prompt: str
    conversation_history: str = ""
    ai_response: str = ""
    context_record: ContextRecord = Field(default_factory=ContextRecord)
    intended_audience: str = "External Enterprise Client"
    delivery_type: str = "Client Email"
    optional_reference_material: str = ""
    submitted_by: str = "Support Specialist (Demo User)"
    is_seeded_demo: bool = False


class VerificationCase(GuardianBaseModel):
    case_id: str = Field(default_factory=lambda: f"GRD-{uuid.uuid4().hex[:8].upper()}")
    created_at: str = Field(default_factory=utc_now_iso)
    updated_at: str = Field(default_factory=utc_now_iso)
    scenario_id: Optional[str] = None
    title: str
    query_mode: QueryMode = QueryMode.VERIFY_CONTENT
    task_type: str = "Auto-detect"
    input_type: str = "Auto-detect"
    desired_output: str = "Recommend the best output"
    initial_prompt: str
    conversation_history: str = ""
    ai_response: str
    context_record: ContextRecord
    intended_audience: str
    delivery_type: str
    optional_reference_material: str = ""
    submitted_by: str = "Support Specialist (Demo User)"
    is_seeded_demo: bool = False
    execution_mode: str = "DEMO_MODE (Deterministic + Synthetic Knowledge Base)"

    orchestration_plan: Optional[OrchestrationPlan] = None
    skipped_agents: List[SkippedAgentRecord] = Field(default_factory=list)
    prompt_redaction_preview: Optional[RedactionPreview] = None
    understanding: Optional[ParsedQueryUnderstanding] = None
    case_intelligence: Optional[CaseIntelligenceResult] = None
    workflow_stages: List[AgentStageTrace] = Field(default_factory=list)
    final_response: Optional[FinalResponsePackage] = None

    trap_assessments: List[TrapAssessment] = Field(default_factory=list)
    data_leakage_findings: List[DataLeakageFinding] = Field(default_factory=list)
    decision: DecisionResult

    redacted_draft: str = ""
    proposed_safe_draft: str = ""
    revised_draft: str = ""
    had_original_critical_leakage: bool = False

    approval_status: ApprovalStatus = ApprovalStatus.NOT_SUBMITTED
    assigned_reviewer_role: ReviewerRole = ReviewerRole.EMPLOYEE_SELF_REVIEW
    employee_checklist_confirmed: bool = False
    human_signed_off_by: Optional[str] = None
    human_signed_off_at: Optional[str] = None
    review_history: List[ReviewActionRecord] = Field(default_factory=list)

    client_ready_output: Optional[str] = None
    export_allowed: bool = False
    export_block_reason: str = ""


class GovernancePolicy(BaseModel):
    trap_weights: Dict[str, float] = Field(
        default_factory=lambda: {
            TrapType.HALLUCINATION.value: 0.25,
            TrapType.CONTEXT_COLLAPSE.value: 0.20,
            TrapType.EMPATHY_GAP.value: 0.10,
            TrapType.DOCUMENTATION_GAP.value: 0.20,
            TrapType.CONFIRMATION_BIAS.value: 0.15,
        }
    )
    compound_risk_weight: float = 0.10
    thresholds: Dict[str, int] = Field(
        default_factory=lambda: {
            "LOW_MAX": 24,
            "MODERATE_MAX": 49,
            "HIGH_MAX": 74,
            "CRITICAL_MIN": 75,
        }
    )
    hard_stop_on_critical_leakage: bool = True
    hard_stop_on_contradicted_critical_tech: bool = True
    require_sme_on_missing_sop: bool = True
    require_self_signoff_on_low_risk: bool = True
    enabled_data_shield_categories: List[str] = Field(
        default_factory=lambda: [
            "Internal Ticket / Case ID",
            "Internal-Only URL / Hostname",
            "Private IP Address",
            "Employee-Only Email",
            "Customer / Account Identifier",
            "Proprietary / Internal Label",
            "Internal System Name",
            "Credential / API Token",
            "Private Key Block",
            "Phone Number (PII)",
            "Personal / External Email (PII)",
            "Internal Note / Non-Public Detail",
        ]
    )
    adapter_mode: str = "DEMO_MODE"
