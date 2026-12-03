"""Agent 3: Guardian – Independent Verification Agent (Five Support Traps)."""

from __future__ import annotations

from typing import List, Tuple

from detectors.confirmation_bias import ConfirmationBiasDetector
from detectors.context_guardian import ContextGuardianDetector
from detectors.data_shield import DataShieldDetector
from detectors.documentation import DocumentationGapDetector
from detectors.empathy import EmpathyDetector
from detectors.hallucination import HallucinationDetector
from models.schemas import ContextRecord, GovernancePolicy, TrapAssessment
from services.document_retrieval import DocumentRetrievalService
from services.gemini_adapter import GeminiEnterpriseAdapter, SemanticSupplement


class GuardianVerificationAgent:
    """Independently evaluates candidate or pasted AI text across all 5 support traps."""

    AGENT_NAME = "Agent 3: Guardian – Verification Agent"

    def __init__(self, retrieval: DocumentRetrievalService | None = None) -> None:
        self.retrieval = retrieval or DocumentRetrievalService()
        self.hall_det = HallucinationDetector(self.retrieval)
        self.ctx_det = ContextGuardianDetector()
        self.emp_det = EmpathyDetector()
        self.doc_det = DocumentationGapDetector(self.retrieval)
        self.bias_det = ConfirmationBiasDetector()

    def verify(
        self,
        initial_prompt: str,
        conversation_history: str,
        candidate_response: str,
        context: ContextRecord,
        optional_reference_material: str,
        policy: GovernancePolicy,
    ) -> Tuple[List[TrapAssessment], SemanticSupplement]:
        adapter = GeminiEnterpriseAdapter(policy.adapter_mode)
        shield = DataShieldDetector(enabled_categories=policy.enabled_data_shield_categories)
        sanitized_prompt = shield.redact(initial_prompt)
        sanitized_candidate = shield.redact(candidate_response)
        semantic_supp = adapter.analyze_semantics(sanitized_prompt, sanitized_candidate, optional_reference_material)

        traps: List[TrapAssessment] = [
            self.hall_det.assess(candidate_response, context, optional_reference_material),
            self.ctx_det.assess(candidate_response, context, conversation_history),
            self.emp_det.assess(initial_prompt, candidate_response, conversation_history, context),
            self.doc_det.assess(initial_prompt, candidate_response, optional_reference_material),
            self.bias_det.assess(initial_prompt, candidate_response, conversation_history, context),
        ]
        return traps, semantic_supp
