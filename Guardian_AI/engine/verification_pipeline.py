"""End-to-end Guardian AI Verification Pipeline & Backend Approval Enforcement."""

from __future__ import annotations

import json
from pathlib import Path
import time
from typing import Any, Dict, List, Optional, Tuple

from agents.orchestrator_agent import AgentOrchestrator
from agents.response_agent import ResponseAgent
from detectors.confirmation_bias import ConfirmationBiasDetector
from detectors.context_guardian import ContextGuardianDetector
from detectors.data_shield import DataShieldDetector
from detectors.documentation import DocumentationGapDetector
from detectors.empathy import EmpathyDetector
from detectors.hallucination import HallucinationDetector
from engine.decision_engine import DecisionEngine
from engine.reviewer_router import ReviewerRouter
from models.schemas import (
    AgentStageStatus,
    AgentStageTrace,
    ApprovalStatus,
    DecisionAction,
    EvidenceState,
    GovernancePolicy,
    ReviewActionRecord,
    ReviewerRole,
    TrapAssessment,
    TrapType,
    VerificationCase,
    VerificationRequest,
    utc_now_iso,
)
from services.audit_service import AuditService
from services.document_retrieval import DocumentRetrievalService
from services.gemini_adapter import GeminiEnterpriseAdapter
from services.storage import StorageService


class ApprovalEnforcementError(PermissionError):
    """Raised when a workflow action attempts to bypass required human review or security blocks."""


class VerificationPipeline:
    """Coordinates detection, decisioning, safe revision, human approval, and export."""

    def __init__(self, storage: Optional[StorageService] = None) -> None:
        self.storage = storage or StorageService()
        self.audit = AuditService(self.storage)
        self.retrieval = DocumentRetrievalService()
        self.policy: GovernancePolicy = self.storage.load_policy()

    def reload_policy(self) -> GovernancePolicy:
        self.policy = self.storage.load_policy()
        return self.policy

    @staticmethod
    def _update_stage(
        case: VerificationCase,
        stage_name: str,
        status: AgentStageStatus,
        summary: str,
    ) -> None:
        for stg in case.workflow_stages:
            if stg.stage_name == stage_name:
                stg.status = status
                stg.summary = summary
                stg.timestamp = utc_now_iso()
                break

    def _run_detectors(
        self,
        initial_prompt: str,
        conversation_history: str,
        candidate_response: str,
        context_record,
        optional_reference_material: str,
    ):
        policy = self.reload_policy()
        data_shield = DataShieldDetector(enabled_categories=policy.enabled_data_shield_categories)
        hall_det = HallucinationDetector(self.retrieval)
        ctx_det = ContextGuardianDetector()
        emp_det = EmpathyDetector()
        doc_det = DocumentationGapDetector(self.retrieval)
        bias_det = ConfirmationBiasDetector()

        data_findings = data_shield.scan(candidate_response)
        redacted_text = data_shield.redact(candidate_response, data_findings)

        traps: List[TrapAssessment] = [
            hall_det.assess(candidate_response, context_record, optional_reference_material),
            ctx_det.assess(candidate_response, context_record, conversation_history),
            emp_det.assess(initial_prompt, candidate_response, conversation_history, context_record),
            doc_det.assess(initial_prompt, candidate_response, optional_reference_material),
            bias_det.assess(initial_prompt, candidate_response, conversation_history, context_record),
        ]

        decision_engine = DecisionEngine(policy)
        decision = decision_engine.decide(traps, data_findings)
        return traps, data_findings, redacted_text, decision, data_shield

    def _build_proposed_safe_draft(
        self,
        original_response: str,
        redacted_text: str,
        traps: List[TrapAssessment],
        context_record,
    ) -> str:
        """Build a transparent, reviewable proposed safe revision without silently inventing technical facts."""
        by_type = {t.trap_type: t for t in traps}
        emp = by_type.get(TrapType.EMPATHY_GAP)
        hall = by_type.get(TrapType.HALLUCINATION)
        ctx = by_type.get(TrapType.CONTEXT_COLLAPSE)
        doc = by_type.get(TrapType.DOCUMENTATION_GAP)
        bias = by_type.get(TrapType.CONFIRMATION_BIAS)

        # Start from redacted text; if empathy gap was triggered, start from redacted empathetic revision
        draft = redacted_text
        if emp and emp.triggered:
            emp_draft = emp.details.get("proposed_empathetic_draft", "")
            if emp_draft:
                # Re-run data shield redaction on the empathetic revision so no sensitive data slips back
                shield = DataShieldDetector(self.policy.enabled_data_shield_categories)
                draft = shield.redact(emp_draft)

        notes: List[str] = []
        if hall and hall.triggered:
            for ev in hall.evidence_items:
                if ev.evidence_state in {EvidenceState.CONTRADICTED, EvidenceState.OUTDATED}:
                    notes.append(f"- [Verify/Replace '{ev.claim}']: {ev.explanation}")
                elif ev.evidence_state == EvidenceState.UNVERIFIED:
                    notes.append(f"- [Unverified Claim '{ev.claim}']: Needs Technical SME verification before client delivery.")

        if ctx and ctx.triggered:
            for c in ctx.details.get("conflicts", []):
                notes.append(f"- [Context Fix Required]: {c['detail']}")

        if doc and doc.triggered:
            notes.append(
                "- [Documentation Gap]: Removed/flagged unverified SOP or org references; cite only approved SOPs or escalate to SME."
            )

        if bias and bias.triggered:
            alts = bias.details.get("alternative_hypotheses", [])
            alt_lines = "; ".join(
                f"{a['hypothesis']} (Test: {a['distinguishing_test']})" for a in alts
            )
            notes.append(
                f"- [Evidence-Led Framing Required]: Separate observed facts from initial assumption. Alternative candidates (unproven): {alt_lines}"
            )

        if not notes:
            return draft

        return (
            f"{draft}\n\n"
            f"--- GUARDIAN AI REVIEW NOTES (REMOVE BEFORE FINAL CLIENT SEND) ---\n"
            + "\n".join(notes)
        )

    def run_verification(self, request: VerificationRequest) -> VerificationCase:
        """Execute full 6-agent workflow on a live query or pasted AI response."""
        policy = self.reload_policy()
        adapter = GeminiEnterpriseAdapter(policy.adapter_mode)
        adapter_status = adapter.get_status()

        orchestrator = AgentOrchestrator(self.storage, self.retrieval)
        orch_out = orchestrator.execute(request, policy)

        orchestration_plan = orch_out["orchestration_plan"]
        skipped_agents = orch_out["skipped_agents"]
        prompt_redaction_preview = orch_out["prompt_redaction_preview"]
        understanding = orch_out["understanding"]
        enriched_ctx = orch_out["enriched_ctx"]
        case_intel = orch_out["case_intel"]
        candidate_text = orch_out["candidate_text"]
        traps = orch_out["traps"]
        data_findings = orch_out["data_findings"]
        redacted_text = orch_out["redacted_text"]
        decision = orch_out["decision"]
        stages: List[AgentStageTrace] = orch_out["stages"]

        proposed_safe = self._build_proposed_safe_draft(
            candidate_text,
            redacted_text,
            traps,
            enriched_ctx,
        )

        t_resp0 = time.perf_counter()
        response_agent = ResponseAgent()
        final_resp = response_agent.build_final_response(
            initial_prompt=request.initial_prompt,
            candidate_response=candidate_text,
            redacted_response=redacted_text,
            proposed_safe_draft=proposed_safe,
            understanding=understanding,
            case_intel=case_intel,
            traps=traps,
            data_findings=data_findings,
            decision=decision,
            context=enriched_ctx,
            orchestration_plan=orchestration_plan,
        )
        t_resp1 = time.perf_counter()

        stages.append(
            AgentStageTrace(
                stage_order=8,
                stage_name="Final Response",
                agent_name=response_agent.AGENT_NAME,
                status=AgentStageStatus.BLOCKED if decision.decision_action == DecisionAction.BLOCKED else AgentStageStatus.COMPLETED,
                is_simulated=False,
                timestamp=utc_now_iso(),
                duration_ms=round((t_resp1 - t_resp0) * 1000.0, 2),
                summary=(
                    f"Generated structured answer with {len(final_resp.verified_facts)} verified fact(s), "
                    f"{len(final_resp.corrected_recommendations)} correction(s), and {len(final_resp.caveats)} caveat(s)."
                ),
                input_summary={"decision": decision.decision_action.value},
                output_summary={
                    "verified_facts": len(final_resp.verified_facts),
                    "uncertainties": len(final_resp.assumptions_and_uncertainties),
                    "human_approval_required": final_resp.human_approval_required,
                },
                findings=final_resp.corrected_recommendations or final_resp.safe_next_steps,
                evidence_refs=final_resp.evidence_references,
            )
        )

        initial_approval = (
            ApprovalStatus.BLOCKED
            if decision.decision_action == DecisionAction.BLOCKED
            else ApprovalStatus.NOT_SUBMITTED
        )

        case = VerificationCase(
            scenario_id=request.scenario_id,
            title=request.title,
            query_mode=understanding.query_mode,
            task_type=request.task_type,
            input_type=request.input_type,
            desired_output=request.desired_output,
            initial_prompt=request.initial_prompt,
            conversation_history=request.conversation_history,
            ai_response=candidate_text,
            context_record=enriched_ctx,
            intended_audience=request.intended_audience,
            delivery_type=request.delivery_type,
            optional_reference_material=request.optional_reference_material,
            submitted_by=request.submitted_by,
            is_seeded_demo=request.is_seeded_demo,
            execution_mode=f"{adapter_status['active_mode']} (Deterministic + Synthetic KB)",
            orchestration_plan=orchestration_plan,
            skipped_agents=skipped_agents,
            prompt_redaction_preview=prompt_redaction_preview,
            understanding=understanding,
            case_intelligence=case_intel,
            workflow_stages=stages,
            final_response=final_resp,
            trap_assessments=traps,
            data_leakage_findings=data_findings,
            decision=decision,
            redacted_draft=redacted_text,
            proposed_safe_draft=proposed_safe,
            revised_draft=redacted_text if data_findings else (final_resp.useful_answer if understanding.query_mode.value == "ASK_QUESTION" else candidate_text),
            had_original_critical_leakage=any(f.blocks_delivery for f in data_findings),
            approval_status=initial_approval,
            assigned_reviewer_role=decision.required_reviewer_role,
            export_allowed=False,
            export_block_reason="Human verification / sign-off has not been completed yet.",
        )

        self.storage.save_case(case)

        self.audit.log(
            case_id=case.case_id,
            event_type="VERIFICATION_STARTED",
            actor=request.submitted_by,
            actor_role="Requester",
            summary=f"Started verification for '{case.title}' ({case.delivery_type}).",
        )

        ev_count = sum(len(t.evidence_items) for t in traps)
        self.audit.log(
            case_id=case.case_id,
            event_type="EVIDENCE_RETRIEVED",
            actor="Guardian Retrieval Engine",
            actor_role="System",
            summary=f"Evaluated {ev_count} evidence reference(s) from approved synthetic knowledge base.",
        )

        triggered_names = [t.trap_type.value for t in traps if t.triggered]
        self.audit.log(
            case_id=case.case_id,
            event_type="RISKS_DETECTED",
            actor="Guardian Decision Engine",
            actor_role="System",
            summary=(
                f"Risk {decision.overall_score}/100 ({decision.risk_band.value}) -> {decision.decision_action.value}. "
                f"Traps triggered: {', '.join(triggered_names) or 'None'}."
            ),
            details={"score": decision.overall_score, "action": decision.decision_action.value},
        )

        if data_findings:
            self.audit.log(
                case_id=case.case_id,
                event_type="DATA_LEAKAGE_DETECTED",
                actor="Guardian Data Shield",
                actor_role="System",
                summary=f"Hard-stop triggered: {len(data_findings)} sensitive data finding(s) detected.",
                details={"categories": [f.category for f in data_findings]},
            )

        return case

    def apply_revision_and_reverify(
        self,
        case_id: str,
        revised_text: str,
        actor_name: str = "Support Specialist (Demo User)",
    ) -> VerificationCase:
        """Update the revised draft and re-run detectors so approval evaluates the revised content."""
        case = self.storage.get_case(case_id)
        if not case:
            raise KeyError(f"Case '{case_id}' not found.")

        traps, data_findings, redacted_text, new_decision, _ = self._run_detectors(
            case.initial_prompt,
            case.conversation_history,
            revised_text,
            case.context_record,
            case.optional_reference_material,
        )

        # Preserve awareness of original leaked sensitive values during export check
        case.revised_draft = revised_text
        case.redacted_draft = redacted_text
        case.trap_assessments = traps
        case.data_leakage_findings = data_findings
        if case.had_original_critical_leakage and not data_findings and new_decision.required_reviewer_role == ReviewerRole.EMPLOYEE_SELF_REVIEW:
            new_decision.required_reviewer_role = ReviewerRole.SECURITY_REVIEWER
            new_decision.decision_action = DecisionAction.SME_REVIEW_REQUIRED
            new_decision.mandatory_human_review = True
            new_decision.plain_language_guidance = (
                "Sensitive data has been redacted from the draft. Because the original AI output contained "
                "critical internal/sensitive data, Security Reviewer sign-off is required before client delivery."
            )
        case.decision = new_decision
        case.assigned_reviewer_role = new_decision.required_reviewer_role
        case.updated_at = utc_now_iso()
        case.client_ready_output = None
        case.export_allowed = False
        case.employee_checklist_confirmed = False
        case.human_signed_off_by = None
        case.human_signed_off_at = None

        if new_decision.decision_action == DecisionAction.BLOCKED:
            case.approval_status = ApprovalStatus.BLOCKED
            case.export_block_reason = new_decision.plain_language_guidance
        else:
            case.approval_status = ApprovalStatus.NOT_SUBMITTED
            case.export_block_reason = "Revision saved and re-verified; awaiting required human sign-off/approval."

        self._update_stage(
            case,
            "Risk Assessment",
            AgentStageStatus.BLOCKED if new_decision.decision_action == DecisionAction.BLOCKED else AgentStageStatus.COMPLETED,
            new_decision.explanation_summary,
        )
        self._update_stage(
            case,
            "Data Shield",
            AgentStageStatus.BLOCKED if data_findings else AgentStageStatus.COMPLETED,
            "Sensitive data remains in revised draft." if data_findings else "Revised draft cleared Data Shield.",
        )
        self._update_stage(
            case,
            "Human Review",
            AgentStageStatus.BLOCKED if new_decision.decision_action == DecisionAction.BLOCKED else AgentStageStatus.PENDING,
            f"Awaiting human verification ({new_decision.required_reviewer_role.value}).",
        )

        self.storage.save_case(case)
        self.audit.log(
            case_id=case.case_id,
            event_type="CONTENT_REVISED",
            actor=actor_name,
            actor_role="Author",
            summary=f"Draft revised and re-verified: new score {new_decision.overall_score}/100 ({new_decision.decision_action.value}).",
        )
        return case

    def confirm_employee_self_signoff(
        self,
        case_id: str,
        actor_name: str,
        checklist_confirmed: bool,
    ) -> VerificationCase:
        """Complete low-risk employee sign-off. Strictly blocked for non-low-risk or unredacted cases."""
        case = self.storage.get_case(case_id)
        if not case:
            raise KeyError(f"Case '{case_id}' not found.")

        if not checklist_confirmed:
            raise ApprovalEnforcementError("Employee verification checklist must be confirmed before sign-off.")

        if not actor_name.strip() or actor_name.strip().lower() in {"ai", "guardian ai", "system", "bot"}:
            raise ApprovalEnforcementError("A valid human actor name is required for sign-off.")

        if case.decision.decision_action != DecisionAction.SAFE_TO_PROCEED or case.decision.required_reviewer_role != ReviewerRole.EMPLOYEE_SELF_REVIEW:
            raise ApprovalEnforcementError(
                f"Self-sign-off blocked: case requires {case.decision.required_reviewer_role.value} "
                f"(status: {case.decision.decision_action.value})."
            )

        shield = DataShieldDetector(self.policy.enabled_data_shield_categories)
        if shield.scan(case.revised_draft):
            raise ApprovalEnforcementError("Self-sign-off blocked: sensitive data detected in revised draft.")

        case.employee_checklist_confirmed = True
        case.approval_status = ApprovalStatus.SELF_SIGNED_OFF
        case.human_signed_off_by = actor_name.strip()
        case.human_signed_off_at = utc_now_iso()
        case.updated_at = utc_now_iso()
        case.review_history.append(
            ReviewActionRecord(
                actor_name=actor_name.strip(),
                actor_role=ReviewerRole.EMPLOYEE_SELF_REVIEW,
                action="SELF_SIGN_OFF",
                comment="Employee completed low-risk self-verification checklist.",
            )
        )
        self._update_stage(
            case,
            "Human Review",
            AgentStageStatus.COMPLETED,
            f"Employee self-sign-off completed by {actor_name.strip()}.",
        )
        self._update_stage(
            case,
            "Final Response",
            AgentStageStatus.COMPLETED,
            "Approved for manual client delivery after explicit human sign-off.",
        )
        self.storage.save_case(case)
        self.audit.log(
            case_id=case.case_id,
            event_type="HUMAN_APPROVED",
            actor=actor_name.strip(),
            actor_role=ReviewerRole.EMPLOYEE_SELF_REVIEW.value,
            summary="Low-risk employee self-sign-off completed.",
        )
        return case

    def submit_for_human_review(self, case_id: str, submitted_by: str) -> VerificationCase:
        """Route case into the Human Review Queue."""
        case = self.storage.get_case(case_id)
        if not case:
            raise KeyError(f"Case '{case_id}' not found.")

        case.approval_status = ApprovalStatus.PENDING_HUMAN_REVIEW
        case.assigned_reviewer_role = case.decision.required_reviewer_role
        case.updated_at = utc_now_iso()
        self._update_stage(
            case,
            "Human Review",
            AgentStageStatus.PENDING,
            f"Submitted to Human Review Queue for {case.assigned_reviewer_role.value}.",
        )
        self.storage.save_case(case)
        self.audit.log(
            case_id=case.case_id,
            event_type="REVIEWER_ASSIGNED",
            actor=submitted_by,
            actor_role="Requester",
            summary=f"Routed to Human Review Queue for {case.assigned_reviewer_role.value}.",
        )
        return case

    def process_human_review(
        self,
        case_id: str,
        actor_name: str,
        actor_role: ReviewerRole,
        action: str,
        comment: str = "",
    ) -> VerificationCase:
        """Execute APPROVE, REJECT, or REQUEST_REVISION with strict backend authorization."""
        case = self.storage.get_case(case_id)
        if not case:
            raise KeyError(f"Case '{case_id}' not found.")

        action_upper = action.upper().strip()
        if action_upper not in {"APPROVE", "REJECT", "REQUEST_REVISION"}:
            raise ValueError(f"Unsupported review action: {action}")

        if action_upper in {"REJECT", "REQUEST_REVISION"} and not (comment or "").strip():
            raise ApprovalEnforcementError(
                f"A reviewer comment is required when executing '{action_upper}'."
            )

        allowed, reason = ReviewerRouter.can_actor_approve(
            case.decision.required_reviewer_role,
            actor_role,
            actor_name,
        )
        if not allowed:
            self.audit.log(
                case_id=case.case_id,
                event_type="APPROVAL_BYPASS_DENIED",
                actor=actor_name or "Unknown",
                actor_role=actor_role.value,
                summary=f"Denied review action '{action_upper}': {reason}",
            )
            raise ApprovalEnforcementError(reason)

        if action_upper == "APPROVE":
            # Backend safety check: never allow approving a draft that STILL contains unredacted sensitive data
            shield = DataShieldDetector(self.policy.enabled_data_shield_categories)
            original_leaks = shield.scan(case.ai_response)
            remaining = shield.verify_no_leakage_remains(case.revised_draft, original_leaks)
            if remaining:
                raise ApprovalEnforcementError(
                    f"Cannot approve: revised draft still contains unredacted sensitive value(s): {', '.join(remaining[:3])}"
                )

            # Never allow approving a draft that STILL has unresolved CONTRADICTED technical claims or OS mismatch
            if any(
                ev.evidence_state == EvidenceState.CONTRADICTED
                for t in case.trap_assessments
                for ev in t.evidence_items
            ):
                raise ApprovalEnforcementError(
                    "Cannot approve while revised draft still contains CONTRADICTED technical claims. Revise and re-verify first."
                )
            if any(
                c.get("type") == "OS_MISMATCH"
                for t in case.trap_assessments
                for c in t.details.get("conflicts", [])
            ):
                raise ApprovalEnforcementError(
                    "Cannot approve while revised draft still contains an OS incompatibility conflict. Revise and re-verify first."
                )

            case.approval_status = ApprovalStatus.APPROVED
            case.human_signed_off_by = actor_name.strip()
            case.human_signed_off_at = utc_now_iso()
            event_type = "HUMAN_APPROVED"
        elif action_upper == "REQUEST_REVISION":
            case.approval_status = ApprovalStatus.CHANGES_REQUESTED
            case.export_allowed = False
            case.client_ready_output = None
            event_type = "REVISION_REQUESTED"
        else:
            case.approval_status = ApprovalStatus.REJECTED
            case.export_allowed = False
            case.client_ready_output = None
            event_type = "HUMAN_REJECTED"

        case.updated_at = utc_now_iso()
        case.review_history.append(
            ReviewActionRecord(
                actor_name=actor_name.strip(),
                actor_role=actor_role,
                action=action_upper,
                comment=comment,
            )
        )
        hr_stage_status = (
            AgentStageStatus.COMPLETED
            if action_upper == "APPROVE"
            else AgentStageStatus.FLAGGED
            if action_upper == "REQUEST_REVISION"
            else AgentStageStatus.BLOCKED
        )
        self._update_stage(
            case,
            "Human Review",
            hr_stage_status,
            f"{actor_role.value} ({actor_name.strip()}) executed {action_upper}.",
        )
        if action_upper == "APPROVE":
            self._update_stage(
                case,
                "Final Response",
                AgentStageStatus.COMPLETED,
                f"Approved by {actor_name.strip()} ({actor_role.value}) for manual delivery.",
            )
        self.storage.save_case(case)
        self.audit.log(
            case_id=case.case_id,
            event_type=event_type,
            actor=actor_name.strip(),
            actor_role=actor_role.value,
            summary=f"{actor_role.value} executed {action_upper}. Comment: {comment or 'None'}",
        )
        return case

    def generate_client_ready_export(self, case_id: str) -> Tuple[str, VerificationCase]:
        """
        Backend-enforced client-ready export gate.
        Cannot be bypassed by UI state or direct function invocation.
        """
        case = self.storage.get_case(case_id)
        if not case:
            raise KeyError(f"Case '{case_id}' not found.")

        # 1. Verify approval status
        if case.approval_status not in {ApprovalStatus.SELF_SIGNED_OFF, ApprovalStatus.APPROVED}:
            self.audit.log(
                case_id=case.case_id,
                event_type="EXPORT_BLOCKED",
                actor="Guardian Export Guard",
                actor_role="System",
                summary=f"Blocked export attempt: approval_status={case.approval_status.value}.",
            )
            raise ApprovalEnforcementError(
                f"Export blocked: case status is '{case.approval_status.value}'. Explicit human approval is required."
            )

        # 2. Prevent low-risk self-signoff on cases requiring higher reviewer authority
        if (
            case.approval_status == ApprovalStatus.SELF_SIGNED_OFF
            and case.decision.required_reviewer_role != ReviewerRole.EMPLOYEE_SELF_REVIEW
        ):
            raise ApprovalEnforcementError(
                f"Export blocked: self-sign-off cannot satisfy required role '{case.decision.required_reviewer_role.value}'."
            )

        # 3. Verify no sensitive values from original OR revised draft appear in final output
        shield = DataShieldDetector(self.policy.enabled_data_shield_categories)
        original_leaks = shield.scan(case.ai_response)
        final_candidate = case.revised_draft.strip()
        remaining = shield.verify_no_leakage_remains(final_candidate, original_leaks)
        if remaining:
            self.audit.log(
                case_id=case.case_id,
                event_type="EXPORT_BLOCKED",
                actor="Guardian Export Guard",
                actor_role="System",
                summary=f"Blocked export due to residual sensitive data: {len(remaining)} item(s).",
            )
            raise ApprovalEnforcementError(
                f"Export blocked by Data Shield: sensitive value(s) still present in final output ({', '.join(remaining[:3])})."
            )

        # 4. Verify no unresolved hard-stop blocks remain unless remediated and approved
        if case.decision.decision_action == DecisionAction.BLOCKED and case.approval_status != ApprovalStatus.APPROVED:
            raise ApprovalEnforcementError("Export blocked: case remains in BLOCKED state.")

        case.client_ready_output = final_candidate
        case.export_allowed = True
        case.export_block_reason = ""
        case.updated_at = utc_now_iso()
        self.storage.save_case(case)

        self.audit.log(
            case_id=case.case_id,
            event_type="CLIENT_OUTPUT_GENERATED",
            actor=case.human_signed_off_by or "Authorized Reviewer",
            actor_role=case.assigned_reviewer_role.value,
            summary="Client-ready output generated after passing all deterministic checks and human approval.",
        )
        return final_candidate, case


def load_synthetic_scenarios() -> List[Dict[str, Any]]:
    path = Path(__file__).resolve().parent.parent / "data" / "scenarios.json"
    if not path.exists():
        return []
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)
