"""Human Verification Routing and Backend Role Authorization."""

from __future__ import annotations

from typing import List, Tuple

from models.schemas import (
    DataLeakageFinding,
    ReviewerRole,
    Severity,
    TrapAssessment,
    TrapType,
)


_AI_ACTOR_BLOCKLIST = {"ai", "guardian ai", "gemini", "llm", "bot", "system", "auto", "assistant"}


class ReviewerRouter:
    """Determines required human verifier role and enforces backend approval authority."""

    @staticmethod
    def determine_required_role(
        risk_band: Severity,
        trap_assessments: List[TrapAssessment],
        data_leakage_findings: List[DataLeakageFinding],
    ) -> ReviewerRole:
        # 1. Any blocking or critical/high data leakage -> Security Reviewer
        if any(f.blocks_delivery or f.severity in {Severity.CRITICAL, Severity.HIGH} for f in data_leakage_findings):
            return ReviewerRole.SECURITY_REVIEWER

        by_type = {t.trap_type: t for t in trap_assessments}
        hall = by_type.get(TrapType.HALLUCINATION)
        ctx = by_type.get(TrapType.CONTEXT_COLLAPSE)
        emp = by_type.get(TrapType.EMPATHY_GAP)
        doc = by_type.get(TrapType.DOCUMENTATION_GAP)
        bias = by_type.get(TrapType.CONFIRMATION_BIAS)

        # 2. Technical contradiction, OS/version incompatibility, or confirmation bias -> Technical SME
        if (hall and hall.triggered and hall.severity in {Severity.HIGH, Severity.CRITICAL}) or (
            ctx and ctx.triggered and ctx.severity in {Severity.HIGH, Severity.CRITICAL}
        ) or (bias and bias.triggered and bias.severity == Severity.HIGH):
            return ReviewerRole.TECHNICAL_SME

        # 3. Missing SOP / invented org structure or severe empathy gap in executive escalation -> Support Manager / Technical SME
        if doc and doc.triggered:
            if doc.details.get("invented_org_refs"):
                return ReviewerRole.SUPPORT_MANAGER
            return ReviewerRole.TECHNICAL_SME

        if emp and emp.triggered and emp.severity == Severity.HIGH:
            return ReviewerRole.SUPPORT_MANAGER

        # 4. Moderate risks -> Peer Reviewer
        if risk_band == Severity.MODERATE or any(t.triggered for t in trap_assessments):
            return ReviewerRole.PEER_REVIEWER

        # 5. Low risk -> Employee self-review + explicit sign-off
        return ReviewerRole.EMPLOYEE_SELF_REVIEW

    @staticmethod
    def can_actor_approve(
        required_role: ReviewerRole,
        actor_role: ReviewerRole,
        actor_name: str,
    ) -> Tuple[bool, str]:
        """Strictly enforce in backend logic who can approve a given verification case."""
        clean_name = (actor_name or "").strip()
        if not clean_name:
            return False, "Reviewer identity (name) is required; anonymous approvals are rejected."

        if clean_name.lower() in _AI_ACTOR_BLOCKLIST or clean_name.lower().startswith("ai "):
            return False, "AI or automated system actors are prohibited from approving their own output."

        if required_role == ReviewerRole.SECURITY_REVIEWER:
            if actor_role != ReviewerRole.SECURITY_REVIEWER:
                return (
                    False,
                    f"Case requires {ReviewerRole.SECURITY_REVIEWER.value}; '{actor_role.value}' cannot clear security data-leakage blocks.",
                )
            return True, "Authorized Security Reviewer."

        if required_role == ReviewerRole.TECHNICAL_SME:
            if actor_role not in {ReviewerRole.TECHNICAL_SME, ReviewerRole.SECURITY_REVIEWER}:
                return (
                    False,
                    f"Case requires {ReviewerRole.TECHNICAL_SME.value}; '{actor_role.value}' is insufficient for technical verification.",
                )
            return True, "Authorized Technical SME."

        if required_role == ReviewerRole.SUPPORT_MANAGER:
            if actor_role not in {ReviewerRole.SUPPORT_MANAGER, ReviewerRole.SECURITY_REVIEWER}:
                return (
                    False,
                    f"Case requires {ReviewerRole.SUPPORT_MANAGER.value}; '{actor_role.value}' cannot approve escalation/empathy holds.",
                )
            return True, "Authorized Support Manager."

        if required_role == ReviewerRole.PEER_REVIEWER:
            if actor_role == ReviewerRole.EMPLOYEE_SELF_REVIEW:
                return (
                    False,
                    "Employee self-review cannot bypass Peer Reviewer requirement on moderate-risk cases.",
                )
            return True, f"Authorized reviewer ({actor_role.value})."

        return True, f"Authorized ({actor_role.value})."
