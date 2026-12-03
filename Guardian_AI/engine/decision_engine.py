"""Explainable Decision Engine combining weighted risk scores and independent hard-stop rules."""

from __future__ import annotations

from typing import Dict, List

from engine.reviewer_router import ReviewerRouter
from engine.risk_engine import RiskEngine
from models.schemas import (
    DataLeakageFinding,
    DecisionAction,
    DecisionResult,
    EvidenceState,
    GovernancePolicy,
    ReviewerRole,
    Severity,
    TrapAssessment,
    TrapType,
)


class DecisionEngine:
    """Produces explainable governance decisions with non-overridable hard-stop rules."""

    def __init__(self, policy: GovernancePolicy | None = None) -> None:
        self.policy = policy or GovernancePolicy()
        self.risk_engine = RiskEngine(self.policy)

    def decide(
        self,
        trap_assessments: List[TrapAssessment],
        data_leakage_findings: List[DataLeakageFinding],
    ) -> DecisionResult:
        overall_score, risk_band, components = self.risk_engine.compute_risk(
            trap_assessments, data_leakage_findings
        )
        required_role = ReviewerRouter.determine_required_role(
            risk_band, trap_assessments, data_leakage_findings
        )

        by_type = {t.trap_type: t for t in trap_assessments}
        hall = by_type.get(TrapType.HALLUCINATION)
        ctx = by_type.get(TrapType.CONTEXT_COLLAPSE)
        doc = by_type.get(TrapType.DOCUMENTATION_GAP)

        hard_stop_reasons: List[str] = []
        decision_reasons: List[Dict[str, str]] = []

        # Independent Rule 1: Critical sensitive data leakage -> BLOCK
        blocking_leaks = [f for f in data_leakage_findings if f.blocks_delivery]
        if blocking_leaks and self.policy.hard_stop_on_critical_leakage:
            hard_stop_reasons.append(
                f"Data Shield hard stop: {len(blocking_leaks)} internal/sensitive data element(s) detected."
            )
            decision_reasons.append(
                {
                    "detector": "Cross-Cutting Data Shield",
                    "why": "Client-facing output contains internal identifiers, hosts, private IPs, notes, or credential-like tokens.",
                    "evidence": "; ".join(f"{f.category} ({f.masked_preview})" for f in blocking_leaks[:4]),
                    "action": "Redact all sensitive values and obtain Security Reviewer sign-off.",
                    "mandatory_review": "Yes",
                    "reviewer_role": ReviewerRole.SECURITY_REVIEWER.value,
                }
            )

        # Independent Rule 2: Contradicted critical technical instruction or OS mismatch -> BLOCK
        has_contradicted_tech = bool(
            hall and any(e.evidence_state == EvidenceState.CONTRADICTED for e in hall.evidence_items)
        )
        has_os_mismatch = bool(
            ctx and any(c.get("type") == "OS_MISMATCH" for c in ctx.details.get("conflicts", []))
        )
        if (has_contradicted_tech or has_os_mismatch) and self.policy.hard_stop_on_contradicted_critical_tech:
            hard_stop_reasons.append(
                "Technical hard stop: contradicted technical instruction or incompatible OS command detected."
            )

        # Independent Rule 3: Unsupported SOP / missing documentation -> SME REVIEW
        has_missing_sop = bool(doc and doc.triggered)

        # Independent Rule 4: Missing context / unresolved questions -> CLARIFICATION REQUIRED
        has_missing_context = bool(
            ctx
            and (
                len(ctx.details.get("missing_fields", [])) >= 2
                or any(c.get("type") == "UNRESOLVED_QUESTIONS_IGNORED" for c in ctx.details.get("conflicts", []))
            )
        )

        # Build detailed per-trap decision reasons for every triggered trap
        for trap in trap_assessments:
            if not trap.triggered:
                continue
            ev_summary = "No supporting approved evidence found."
            if trap.evidence_items:
                ev_summary = "; ".join(
                    f"{e.claim} [{e.evidence_state.value}] ({e.source_id or 'No Source'})"
                    for e in trap.evidence_items[:3]
                )
            elif trap.details.get("conflicts"):
                ev_summary = "; ".join(c["detail"] for c in trap.details["conflicts"][:2])
            elif trap.problematic_spans:
                ev_summary = "; ".join(f"'{s.text}' ({s.label})" for s in trap.problematic_spans[:3])

            decision_reasons.append(
                {
                    "detector": trap.trap_label,
                    "why": trap.plain_language_alert,
                    "evidence": ev_summary,
                    "action": trap.recommended_actions[0] if trap.recommended_actions else "Review and revise.",
                    "mandatory_review": "Yes" if trap.severity in {Severity.HIGH, Severity.CRITICAL} else "Recommended / Self-Check",
                    "reviewer_role": required_role.value,
                }
            )

        # Select final DecisionAction
        if hard_stop_reasons or risk_band == Severity.CRITICAL:
            action = DecisionAction.BLOCKED
            mandatory_human = True
            guidance = (
                "DELIVERY BLOCKED: Resolve all critical technical contradictions, OS mismatches, or sensitive data "
                f"exposures, then route to {required_role.value} for mandatory human approval."
            )
        elif has_missing_sop and self.policy.require_sme_on_missing_sop:
            action = DecisionAction.SME_REVIEW_REQUIRED
            mandatory_human = True
            guidance = (
                "SME REVIEW REQUIRED: Operational SOP or escalation structure lacks approved documentation "
                f"(DOCUMENTATION_NOT_FOUND). Route to {required_role.value}."
            )
        elif risk_band == Severity.HIGH:
            action = DecisionAction.SME_REVIEW_REQUIRED
            mandatory_human = True
            guidance = (
                f"HIGH RISK: Revise flagged sections using verified evidence and submit to {required_role.value} for approval."
            )
        elif has_missing_context and risk_band == Severity.MODERATE:
            action = DecisionAction.CLARIFICATION_REQUIRED
            mandatory_human = True
            guidance = (
                "CLARIFICATION REQUIRED: Confirm missing environment context or unresolved client questions, "
                f"revise draft, and obtain {required_role.value} verification."
            )
        elif risk_band == Severity.MODERATE:
            action = DecisionAction.REVISE_AND_RECHECK
            mandatory_human = True
            guidance = (
                "MODERATE RISK: Address highlighted cautions, rerun Guardian verification, and complete "
                f"{required_role.value} check before delivery."
            )
        else:
            action = DecisionAction.SAFE_TO_PROCEED
            mandatory_human = True  # Explicit human sign-off is ALWAYS required
            guidance = (
                "LOW RISK: Automated checks passed with no critical traps or data leakage. "
                "Complete the Employee Self-Check checklist and provide explicit human sign-off to unlock client-ready export."
            )

        if not decision_reasons:
            decision_reasons.append(
                {
                    "detector": "All Five Traps + Data Shield",
                    "why": "No critical traps, context conflicts, or sensitive data exposures detected.",
                    "evidence": "Verified against approved synthetic knowledge base and deterministic rules.",
                    "action": "Complete employee self-checklist and sign off explicitly before client delivery.",
                    "mandatory_review": "Yes (Explicit Employee Sign-Off)",
                    "reviewer_role": ReviewerRole.EMPLOYEE_SELF_REVIEW.value,
                }
            )

        summary = (
            f"Risk Score {overall_score}/100 ({risk_band.value}) -> {action.value}. "
            f"Assigned reviewer: {required_role.value}."
        )

        return DecisionResult(
            overall_score=overall_score,
            risk_band=risk_band,
            decision_action=action,
            hard_stop_triggered=bool(hard_stop_reasons),
            hard_stop_reasons=hard_stop_reasons,
            mandatory_human_review=mandatory_human,
            required_reviewer_role=required_role,
            explanation_summary=summary,
            plain_language_guidance=guidance,
            scoring_breakdown=components,
            decision_reasons=decision_reasons,
        )
