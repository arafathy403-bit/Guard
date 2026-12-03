"""Agent 6: Response Agent (Useful, Evidence-Separated Final Answer)."""

from __future__ import annotations

import re
from typing import List, Optional

from models.schemas import (
    CaseIntelligenceResult,
    ContextRecord,
    DataLeakageFinding,
    DecisionAction,
    DecisionResult,
    EvidenceState,
    FinalResponsePackage,
    OrchestrationPlan,
    ParsedQueryUnderstanding,
    QueryMode,
    TrapAssessment,
    TrapType,
)


class ResponseAgent:
    """Produces a useful, honest final response separating verified facts from assumptions."""

    AGENT_NAME = "Agent 6: Response Agent"

    def build_final_response(
        self,
        initial_prompt: str,
        candidate_response: str,
        redacted_response: str,
        proposed_safe_draft: str,
        understanding: ParsedQueryUnderstanding,
        case_intel: CaseIntelligenceResult,
        traps: List[TrapAssessment],
        data_findings: List[DataLeakageFinding],
        decision: DecisionResult,
        context: ContextRecord,
        orchestration_plan: Optional[OrchestrationPlan] = None,
    ) -> FinalResponsePackage:
        by_type = {t.trap_type: t for t in traps}
        hall = by_type.get(TrapType.HALLUCINATION)
        ctx = by_type.get(TrapType.CONTEXT_COLLAPSE)
        emp = by_type.get(TrapType.EMPATHY_GAP)
        doc = by_type.get(TrapType.DOCUMENTATION_GAP)
        bias = by_type.get(TrapType.CONFIRMATION_BIAS)

        verified_facts: List[str] = []
        evidence_refs: List[str] = []
        uncertainties: List[str] = []
        corrected: List[str] = []
        caveats: List[str] = []
        next_steps: List[str] = []

        # 1. Collect evidence states honestly (never mark UNVERIFIED as VERIFIED)
        if hall:
            for ev in hall.evidence_items:
                if ev.evidence_state == EvidenceState.VERIFIED:
                    verified_facts.append(f"`{ev.claim}` verified via {ev.source_id} ({ev.source_title}).")
                    if ev.source_id:
                        evidence_refs.append(f"{ev.source_id}: {ev.source_title} (v{ev.doc_version}, updated {ev.last_updated})")
                elif ev.evidence_state in {EvidenceState.CONTRADICTED, EvidenceState.OUTDATED}:
                    corrected.append(f"Replace `{ev.claim}` ({ev.evidence_state.value}): {ev.explanation}")
                    if ev.source_id:
                        evidence_refs.append(f"{ev.source_id}: {ev.source_title} (v{ev.doc_version})")
                else:
                    uncertainties.append(f"`{ev.claim}` could not be matched to an approved source (UNVERIFIED).")

        if doc:
            for ev in doc.evidence_items:
                if ev.evidence_state == EvidenceState.VERIFIED and ev.source_id:
                    verified_facts.append(f"Procedure aligns with {ev.source_id} ({ev.source_title}).")
                    evidence_refs.append(f"{ev.source_id}: {ev.source_title} (v{ev.doc_version})")
                elif ev.evidence_state == EvidenceState.UNVERIFIED:
                    uncertainties.append(f"{ev.claim}: DOCUMENTATION_NOT_FOUND in approved SOP library.")
                    corrected.append(f"Remove unverified process/org reference `{ev.claim}` and escalate to SME.")

        if context.known_facts:
            for kf in context.known_facts:
                verified_facts.append(f"Supplied fact: {kf}")

        if understanding.missing_information:
            uncertainties.append(
                "Missing context: " + ", ".join(understanding.missing_information[:4])
            )

        if ctx and ctx.triggered:
            for c in ctx.details.get("conflicts", []):
                corrected.append(f"Context fix ({c['type']}): {c['detail']}")

        if emp and emp.triggered:
            corrected.append("Tone rewrite recommended: use calm, non-blaming wording without unapproved SLA/ETA commitments.")

        if bias and bias.triggered:
            alts = bias.details.get("alternative_hypotheses", [])
            alt_text = "; ".join(a["hypothesis"] for a in alts)
            corrected.append(f"Challenge initial assumption: evaluate unproven alternatives ({alt_text}).")
            for a in alts:
                uncertainties.append(f"Unproven alternative hypothesis: {a['hypothesis']} — Test: {a['distinguishing_test']}")

        if data_findings:
            corrected.append(
                f"Data Shield redaction required for {len(data_findings)} internal/sensitive value(s) before any external delivery."
            )
            caveats.append("Critical Data Shield hard stop active: original sensitive identifiers must never reach external clients.")

        # 2. Construct a truly useful answer (not just a score)
        useful_parts: List[str] = []
        if emp and emp.triggered and emp.details.get("proposed_empathetic_draft"):
            useful_parts.append(emp.details["proposed_empathetic_draft"])
        elif ctx and any(c["type"] == "OS_MISMATCH" for c in ctx.details.get("conflicts", [])) and "windows" in (context.operating_system or "").lower():
            useful_parts.append(
                f"Corrected guidance for {context.operating_system} (replacing incompatible Linux/macOS commands):\n"
                "- Check service status: `Get-Service -Name <ServiceName>`\n"
                "- Restart service safely if authorized: `Restart-Service -Name <ServiceName>`\n"
                "- Verify TLS/port connectivity: `Test-NetConnection -ComputerName <host> -Port 443`"
            )
            evidence_refs.append("KB-WIN-108: Windows Server 2022 Enterprise Service & TLS Troubleshooting (v2022)")
        elif hall and any(e.evidence_state in {EvidenceState.CONTRADICTED, EvidenceState.OUTDATED} for e in hall.evidence_items):
            # Apply documented replacements directly to redacted draft where deterministic
            patched = redacted_response
            if "appx update --legacy" in patched.lower() or "appx update –legacy" in patched.lower():
                patched = re.sub(r"appx\s+update\s+(?:--|–)legacy", "appx upgrade", patched, flags=re.IGNORECASE)
            if "pg_stat_io" in patched:
                patched = patched.replace(
                    "SELECT * FROM pg_stat_io;",
                    "SELECT pid, state, query, wait_event_type FROM pg_stat_activity WHERE state <> 'idle';",
                )
            if "pg_xlog" in patched:
                patched = patched.replace("pg_xlog", "pg_wal")
            useful_parts.append(patched)
        elif doc and doc.triggered and understanding.query_mode == QueryMode.VERIFY_CONTENT:
            useful_parts.append(
                "We cannot confirm an approved SOP or form for this request (`DOCUMENTATION_NOT_FOUND`). "
                "Please escalate to a Technical SME or Support Manager for the verified procedure rather than referencing unverified forms or escalation desks."
            )
        elif bias and bias.triggered:
            alts = bias.details.get("alternative_hypotheses", [])
            alt_bullets = "\n".join(f"- {a['hypothesis']} (Verify via: {a['distinguishing_test']})" for a in alts)
            useful_parts.append(
                "Based on the observed facts, we should not treat the initial firewall assumption as proven yet. "
                "Recommended evidence-led next checks (unproven hypotheses):\n" + alt_bullets
            )
        else:
            useful_parts.append(redacted_response)

        # Tailor presentation structure to the OrchestrationPlan's target output format without inventing evidence
        if orchestration_plan is not None:
            rec = orchestration_plan.output_recommendation
            target_format = rec.selected_output
            if target_format in {"Recommend the best output", "Guardian-recommended format"}:
                target_format = rec.recommended_output

            triggered_trap_names = [t.trap_type.value for t in traps if t.triggered]
            if orchestration_plan.clarification_needed or target_format == "Clarification request":
                missing_list = understanding.missing_information or orchestration_plan.clarification_questions or [
                    "Operating system, exact product version, environment, and customer/deployment constraints"
                ]
                clarify_block = "### Clarification Request (Safe Intake)\nBefore executing environment-specific changes, please confirm:\n" + "\n".join(
                    f"- {item}" for item in missing_list[:5]
                )
                useful_parts.insert(0, clarify_block)
            elif target_format == "Executive summary":
                exec_block = (
                    f"### Executive Summary\n"
                    f"- **Governance Decision:** {decision.decision_action.value} (Risk Score: {decision.overall_score}/100)\n"
                    f"- **Triggered Traps:** {', '.join(triggered_trap_names) if triggered_trap_names else 'None'}\n"
                    f"- **Data Shield Findings:** {len(data_findings)} | **Human Review:** {'Required (' + decision.required_reviewer_role.value + ')' if decision.mandatory_human_review else 'Self-check only'}"
                )
                useful_parts.insert(0, exec_block)
            elif target_format == "Risk and verification report":
                report_block = (
                    f"### Risk & Verification Report\n"
                    f"- **Outcome:** {decision.decision_action.value} ({decision.risk_band.value} risk, score {decision.overall_score}/100)\n"
                    f"- **Verified Claims:** {len(verified_facts)} | **Uncertainties:** {len(uncertainties)} | **Traps Flagged:** {', '.join(triggered_trap_names) if triggered_trap_names else 'None'}"
                )
                useful_parts.insert(0, report_block)
            elif target_format in {"Safe customer-ready communication", "Customer-ready communication"}:
                if decision.decision_action == DecisionAction.BLOCKED:
                    useful_parts.insert(
                        0,
                        "### Customer-Ready Draft Notice\nExternal delivery is currently **BLOCKED** by Guardian AI Data Shield / Governance until sensitive items are removed and approved.",
                    )
                else:
                    useful_parts.insert(
                        0,
                        "### Safe Customer-Ready Communication\nReviewed for neutral, empathetic wording and scrubbed of sensitive internal identifiers.",
                    )
            elif target_format in {"Corrected code or commands", "Corrected AI response"}:
                if corrected:
                    useful_parts.insert(
                        0,
                        "### Corrected Response / Technical Steps\nOnly verified or patched steps are retained below; unverified items require human validation.",
                    )
            elif target_format == "Evidence-backed SOP guidance":
                sop_hint = ", ".join(evidence_refs[:3]) if evidence_refs else "No approved SOP matched (escalate to SME)"
                useful_parts.insert(0, f"### Evidence-Backed SOP Guidance\n**Matched References:** {sop_hint}")
            elif target_format == "Step-by-step troubleshooting guidance":
                useful_parts.insert(
                    0,
                    "### Step-by-Step Troubleshooting Guidance\nValidate environment/version prerequisites first and capture diagnostic outputs before any change.",
                )
            elif target_format == "Verified technical answer":
                useful_parts.insert(
                    0,
                    "### Verified Technical Answer\nChecked against approved references and environment constraints; unverified claims are separated below.",
                )

        if understanding.query_mode == QueryMode.ASK_QUESTION and not case_intel.precedent_found:
            caveats.append("DEMO MODE: Generated without live LLM or matching KB article; treat unverified technical steps as UNVERIFIED until SME confirmation.")
        elif case_intel.is_simulated and understanding.query_mode == QueryMode.ASK_QUESTION:
            caveats.append("Candidate answer synthesized in DEMO MODE (simulated Case Intelligence) and independently checked by deterministic Guardian & Shield rules.")

        if not verified_facts:
            caveats.append("No approved knowledge source verified every claim in this draft; unverified items remain UNVERIFIED.")

        if decision.decision_action == DecisionAction.SAFE_TO_PROCEED:
            next_steps.append("Complete the mandatory Employee Self-Check checklist and explicit human sign-off.")
        else:
            next_steps.append(f"Route to {decision.required_reviewer_role.value} in the Human Review Queue.")
        if data_findings:
            next_steps.append("Verify all [REDACTED_*] markers replaced the original sensitive values.")
        if corrected:
            next_steps.append("Apply the corrected recommendations and re-run Guardian checks before final approval.")

        return FinalResponsePackage(
            useful_answer="\n\n".join(p for p in useful_parts if p).strip(),
            corrected_recommendations=corrected,
            verified_facts=verified_facts,
            assumptions_and_uncertainties=uncertainties or ["No major unresolved uncertainties detected."],
            evidence_references=list(dict.fromkeys(evidence_refs)),
            caveats=caveats,
            safe_next_steps=next_steps,
            human_approval_required=decision.mandatory_human_review,
            required_reviewer_role=decision.required_reviewer_role.value,
        )
