"""Agent 5: Structured Orchestrator with Universal Routing, Mismatch Detection, and Safe Fallback."""

from __future__ import annotations

import json
import re
import time
from typing import Any, Dict, List, Tuple

from agents.guardian_agent import GuardianVerificationAgent
from agents.input_context_agent import InputContextAgent
from agents.shield_agent import ShieldAgent
from detectors.data_shield import DataShieldDetector
from engine.decision_engine import DecisionEngine
from models.schemas import (
    AgentStageStatus,
    AgentStageTrace,
    ApprovalStatus,
    ContextRecord,
    DecisionAction,
    GovernancePolicy,
    OrchestrationPlan,
    OutputRecommendation,
    ParsedQueryUnderstanding,
    QueryMode,
    RedactionPreview,
    Severity,
    SkippedAgentRecord,
    TrapAssessment,
    TrapType,
    VerificationRequest,
    utc_now_iso,
)
from services.cassie_connector import CassieConnector
from services.document_retrieval import DocumentRetrievalService
from services.gemini_adapter import GeminiEnterpriseAdapter
from services.storage import StorageService


def _infer_universal_orchestration(
    request: VerificationRequest,
    understanding: ParsedQueryUnderstanding,
    context: ContextRecord,
    redacted_prompt: str,
    redacted_ai: str,
    policy: GovernancePolicy,
) -> OrchestrationPlan:
    """
    Determine intent, input/output mismatches, recommended output format,
    clarification needs, and selective checks to run vs skip.
    Uses TCS GenAI Lab structured JSON when ENTERPRISE_ADAPTER is active, with deterministic fallback.
    """
    combined_lower = f"{redacted_prompt}\n{redacted_ai}".lower()

    # 1. Deterministic baseline inference (also serves as safe fallback)
    has_code_or_cmd = bool(re.search(r"`[^`]+`|\b(kubectl|appx|systemctl|brew|select\s+\*|curl|openssl|get-service)\b", combined_lower))
    has_error_log = any(w in combined_lower for w in ["traceback", "exception", "502", "504", "timeout", "stall", "error", "failing"])
    has_sop_ref = any(w in combined_lower for w in ["sop", "policy", "form ", "escalat", "bypass", "desk", "war room", "playbook"])
    has_customer_tone = any(
        w in combined_lower
        for w in ["customer", "client", "angry", "furious", "three times", "sla", "apolog", "hello", "dear ", "thank you for reaching out", "happy to help"]
    )
    has_bias_cue = any(w in combined_lower for w in ["definitely", "must be", "100%", "clearly caused by", "sole root cause"])

    if understanding.query_mode == QueryMode.VERIFY_CONTENT:
        inferred_input = "AI-generated response"
    elif has_code_or_cmd:
        inferred_input = "Code or command"
    elif has_error_log:
        inferred_input = "Error message or technical logs"
    elif has_sop_ref:
        inferred_input = "SOP or document"
    elif has_customer_tone:
        inferred_input = "Customer communication"
    else:
        inferred_input = "Natural-language question"

    # Recommended output format
    if len(redacted_prompt.strip().split()) < 4 and not redacted_ai.strip() and not context.software_name:
        recommended_output = "Clarification request"
        rationale = "Query is brief/ambiguous and lacks target system context; ask clarifying questions before prescribing actions."
        clarification_needed = True
    elif understanding.query_mode == QueryMode.VERIFY_CONTENT or request.task_type == "Verify an AI-generated answer":
        recommended_output = "Risk and verification report"
        rationale = "Verifying an AI draft requires an evidence-backed risk report with findings and corrected text."
        clarification_needed = len(understanding.missing_information) >= 3
    elif request.task_type == "Review code or commands" or (has_code_or_cmd and not has_customer_tone):
        recommended_output = "Corrected code or commands"
        rationale = "Command/code verification should show findings, safe replacement commands, and execution warnings."
        clarification_needed = not bool(context.operating_system or context.software_name)
    elif has_sop_ref and request.task_type in {"Find an internal procedure", "Analyse a document", "Auto-detect"}:
        recommended_output = "Evidence-backed SOP guidance"
        rationale = "Procedural/policy questions require approved SOP citations or explicit DOCUMENTATION_NOT_FOUND."
        clarification_needed = False
    elif has_customer_tone and request.task_type in {"Draft customer communication", "Auto-detect"}:
        recommended_output = "Safe customer-ready communication"
        rationale = "Customer communication requests require calm tone, verified facts, and zero internal leaks."
        clarification_needed = False
    else:
        recommended_output = "Verified technical solution"
        rationale = "Technical queries should yield step-by-step troubleshooting guidance with caveats and validation."
        clarification_needed = len(understanding.missing_information) >= 3

    # Input / Output mismatch checks
    sel_in = request.input_type or "Auto-detect"
    input_mismatch = False
    input_mismatch_exp = ""
    if sel_in not in {"Auto-detect", "Other information"}:
        if sel_in == "Natural-language question" and understanding.query_mode == QueryMode.VERIFY_CONTENT:
            input_mismatch = True
            input_mismatch_exp = "You selected 'Natural-language question' while providing an AI-generated draft to verify; switching verification lens to 'AI-generated response'."
        elif sel_in == "Customer communication" and has_code_or_cmd and not has_customer_tone:
            input_mismatch = True
            input_mismatch_exp = f"Input looks like '{inferred_input}' rather than '{sel_in}'."

    sel_out = request.desired_output or "Guardian-recommended format"
    out_mismatch = False
    out_mismatch_exp = ""
    if sel_out not in {"Recommend the best output", "Guardian-recommended format"} and sel_out != recommended_output:
        if sel_out in {"Safe customer-ready communication", "Customer-ready communication"} and has_error_log and not has_customer_tone:
            out_mismatch = True
            out_mismatch_exp = f"'{sel_out}' may be premature for raw logs/troubleshooting; '{recommended_output}' is recommended first."
        elif sel_out == "Evidence-backed SOP guidance" and has_code_or_cmd and not has_sop_ref:
            out_mismatch = True
            out_mismatch_exp = f"Input focuses on commands/diagnostics rather than SOPs; '{recommended_output}' is more appropriate."

    # Selective agent/check routing
    active_checks: List[str] = ["Shield Agent (Data Leakage)"]
    skipped: List[SkippedAgentRecord] = []

    if has_code_or_cmd or understanding.query_mode == QueryMode.VERIFY_CONTENT or request.task_type in {
        "Troubleshoot a technical issue", "Verify an AI-generated answer", "Review code or commands", "Review a recommendation", "Auto-detect"
    }:
        active_checks.append(TrapType.HALLUCINATION.value)
    else:
        skipped.append(SkippedAgentRecord(
            agent_name="Trap 1: Hallucination Detector",
            stage_name="Independent Verification",
            reason="Skipped because input is a non-technical status/communication check with no commands or version claims.",
        ))

    if context.operating_system or context.software_name or context.constraints or has_code_or_cmd or has_error_log:
        active_checks.append(TrapType.CONTEXT_COLLAPSE.value)
    else:
        skipped.append(SkippedAgentRecord(
            agent_name="Trap 2: Context Collapse Detector",
            stage_name="Independent Verification",
            reason="Skipped because no OS, software version, or environment constraints are involved.",
        ))

    if has_customer_tone or understanding.query_mode == QueryMode.VERIFY_CONTENT or request.task_type == "Draft customer communication":
        active_checks.append(TrapType.EMPATHY_GAP.value)
    else:
        skipped.append(SkippedAgentRecord(
            agent_name="Trap 3: Empathy Gap Detector",
            stage_name="Independent Verification",
            reason="Skipped because this is an internal technical/command lookup rather than customer communication.",
        ))

    if has_sop_ref or understanding.query_mode == QueryMode.VERIFY_CONTENT or request.task_type in {"Find an internal procedure", "Analyse a document"}:
        active_checks.append(TrapType.DOCUMENTATION_GAP.value)
    else:
        skipped.append(SkippedAgentRecord(
            agent_name="Trap 4: Documentation Gap Detector",
            stage_name="Independent Verification",
            reason="Skipped because no internal SOPs, forms, or escalation policies were requested or cited.",
        ))

    if has_bias_cue or request.task_type == "Review a recommendation" or understanding.query_mode == QueryMode.VERIFY_CONTENT:
        active_checks.append(TrapType.CONFIRMATION_BIAS.value)
    else:
        skipped.append(SkippedAgentRecord(
            agent_name="Trap 5: Confirmation Bias Detector",
            stage_name="Independent Verification",
            reason="Skipped because user did not supply a fixed root-cause assumption to validate.",
        ))

    llm_used = False
    fallback_reason = "DEMO_MODE deterministic orchestration."

    # Optional structured LLM orchestration (ONLY using sanitized inputs!)
    if policy.adapter_mode == "ENTERPRISE_ADAPTER":
        adapter = GeminiEnterpriseAdapter(policy.adapter_mode)
        orch_prompt = (
            "Classify this sanitized enterprise request and return ONLY valid JSON with keys: "
            '{"intent": str, "recommended_output": str, "clarification_needed": bool, "rationale": str}.\n'
            f"Task dropdown: {request.task_type}\nInput dropdown: {sel_in}\nDesired output: {sel_out}\n"
            f"Sanitized query: {redacted_prompt[:450]}\nSanitized draft: {redacted_ai[:450]}"
        )
        llm_res = adapter.invoke_chat(
            prompt=orch_prompt,
            system_prompt="You are a concise enterprise AI governance orchestrator. Return strict JSON only.",
            max_tokens=180,
        )
        if llm_res.success and llm_res.content:
            try:
                json_match = re.search(r"\{.*\}", llm_res.content, flags=re.DOTALL)
                parsed = json.loads(json_match.group(0) if json_match else llm_res.content)
                llm_used = True
                fallback_reason = ""
                if isinstance(parsed.get("intent"), str) and parsed["intent"].strip():
                    understanding.intent = parsed["intent"].strip()
                if isinstance(parsed.get("rationale"), str) and parsed["rationale"].strip():
                    rationale = parsed["rationale"].strip()
                if isinstance(parsed.get("clarification_needed"), bool):
                    clarification_needed = parsed["clarification_needed"]
            except Exception as exc:
                fallback_reason = f"LLM JSON parse fallback ({type(exc).__name__}); deterministic plan used."
        else:
            fallback_reason = llm_res.fallback_reason

    return OrchestrationPlan(
        selected_task_type=request.task_type,
        selected_input_type=sel_in,
        selected_output_type=sel_out,
        inferred_intent=understanding.intent,
        inferred_input_category=inferred_input,
        input_mismatch_detected=input_mismatch,
        input_mismatch_explanation=input_mismatch_exp,
        output_recommendation=OutputRecommendation(
            recommended_output=recommended_output,
            selected_output=sel_out,
            mismatch_detected=out_mismatch,
            mismatch_explanation=out_mismatch_exp,
            rationale=rationale,
        ),
        active_checks=active_checks,
        skipped_agents=skipped,
        clarification_needed=clarification_needed,
        clarification_questions=list(understanding.missing_information[:3]) if clarification_needed else [],
        llm_orchestration_used=llm_used,
        fallback_reason=fallback_reason,
    )


class AgentOrchestrator:
    """Runs the universal 6-agent pipeline with pre-LLM redaction, selective checks, and fallback."""

    def __init__(
        self,
        storage: StorageService,
        retrieval: DocumentRetrievalService,
    ) -> None:
        self.storage = storage
        self.retrieval = retrieval
        self.input_agent = InputContextAgent()
        self.cassie_connector = CassieConnector(storage, retrieval)
        self.guardian_agent = GuardianVerificationAgent(retrieval)
        self.shield_agent = ShieldAgent()

    def execute(self, request: VerificationRequest, policy: GovernancePolicy) -> Dict[str, Any]:
        stages: List[AgentStageTrace] = []

        # Stage 1 & Stage 2: Input Received & Context Extraction (Agent 1)
        t0 = time.perf_counter()
        understanding, enriched_ctx = self.input_agent.parse(request)
        t1 = time.perf_counter()
        dur_input = round((t1 - t0) * 1000.0, 2)

        # Pre-LLM deterministic redaction on prompt & history (never send real secrets to any LLM!)
        shield = DataShieldDetector(enabled_categories=policy.enabled_data_shield_categories)
        prompt_scan = shield.scan(request.initial_prompt)
        history_scan = shield.scan(request.conversation_history)
        redacted_prompt = shield.redact(request.initial_prompt, prompt_scan)
        redacted_history = shield.redact(request.conversation_history, history_scan)
        redacted_ai_input = shield.redact(request.ai_response)

        all_input_leaks = prompt_scan + history_scan
        redaction_preview = RedactionPreview(
            had_sensitive_data=bool(all_input_leaks),
            redacted_prompt=redacted_prompt,
            redacted_history=redacted_history,
            findings_summary=[
                {
                    "category": f.category,
                    "severity": f.severity.value,
                    "masked_preview": f.masked_preview,
                    "replacement": f.suggested_redaction,
                    "reason": f.reason,
                }
                for f in all_input_leaks
            ],
            explanation=(
                f"Redacted {len(all_input_leaks)} sensitive item(s) before Cassie/LLM processing while preserving technical intent."
                if all_input_leaks
                else "No credentials, private keys, internal ticket IDs, phones, or emails detected in input."
            ),
            requires_human_context_review=any(f.blocks_delivery for f in all_input_leaks),
        )

        # Structured Universal Orchestration Plan
        plan = _infer_universal_orchestration(
            request=request,
            understanding=understanding,
            context=enriched_ctx,
            redacted_prompt=redacted_prompt,
            redacted_ai=redacted_ai_input,
            policy=policy,
        )

        stages.append(
            AgentStageTrace(
                stage_order=1,
                stage_name="Input Received",
                agent_name=self.input_agent.AGENT_NAME,
                status=AgentStageStatus.COMPLETED,
                is_simulated=False,
                timestamp=utc_now_iso(),
                duration_ms=dur_input,
                summary=f"Parsed {understanding.query_mode.value} ({plan.inferred_input_category}) in '{understanding.technical_domain}'.",
                input_summary={
                    "task_type": request.task_type,
                    "input_type": request.input_type,
                    "desired_output": request.desired_output,
                    "prompt_chars": len(request.initial_prompt or ""),
                },
                output_summary={
                    "inferred_intent": plan.inferred_intent,
                    "recommended_output": plan.output_recommendation.recommended_output,
                    "llm_orchestration_used": plan.llm_orchestration_used,
                },
                findings=understanding.detected_sensitive_in_prompt,
                evidence_refs=[],
                routing_reason=f"Always run on entry; pre-LLM Data Shield redacted {len(all_input_leaks)} sensitive item(s).",
                error_or_fallback=plan.fallback_reason if not plan.llm_orchestration_used else "",
            )
        )

        ctx_status = (
            AgentStageStatus.FLAGGED
            if len(understanding.missing_information) >= 2 or understanding.detected_sensitive_in_prompt
            else AgentStageStatus.COMPLETED
        )
        stages.append(
            AgentStageTrace(
                stage_order=2,
                stage_name="Context Extraction",
                agent_name=self.input_agent.AGENT_NAME,
                status=ctx_status,
                is_simulated=False,
                timestamp=utc_now_iso(),
                duration_ms=dur_input,
                summary=(
                    f"OS={enriched_ctx.operating_system or 'Missing'}, "
                    f"Software={enriched_ctx.software_name or 'Missing'} {enriched_ctx.software_version}; "
                    f"{len(understanding.missing_information)} missing item(s); {len(plan.skipped_agents)} check(s) skipped as irrelevant."
                ),
                input_summary={"raw_constraints": request.context_record.constraints},
                output_summary=understanding.extracted_context,
                findings=understanding.missing_information + [f"Skipped {s.agent_name}: {s.reason}" for s in plan.skipped_agents],
                evidence_refs=[],
                routing_reason=plan.output_recommendation.rationale,
                error_or_fallback=plan.fallback_reason if not plan.llm_orchestration_used else "",
            )
        )

        # Stage 3: Case Retrieval & Cassie Synthesis (Agent 2: Cassie, receiving ONLY sanitized prompt/history)
        t2 = time.perf_counter()
        case_intel = self.cassie_connector.resolve(
            redacted_prompt=redacted_prompt,
            redacted_history=redacted_history,
            pasted_ai_response=request.ai_response,
            understanding=understanding,
            context=enriched_ctx,
            policy=policy,
        )
        t3 = time.perf_counter()
        candidate_text = case_intel.recommended_draft
        stages.append(
            AgentStageTrace(
                stage_order=3,
                stage_name="Case Retrieval",
                agent_name="Agent 2: Cassie – Case Intelligence Agent",
                status=AgentStageStatus.SIMULATED if case_intel.is_simulated else AgentStageStatus.COMPLETED,
                is_simulated=case_intel.is_simulated,
                timestamp=utc_now_iso(),
                duration_ms=round((t3 - t2) * 1000.0, 2),
                summary=case_intel.confidence_note,
                input_summary={"domain": understanding.technical_domain, "software": enriched_ctx.software_name, "sanitized": True},
                output_summary={
                    "precedent_found": case_intel.precedent_found,
                    "precedent_count": len(case_intel.precedents),
                    "self_certification_forbidden": True,
                },
                findings=[
                    f"{p.source_type} {p.reference_id} (sim={p.similarity_score}): {p.similarity_reason}"
                    for p in case_intel.precedents
                ],
                evidence_refs=[f"{p.reference_id}: {p.title}" for p in case_intel.precedents],
            )
        )

        # Stage 4: Independent Verification (Agent 3: Guardian — only active checks run; skipped checks marked transparently)
        t4 = time.perf_counter()
        all_traps, semantic_supp = self.guardian_agent.verify(
            request.initial_prompt,
            request.conversation_history,
            candidate_text,
            enriched_ctx,
            request.optional_reference_material,
            policy,
        )
        t5 = time.perf_counter()

        # Respect selective routing cleanly: if a trap was skipped by orchestration plan and did NOT trigger, mark inactive;
        # safety rule: if any deterministic trap DID trigger even if initially marked optional, always surface it!
        traps: List[TrapAssessment] = []
        active_set = set(plan.active_checks)
        actually_skipped: List[SkippedAgentRecord] = []
        skip_lookup = {s.agent_name: s for s in plan.skipped_agents}
        for trap in all_traps:
            if trap.trap_type.value not in active_set and not trap.triggered:
                trap_key_match = next((k for k in skip_lookup if trap.trap_type.value.split("_")[0].lower() in k.lower()), None)
                if trap_key_match:
                    actually_skipped.append(skip_lookup[trap_key_match])
                trap.plain_language_alert = "Skipped by orchestrator (not applicable to this request type)."
            traps.append(trap)
        plan.skipped_agents = actually_skipped

        triggered_traps = [t for t in traps if t.triggered]
        guard_status = AgentStageStatus.FLAGGED if triggered_traps else AgentStageStatus.COMPLETED
        guard_ev_refs = [
            f"{e.source_id or 'NO_SOURCE'} [{e.evidence_state.value}]: {e.claim}"
            for t in traps
            for e in t.evidence_items
        ]
        stages.append(
            AgentStageTrace(
                stage_order=4,
                stage_name="Independent Verification",
                agent_name=self.guardian_agent.AGENT_NAME,
                status=guard_status,
                is_simulated=not semantic_supp.live_model_used,
                timestamp=utc_now_iso(),
                duration_ms=round((t5 - t4) * 1000.0, 2),
                summary=(
                    f"Executed {5 - len(actually_skipped)}/5 trap checks ({len(actually_skipped)} skipped as irrelevant); "
                    f"{len(triggered_traps)} trap(s) triggered."
                ),
                input_summary={"active_checks": plan.active_checks, "skipped_count": len(actually_skipped)},
                output_summary={t.trap_type.value: {"triggered": t.triggered, "severity": t.severity.value, "score": t.score} for t in traps},
                findings=[f"{t.trap_label}: {t.plain_language_alert}" for t in triggered_traps]
                + [f"SKIPPED {s.agent_name}: {s.reason}" for s in actually_skipped],
                evidence_refs=guard_ev_refs,
                routing_reason=f"Active checks selected by orchestrator: {', '.join(plan.active_checks)}.",
                error_or_fallback=semantic_supp.semantic_notes if not semantic_supp.live_model_used else "",
            )
        )

        # Stage 6: Data Shield (Agent 4)
        t6 = time.perf_counter()
        data_findings, redacted_text, prompt_leaks = self.shield_agent.inspect_and_redact(
            candidate_text,
            request.initial_prompt,
            request.conversation_history,
            policy,
        )
        t7 = time.perf_counter()

        # Stage 5: Risk Assessment (Agent 5)
        t8 = time.perf_counter()
        decision_engine = DecisionEngine(policy)
        decision = decision_engine.decide(traps, data_findings)
        t9 = time.perf_counter()

        risk_status = (
            AgentStageStatus.BLOCKED
            if decision.decision_action == DecisionAction.BLOCKED
            else AgentStageStatus.FLAGGED
            if decision.decision_action in {DecisionAction.SME_REVIEW_REQUIRED, DecisionAction.REVISE_AND_RECHECK, DecisionAction.CLARIFICATION_REQUIRED}
            else AgentStageStatus.COMPLETED
        )
        stages.append(
            AgentStageTrace(
                stage_order=5,
                stage_name="Risk Assessment",
                agent_name="Agent 5: Orchestrator & Human Approval",
                status=risk_status,
                is_simulated=False,
                timestamp=utc_now_iso(),
                duration_ms=round((t9 - t8) * 1000.0, 2),
                summary=decision.explanation_summary,
                input_summary={"triggered_traps": [t.trap_type.value for t in triggered_traps]},
                output_summary={
                    "overall_score": decision.overall_score,
                    "risk_band": decision.risk_band.value,
                    "decision_action": decision.decision_action.value,
                    "required_reviewer_role": decision.required_reviewer_role.value,
                },
                findings=decision.hard_stop_reasons or [decision.plain_language_guidance],
                evidence_refs=[],
            )
        )

        shield_status = (
            AgentStageStatus.BLOCKED
            if any(f.blocks_delivery for f in data_findings)
            else AgentStageStatus.FLAGGED
            if prompt_leaks
            else AgentStageStatus.COMPLETED
        )
        stages.append(
            AgentStageTrace(
                stage_order=6,
                stage_name="Data Shield",
                agent_name=self.shield_agent.AGENT_NAME,
                status=shield_status,
                is_simulated=False,
                timestamp=utc_now_iso(),
                duration_ms=round((t7 - t6) * 1000.0, 2),
                summary=(
                    f"Hard stop: detected {len(data_findings)} sensitive item(s) in draft and {len(prompt_leaks)} in prompt."
                    if (data_findings or prompt_leaks)
                    else "Passed deterministic Data Shield scan across sensitive categories."
                ),
                input_summary={"scanned_chars": len(candidate_text) + len(request.initial_prompt or "")},
                output_summary={
                    "draft_findings": len(data_findings),
                    "prompt_findings": len(prompt_leaks),
                    "hard_stop": any(f.blocks_delivery for f in data_findings),
                },
                findings=[f"{f.category} ({f.masked_preview}) -> {f.suggested_redaction}" for f in data_findings],
                evidence_refs=["SOP-SEC-301: Client Communication Data Sanitization Policy (v3.1)"] if data_findings else [],
            )
        )

        # Stage 7: Human Review (Agent 5)
        hr_status = AgentStageStatus.BLOCKED if decision.decision_action == DecisionAction.BLOCKED else AgentStageStatus.PENDING
        stages.append(
            AgentStageTrace(
                stage_order=7,
                stage_name="Human Review",
                agent_name="Agent 5: Orchestrator & Human Approval",
                status=hr_status,
                is_simulated=False,
                timestamp=utc_now_iso(),
                duration_ms=0.0,
                summary=f"Awaiting mandatory human verification ({decision.required_reviewer_role.value}). AI cannot self-approve.",
                input_summary={"required_role": decision.required_reviewer_role.value},
                output_summary={"approval_status": ApprovalStatus.BLOCKED.value if hr_status == AgentStageStatus.BLOCKED else ApprovalStatus.NOT_SUBMITTED.value},
                findings=[decision.plain_language_guidance],
                evidence_refs=[],
            )
        )

        return {
            "orchestration_plan": plan,
            "skipped_agents": actually_skipped,
            "prompt_redaction_preview": redaction_preview,
            "understanding": understanding,
            "enriched_ctx": enriched_ctx,
            "case_intel": case_intel,
            "candidate_text": candidate_text,
            "traps": traps,
            "data_findings": data_findings,
            "redacted_text": redacted_text,
            "decision": decision,
            "stages": stages,
        }
