"""Dual-mode Cassie Backend Connector (In-Process Cassie Triage + Optional External HTTP Service)."""

from __future__ import annotations

import os
from typing import Optional

import httpx

from agents.case_intelligence_agent import CaseIntelligenceAgent
from models.schemas import (
    CaseIntelligenceResult,
    CasePrecedent,
    ContextRecord,
    GovernancePolicy,
    ParsedQueryUnderstanding,
    QueryMode,
)
from services.cassie_engine import CassieTriageEngine
from services.document_retrieval import DocumentRetrievalService
from services.gemini_adapter import GeminiEnterpriseAdapter
from services.storage import StorageService


class CassieConnector:
    """
    Two independent Cassie integration options:
      - Option A (Built-in Python Backend): Combines CassieTriageEngine (history/active/bugs/playbooks),
        StorageService historical cases, approved KB/SOPs, and optional TCS GenAI Lab synthesis.
      - Option B (External Cassie Service): Calls CASSIE_BACKEND_URL if configured, falling back to Option A.
    """

    def __init__(
        self,
        storage: StorageService,
        retrieval: Optional[DocumentRetrievalService] = None,
    ) -> None:
        self.storage = storage
        self.retrieval = retrieval or DocumentRetrievalService()
        self.builtin_cassie = CaseIntelligenceAgent(storage, self.retrieval)
        self.triage_engine = CassieTriageEngine()
        self.external_url = (os.getenv("CASSIE_BACKEND_URL") or "").strip()

    def resolve(
        self,
        redacted_prompt: str,
        redacted_history: str,
        pasted_ai_response: str,
        understanding: ParsedQueryUnderstanding,
        context: ContextRecord,
        policy: GovernancePolicy,
    ) -> CaseIntelligenceResult:
        # Option B: External Cassie Backend Service (if configured)
        if self.external_url and understanding.query_mode == QueryMode.ASK_QUESTION:
            try:
                resp = httpx.post(
                    self.external_url,
                    json={
                        "prompt": redacted_prompt,
                        "history": redacted_history,
                        "context": context.model_dump(),
                    },
                    timeout=8.0,
                )
                if resp.status_code == 200:
                    data = resp.json()
                    rec = (data.get("recommendation") or data.get("answer") or "").strip()
                    if rec:
                        base = self.builtin_cassie.retrieve_and_draft(
                            redacted_prompt,
                            redacted_history,
                            pasted_ai_response,
                            understanding,
                            context,
                        )
                        base.recommended_draft = rec
                        base.is_simulated = False
                        base.confidence_note = f"Retrieved from external Cassie service ({self.external_url}); subject to Guardian & Shield checks."
                        return base
            except Exception:
                pass  # Fall through cleanly to Option A

        # Option A: Built-in Cassie Triage Engine + Guardian KB/SOP/History
        cassie_triage = self.triage_engine.triage(
            f"{redacted_prompt} {redacted_history}".strip(),
            version_hint=context.software_version,
        )
        base_result = self.builtin_cassie.retrieve_and_draft(
            redacted_prompt,
            redacted_history,
            pasted_ai_response,
            understanding,
            context,
        )

        # Merge Cassie's ranked multi-source matches (active cases, bugs, playbooks, resolved cases)
        cassie_precedents = [
            CasePrecedent(
                source_type=f"Cassie ({m.type})",
                reference_id=m.id,
                title=f"{m.title} [{m.verification.upper()}]",
                similarity_score=round(m.score / 100.0, 3),
                similarity_reason=" ".join(m.why_matched) or m.next_action,
                resolution_pattern=m.mismatch or m.summary,
                is_synthetic=True,
            )
            for m in cassie_triage.ranked_matches
        ]
        merged_precedents = cassie_precedents + [
            p for p in base_result.precedents
            if p.reference_id not in {cp.reference_id for cp in cassie_precedents}
        ]
        base_result.precedents = merged_precedents[:6]
        base_result.precedent_found = len(base_result.precedents) > 0

        if understanding.query_mode == QueryMode.ASK_QUESTION and cassie_triage.ranked_matches:
            step_lines = "\n".join(f"- {s}" for s in cassie_triage.recommended_steps)
            cassie_draft = f"{cassie_triage.resolution_summary}\n\nRecommended steps:\n{step_lines}".strip()
            base_result.recommended_draft = cassie_draft
            base_result.confidence_note = (
                f"Cassie Triage matched {len(cassie_triage.ranked_matches)} multi-source record(s) "
                f"(verified match: {cassie_triage.has_verified_match}). Cannot self-certify."
            )

        # Optional live TCS GenAI Lab enrichment (using ONLY redacted prompt!)
        if understanding.query_mode == QueryMode.ASK_QUESTION and policy.adapter_mode == "ENTERPRISE_ADAPTER":
            adapter = GeminiEnterpriseAdapter(policy.adapter_mode)
            precedent_summary = "\n".join(
                f"- [{p.source_type} {p.reference_id}] {p.title}: {p.resolution_pattern}"
                for p in base_result.precedents[:4]
            ) or "No matching precedent found."

            llm_res = adapter.invoke_chat(
                prompt=(
                    f"Sanitized user query: {redacted_prompt}\n"
                    f"Context: OS={context.operating_system or 'Unspecified'}, "
                    f"Software={context.software_name or 'Unspecified'} {context.software_version}, "
                    f"Env={context.environment}.\n"
                    f"Cassie & KB precedents:\n{precedent_summary}\n\n"
                    "Provide a concise, helpful resolution summary grounded strictly in the precedents and context. "
                    "Never invent ticket IDs, SOP IDs, or SLA promises. Note missing info or version mismatches."
                ),
                system_prompt="You are Cassie, a cautious Case Intelligence assistant. Never fabricate SOPs or secrets.",
                max_tokens=320,
            )
            if llm_res.success and llm_res.content:
                base_result.recommended_draft = llm_res.content
                base_result.is_simulated = False
                base_result.confidence_note = (
                    f"Live TCS GenAI Lab ({llm_res.model}) + {len(base_result.precedents)} Cassie/KB precedent(s). "
                    "Awaiting independent Guardian & Shield verification."
                )
            else:
                base_result.confidence_note += f" (LLM fallback to deterministic Cassie: {llm_res.fallback_reason})"

        return base_result
