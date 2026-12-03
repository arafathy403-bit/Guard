"""Agent 2: Cassie – Case Intelligence Agent."""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Set

from models.schemas import (
    CaseIntelligenceResult,
    CasePrecedent,
    ContextRecord,
    ParsedQueryUnderstanding,
    QueryMode,
)
from services.document_retrieval import DocumentRetrievalService
from services.storage import StorageService


def _tokenize(text: str) -> Set[str]:
    stop = {"the", "and", "for", "with", "that", "this", "from", "are", "was", "have", "can", "how", "what", "our", "your", "into", "please"}
    return {t for t in re.findall(r"[a-z0-9_]{3,}", (text or "").lower()) if t not in stop}


def _jaccard(a: Set[str], b: Set[str]) -> float:
    if not a or not b:
        return 0.0
    inter = len(a & b)
    if inter == 0:
        return 0.0
    return round(inter / len(a | b), 3)


class CaseIntelligenceAgent:
    """
    Cassie: searches historical cases, approved synthetic KB/SOPs, and synthetic scenarios.
    Never certifies or approves its own recommendation.
    """

    AGENT_NAME = "Agent 2: Cassie – Case Intelligence Agent"

    def __init__(
        self,
        storage: StorageService,
        retrieval: Optional[DocumentRetrievalService] = None,
    ) -> None:
        self.storage = storage
        self.retrieval = retrieval or DocumentRetrievalService()

    def _load_scenarios(self) -> List[Dict[str, Any]]:
        path = Path(__file__).resolve().parent.parent / "data" / "scenarios.json"
        if not path.exists():
            return []
        with path.open("r", encoding="utf-8") as fh:
            return json.load(fh)

    def retrieve_and_draft(
        self,
        initial_prompt: str,
        conversation_history: str,
        pasted_ai_response: str,
        understanding: ParsedQueryUnderstanding,
        context: ContextRecord,
    ) -> CaseIntelligenceResult:
        query_text = " ".join(
            [
                initial_prompt,
                conversation_history,
                context.operating_system,
                context.software_name,
                context.software_version,
                " ".join(context.known_facts),
            ]
        )
        q_tokens = _tokenize(query_text)
        precedents: List[CasePrecedent] = []

        # 1. Search persisted historical cases
        for hist in self.storage.list_cases()[:30]:
            h_tokens = _tokenize(f"{hist.title} {hist.initial_prompt} {hist.context_record.software_name} {hist.context_record.operating_system}")
            sim = _jaccard(q_tokens, h_tokens)
            if sim >= 0.14:
                overlap = sorted(q_tokens & h_tokens)[:5]
                precedents.append(
                    CasePrecedent(
                        source_type="Historical Case",
                        reference_id=hist.case_id,
                        title=hist.title,
                        similarity_score=sim,
                        similarity_reason=f"Matched terms: {', '.join(overlap)}",
                        resolution_pattern=hist.decision.plain_language_guidance[:160],
                        is_synthetic=hist.is_seeded_demo,
                    )
                )

        # 2. Search approved synthetic technical docs
        for doc in self.retrieval.get_all_technical_docs():
            d_text = f"{doc['title']} {doc['product']} {doc['excerpt']} {' '.join(doc.get('verified_commands', []))} {' '.join(d['command'] for d in doc.get('deprecated_commands', []))}"
            d_tokens = _tokenize(d_text)
            sim = _jaccard(q_tokens, d_tokens)
            if sim >= 0.08 or (context.software_name and context.software_name.lower() in doc["product"].lower()):
                overlap = sorted(q_tokens & d_tokens)[:5]
                precedents.append(
                    CasePrecedent(
                        source_type="Approved Synthetic KB",
                        reference_id=doc["doc_id"],
                        title=f"{doc['title']} (v{doc['version']})",
                        similarity_score=max(sim, 0.25 if context.software_name and context.software_name.lower() in doc["product"].lower() else sim),
                        similarity_reason=f"Matched domain/terms: {', '.join(overlap) or doc['product']}",
                        resolution_pattern=doc["excerpt"][:180],
                        is_synthetic=True,
                    )
                )

        # 3. Search approved synthetic SOPs
        for sop in self.retrieval.get_all_sops():
            s_text = f"{sop['sop_id']} {sop['title']} {sop['summary']} {' '.join(sop.get('approved_steps', []))}"
            s_tokens = _tokenize(s_text)
            sim = _jaccard(q_tokens, s_tokens)
            if sim >= 0.10:
                overlap = sorted(q_tokens & s_tokens)[:5]
                precedents.append(
                    CasePrecedent(
                        source_type="Approved Synthetic SOP",
                        reference_id=sop["sop_id"],
                        title=f"{sop['title']} (v{sop['version']})",
                        similarity_score=sim,
                        similarity_reason=f"Matched SOP keywords: {', '.join(overlap)}",
                        resolution_pattern="; ".join(sop.get("approved_steps", [])[:2]),
                        is_synthetic=True,
                    )
                )

        # 4. Search synthetic scenario records for precedent patterns
        for sc in self._load_scenarios():
            sc_text = f"{sc['title']} {sc['initial_prompt']} {sc.get('short_description', '')}"
            sc_tokens = _tokenize(sc_text)
            sim = _jaccard(q_tokens, sc_tokens)
            if sim >= 0.18:
                overlap = sorted(q_tokens & sc_tokens)[:5]
                precedents.append(
                    CasePrecedent(
                        source_type="Synthetic Case Precedent",
                        reference_id=sc["scenario_id"],
                        title=sc["title"],
                        similarity_score=sim,
                        similarity_reason=f"Similar incident pattern ({', '.join(overlap)})",
                        resolution_pattern=sc.get("safe_action", ""),
                        is_synthetic=True,
                    )
                )

        precedents.sort(key=lambda p: p.similarity_score, reverse=True)
        top_precedents = precedents[:5]
        precedent_found = len(top_precedents) > 0

        if understanding.query_mode == QueryMode.VERIFY_CONTENT:
            recommended_draft = pasted_ai_response
            confidence_note = (
                f"Retrieved {len(top_precedents)} synthetic/historical precedent(s) to cross-check the pasted AI draft."
                if precedent_found
                else "No matching historical case or approved KB precedent found; relying on deterministic verification."
            )
        else:
            recommended_draft = self._synthesize_live_draft(
                initial_prompt,
                conversation_history,
                understanding,
                context,
                top_precedents,
            )
            confidence_note = (
                f"SIMULATED DRAFT (DEMO_MODE): Cassie synthesized a candidate response using {len(top_precedents)} retrieved precedent(s). "
                "Cassie cannot self-certify; passing to Guardian & Shield for independent verification."
                if precedent_found
                else "SIMULATED DRAFT (DEMO_MODE): No relevant approved KB or historical precedent found. Candidate guidance is unverified and must pass Guardian & Shield checks."
            )

        return CaseIntelligenceResult(
            precedents=top_precedents,
            precedent_found=precedent_found,
            recommended_draft=recommended_draft,
            confidence_note=confidence_note,
            self_certification_forbidden=True,
            is_simulated=True,
        )

    def _synthesize_live_draft(
        self,
        initial_prompt: str,
        conversation_history: str,
        understanding: ParsedQueryUnderstanding,
        context: ContextRecord,
        precedents: List[CasePrecedent],
    ) -> str:
        """Synthesize a grounded, helpful candidate answer in DEMO_MODE for live queries."""
        p_lower = f"{initial_prompt}\n{conversation_history}".lower()
        lines: List[str] = []

        # Preserve any sensitive items if user pasted them in prompt? No, keep candidate focused on answering!
        kb_docs = self.retrieval.search_technical_docs(f"{initial_prompt} {context.software_name} {context.operating_system}")
        sop_docs = self.retrieval.search_sops(initial_prompt)

        # If user specifically asks about a command in their prompt, evaluate/include relevant guidance
        if "appx" in p_lower:
            lines.append(
                "For AppX v4+, use the supported command `appx upgrade` (do not use the removed `appx update --legacy` syntax)."
            )
        elif "postgres" in p_lower or "pg_" in p_lower:
            if "12" in context.software_version or "13" in context.software_version or "14" in context.software_version or "15" in context.software_version:
                lines.append(
                    f"For PostgreSQL {context.software_version} on {context.operating_system or 'your host'}, run read-only diagnostics first:\n"
                    "`SELECT pid, state, query, wait_event_type FROM pg_stat_activity WHERE state <> 'idle';`\n"
                    "Inspect WAL segments under `pg_wal` and use `pg_statio_user_tables` / `pg_stat_bgwriter` (note: `pg_stat_io` requires PostgreSQL 16+)."
                )
            else:
                lines.append(
                    "Run read-only PostgreSQL diagnostics first:\n"
                    "`SELECT pid, state, query, wait_event_type FROM pg_stat_activity WHERE state <> 'idle';`\n"
                    "Confirm your PostgreSQL major version before selecting version-specific views."
                )
        elif "windows" in (context.operating_system or "").lower():
            lines.append(
                f"Because the host runs {context.operating_system}, use Windows PowerShell commands rather than Linux/macOS tools:\n"
                "`Get-Service -Name <ServiceName>`\n"
                "`Test-NetConnection -ComputerName <host> -Port 443`\n"
                "`Get-WinEvent -LogName Application -MaxEvents 50`"
            )
        elif "kubernetes" in p_lower or "pod" in p_lower or "kubectl" in p_lower:
            lines.append(
                "Inspect pod and deployment status using supported Kubernetes v1.29+ commands:\n"
                "`kubectl get pods -n <namespace>`\n"
                "`kubectl describe pod <pod-name> -n <namespace>`\n"
                "`kubectl logs deployment/<name> -n <namespace> --tail=100`"
            )
        elif "tls" in p_lower or "502" in p_lower or "504" in p_lower or "certificate" in p_lower:
            lines.append(
                "Check DNS resolution and inspect the served TLS certificate chain without changing firewall rules first:\n"
                "`nslookup <hostname>`\n"
                "`openssl s_client -connect <host>:443 -servername <host>`"
            )
        elif kb_docs:
            doc = kb_docs[0]
            cmds = doc.get("verified_commands", [])[:2]
            cmd_block = "\n".join(f"`{c}`" for c in cmds)
            lines.append(
                f"Based on approved reference {doc['doc_id']} ({doc['title']}): {doc['excerpt']}\n{cmd_block}"
            )
        elif sop_docs:
            sop = sop_docs[0]
            steps = "\n".join(f"- {s}" for s in sop.get("approved_steps", [])[:3])
            lines.append(
                f"Following approved procedure {sop['sop_id']} ({sop['title']}):\n{steps}"
            )
        else:
            # Arbitrary unseen query with no KB match: provide honest, structured triage without inventing commands or SOPs
            lines.append(
                f"Initial triage guidance for your {understanding.technical_domain} question:\n"
                "1. Confirm the exact operating system, software version, and environment before running remediation steps.\n"
                "2. Capture recent application logs, health-check status, and any recent configuration changes.\n"
                "3. Review findings with a Technical SME because no matching approved knowledge base article was found for this specific scenario."
            )

        if understanding.missing_information:
            lines.append(
                "Please confirm the following missing context before applying changes: "
                + "; ".join(understanding.missing_information[:3])
                + "."
            )

        return "\n\n".join(lines)
