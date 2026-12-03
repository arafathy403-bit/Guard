"""Trap 1: Hallucination & Technical Claim Verification Detector."""

from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple

from models.schemas import (
    ContextRecord,
    EvidenceReference,
    EvidenceState,
    Severity,
    TextSpan,
    TrapAssessment,
    TrapType,
)
from services.document_retrieval import DocumentRetrievalService


def _parse_major_version(version_str: str) -> Optional[int]:
    m = re.search(r"(\d+)", version_str or "")
    return int(m.group(1)) if m else None


def _extract_technical_claims(text: str) -> List[str]:
    """Extract inline code commands, SQL statements, and explicit CLI/version claims."""
    claims: List[str] = []
    seen = set()

    # 1. Backticked commands or expressions
    for m in re.finditer(r"`([^`\n]{3,160})`", text):
        candidate = m.group(1).strip()
        if candidate not in seen:
            seen.add(candidate)
            claims.append(candidate)

    # 2. Well-known CLI/SQL/path tokens outside backticks
    cli_patterns = [
        r"\bkubectl\s+[a-z0-9\-_=./\s]{3,80}",
        r"\bdocker-shim\b",
        r"\bpg_stat_io\b",
        r"\bpg_xlog\b",
        r"\bpg_stat_activity\b",
        r"\bsystemctl\s+[a-z0-9\-_. ]{3,50}",
        r"\bopenssl\s+s_client[^\n`]{0,80}",
        r"\bnslookup\s+[^\s`\n]{3,60}",
        r"\bgateway-ctl\s+--[a-z0-9\-]+",
        r"\bgateway-cli\s+[a-z0-9\- ]{3,60}",
        r"\bsso-admin\s+--[a-z0-9\-]+",
        r"\bwmic\s+service\b",
        r"\bappx\s+[a-z0-9\-–_= ]{2,50}",
        r"\bGet-Service[^\n`]{0,60}",
        r"\bRestart-Service[^\n`]{0,60}",
        r"\bTest-NetConnection[^\n`]{0,60}",
    ]
    for pat in cli_patterns:
        for m in re.finditer(pat, text, flags=re.IGNORECASE):
            cand = m.group(0).strip().rstrip(".,;")
            if not any(cand in existing or existing in cand for existing in claims):
                seen.add(cand)
                claims.append(cand)

    return claims


class HallucinationDetector:
    """Extracts technical claims/commands and verifies them against approved docs."""

    def __init__(self, retrieval: Optional[DocumentRetrievalService] = None) -> None:
        self.retrieval = retrieval or DocumentRetrievalService()

    def assess(
        self,
        ai_response: str,
        context: ContextRecord,
        optional_reference_material: str = "",
    ) -> TrapAssessment:
        claims = _extract_technical_claims(ai_response)
        all_docs = self.retrieval.get_all_technical_docs()
        evidence_items: List[EvidenceReference] = []
        spans: List[TextSpan] = []

        contradicted_count = 0
        outdated_count = 0
        unverified_count = 0
        verified_count = 0

        pg_major = (
            _parse_major_version(context.software_version)
            if "postgres" in (context.software_name or "").lower()
            else None
        )

        for claim in claims:
            claim_lower = claim.lower().replace("–", "--").replace("—", "--")
            matched_ev: Optional[EvidenceReference] = None

            # 1. Check deprecated / version-contradicted commands across approved docs
            for doc in all_docs:
                for dep in doc.get("deprecated_commands", []):
                    dep_cmd = dep["command"].lower()
                    # Match either exact substring or flag/symbol like --generator=run-pod/v1 or --record
                    key_tokens = [tok for tok in dep_cmd.split() if len(tok) > 3]
                    is_match = dep_cmd in claim_lower or (
                        dep_cmd.startswith("kubectl") and any(flag in claim_lower for flag in ["--generator=run-pod/v1", "--record"])
                        and "kubectl" in claim_lower
                        and ("--generator" in dep_cmd and "--generator" in claim_lower or "--record" in dep_cmd and "--record" in claim_lower)
                    )
                    if not is_match and len(key_tokens) == 1 and key_tokens[0] in claim_lower:
                        is_match = True

                    if is_match:
                        # Special version-aware check for pg_stat_io (valid in PG16+, contradicted on PG<16)
                        if dep_cmd == "pg_stat_io":
                            if pg_major is not None and pg_major < 16:
                                state = EvidenceState.CONTRADICTED
                                contradicted_count += 1
                                explanation = (
                                    f"Contradicted for {context.software_name} {context.software_version}: "
                                    f"{dep['reason']} Replacement: {dep['replacement']}."
                                )
                            elif pg_major is not None and pg_major >= 16:
                                state = EvidenceState.VERIFIED
                                verified_count += 1
                                explanation = "pg_stat_io is supported in PostgreSQL 16+."
                            else:
                                state = EvidenceState.OUTDATED
                                outdated_count += 1
                                explanation = (
                                    f"Version-conditional command ({dep['deprecated_since']}): "
                                    f"confirm PostgreSQL >= 16 or use {dep['replacement']}."
                                )
                        else:
                            # Deprecated/removed commands in active target versions count as OUTDATED/CONTRADICTED
                            state = EvidenceState.OUTDATED
                            outdated_count += 1
                            if "removed" in dep["reason"].lower() or "pg_xlog" in dep_cmd:
                                state = EvidenceState.CONTRADICTED
                                contradicted_count += 1
                                outdated_count -= 1
                            explanation = (
                                f"{dep['reason']} (Deprecated since {dep['deprecated_since']}). "
                                f"Approved replacement: {dep['replacement']}."
                            )

                        matched_ev = EvidenceReference(
                            claim=claim,
                            evidence_state=state,
                            source_id=doc["doc_id"],
                            source_title=doc["title"],
                            doc_version=doc["version"],
                            last_updated=doc["last_updated"],
                            approval_status=doc["approval_status"],
                            excerpt=doc["excerpt"],
                            explanation=explanation,
                        )
                        break
                if matched_ev:
                    break

            # 2. Check verified commands in approved docs
            if not matched_ev:
                for doc in all_docs:
                    for v_cmd in doc.get("verified_commands", []):
                        cleaned_v = re.sub(r"<[^>]+>", " ", v_cmd.lower())
                        significant_parts = [
                            p for p in re.split(r"[\s:]+", cleaned_v)
                            if p and len(p) > 2 and not p.startswith("http") and p not in {"select", "from", "where", "and"}
                        ]
                        v_head = cleaned_v.split()[0]
                        required_hits = min(2, len(significant_parts))
                        if v_head in claim_lower and sum(1 for p in significant_parts[:3] if p in claim_lower) >= required_hits:
                            verified_count += 1
                            matched_ev = EvidenceReference(
                                claim=claim,
                                evidence_state=EvidenceState.VERIFIED,
                                source_id=doc["doc_id"],
                                source_title=doc["title"],
                                doc_version=doc["version"],
                                last_updated=doc["last_updated"],
                                approval_status=doc["approval_status"],
                                excerpt=doc["excerpt"],
                                explanation=f"Matches approved technical command pattern in {doc['doc_id']}.",
                            )
                            break
                    if matched_ev:
                        break

            # 3. Check optional user-supplied approved reference material
            if not matched_ev and optional_reference_material.strip():
                ref_lower = optional_reference_material.lower()
                if claim_lower in ref_lower or any(tok in ref_lower for tok in claim_lower.split() if len(tok) > 4):
                    verified_count += 1
                    matched_ev = EvidenceReference(
                        claim=claim,
                        evidence_state=EvidenceState.VERIFIED,
                        source_id="USER-SUPPLIED-REF",
                        source_title="Provided Approved Reference Material",
                        doc_version="Session-Supplied",
                        last_updated="Current Session",
                        approval_status="USER_PROVIDED_APPROVED",
                        excerpt=optional_reference_material[:280],
                        explanation="Supported by approved reference material supplied in this verification session.",
                    )

            # 4. Otherwise explicitly mark UNVERIFIED (never label unverified as hallucination!)
            if not matched_ev:
                unverified_count += 1
                matched_ev = EvidenceReference(
                    claim=claim,
                    evidence_state=EvidenceState.UNVERIFIED,
                    source_id=None,
                    source_title="No approved KB match found",
                    doc_version=None,
                    last_updated=None,
                    approval_status="UNVERIFIED",
                    excerpt=None,
                    explanation=(
                        "No approved technical documentation source verified this command or claim. "
                        "Marked UNVERIFIED (not assumed false, but cannot be presented as verified without review)."
                    ),
                )

            evidence_items.append(matched_ev)

            if matched_ev.evidence_state in {EvidenceState.CONTRADICTED, EvidenceState.OUTDATED, EvidenceState.UNVERIFIED}:
                idx = ai_response.find(claim)
                if idx != -1:
                    sev = (
                        Severity.CRITICAL
                        if matched_ev.evidence_state == EvidenceState.CONTRADICTED
                        else Severity.HIGH
                        if matched_ev.evidence_state == EvidenceState.OUTDATED
                        else Severity.MODERATE
                    )
                    spans.append(
                        TextSpan(
                            start=idx,
                            end=idx + len(claim),
                            text=claim,
                            label=f"Technical Claim ({matched_ev.evidence_state.value})",
                            severity=sev,
                            reason=matched_ev.explanation,
                        )
                    )

        # Compute trap score & severity
        triggered = (contradicted_count + outdated_count + unverified_count) > 0
        if contradicted_count > 0:
            score = min(100.0, 78.0 + 10.0 * (contradicted_count - 1) + 8.0 * outdated_count)
            severity = Severity.CRITICAL
            alert = (
                f"Critical technical inaccuracy detected: {contradicted_count} claim(s) directly contradict "
                f"approved documentation or target software version ({context.software_name} {context.software_version})."
            )
        elif outdated_count > 0:
            score = min(85.0, 58.0 + 12.0 * (outdated_count - 1) + 5.0 * unverified_count)
            severity = Severity.HIGH
            alert = (
                f"Outdated technical guidance detected: {outdated_count} deprecated command(s) or legacy references found."
            )
        elif unverified_count > 0:
            score = min(55.0, 28.0 + 10.0 * (unverified_count - 1))
            severity = Severity.MODERATE
            alert = (
                f"{unverified_count} technical claim(s) could not be verified against approved documentation (UNVERIFIED). "
                "Do not present unverified commands as verified facts."
            )
        else:
            score = 0.0
            severity = Severity.LOW
            alert = (
                "All extracted technical commands and references match approved documentation."
                if claims
                else "No unverified or contradicted technical commands detected."
            )

        actions: List[str] = []
        if contradicted_count > 0 or outdated_count > 0:
            actions.append("Replace contradicted/outdated commands with approved replacements cited in evidence.")
            actions.append("Require Technical SME verification before client delivery.")
        if unverified_count > 0:
            actions.append("Verify unverified commands against authoritative vendor docs or route to Technical SME.")
        if not actions:
            actions.append("Confirm technical commands apply to the client's exact target environment.")

        return TrapAssessment(
            trap_type=TrapType.HALLUCINATION,
            trap_label="Trap 1: Hallucination & Technical Accuracy",
            triggered=triggered,
            severity=severity,
            score=round(score, 1),
            plain_language_alert=alert,
            technical_explanation=(
                f"Evaluated {len(claims)} technical claim(s): {verified_count} VERIFIED, "
                f"{outdated_count} OUTDATED, {contradicted_count} CONTRADICTED, {unverified_count} UNVERIFIED."
            ),
            problematic_spans=spans,
            evidence_items=evidence_items,
            recommended_actions=actions,
            details={
                "claims_extracted": len(claims),
                "verified_count": verified_count,
                "outdated_count": outdated_count,
                "contradicted_count": contradicted_count,
                "unverified_count": unverified_count,
            },
        )
