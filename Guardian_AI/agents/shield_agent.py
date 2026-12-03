"""Agent 4: Shield Agent (Cross-Cutting Data Leakage Protection)."""

from __future__ import annotations

from typing import List, Tuple

from detectors.data_shield import DataShieldDetector
from models.schemas import DataLeakageFinding, GovernancePolicy


class ShieldAgent:
    """Detects and redacts sensitive/internal data and enforces hard-stop delivery blocks."""

    AGENT_NAME = "Agent 4: Shield Agent"

    def inspect_and_redact(
        self,
        candidate_response: str,
        initial_prompt: str,
        conversation_history: str,
        policy: GovernancePolicy,
    ) -> Tuple[List[DataLeakageFinding], str, List[DataLeakageFinding]]:
        shield = DataShieldDetector(enabled_categories=policy.enabled_data_shield_categories)
        response_findings = shield.scan(candidate_response)
        redacted_response = shield.redact(candidate_response, response_findings)
        prompt_findings = shield.scan(f"{initial_prompt}\n{conversation_history}")
        return response_findings, redacted_response, prompt_findings
