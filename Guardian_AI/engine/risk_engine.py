"""Explainable Risk Engine for Guardian AI."""

from __future__ import annotations

from typing import List, Tuple

from models.schemas import (
    DataLeakageFinding,
    GovernancePolicy,
    RiskScoreComponent,
    Severity,
    TrapAssessment,
)


class RiskEngine:
    """Computes configurable weighted risk scores across the 5 traps plus compound risk."""

    def __init__(self, policy: GovernancePolicy | None = None) -> None:
        self.policy = policy or GovernancePolicy()

    def compute_risk(
        self,
        trap_assessments: List[TrapAssessment],
        data_leakage_findings: List[DataLeakageFinding],
    ) -> Tuple[float, Severity, List[RiskScoreComponent]]:
        weights = self.policy.trap_weights
        components: List[RiskScoreComponent] = []
        weighted_sum = 0.0
        triggered_traps = 0
        max_trap_score = 0.0

        for assessment in trap_assessments:
            w = float(weights.get(assessment.trap_type.value, 0.0))
            contrib = round(assessment.score * w, 2)
            weighted_sum += contrib
            if assessment.triggered:
                triggered_traps += 1
            if assessment.score > max_trap_score:
                max_trap_score = assessment.score
            components.append(
                RiskScoreComponent(
                    factor=assessment.trap_label,
                    weight=w,
                    raw_score=assessment.score,
                    weighted_contribution=contrib,
                    reason=assessment.plain_language_alert,
                )
            )

        # Compound multi-trap multiplier (10% default weight)
        compound_raw = 0.0
        if triggered_traps == 2:
            compound_raw = 50.0
        elif triggered_traps == 3:
            compound_raw = 75.0
        elif triggered_traps >= 4:
            compound_raw = 100.0

        cw = float(self.policy.compound_risk_weight)
        compound_contrib = round(compound_raw * cw, 2)
        weighted_sum += compound_contrib
        components.append(
            RiskScoreComponent(
                factor="Compound Multi-Trap Exposure",
                weight=cw,
                raw_score=compound_raw,
                weighted_contribution=compound_contrib,
                reason=f"{triggered_traps} trap(s) triggered simultaneously.",
            )
        )

        # Ensure a severe single-trap failure is not diluted into LOW/MODERATE by zeros in other traps
        effective_score = weighted_sum
        if any(a.severity == Severity.CRITICAL and a.triggered for a in trap_assessments):
            effective_score = max(effective_score, float(self.policy.thresholds.get("CRITICAL_MIN", 75)))
        elif any(a.severity == Severity.HIGH and a.triggered for a in trap_assessments):
            effective_score = max(effective_score, float(self.policy.thresholds.get("MODERATE_MAX", 49) + 6))

        # Critical data leakage is an independent hard-stop; reflect it in score floor too
        if any(f.blocks_delivery for f in data_leakage_findings):
            effective_score = max(effective_score, 85.0)
            components.append(
                RiskScoreComponent(
                    factor="Data Shield (Independent Hard-Stop Control)",
                    weight=1.0,
                    raw_score=100.0,
                    weighted_contribution=0.0,
                    reason=(
                        f"{len(data_leakage_findings)} sensitive data leakage item(s) detected. "
                        "Enforced as an independent hard-stop rather than averaged."
                    ),
                )
            )

        overall_score = round(min(100.0, effective_score), 1)
        band = self._score_to_band(overall_score)
        return overall_score, band, components

    def _score_to_band(self, score: float) -> Severity:
        t = self.policy.thresholds
        if score <= t.get("LOW_MAX", 24):
            return Severity.LOW
        if score <= t.get("MODERATE_MAX", 49):
            return Severity.MODERATE
        if score <= t.get("HIGH_MAX", 74):
            return Severity.HIGH
        return Severity.CRITICAL
