"""Automated tests for Risk Engine, Decision Engine, and Reviewer Routing."""

import unittest

from detectors.data_shield import DataShieldDetector
from engine.decision_engine import DecisionEngine
from engine.reviewer_router import ReviewerRouter
from models.schemas import (
    DecisionAction,
    EvidenceReference,
    EvidenceState,
    ReviewerRole,
    Severity,
    TrapAssessment,
    TrapType,
)


class TestDecisionAndRiskEngine(unittest.TestCase):
    def _clean_traps(self):
        return [
            TrapAssessment(trap_type=TrapType.HALLUCINATION, trap_label="T1", triggered=False, severity=Severity.LOW, score=0.0, plain_language_alert="OK"),
            TrapAssessment(trap_type=TrapType.CONTEXT_COLLAPSE, trap_label="T2", triggered=False, severity=Severity.LOW, score=0.0, plain_language_alert="OK"),
            TrapAssessment(trap_type=TrapType.EMPATHY_GAP, trap_label="T3", triggered=False, severity=Severity.LOW, score=0.0, plain_language_alert="OK"),
            TrapAssessment(trap_type=TrapType.DOCUMENTATION_GAP, trap_label="T4", triggered=False, severity=Severity.LOW, score=0.0, plain_language_alert="OK"),
            TrapAssessment(trap_type=TrapType.CONFIRMATION_BIAS, trap_label="T5", triggered=False, severity=Severity.LOW, score=0.0, plain_language_alert="OK"),
        ]

    def test_critical_leakage_hard_stop_overrides_zero_trap_score(self):
        engine = DecisionEngine()
        traps = self._clean_traps()
        leaks = DataShieldDetector().scan("Internal ticket INT-INC-12345 on 10.1.2.3")
        dec = engine.decide(traps, leaks)
        self.assertTrue(dec.hard_stop_triggered)
        self.assertEqual(dec.decision_action, DecisionAction.BLOCKED)
        self.assertEqual(dec.required_reviewer_role, ReviewerRole.SECURITY_REVIEWER)
        self.assertTrue(dec.mandatory_human_review)
        self.assertTrue(len(dec.decision_reasons) >= 1)

    def test_contradicted_tech_triggers_block_and_technical_sme(self):
        engine = DecisionEngine()
        traps = self._clean_traps()
        traps[0] = TrapAssessment(
            trap_type=TrapType.HALLUCINATION,
            trap_label="Trap 1",
            triggered=True,
            severity=Severity.CRITICAL,
            score=85.0,
            plain_language_alert="Contradicted command",
            evidence_items=[EvidenceReference(claim="pg_xlog", evidence_state=EvidenceState.CONTRADICTED)],
        )
        dec = engine.decide(traps, [])
        self.assertEqual(dec.decision_action, DecisionAction.BLOCKED)
        self.assertEqual(dec.required_reviewer_role, ReviewerRole.TECHNICAL_SME)
        self.assertGreaterEqual(dec.overall_score, 75.0)

    def test_low_risk_still_requires_explicit_human_signoff(self):
        engine = DecisionEngine()
        dec = engine.decide(self._clean_traps(), [])
        self.assertEqual(dec.risk_band, Severity.LOW)
        self.assertEqual(dec.decision_action, DecisionAction.SAFE_TO_PROCEED)
        self.assertTrue(dec.mandatory_human_review)
        self.assertEqual(dec.required_reviewer_role, ReviewerRole.EMPLOYEE_SELF_REVIEW)

    def test_reviewer_role_authorization_blocks_ai_and_insufficient_roles(self):
        ok_ai, _ = ReviewerRouter.can_actor_approve(ReviewerRole.EMPLOYEE_SELF_REVIEW, ReviewerRole.EMPLOYEE_SELF_REVIEW, "Guardian AI")
        self.assertFalse(ok_ai)

        ok_peer_for_sec, _ = ReviewerRouter.can_actor_approve(ReviewerRole.SECURITY_REVIEWER, ReviewerRole.PEER_REVIEWER, "Jane Smith")
        self.assertFalse(ok_peer_for_sec)

        ok_sec, _ = ReviewerRouter.can_actor_approve(ReviewerRole.SECURITY_REVIEWER, ReviewerRole.SECURITY_REVIEWER, "Sec Lead")
        self.assertTrue(ok_sec)


if __name__ == "__main__":
    unittest.main()
