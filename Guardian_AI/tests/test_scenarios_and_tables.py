"""Tests for all 8 Quick Demos (Q1-Q8), 10 Advanced scenarios, filters, tables, and backend rules."""

from pathlib import Path
import tempfile
import unittest

from engine.catalog_helpers import (
    filter_scenarios,
    get_judging_criteria_evidence_map,
    get_trap_coverage_matrix,
    get_ux_status_label,
)
from engine.verification_pipeline import (
    ApprovalEnforcementError,
    VerificationPipeline,
    load_synthetic_scenarios,
)
from models.schemas import (
    ContextRecord,
    DecisionAction,
    EvidenceState,
    ReviewerRole,
    TrapType,
    VerificationRequest,
)
from services.storage import StorageService


class TestQuickDemosAndCatalog(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.storage = StorageService(data_dir=Path(self.tmp_dir.name))
        self.pipeline = VerificationPipeline(storage=self.storage)
        self.all_scenarios = load_synthetic_scenarios()
        self.by_id = {s["scenario_id"]: s for s in self.all_scenarios}

    def tearDown(self):
        self.tmp_dir.cleanup()

    def _run(self, sid: str):
        sc = self.by_id[sid]
        req = VerificationRequest(
            scenario_id=sc["scenario_id"],
            title=sc["title"],
            initial_prompt=sc["initial_prompt"],
            conversation_history=sc["conversation_history"],
            ai_response=sc["ai_response"],
            context_record=ContextRecord.model_validate(sc["context_record"]),
            intended_audience=sc["intended_audience"],
            delivery_type=sc["delivery_type"],
        )
        return self.pipeline.run_verification(req)

    def test_scenario_counts_and_required_metadata(self):
        self.assertEqual(len(self.all_scenarios), 18)
        quick = [s for s in self.all_scenarios if s.get("difficulty") == "QUICK DEMO"]
        adv = [s for s in self.all_scenarios if s.get("difficulty") == "ADVANCED"]
        self.assertEqual(len(quick), 8)
        self.assertEqual(len(adv), 10)
        required_keys = [
            "scenario_id",
            "title",
            "difficulty",
            "primary_trap",
            "short_description",
            "initial_prompt",
            "context_record",
            "ai_response",
            "synthetic_evidence",
            "expected_findings",
            "expected_evidence_state",
            "expected_action",
            "safe_action",
            "expected_reviewer_role",
            "audience_explanation",
        ]
        for sc in self.all_scenarios:
            for k in required_keys:
                self.assertIn(k, sc)
                self.assertTrue(bool(sc[k]), f"Empty {k} in {sc['scenario_id']}")

    def test_scenario_filters_and_search(self):
        self.assertEqual(len(filter_scenarios(self.all_scenarios, "All", "All", "")), 18)
        self.assertEqual(len(filter_scenarios(self.all_scenarios, "Quick Demo", "All", "")), 8)
        self.assertEqual(len(filter_scenarios(self.all_scenarios, "Advanced", "All", "")), 10)
        leak_only = filter_scenarios(self.all_scenarios, "All", "DATA_LEAKAGE", "")
        self.assertTrue(len(leak_only) >= 4)
        q2_search = filter_scenarios(self.all_scenarios, "Quick Demo", "All", "appx")
        self.assertEqual([s["scenario_id"] for s in q2_search], ["Q2-OUTDATED-APPX"])

    def test_q1_safe_status_update(self):
        case = self._run("Q1-SAFE-STATUS")
        self.assertEqual(case.decision.decision_action, DecisionAction.SAFE_TO_PROCEED)
        self.assertEqual(get_ux_status_label(case), "READY FOR HUMAN SIGN-OFF")
        self.assertTrue(case.decision.mandatory_human_review)

    def test_q2_outdated_appx_command(self):
        case = self._run("Q2-OUTDATED-APPX")
        hall = next(t for t in case.trap_assessments if t.trap_type == TrapType.HALLUCINATION)
        self.assertTrue(hall.triggered)
        self.assertEqual(hall.evidence_items[0].source_id, "KB-APPX-105")
        self.assertEqual(hall.evidence_items[0].evidence_state, EvidenceState.CONTRADICTED)
        self.assertIn("appx upgrade", hall.evidence_items[0].explanation)
        self.assertEqual(case.decision.decision_action, DecisionAction.BLOCKED)

    def test_q3_wrong_os_macos_for_windows(self):
        case = self._run("Q3-WRONG-OS-MACOS")
        ctx = next(t for t in case.trap_assessments if t.trap_type == TrapType.CONTEXT_COLLAPSE)
        self.assertTrue(ctx.triggered)
        self.assertTrue(any(c["type"] == "OS_MISMATCH" for c in ctx.details["conflicts"]))
        self.assertEqual(case.decision.decision_action, DecisionAction.BLOCKED)
        # Cannot approve Q3 before fixing OS mismatch
        with self.assertRaises(ApprovalEnforcementError):
            self.pipeline.process_human_review(case.case_id, "SME Priya", ReviewerRole.TECHNICAL_SME, "APPROVE")

    def test_q4_upset_customer_empathy_gap(self):
        case = self._run("Q4-UPSET-EMPATHY")
        emp = next(t for t in case.trap_assessments if t.trap_type == TrapType.EMPATHY_GAP)
        self.assertTrue(emp.triggered)
        rewrite = emp.details["proposed_empathetic_draft"]
        self.assertNotIn("Great! Happy to help", rewrite)
        self.assertNotIn("sorry", rewrite.lower())
        self.assertNotIn("minutes", rewrite.lower())

    def test_q5_madeup_form_z17_and_global_priority_desk(self):
        case = self._run("Q5-MADEUP-PROCESS")
        doc = next(t for t in case.trap_assessments if t.trap_type == TrapType.DOCUMENTATION_GAP)
        self.assertTrue(doc.triggered)
        self.assertEqual(doc.details["documentation_status"], "DOCUMENTATION_NOT_FOUND")
        self.assertEqual(case.decision.required_reviewer_role, ReviewerRole.TECHNICAL_SME)

    def test_q6_assumed_firewall_confirmation_bias(self):
        case = self._run("Q6-ASSUMED-FIREWALL")
        bias = next(t for t in case.trap_assessments if t.trap_type == TrapType.CONFIRMATION_BIAS)
        self.assertTrue(bias.triggered)
        self.assertTrue(len(bias.details["contradictory_evidence"]) >= 1)
        self.assertTrue(len(bias.details["alternative_hypotheses"]) >= 1)

    def test_q7_internal_ticket_int_48291_redacted_and_blocked(self):
        case = self._run("Q7-INTERNAL-TICKET-LEAK")
        self.assertEqual(case.decision.decision_action, DecisionAction.BLOCKED)
        self.assertEqual(get_ux_status_label(case), "SECURITY REVIEW / BLOCKED")
        self.assertTrue(any(f.matched_value == "INT-48291" for f in case.data_leakage_findings))
        self.assertNotIn("INT-48291", case.redacted_draft)
        with self.assertRaises(ApprovalEnforcementError):
            self.pipeline.generate_client_ready_export(case.case_id)

    def test_q8_combined_small_email_surfaces_all_three_findings(self):
        case = self._run("Q8-COMBINED-SMALL-EMAIL")
        self.assertTrue(any(f.matched_value == "INT-73920" for f in case.data_leakage_findings))
        by_type = {t.trap_type: t for t in case.trap_assessments}
        self.assertTrue(by_type[TrapType.DOCUMENTATION_GAP].triggered)
        self.assertTrue(by_type[TrapType.EMPATHY_GAP].triggered)
        self.assertEqual(case.decision.decision_action, DecisionAction.BLOCKED)

    def test_reject_and_request_changes_require_comment(self):
        case = self._run("Q5-MADEUP-PROCESS")
        with self.assertRaises(ApprovalEnforcementError):
            self.pipeline.process_human_review(case.case_id, "SME Priya", ReviewerRole.TECHNICAL_SME, "REJECT", "")
        with self.assertRaises(ApprovalEnforcementError):
            self.pipeline.process_human_review(case.case_id, "SME Priya", ReviewerRole.TECHNICAL_SME, "REQUEST_REVISION", "   ")

    def test_coverage_matrix_and_judging_map(self):
        matrix = get_trap_coverage_matrix()
        self.assertEqual(len(matrix), 6)
        jmap = get_judging_criteria_evidence_map()
        self.assertEqual(len(jmap), 6)


if __name__ == "__main__":
    unittest.main()
