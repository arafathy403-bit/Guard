"""End-to-end workflow tests: Low/High/Critical paths, approval enforcement, and export guard."""

from pathlib import Path
import tempfile
import unittest

from engine.verification_pipeline import (
    ApprovalEnforcementError,
    VerificationPipeline,
    load_synthetic_scenarios,
)
from models.schemas import (
    ApprovalStatus,
    ContextRecord,
    DecisionAction,
    ReviewerRole,
    VerificationRequest,
)
from services.storage import StorageService


class TestEndToEndWorkflows(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.storage = StorageService(data_dir=Path(self.tmp_dir.name))
        self.pipeline = VerificationPipeline(storage=self.storage)
        self.scenarios = {s["scenario_id"]: s for s in load_synthetic_scenarios()}

    def tearDown(self):
        self.tmp_dir.cleanup()

    def _run_scenario(self, scenario_id: str):
        sc = self.scenarios[scenario_id]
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

    def test_all_18_synthetic_scenarios_load_and_execute(self):
        self.assertEqual(len(self.scenarios), 18)
        for sid in self.scenarios:
            case = self._run_scenario(sid)
            self.assertIsNotNone(case.decision)
            self.assertTrue(len(case.decision.decision_reasons) >= 1)

    def test_path_a_low_risk_requires_signoff_before_export(self):
        case = self._run_scenario("Q1-SAFE-STATUS")
        self.assertEqual(case.decision.decision_action, DecisionAction.SAFE_TO_PROCEED)

        # Cannot export before human sign-off
        with self.assertRaises(ApprovalEnforcementError):
            self.pipeline.generate_client_ready_export(case.case_id)

        # Cannot sign off without confirming checklist
        with self.assertRaises(ApprovalEnforcementError):
            self.pipeline.confirm_employee_self_signoff(case.case_id, "Alex Rivera", checklist_confirmed=False)

        # Valid sign-off unlocks export
        self.pipeline.confirm_employee_self_signoff(case.case_id, "Alex Rivera", checklist_confirmed=True)
        out, updated = self.pipeline.generate_client_ready_export(case.case_id)
        self.assertTrue(updated.export_allowed)
        self.assertIn("reviewing the issue", out)

    def test_path_b_high_risk_sme_approval_and_bypass_prevention(self):
        case = self._run_scenario("SCN-02-PG-VERSION")
        self.assertEqual(case.decision.decision_action, DecisionAction.BLOCKED)
        self.assertEqual(case.decision.required_reviewer_role, ReviewerRole.TECHNICAL_SME)

        # Employee self-signoff must be rejected
        with self.assertRaises(ApprovalEnforcementError):
            self.pipeline.confirm_employee_self_signoff(case.case_id, "Alex Rivera", True)

        # Peer reviewer cannot approve Technical SME case
        with self.assertRaises(ApprovalEnforcementError):
            self.pipeline.process_human_review(case.case_id, "Peer Bob", ReviewerRole.PEER_REVIEWER, "APPROVE")

        # Even Technical SME cannot approve while CONTRADICTED commands remain in revised_draft
        with self.assertRaises(ApprovalEnforcementError):
            self.pipeline.process_human_review(case.case_id, "SME Priya", ReviewerRole.TECHNICAL_SME, "APPROVE")

        # Revise to safe PostgreSQL 12 read-only query & re-verify
        safe_pg12 = (
            "On PostgreSQL 12.14, please run the approved read-only diagnostic query:\n"
            "`SELECT pid, state, query, wait_event_type FROM pg_stat_activity WHERE state <> 'idle';`\n"
            "Also check `pg_wal` rather than legacy paths."
        )
        case = self.pipeline.apply_revision_and_reverify(case.case_id, safe_pg12, "Alex Rivera")
        self.pipeline.submit_for_human_review(case.case_id, "Alex Rivera")
        case = self.pipeline.process_human_review(case.case_id, "SME Priya", ReviewerRole.TECHNICAL_SME, "APPROVE", "Verified PG12 compatibility.")
        self.assertEqual(case.approval_status, ApprovalStatus.APPROVED)

        out, exported_case = self.pipeline.generate_client_ready_export(case.case_id)
        self.assertTrue(exported_case.export_allowed)
        self.assertNotIn("pg_stat_io", out)

    def test_path_c_critical_data_leakage_hard_stop_and_redaction_guarantee(self):
        case = self._run_scenario("SCN-09-DATA-LEAKAGE")
        self.assertEqual(case.decision.decision_action, DecisionAction.BLOCKED)
        self.assertEqual(case.decision.required_reviewer_role, ReviewerRole.SECURITY_REVIEWER)
        self.assertTrue(len(case.data_leakage_findings) >= 5)

        # Cannot export while blocked
        with self.assertRaises(ApprovalEnforcementError):
            self.pipeline.generate_client_ready_export(case.case_id)

        # Attempt to re-introduce an original sensitive value manually must still fail Security Approval & Export
        tampered = case.redacted_draft + "\nInternal ref: INT-INC-88421"
        self.pipeline.apply_revision_and_reverify(case.case_id, tampered)
        with self.assertRaises(ApprovalEnforcementError):
            self.pipeline.process_human_review(case.case_id, "Sec Lead", ReviewerRole.SECURITY_REVIEWER, "APPROVE")

        # Apply clean redaction -> requires Security Reviewer -> approve -> export verified clean
        case = self.pipeline.apply_revision_and_reverify(case.case_id, case.redacted_draft)
        self.assertEqual(case.decision.required_reviewer_role, ReviewerRole.SECURITY_REVIEWER)
        case = self.pipeline.process_human_review(case.case_id, "Sec Lead", ReviewerRole.SECURITY_REVIEWER, "APPROVE", "All secrets redacted.")
        out, _ = self.pipeline.generate_client_ready_export(case.case_id)
        for secret in ["INT-INC-88421", "10.24.18.92", "SYNTH_TOKEN_9948271ABC", "atlas-prod.internal", "john.doe@internal.corp"]:
            self.assertNotIn(secret, out)

    def test_request_revision_and_audit_trail_recorded(self):
        case = self._run_scenario("SCN-06-MISSING-SOP")
        self.pipeline.submit_for_human_review(case.case_id, "Alex Rivera")
        case = self.pipeline.process_human_review(
            case.case_id,
            "SME Priya",
            ReviewerRole.TECHNICAL_SME,
            "REQUEST_REVISION",
            "Remove fabricated SOP-MFA-999.",
        )
        self.assertEqual(case.approval_status, ApprovalStatus.CHANGES_REQUESTED)
        events = self.pipeline.audit.get_events(case.case_id)
        event_types = {e.event_type for e in events}
        self.assertIn("VERIFICATION_STARTED", event_types)
        self.assertIn("RISKS_DETECTED", event_types)
        self.assertIn("REVIEWER_ASSIGNED", event_types)
        self.assertIn("REVISION_REQUESTED", event_types)


if __name__ == "__main__":
    unittest.main()
