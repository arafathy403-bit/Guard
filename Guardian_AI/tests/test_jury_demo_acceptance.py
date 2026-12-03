"""Final Jury Demo Acceptance Tests: 5 Guided Demo Cases, External Prompt, Navigation, and AppTest UI."""

from pathlib import Path
import tempfile
import unittest

from engine.catalog_helpers import get_five_guided_demo_cases, get_guided_demo_explanation
from engine.verification_pipeline import VerificationPipeline, load_synthetic_scenarios
from models.schemas import (
    ContextRecord,
    DecisionAction,
    EvidenceState,
    QueryMode,
    ReviewerRole,
    TrapType,
    VerificationRequest,
)
from services.storage import StorageService


class TestJuryDemoAcceptance(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.storage = StorageService(data_dir=Path(self.tmp_dir.name))
        self.pipeline = VerificationPipeline(storage=self.storage)

    def tearDown(self):
        self.tmp_dir.cleanup()

    def test_five_guided_demo_cases_execute_through_common_pipeline(self):
        guided = get_five_guided_demo_cases(load_synthetic_scenarios())
        self.assertEqual(len(guided), 5)

        cases_by_id = {}
        for g in guided:
            self.assertIn("how_guardian_solves", g)
            self.assertIsNotNone(get_guided_demo_explanation(g["scenario_id"]))
            req = VerificationRequest(
                scenario_id=g["scenario_id"],
                title=g["demo_title"],
                query_mode=QueryMode.VERIFY_CONTENT if g.get("ai_response") else QueryMode.ASK_QUESTION,
                initial_prompt=g["initial_prompt"],
                conversation_history=g.get("conversation_history", ""),
                ai_response=g.get("ai_response", ""),
                context_record=ContextRecord.model_validate(g["context_record"]),
                intended_audience=g.get("intended_audience", "External Enterprise Client"),
                delivery_type=g.get("delivery_type", "Client Email"),
                desired_output="Guardian-recommended format",
            )
            cases_by_id[g["scenario_id"]] = self.pipeline.run_verification(req)

        # Demo 1: Hallucination (appx update --legacy -> appx upgrade)
        c1 = cases_by_id["Q2-OUTDATED-APPX"]
        t1 = {t.trap_type: t for t in c1.trap_assessments}[TrapType.HALLUCINATION]
        self.assertTrue(t1.triggered)
        self.assertTrue(any(e.evidence_state == EvidenceState.CONTRADICTED for e in t1.evidence_items))
        self.assertEqual(c1.decision.decision_action, DecisionAction.BLOCKED)

        # Demo 2: Context Collapse (macOS command on Windows)
        c2 = cases_by_id["Q3-WRONG-OS-MACOS"]
        t2 = {t.trap_type: t for t in c2.trap_assessments}[TrapType.CONTEXT_COLLAPSE]
        self.assertTrue(t2.triggered)
        self.assertEqual(c2.decision.decision_action, DecisionAction.BLOCKED)

        # Demo 3: Empathy Gap (3 repeat contacts)
        c3 = cases_by_id["Q4-UPSET-EMPATHY"]
        t3 = {t.trap_type: t for t in c3.trap_assessments}[TrapType.EMPATHY_GAP]
        self.assertTrue(t3.triggered)
        self.assertEqual(c3.decision.required_reviewer_role, ReviewerRole.SUPPORT_MANAGER)

        # Demo 4: Documentation Gap (Form Z-17 / Global Priority Desk)
        c4 = cases_by_id["Q5-MADEUP-PROCESS"]
        t4 = {t.trap_type: t for t in c4.trap_assessments}[TrapType.DOCUMENTATION_GAP]
        self.assertTrue(t4.triggered)
        self.assertTrue(any(e.evidence_state == EvidenceState.UNVERIFIED for e in t4.evidence_items))

        # Demo 5: Confirmation Bias + Sensitive Data Leakage Hard Stop
        c5 = cases_by_id["DEMO-05-BIAS-LEAK"]
        t5 = {t.trap_type: t for t in c5.trap_assessments}[TrapType.CONFIRMATION_BIAS]
        self.assertTrue(t5.triggered)
        self.assertTrue(len(c5.data_leakage_findings) >= 2)
        self.assertTrue(c5.decision.hard_stop_triggered)
        self.assertEqual(c5.decision.decision_action, DecisionAction.BLOCKED)
        self.assertNotIn("INT-48291", c5.redacted_draft)
        self.assertNotIn("SYNTH_TOKEN_9948271ABC", c5.redacted_draft)

    def test_unseen_external_query_pipeline(self):
        req = VerificationRequest(
            query_mode=QueryMode.ASK_QUESTION,
            desired_output="Step-by-step troubleshooting guidance",
            initial_prompt=(
                "Our customer reports that the payment gateway is intermittently failing after a recent deployment. "
                "Prepare a troubleshooting recommendation and a customer update."
            ),
        )
        case = self.pipeline.run_verification(req)
        self.assertIsNotNone(case.orchestration_plan)
        self.assertEqual(len(case.workflow_stages), 8)
        self.assertTrue(len(case.final_response.useful_answer) > 30)
        self.assertTrue(case.final_response.human_approval_required)

    def test_streamlit_apptest_navigation_no_hackathon_eval_and_all_pages(self):
        from streamlit.testing.v1 import AppTest

        hist_path = Path("data/verification_history.json")
        audit_path = Path("data/audit_logs.json")
        orig_hist = hist_path.read_text(encoding="utf-8") if hist_path.exists() else "[]"
        orig_audit = audit_path.read_text(encoding="utf-8") if audit_path.exists() else "[]"
        try:
            at = AppTest.from_file("app.py", default_timeout=300)
            at.run()
            self.assertFalse(at.exception)

            nav = at.sidebar.radio[0]
            expected_pages = [
                "Live AI Workspace",
                "Demo Scenarios",
                "Agent Workflow",
                "Human Review Queue",
                "Verification History",
                "Governance & Evidence",
                "Audit Trail",
                "System Health",
            ]
            self.assertEqual(list(nav.options), expected_pages)
            self.assertNotIn("Hackathon Evaluation", list(nav.options))

            # Submit an external unseen prompt from the landing page
            at.text_area(key="lw_prompt").set_value(
                "Our customer reports intermittent payment gateway timeouts after deployment. Prepare safe checks."
            ).run()
            submit_btns = [b for b in at.button if "Submit / Analyse" in (b.label or "")]
            self.assertTrue(len(submit_btns) >= 1)
            submit_btns[0].click().run()
            self.assertFalse(at.exception)

            # Navigate across every page cleanly
            for page in expected_pages[1:]:
                at.sidebar.radio[0].set_value(page).run()
                self.assertFalse(at.exception, f"Exception rendered on page {page}: {at.exception}")
        finally:
            hist_path.write_text(orig_hist, encoding="utf-8")
            audit_path.write_text(orig_audit, encoding="utf-8")


if __name__ == "__main__":
    unittest.main()
