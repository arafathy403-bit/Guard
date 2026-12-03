"""Tests for live arbitrary query handling and 6-agent / 8-stage workflow execution."""

from pathlib import Path
import tempfile
import unittest

from engine.verification_pipeline import VerificationPipeline
from models.schemas import (
    AgentStageStatus,
    ContextRecord,
    QueryMode,
    ReviewerRole,
    VerificationRequest,
)
from services.storage import StorageService


class TestLiveAgentWorkflow(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.storage = StorageService(data_dir=Path(self.tmp_dir.name))
        self.pipeline = VerificationPipeline(storage=self.storage)

    def tearDown(self):
        self.tmp_dir.cleanup()

    def test_empty_input_raises_clear_validation_error(self):
        req = VerificationRequest(initial_prompt="   ", ai_response="")
        with self.assertRaises(ValueError):
            self.pipeline.run_verification(req)

    def test_arbitrary_unseen_live_query_produces_8_stages_and_useful_answer(self):
        req = VerificationRequest(
            title="Unseen Redis Timeout Query",
            query_mode=QueryMode.ASK_QUESTION,
            initial_prompt="Why might our Redis cache cluster intermittently time out inside Kubernetes 1.29 production during peak traffic, and what should we check first?",
            context_record=ContextRecord(
                operating_system="Linux",
                software_name="Kubernetes",
                software_version="1.29",
                environment="production",
                constraints=["Avoid restarts during peak hours"],
            ),
        )
        case = self.pipeline.run_verification(req)
        self.assertEqual(case.query_mode, QueryMode.ASK_QUESTION)
        self.assertEqual(len(case.workflow_stages), 8)
        self.assertEqual(
            [s.stage_name for s in case.workflow_stages],
            [
                "Input Received",
                "Context Extraction",
                "Case Retrieval",
                "Independent Verification",
                "Risk Assessment",
                "Data Shield",
                "Human Review",
                "Final Response",
            ],
        )
        self.assertIsNotNone(case.understanding)
        self.assertEqual(case.understanding.technical_domain, "Kubernetes / Container Platform")
        self.assertIsNotNone(case.case_intelligence)
        self.assertTrue(case.case_intelligence.self_certification_forbidden)
        self.assertTrue(case.case_intelligence.is_simulated)
        self.assertIsNotNone(case.final_response)
        self.assertTrue(len(case.final_response.useful_answer) > 30)
        self.assertTrue(len(case.final_response.safe_next_steps) >= 1)
        self.assertTrue(len(case.final_response.caveats) >= 1)

    def test_live_query_with_kb_precedent_and_missing_context_extraction(self):
        req = VerificationRequest(
            query_mode=QueryMode.ASK_QUESTION,
            initial_prompt="We have slow disk I/O on PostgreSQL 12.14 in production. What safe query should we run?",
        )
        case = self.pipeline.run_verification(req)
        # Input & Context Agent infers PostgreSQL 12.14 & production, flags missing OS
        self.assertEqual(case.context_record.software_name, "PostgreSQL")
        self.assertEqual(case.context_record.software_version, "12.14")
        self.assertTrue(any("Operating System" in m for m in case.understanding.missing_information))
        # Cassie retrieves KB-PG-215 precedent and drafts safe pg_stat_activity query
        self.assertTrue(case.case_intelligence.precedent_found)
        self.assertIn("pg_stat_activity", case.final_response.useful_answer)
        self.assertTrue(any("KB-PG-215" in ref for ref in case.final_response.evidence_references))

    def test_human_approval_updates_workflow_stage_status(self):
        req = VerificationRequest(
            query_mode=QueryMode.VERIFY_CONTENT,
            initial_prompt="Check draft",
            ai_response="We received your request and are reviewing the issue.",
            context_record=ContextRecord(
                operating_system="Cloud SaaS",
                software_name="Portal",
                software_version="2.0",
                environment="production",
            ),
        )
        case = self.pipeline.run_verification(req)
        hr_stage_before = next(s for s in case.workflow_stages if s.stage_name == "Human Review")
        self.assertEqual(hr_stage_before.status, AgentStageStatus.PENDING)

        updated = self.pipeline.confirm_employee_self_signoff(case.case_id, "Alex Rivera", True)
        hr_stage_after = next(s for s in updated.workflow_stages if s.stage_name == "Human Review")
        self.assertEqual(hr_stage_after.status, AgentStageStatus.COMPLETED)
        self.assertIn("Alex Rivera", hr_stage_after.summary)

    def test_live_query_sensitive_prompt_detected_by_input_and_shield(self):
        req = VerificationRequest(
            query_mode=QueryMode.ASK_QUESTION,
            initial_prompt="Please respond to client about INT-48291 on 10.20.30.40.",
        )
        case = self.pipeline.run_verification(req)
        self.assertTrue(len(case.understanding.detected_sensitive_in_prompt) >= 2)
        shield_stage = next(s for s in case.workflow_stages if s.stage_name == "Data Shield")
        self.assertIn(shield_stage.status, {AgentStageStatus.FLAGGED, AgentStageStatus.BLOCKED})


if __name__ == "__main__":
    unittest.main()
