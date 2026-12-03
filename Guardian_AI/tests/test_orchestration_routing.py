"""Targeted Phase 3 tests: Cassie triage port, structured orchestration, routing, mismatch & fallback."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from engine.verification_pipeline import VerificationPipeline
from models.schemas import (
    ContextRecord,
    GovernancePolicy,
    QueryMode,
    VerificationRequest,
)
from services.cassie_engine import CassieTriageEngine
from services.document_retrieval import DocumentRetrievalService
from services.storage import StorageService


class TestPhase3OrchestrationAndCassie(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.storage = StorageService(data_dir=Path(self.tmp_dir.name))
        self.pipeline = VerificationPipeline(storage=self.storage)

    def tearDown(self):
        self.tmp_dir.cleanup()

    def test_cassie_engine_matches_gateway_v42_bug_and_playbook(self):
        engine = CassieTriageEngine()
        res = engine.triage(
            "Since upgrading our gateway nodes to v4.2 last night, nightly batch syncs stall at 80% with a timeout warning, even though CPU and memory look normal."
        )
        matched_ids = {m.id for m in res.ranked_matches}
        self.assertIn("CASE-9031", matched_ids)
        self.assertIn("BUG-3312", matched_ids)
        self.assertIn("PB-109", matched_ids)
        self.assertTrue(res.has_verified_match)
        self.assertTrue(len(res.recommended_steps) >= 1)

    def test_universal_input_output_mismatch_and_skipped_agents(self):
        req = VerificationRequest(
            query_mode=QueryMode.ASK_QUESTION,
            task_type="Draft customer communication",
            input_type="Customer communication",
            desired_output="Safe customer-ready communication",
            initial_prompt="Run `kubectl get pods -n prod` to check error 502",
            context_record=ContextRecord(operating_system="Linux", software_name="Kubernetes", software_version="1.29"),
        )
        case = self.pipeline.run_verification(req)
        plan = case.orchestration_plan
        self.assertIsNotNone(plan)
        self.assertTrue(plan.output_recommendation.mismatch_detected or plan.input_mismatch_detected)
        # Confirmation bias was not supplied -> should be transparently skipped
        skipped_names = [s.agent_name for s in case.skipped_agents]
        self.assertTrue(any("Confirmation Bias" in n for n in skipped_names))

    def test_ambiguous_short_query_triggers_clarification_recommendation(self):
        req = VerificationRequest(
            query_mode=QueryMode.ASK_QUESTION,
            initial_prompt="It fails",
            context_record=ContextRecord(environment=""),
        )
        case = self.pipeline.run_verification(req)
        self.assertTrue(case.orchestration_plan.clarification_needed)
        self.assertEqual(case.orchestration_plan.output_recommendation.recommended_output, "Clarification request")
        self.assertTrue(len(case.orchestration_plan.clarification_questions) >= 1)

    def test_structured_llm_orchestration_redacts_secrets_before_llm_and_falls_back(self):
        self.storage.save_policy(GovernancePolicy(adapter_mode="ENTERPRISE_ADAPTER"))
        captured_prompts = []

        def fake_post(url, headers=None, json=None, verify=None, timeout=None):
            captured_prompts.append(str(json))
            resp = MagicMock()
            resp.status_code = 200
            resp.json.return_value = {
                "choices": [
                    {
                        "message": {
                            "content": '{"intent": "Investigate ticket safely", "recommended_output": "Risk and verification report", "clarification_needed": false, "rationale": "Sanitized diagnostic check."}'
                        }
                    }
                ]
            }
            return resp

        req = VerificationRequest(
            query_mode=QueryMode.ASK_QUESTION,
            initial_prompt="Investigate ticket INT-48291 using key sk-example-secret-12345678 on Gateway v4.2.",
        )
        with patch.dict("os.environ", {"TCS_GENAI_API_KEY": "sk-mock-live-key"}):
            with patch("services.gemini_adapter.httpx.post", side_effect=fake_post):
                case = self.pipeline.run_verification(req)

        self.assertTrue(case.orchestration_plan.llm_orchestration_used)
        # Ensure neither INT-48291 nor sk-example-secret-12345678 was ever sent to the LLM!
        joined = "\n".join(captured_prompts)
        self.assertNotIn("INT-48291", joined)
        self.assertNotIn("sk-example-secret-12345678", joined)

    def test_llm_unavailable_falls_back_gracefully_with_reason(self):
        self.storage.save_policy(GovernancePolicy(adapter_mode="ENTERPRISE_ADAPTER"))
        req = VerificationRequest(
            query_mode=QueryMode.ASK_QUESTION,
            initial_prompt="Since upgrading our gateway nodes to v4.2, nightly batch syncs stall at 80%.",
        )
        with patch.dict("os.environ", {"TCS_GENAI_API_KEY": "sk-mock-live-key"}):
            with patch("services.gemini_adapter.httpx.post", side_effect=RuntimeError("Gateway offline")):
                case = self.pipeline.run_verification(req)
        self.assertFalse(case.orchestration_plan.llm_orchestration_used)
        self.assertIn("Gateway offline", case.orchestration_plan.fallback_reason)
        self.assertTrue(case.case_intelligence.precedent_found)

    def test_redaction_preview_executive_summary_and_rag_corpus(self):
        req = VerificationRequest(
            query_mode=QueryMode.ASK_QUESTION,
            task_type="Troubleshooting / Incident Investigation",
            input_type="Support Ticket / Problem Description",
            desired_output="Executive summary",
            initial_prompt="Investigate ticket INT-48291 using key sk-testsecret1234567890 on PostgreSQL 12.14 slow disk I/O.",
            context_record=ContextRecord(operating_system="Ubuntu 20.04", software_name="PostgreSQL", software_version="12.14"),
        )
        case = self.pipeline.run_verification(req)
        self.assertIsNotNone(case.prompt_redaction_preview)
        self.assertTrue(case.prompt_redaction_preview.had_sensitive_data)
        self.assertGreaterEqual(len(case.prompt_redaction_preview.findings_summary), 2)
        self.assertNotIn("INT-48291", case.prompt_redaction_preview.redacted_prompt)
        self.assertNotIn("sk-testsecret1234567890", case.prompt_redaction_preview.redacted_prompt)
        self.assertIn("Executive Summary", case.final_response.useful_answer)

        rag_hits = DocumentRetrievalService().search_rag_corpus("PostgreSQL slow disk pg_stat_activity", top_k=3)
        self.assertGreaterEqual(len(rag_hits), 1)


if __name__ == "__main__":
    unittest.main()
