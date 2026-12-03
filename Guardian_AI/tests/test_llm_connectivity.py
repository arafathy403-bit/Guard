"""Targeted unit tests for Phase 2: TCS GenAI Lab config, health check, and safe fallback."""

import os
import unittest
from unittest.mock import MagicMock, patch

import httpx

from services.gemini_adapter import GeminiEnterpriseAdapter


class TestTCSGenAILabConnectivity(unittest.TestCase):
    def test_config_masks_api_key_and_loads_defaults(self):
        with patch.dict(os.environ, {"TCS_GENAI_API_KEY": "sk-test1234567890abcd", "TCS_GENAI_BASE_URL": "https://genailab.tcs.in/"}):
            adapter = GeminiEnterpriseAdapter(requested_mode="ENTERPRISE_ADAPTER")
            cfg = adapter.get_config()
            self.assertEqual(cfg.base_url, "https://genailab.tcs.in")
            self.assertTrue(cfg.api_key_configured)
            self.assertNotIn("1234567890", cfg.masked_key)
            self.assertTrue(cfg.masked_key.startswith("sk-te"))

    def test_health_check_success_hi(self):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {"choices": [{"message": {"content": "Hello! How can I help?"}}]}
        with patch.dict(os.environ, {"TCS_GENAI_API_KEY": "sk-valid-mock"}):
            with patch("services.gemini_adapter.httpx.post", return_value=mock_resp):
                adapter = GeminiEnterpriseAdapter(requested_mode="ENTERPRISE_ADAPTER")
                health = adapter.health_check("Hi")
                self.assertTrue(health.reachable)
                self.assertTrue(health.live_ready)
                self.assertEqual(health.status_code, 200)
                self.assertIn("Hello!", health.message)

    def test_health_check_429_budget_exceeded_never_fakes_success(self):
        mock_resp = MagicMock()
        mock_resp.status_code = 429
        mock_resp.json.return_value = {"error": {"message": "Budget has been exceeded!", "type": "budget_exceeded"}}
        mock_resp.text = '{"error":{"message":"Budget has been exceeded!","type":"budget_exceeded"}}'
        with patch.dict(os.environ, {"TCS_GENAI_API_KEY": "sk-exhausted"}):
            with patch("services.gemini_adapter.httpx.post", return_value=mock_resp):
                adapter = GeminiEnterpriseAdapter(requested_mode="ENTERPRISE_ADAPTER")
                health = adapter.health_check("Hi")
                self.assertTrue(health.reachable)
                self.assertFalse(health.live_ready)
                self.assertEqual(health.status_code, 429)
                self.assertEqual(health.error_type, "budget_exceeded")

    def test_invoke_chat_falls_back_cleanly_on_network_error(self):
        with patch.dict(os.environ, {"TCS_GENAI_API_KEY": "sk-test-net"}):
            with patch("services.gemini_adapter.httpx.post", side_effect=httpx.ConnectError("DNS blocked")):
                adapter = GeminiEnterpriseAdapter(requested_mode="ENTERPRISE_ADAPTER")
                res = adapter.invoke_chat("Hi")
                self.assertFalse(res.success)
                self.assertTrue(res.used_fallback)
                self.assertEqual(res.error_type, "ConnectError")

                supp = adapter.analyze_semantics("Check error", "Draft text")
                self.assertFalse(supp.live_model_used)
                self.assertEqual(supp.mode, "FALLBACK_DETERMINISTIC")
                self.assertTrue(len(supp.warnings) >= 1)


if __name__ == "__main__":
    unittest.main()
