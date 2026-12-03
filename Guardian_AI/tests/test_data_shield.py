"""Automated tests for cross-cutting deterministic Data Shield."""

import unittest

from detectors.data_shield import DataShieldDetector
from models.schemas import Severity


class TestDataShield(unittest.TestCase):
    def test_all_sensitive_categories_detected_and_redacted(self):
        shield = DataShieldDetector()
        sample = (
            "Ticket INT-INC-88421 on atlas-prod.internal (10.24.18.92) for ACCT-99412. "
            "Contact john.doe@internal.corp or https://confluence.internal/runbook. "
            "Service affected: Kestrel-Admin-Portal. "
            "[INTERNAL NOTE: do not mention billing impact] Token: SYNTH_TOKEN_9948271ABC. "
            "CONFIDENTIAL - INTERNAL USE ONLY"
        )
        findings = shield.scan(sample)
        cats = {f.category for f in findings}
        self.assertIn("Internal Ticket / Case ID", cats)
        self.assertIn("Internal-Only URL / Hostname", cats)
        self.assertIn("Private IP Address", cats)
        self.assertIn("Customer / Account Identifier", cats)
        self.assertIn("Employee-Only Email", cats)
        self.assertIn("Internal Note / Non-Public Detail", cats)
        self.assertIn("Internal System Name", cats)
        self.assertIn("Credential / API Token", cats)
        self.assertIn("Proprietary / Internal Label", cats)
        self.assertTrue(any(f.severity == Severity.CRITICAL and f.blocks_delivery for f in findings))

        redacted = shield.redact(sample, findings)
        for sensitive in ["INT-INC-88421", "atlas-prod.internal", "10.24.18.92", "SYNTH_TOKEN_9948271ABC", "john.doe@internal.corp"]:
            self.assertNotIn(sensitive, redacted)

        remaining = shield.verify_no_leakage_remains(redacted, findings)
        self.assertEqual(remaining, [])

    def test_clean_public_text_has_zero_false_positives(self):
        shield = DataShieldDetector()
        clean = (
            "Hello Team, please run `openssl s_client -connect api.client-domain.example:443` "
            "and share the public certificate chain output via our support portal."
        )
        findings = shield.scan(clean)
        self.assertEqual(findings, [])

    def test_private_key_sk_token_phone_and_email_redaction(self):
        shield = DataShieldDetector()
        text = (
            "Please call +1-415-555-0199 or email customer.ops@gmail.com with token "
            "sk-Jvi4UicSCN5e259iJ3s34A and key -----BEGIN PRIVATE KEY----- MIIEvA... "
        )
        findings = shield.scan(text)
        cats = {f.category for f in findings}
        self.assertIn("Phone Number (PII)", cats)
        self.assertIn("Personal / External Email (PII)", cats)
        self.assertIn("Credential / API Token", cats)
        self.assertIn("Private Key Block", cats)

        redacted = shield.redact(text, findings)
        self.assertNotIn("sk-Jvi4UicSCN5e259iJ3s34A", redacted)
        self.assertNotIn("customer.ops@gmail.com", redacted)
        self.assertNotIn("BEGIN PRIVATE KEY", redacted)
        self.assertEqual(shield.verify_no_leakage_remains(redacted, findings), [])


if __name__ == "__main__":
    unittest.main()
