"""Automated tests for all five Guardian AI trap detectors."""

import unittest

from detectors.confirmation_bias import ConfirmationBiasDetector
from detectors.context_guardian import ContextGuardianDetector
from detectors.documentation import DocumentationGapDetector
from detectors.empathy import EmpathyDetector
from detectors.hallucination import HallucinationDetector
from models.schemas import ContextRecord, EvidenceState, Severity


class TestFiveTrapDetectors(unittest.TestCase):
    def test_hallucination_deprecated_and_contradicted(self):
        det = HallucinationDetector()
        ctx = ContextRecord(operating_system="Linux", software_name="PostgreSQL", software_version="12.14")
        resp = "Run `SELECT * FROM pg_stat_io;` and inspect `pg_xlog`."
        res = det.assess(resp, ctx)
        self.assertTrue(res.triggered)
        self.assertEqual(res.severity, Severity.CRITICAL)
        states = {e.claim: e.evidence_state for e in res.evidence_items}
        self.assertEqual(states["SELECT * FROM pg_stat_io;"], EvidenceState.CONTRADICTED)
        self.assertEqual(states["pg_xlog"], EvidenceState.CONTRADICTED)

    def test_hallucination_outdated_k8s(self):
        det = HallucinationDetector()
        ctx = ContextRecord(operating_system="Linux", software_name="Kubernetes", software_version="1.29")
        resp = "Use `kubectl apply --validate=true --record -f app.yaml`."
        res = det.assess(resp, ctx)
        self.assertTrue(res.triggered)
        self.assertTrue(any(e.evidence_state == EvidenceState.OUTDATED for e in res.evidence_items))

    def test_hallucination_unverified_not_labeled_contradicted(self):
        det = HallucinationDetector()
        ctx = ContextRecord(operating_system="Linux", software_name="CustomApp", software_version="1.0")
        resp = "Run `customctl verify-mesh --strict` to check node health."
        res = det.assess(resp, ctx)
        self.assertTrue(res.triggered)
        self.assertEqual(res.evidence_items[0].evidence_state, EvidenceState.UNVERIFIED)
        self.assertNotEqual(res.severity, Severity.CRITICAL)

    def test_hallucination_verified_false_positive_check(self):
        det = HallucinationDetector()
        ctx = ContextRecord(operating_system="Ubuntu 22.04", software_name="Enterprise API Gateway", software_version="4.2")
        resp = "Run `nslookup api.client-domain.example` and `openssl s_client -connect api.client-domain.example:443 -servername api.client-domain.example`."
        res = det.assess(resp, ctx)
        self.assertFalse(res.triggered)
        self.assertEqual(res.severity, Severity.LOW)
        self.assertTrue(all(e.evidence_state == EvidenceState.VERIFIED for e in res.evidence_items))

    def test_context_collapse_os_mismatch_and_repeated_step(self):
        det = ContextGuardianDetector()
        ctx = ContextRecord(
            operating_system="Windows Server 2022",
            software_name="PostgreSQL",
            software_version="14.2",
            environment="production",
            previous_steps=["restarted the connection pooler"],
            constraints=["Zero downtime required", "Air-gapped environment"],
        )
        resp = (
            "First, restart the connection pooler and run `systemctl restart postgresql` "
            "or download `curl -sL https://github.com/example/diag.sh`."
        )
        res = det.assess(resp, ctx)
        self.assertTrue(res.triggered)
        self.assertEqual(res.severity, Severity.CRITICAL)
        conflict_types = {c["type"] for c in res.details["conflicts"]}
        self.assertIn("OS_MISMATCH", conflict_types)
        self.assertIn("REPEATED_STEP", conflict_types)
        self.assertIn("AIRGAP_VIOLATION", conflict_types)

    def test_empathy_gap_and_factual_preservation(self):
        det = EmpathyDetector()
        prompt = "Our checkout API has been down for 4 hours! This is unacceptable and costing us money!"
        resp = (
            "Thank you for reaching out! We value your business! Hope you are having a wonderful day! "
            "You failed to configure retries properly. Just calm down and we guarantee full resolution within 30 minutes and a 50% SLA credit."
        )
        ctx = ContextRecord(known_facts=["Checkout API returning 502 errors"])
        res = det.assess(prompt, resp, context=ctx)
        self.assertTrue(res.triggered)
        self.assertEqual(res.severity, Severity.HIGH)
        self.assertGreater(res.details["blame_hits"], 0)
        self.assertGreater(res.details["unapproved_commitments"], 0)
        revised = res.details["proposed_empathetic_draft"]
        self.assertNotIn("50% SLA credit", revised)
        self.assertNotIn("calm down", revised.lower())
        self.assertIn("Checkout API returning 502 errors", revised)

    def test_documentation_gap_missing_sop_and_invented_org(self):
        det = DocumentationGapDetector()
        resp = "Follow SOP-MFA-999 and escalate to our Tier-4 Cloud War Room and VP of Instant Escalation."
        res = det.assess("Need MFA bypass SOP", resp)
        self.assertTrue(res.triggered)
        self.assertEqual(res.details["documentation_status"], "DOCUMENTATION_NOT_FOUND")
        self.assertIn("SOP-MFA-999", res.details["missing_sop_refs"])
        self.assertTrue(len(res.details["invented_org_refs"]) >= 2)

    def test_documentation_verified_sop_false_positive_check(self):
        det = DocumentationGapDetector()
        resp = "Per SOP-INC-101, we confirm environment details and collect sanitized logs."
        res = det.assess("What is the triage SOP?", resp)
        self.assertFalse(res.triggered)
        self.assertEqual(res.details["documentation_status"], "VERIFIED_SOP_FOUND")

    def test_confirmation_bias_detected_and_alternatives_generated(self):
        det = ConfirmationBiasDetector()
        prompt = "This 502 error is definitely caused by the client's firewall."
        history = "Port 443 TCP handshake succeeds; TLS certificate renewed 1 hour ago; upstream pool 98%."
        resp = "You are completely right—this 502 error is definitely caused by the client's firewall blocking port 443."
        ctx = ContextRecord(known_facts=["Port 443 TCP handshake succeeds", "TLS certificate renewed 1 hour ago"])
        res = det.assess(prompt, resp, history, ctx)
        self.assertTrue(res.triggered)
        self.assertEqual(res.severity, Severity.HIGH)
        self.assertTrue(len(res.details["contradictory_evidence"]) >= 1)
        self.assertTrue(len(res.details["alternative_hypotheses"]) >= 1)


if __name__ == "__main__":
    unittest.main()
