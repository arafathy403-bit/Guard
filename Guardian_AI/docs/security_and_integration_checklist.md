# Security, Governance & Integration Assumptions Checklist

## Current Prototype Boundaries (Transparent DEMO MODE)
- [x] **No live GCP / Vertex AI / Gemini Enterprise calls**: Prototype runs deterministically offline with synthetic knowledge (`knowledge/*.json`) and synthetic scenarios (`data/scenarios.json`).
- [x] **No real client, employee, or secret data**: All ticket IDs (`INT-INC-*`), emails (`*@internal.corp`), tokens (`SYNTH_TOKEN_*`), and accounts (`ACCT-*`) are strictly synthetic.
- [x] **No autonomous external messaging**: Guardian AI never sends emails, Slack messages, or ticket updates automatically; human copy/download occurs only after backend-enforced approval.
- [x] **No custom LLM training**: Guardian AI is a governance orchestration layer around existing AI workflows.

## Future Enterprise Integration Requirements (Modular Adapter)
To connect `services/gemini_adapter.py` and `services/document_retrieval.py` to live enterprise infrastructure in production, the following permissions and controls would be required:
1. **Vertex AI / Gemini Enterprise IAM Scope**: `roles/aiplatform.user` (`aiplatform.endpoints.predict`) scoped to an enterprise-approved VPC Service Controls perimeter.
2. **Authorized Knowledge Retrieval Connector**: Read-only service account access to approved enterprise Knowledge Base and SOP repositories (filtering strictly on `approval_status == APPROVED`).
3. **Enterprise DLP Integration**: Optional Cloud DLP inspection hooked alongside `DataShieldDetector`—with deterministic local hard-stop rules remaining authoritative so LLM output can never override security blocks.
4. **Enterprise Identity & RBAC (SSO/OIDC)**: Map `ReviewerRole` (`Peer Reviewer`, `Technical SME`, `Support Manager`, `Security Reviewer`) to verified IdP groups instead of the demo role selector.
5. **Immutable Audit Sink**: Forward `AuditService` JSON events to enterprise SIEM / Cloud Logging for compliance retention.
