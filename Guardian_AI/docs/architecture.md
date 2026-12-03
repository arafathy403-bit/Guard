# GUARDIAN AI — Multi-Agent System Architecture

> **Tagline:** *Trust AI to assist. Trust evidence to decide.*

Guardian AI wraps enterprise AI interactions with a modular 6-agent, 8-stage governance pipeline. It does **not** train a foundation model or replace human SMEs.

```mermaid
flowchart LR
    Q["User Live Query or Pasted AI Draft"] --> A1["1. Input & Context Agent\n(Input Received + Context Extraction)"]
    A1 --> A2["2. Cassie – Case Intelligence Agent\n(Case Retrieval • Simulated in DEMO MODE)"]
    A2 --> A3["3. Guardian – Verification Agent\n(5 Trap Detectors)"]
    A3 --> A5R["5. Orchestrator\n(Risk Assessment)"]
    A2 --> A4["4. Shield Agent\n(Deterministic Data Shield)"]
    A4 --> A5R
    A5R --> A5H["5. Orchestrator & Human Approval\n(Human Review Gate)"]
    A5H --> A6["6. Response Agent\n(Final Response: Verified vs Assumptions)"]
```

## Genuine vs. Simulated Components
- **Genuine / Deterministic Execution**:
  - `InputContextAgent` parsing, missing-context extraction, and prompt sensitivity scan.
  - All 5 trap detectors (`detectors/hallucination.py`, `context_guardian.py`, `empathy.py`, `documentation.py`, `confirmation_bias.py`).
  - `DataShieldDetector` / `ShieldAgent` hard-stop scanning and redaction.
  - `RiskEngine`, `DecisionEngine`, `ReviewerRouter`, `VerificationPipeline` backend approval & export guards.
  - `StorageService` & `AuditService` local JSON persistence and 8-stage execution trace timing.
- **Simulated in `DEMO_MODE`**:
  - `CaseIntelligenceAgent` (Cassie) candidate draft synthesis for live questions without an external LLM.
  - `GeminiEnterpriseAdapter` semantic supplement (modular stub ready for future authorized Vertex AI / Gemini Enterprise integration).
  - Synthetic technical docs (`KB-*`), synthetic SOPs (`SOP-*`), and 18 synthetic scenarios.
