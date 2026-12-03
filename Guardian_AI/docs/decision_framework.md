# GUARDIAN AI — One-Page Response Decision Framework

## Core Workflow: Prompt to Safe Client Delivery

```mermaid
flowchart LR
    P["1. Initial Prompt & Context"] --> AI["2. AI-Generated Draft"]
    AI --> DET["3. Five Trap Detectors + Data Shield"]
    DET --> EV["4. Approved KB / SOP Evidence Check"]
    EV --> RISK["5. Explainable Risk & Hard-Stop Engine"]
    RISK --> ALERT["6. Plain-Language Alert & Safe Revision"]
    ALERT --> ROUTE["7. Human Verification Routing"]
    ROUTE --> SIGN["8. Backend-Enforced Human Approval"]
    SIGN --> OUT["9. Verified Client-Ready Output (Manual Send)"]
```

## Risk Scoring & Configurable Thresholds

| Factor | Default Weight | Purpose |
| :--- | :---: | :--- |
| Trap 1: Hallucination | 25% | Deprecated commands, version conflicts, unverified claims |
| Trap 2: Context Collapse | 20% | OS mismatch, repeated steps, environment/constraint violations |
| Trap 3: Empathy Gap | 10% | Blame, robotic cheerfulness, insensitive tone, unapproved SLAs |
| Trap 4: Documentation Gaps | 20% | Fabricated SOPs, invented org charts (`DOCUMENTATION_NOT_FOUND`) |
| Trap 5: Confirmation Bias | 15% | Premise lock-in ignoring contradictory facts |
| Compound Multi-Trap Factor | 10% | Escalates risk when multiple traps trigger simultaneously |
| **Data Shield** | **Hard Stop** | **Independent block control; never averaged away** |

- **0–24 (`LOW`)**: `SAFE_TO_PROCEED` — Employee completes checklist and explicit human sign-off.
- **25–49 (`MODERATE`)**: `REVISE_AND_RECHECK` / `CLARIFICATION_REQUIRED` — Employee revises, confirms missing context, and routes for peer/SME check.
- **50–74 (`HIGH`)**: `SME_REVIEW_REQUIRED` — Mandatory Technical SME or Support Manager approval.
- **75–100 (`CRITICAL`) or Hard Stop**: `BLOCKED` — Delivery blocked pending remediation and mandatory Technical SME or Security Reviewer sign-off.

## Human Verification Routing Diagram

```mermaid
flowchart TD
    Case["Evaluated Verification Case"] --> Leak{"Critical / High\nData Leakage?"}
    Leak -- "Yes (Hard Stop)" --> Sec["Security Reviewer"]
    Leak -- "No" --> Tech{"Contradicted Tech,\nOS/Version Mismatch,\nor Bias?"}
    Tech -- "Yes" --> SME["Technical SME"]
    Tech -- "No" --> Org{"Invented Org Chart\nor Severe P1 Empathy Gap?"}
    Org -- "Yes" --> Mgr["Support Manager"]
    Org -- "No" --> Mod{"Moderate Risk or\nMissing Context?"}
    Mod -- "Yes" --> Peer["Peer Reviewer"]
    Mod -- "No (Low Risk)" --> Self["Employee Self-Check + Explicit Sign-Off"]
```

## Non-Bypassable Backend Controls
1. **AI Never Self-Approves**: System/AI actor names are rejected by `ReviewerRouter.can_actor_approve()`.
2. **Role Authority Enforcement**: A Peer Reviewer cannot approve a `Technical SME` or `Security Reviewer` hold; `Employee Self-Review` cannot unlock high/critical exports.
3. **Zero Residual Leakage**: `generate_client_ready_export()` re-scans both original sensitive values and the final draft before releasing output.
4. **No Auto-Send**: Guardian AI produces verified text for manual human delivery; external emails/messages are never dispatched automatically.
