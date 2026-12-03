# Cassie / Guardian AI

**Enterprise AI Governance Framework — Detect • Alert • Shield • Orchestrate**  
*Trust AI to assist. Trust evidence to decide.*

---

## Overview

**Cassie / Guardian AI** is a live-query-first enterprise AI governance platform. Users or reviewers can enter any unrestricted natural-language question (**Ask Guardian Anything**), paste an AI-generated draft for independent verification, or run the **Five Guided Demo Cases** through a single common execution pipeline with pre-LLM redaction, five-trap detection, approved evidence checking, and mandatory human sign-off.

### 8 Main Navigation Pages (`app.py`)
1. **Live AI Workspace** *(Landing Page — Five Guided Demo quick-run + "Ask Guardian Anything")*
2. **Demo Scenarios** *(Five Guided Demo Cases + "How Guardian Solves This Problem" + Full 18-Scenario Catalog)*
3. **Agent Workflow** *(Dynamic 8-Stage Execution Trace showing `COMPLETED`, `FLAGGED`, `BLOCKED`, `SKIPPED`, `SIMULATED`, `FAILED`, `PENDING`, `RUNNING`)*
4. **Human Review Queue**
5. **Verification History**
6. **Governance & Evidence** *(Knowledge Sources, Coverage Matrix, Policies, Risk Analytics)*
7. **Audit Trail**
8. **System Health** *(LLM Connectivity Probe, Model Name, Backend, Knowledge Sources, Embeddings, Redaction & Demo Data Status)*

> **Model & Knowledge Modes:** Supports live TCS GenAI Lab (`https://genailab.tcs.in`, model `azure/genailab-maas-gpt-4o-mini` via `ENTERPRISE_ADAPTER` in `data/policy.json` with Windows `truststore` TLS) and falls back cleanly to deterministic `DEMO_MODE` when offline. Knowledge docs (`knowledge/*.json`) and scenario datasets (`data/scenarios.json`) are synthetic.

---

## Setup & Run Instructions

```bash
pip install -r requirements.txt
streamlit run app.py
```

### Run Automated & Acceptance Tests
```bash
python -m unittest discover -s tests -v
python -m unittest tests/test_jury_demo_acceptance.py -v
```
