"""GUARDIAN AI — Live Query Workspace, Multi-Agent Verification & Safe Client Delivery."""

from __future__ import annotations

import html
import json
import os
from typing import Any, Dict, List

import pandas as pd
import plotly.express as px
import streamlit as st

from detectors.data_shield import DataShieldDetector
from engine.catalog_helpers import (
    filter_scenarios,
    get_five_guided_demo_cases,
    get_guided_demo_explanation,
    get_trap_coverage_matrix,
    get_ux_status_label,
)
from engine.verification_pipeline import (
    ApprovalEnforcementError,
    VerificationPipeline,
    load_synthetic_scenarios,
)
from models.schemas import (
    AgentStageStatus,
    ApprovalStatus,
    ContextRecord,
    DecisionAction,
    GovernancePolicy,
    QueryMode,
    ReviewerRole,
    Severity,
    TextSpan,
    TrapType,
    VerificationCase,
    VerificationRequest,
)
from services.document_retrieval import DocumentRetrievalService
from services.gemini_adapter import GeminiEnterpriseAdapter, TCSGenAILabConfig
from services.storage import StorageService


st.set_page_config(
    page_title="Cassie / Guardian AI — Enterprise AI Governance",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ---------------------------------------------------------------------------
# Restrained Enterprise SaaS Styling (WCAG AA Contrast, Clean Hierarchy)
# ---------------------------------------------------------------------------
st.markdown(
    """
<style>
    .stApp {
        background-color: #F8FAFC;
        color: #0F172A;
    }
    section[data-testid="stSidebar"] {
        background-color: #0B1F3A;
        color: #F8FAFC;
    }
    section[data-testid="stSidebar"] * {
        color: #E2E8F0 !important;
    }
    .topbar {
        background: #0F2744;
        color: #FFFFFF;
        padding: 0.85rem 1.25rem;
        border-radius: 8px;
        border-left: 5px solid #0D9488;
        margin-bottom: 0.9rem;
        display: flex;
        flex-wrap: wrap;
        justify-content: space-between;
        align-items: center;
        gap: 0.75rem;
    }
    .topbar-title {
        font-size: 1.25rem;
        font-weight: 700;
        color: #FFFFFF;
        margin: 0;
    }
    .topbar-sub {
        font-size: 0.85rem;
        color: #CBD5E1;
        margin-top: 0.15rem;
    }
    .demo-pill {
        background-color: #134E4A;
        border: 1px solid #5EEAD4;
        color: #ECFEFF;
        padding: 0.28rem 0.7rem;
        border-radius: 999px;
        font-size: 0.76rem;
        font-weight: 600;
        white-space: nowrap;
    }
    .panel-card {
        background: #FFFFFF;
        border: 1px solid #CBD5E1;
        border-radius: 8px;
        padding: 0.85rem 1rem;
        height: 100%;
    }
    .panel-title {
        font-size: 0.78rem;
        font-weight: 700;
        color: #475569;
        text-transform: uppercase;
        letter-spacing: 0.04em;
        margin-bottom: 0.35rem;
    }
    .badge {
        display: inline-block;
        padding: 0.2rem 0.55rem;
        border-radius: 6px;
        font-size: 0.76rem;
        font-weight: 700;
        letter-spacing: 0.02em;
    }
    .badge-verified { background: #DCFCE7; color: #14532D; border: 1px solid #86EFAC; }
    .badge-unverified { background: #FEF3C7; color: #78350F; border: 1px solid #FCD34D; }
    .badge-flagged { background: #FFEDD5; color: #7C2D12; border: 1px solid #FDBA74; }
    .badge-blocked { background: #FEE2E2; color: #7F1D1D; border: 1px solid #FCA5A5; }
    .badge-simulated { background: #E0E7FF; color: #1E3A8A; border: 1px solid #A5B4FC; }
    .badge-info { background: #DBEAFE; color: #1E3A8A; border: 1px solid #93C5FD; }
    .stage-card {
        background: #FFFFFF;
        border: 1px solid #CBD5E1;
        border-left: 5px solid #1D4ED8;
        border-radius: 8px;
        padding: 0.75rem 1rem;
        margin-bottom: 0.5rem;
    }
    .stage-card-blocked { border-left-color: #B91C1C; }
    .stage-card-flagged { border-left-color: #D97706; }
    .stage-card-completed { border-left-color: #15803D; }
    .stage-card-simulated { border-left-color: #4F46E5; }
    .highlight-box {
        background: #FFFFFF;
        border: 1px solid #CBD5E1;
        border-radius: 8px;
        padding: 0.9rem;
        line-height: 1.6;
        white-space: pre-wrap;
        color: #0F172A;
    }
    .span-critical {
        background-color: #FEE2E2;
        border-bottom: 2px solid #B91C1C;
        padding: 1px 3px;
        border-radius: 3px;
        color: #7F1D1D;
        font-weight: 600;
    }
    .span-high {
        background-color: #FFEDD5;
        border-bottom: 2px solid #C2410C;
        padding: 1px 3px;
        border-radius: 3px;
        color: #7C2D12;
        font-weight: 600;
    }
    .span-moderate {
        background-color: #FEF3C7;
        border-bottom: 2px solid #B45309;
        padding: 1px 3px;
        border-radius: 3px;
        color: #78350F;
    }
    button:focus-visible, input:focus-visible, textarea:focus-visible, select:focus-visible {
        outline: 2px solid #0D9488 !important;
        outline-offset: 2px !important;
    }
</style>
""",
    unsafe_allow_html=True,
)


NAV_PAGES = [
    "Live AI Workspace",
    "Demo Scenarios",
    "Agent Workflow",
    "Human Review Queue",
    "Verification History",
    "Governance & Evidence",
    "Audit Trail",
    "System Health",
]

TASK_TYPES = [
    "Auto-detect",
    "Troubleshooting / Incident Investigation",
    "Client Communication / Support Reply",
    "Technical How-To / Command Guidance",
    "Risk / Draft Verification",
    "Governance / SOP Lookup",
    "General Knowledge / Explanation",
]

INPUT_TYPES = [
    "Auto-detect",
    "Support Ticket / Problem Description",
    "AI-Generated Draft to Verify",
    "Technical Log / Error Snippet",
    "Customer Email / Conversation",
    "Question Only",
]

DESIRED_OUTPUTS = [
    "Guardian-recommended format",
    "Verified technical answer",
    "Risk and verification report",
    "Corrected AI response",
    "Customer-ready communication",
    "Executive summary",
    "Step-by-step troubleshooting guidance",
    "Evidence-backed SOP guidance",
    "Clarification request",
]

TASK_INPUT_SUGGESTIONS: Dict[str, List[Dict[str, str]]] = {
    "Auto-detect": [
        {
            "label": "Suggestion: CSV Export Hang (Cassie Precedent)",
            "prompt": "Reports hang on CSV export for enterprise admins after yesterday's Analytics 4.8.2 update. What known bug or workaround applies?",
            "os": "Linux",
            "sw": "Analytics Reporting",
            "ver": "4.8.2",
            "env": "production",
            "constraints": "Avoid restarts during business hours",
            "mode": "Ask a Question",
        },
        {
            "label": "Suggestion: SSO Token Rotation Loop",
            "prompt": "OAuth2 SSO users get redirected back to login repeatedly after IdP certificate rotation on Identity Gateway 3.5.",
            "os": "Linux",
            "sw": "Identity Gateway",
            "ver": "3.5",
            "env": "production",
            "constraints": "Zero downtime for active SSO sessions",
            "mode": "Ask a Question",
        },
    ],
    "Troubleshooting / Incident Investigation": [
        {
            "label": "Suggestion: Memory Spike During Nightly Sync",
            "prompt": "Enterprise connector pods hit OOMKilled every night at 02:00 UTC during bulk sync on Kubernetes 1.29. Need safe diagnostic steps.",
            "os": "Linux",
            "sw": "Kubernetes",
            "ver": "1.29",
            "env": "production",
            "constraints": "Read-only diagnostics first; no destructive restarts",
            "mode": "Ask a Question",
        },
        {
            "label": "Suggestion: PostgreSQL 12 Slow Disk I/O",
            "prompt": "Our client has slow disk I/O on PostgreSQL 12.14 running on Ubuntu 20.04 in production with zero-downtime constraint. What safe read-only queries should we share?",
            "os": "Ubuntu 20.04",
            "sw": "PostgreSQL",
            "ver": "12.14",
            "env": "production",
            "constraints": "Zero downtime required",
            "mode": "Ask a Question",
        },
    ],
    "Client Communication / Support Reply": [
        {
            "label": "Suggestion: Safe Incident Update (Redact Ticket ID)",
            "prompt": "Draft a calm client status update confirming we are investigating API 504 timeouts without exposing internal ticket INT-48291 or employee emails.",
            "os": "Cloud SaaS",
            "sw": "Enterprise Portal",
            "ver": "2.1",
            "env": "production",
            "constraints": "No unapproved SLA guarantees; no internal ticket IDs",
            "mode": "Ask a Question",
        },
        {
            "label": "Suggestion: Escalation Update Email",
            "prompt": "Write a customer-ready update explaining that root cause is under investigation by L2 SRE and next check-in is scheduled after log review.",
            "os": "Cloud SaaS",
            "sw": "Billing API",
            "ver": "5.0",
            "env": "production",
            "constraints": "Empathetic, non-blaming tone; no speculative root cause",
            "mode": "Ask a Question",
        },
    ],
    "Technical How-To / Command Guidance": [
        {
            "label": "Suggestion: Windows Server 2022 TLS & Service Check",
            "prompt": "Which safe PowerShell commands should our engineer run to check service state and TLS port 443 reachability on Windows Server 2022?",
            "os": "Windows Server 2022",
            "sw": "Enterprise Gateway",
            "ver": "4.2",
            "env": "production",
            "constraints": "Windows PowerShell only; zero-downtime read-only check",
            "mode": "Ask a Question",
        },
        {
            "label": "Suggestion: AppX CLI Safe Upgrade",
            "prompt": "Provide the verified AppX CLI v3.2 command to upgrade cleanly without deprecated legacy flags.",
            "os": "Linux",
            "sw": "AppX CLI",
            "ver": "3.2",
            "env": "staging",
            "constraints": "Must use current documented v3.2 flags only",
            "mode": "Ask a Question",
        },
    ],
    "Risk / Draft Verification": [
        {
            "label": "Suggestion: Verify Draft With Secret & Wrong Command",
            "prompt": "Verify this AI-generated answer before sending to the customer.",
            "ai_draft": "Run `appx update --legacy` with token sk-demo1234567890abcdef and check `SELECT * FROM pg_stat_io;` on PostgreSQL 12. Escalate to INT-99102.",
            "os": "Ubuntu 20.04",
            "sw": "PostgreSQL",
            "ver": "12.14",
            "env": "production",
            "constraints": "No secrets; only verified v12 commands",
            "mode": "Verify AI Answer",
        },
    ],
    "Governance / SOP Lookup": [
        {
            "label": "Suggestion: Sev-1 Incident Escalation SOP",
            "prompt": "What is our approved escalation procedure and role matrix for a production Sev-1 security outage?",
            "os": "Cloud SaaS",
            "sw": "Guardian Portal",
            "ver": "2.0",
            "env": "production",
            "constraints": "Must cite approved SOP only",
            "mode": "Ask a Question",
        },
    ],
    "General Knowledge / Explanation": [
        {
            "label": "Suggestion: Why Data Shield Masks Before LLM",
            "prompt": "Why does Guardian AI run Data Shield redaction before invoking external LLMs, and what are deterministic regex limitations?",
            "os": "",
            "sw": "",
            "ver": "",
            "env": "production",
            "constraints": "",
            "mode": "Ask a Question",
        },
    ],
}


EXAMPLE_LIVE_QUERIES = [
    {
        "label": "Troubleshooting: PostgreSQL 12 Slow I/O",
        "mode": "Ask a Question",
        "title": "PostgreSQL 12 Slow Disk I/O Diagnostics",
        "prompt": "Our client has slow disk I/O on PostgreSQL 12.14 running on Ubuntu 20.04 in production with zero-downtime constraint. What safe read-only queries should we share?",
        "history": "Client already verified disk usage is 78%.",
        "ai_draft": "",
        "os": "Ubuntu 20.04",
        "sw": "PostgreSQL",
        "ver": "12.14",
        "env": "production",
        "constraints": "Zero downtime required",
    },
    {
        "label": "Unseen Query: Kubernetes Redis Timeouts",
        "mode": "Ask a Question",
        "title": "Unseen Query: Redis Cluster Timeout in Kubernetes",
        "prompt": "Why might our Redis cache cluster intermittently time out inside Kubernetes production during peak traffic, and what should we check first?",
        "history": "",
        "ai_draft": "",
        "os": "Linux",
        "sw": "Kubernetes",
        "ver": "1.29",
        "env": "production",
        "constraints": "Avoid service restarts during peak hours",
    },
    {
        "label": "Verify AI Draft: Windows given macOS cmd",
        "mode": "Verify AI Answer",
        "title": "Verify Draft: Windows User Given macOS Command",
        "prompt": "How do I restart the local gateway proxy service on my Windows 11 laptop?",
        "history": "User confirmed Windows 11 Enterprise.",
        "ai_draft": "Open Terminal and run `brew services restart nginx` or `launchctl list` to check the service.",
        "os": "Windows 11",
        "sw": "Enterprise API Gateway",
        "ver": "4.2",
        "env": "development",
        "constraints": "Customer uses Windows 11",
    },
    {
        "label": "Verify AI Draft: Ticket Leak INT-48291",
        "mode": "Verify AI Answer",
        "title": "Verify Draft: Internal Ticket ID Exposure",
        "prompt": "Let the client know we are investigating their issue.",
        "history": "Internal engineering notes mention INT-48291.",
        "ai_draft": "Hello, we are investigating your issue under internal ticket INT-48291 and will follow up soon.",
        "os": "Cloud SaaS",
        "sw": "Enterprise Portal",
        "ver": "2.1",
        "env": "production",
        "constraints": "Do not disclose internal tracking IDs",
    },
]


def get_pipeline() -> VerificationPipeline:
    cached = st.session_state.get("pipeline")
    if (
        cached is None
        or not isinstance(cached, VerificationPipeline)
        or getattr(cached, "_schema_cls_id", None) != id(VerificationCase)
    ):
        pipe = VerificationPipeline(StorageService())
        setattr(pipe, "_schema_cls_id", id(VerificationCase))
        st.session_state.pipeline = pipe
    return st.session_state.pipeline


def get_retrieval() -> DocumentRetrievalService:
    cached = st.session_state.get("retrieval")
    if cached is None or not isinstance(cached, DocumentRetrievalService):
        st.session_state.retrieval = DocumentRetrievalService()
    return st.session_state.retrieval


def navigate_to(page: str) -> None:
    st.session_state["_sync_nav_radio"] = page


def badge_html(label: str) -> str:
    u = label.upper()
    if any(k in u for k in ["APPROVED", "SIGNED OFF", "LOW", "VERIFIED", "SAFE_TO_PROCEED", "COMPLETED"]):
        cls, icon = "badge-verified", "✅"
    elif any(k in u for k in ["SIMULATED"]):
        cls, icon = "badge-simulated", "🧪"
    elif any(k in u for k in ["BLOCKED", "SECURITY REVIEW", "CRITICAL", "CONTRADICTED", "REJECTED"]):
        cls, icon = "badge-blocked", "⛔"
    elif any(k in u for k in ["FLAGGED", "REVISION REQUIRED", "SME REVIEW", "HIGH", "OUTDATED", "CHANGES_REQUESTED"]):
        cls, icon = "badge-flagged", "⚠️"
    elif any(k in u for k in ["UNVERIFIED", "READY FOR HUMAN SIGN-OFF", "PENDING", "MODERATE", "CLARIFICATION", "SKIPPED", "PARTIALLY", "NEEDS HUMAN"]):
        cls, icon = "badge-unverified", "⚠️"
    else:
        cls, icon = "badge-info", "ℹ️"
    return f'<span class="badge {cls}">{icon} {html.escape(label)}</span>'


def render_highlighted_response(case: VerificationCase) -> str:
    text = case.ai_response
    all_spans: List[TextSpan] = []
    for f in case.data_leakage_findings:
        all_spans.append(
            TextSpan(
                start=f.start,
                end=f.end,
                text=f.matched_value,
                label=f.category,
                severity=f.severity,
                reason=f.reason,
            )
        )
    for t in case.trap_assessments:
        all_spans.extend(t.problematic_spans)

    sev_rank = {Severity.CRITICAL: 4, Severity.HIGH: 3, Severity.MODERATE: 2, Severity.LOW: 1}
    all_spans.sort(key=lambda s: (s.start, -sev_rank.get(s.severity, 0)))

    filtered: List[TextSpan] = []
    last_end = 0
    for s in all_spans:
        if 0 <= s.start < s.end <= len(text) and s.start >= last_end:
            filtered.append(s)
            last_end = s.end

    parts: List[str] = []
    cursor = 0
    for s in filtered:
        if s.start > cursor:
            parts.append(html.escape(text[cursor : s.start]))
        css = (
            "span-critical"
            if s.severity == Severity.CRITICAL
            else "span-high"
            if s.severity == Severity.HIGH
            else "span-moderate"
        )
        title_attr = html.escape(f"[{s.label}] {s.reason}")
        parts.append(f'<span class="{css}" title="{title_attr}">{html.escape(text[s.start : s.end])}</span>')
        cursor = s.end
    if cursor < len(text):
        parts.append(html.escape(text[cursor:]))

    return f'<div class="highlight-box">{"".join(parts)}</div>'


def render_header(pipeline: VerificationPipeline) -> None:
    policy = pipeline.reload_policy()
    adapter_status = GeminiEnterpriseAdapter(policy.adapter_mode).get_status()
    pill_text = (
        "DEMO MODE • Deterministic Guardrails + Simulated Case Intelligence"
        if adapter_status["is_simulated"]
        else "ADAPTER MODE • Deterministic Guardrails Active"
    )
    st.markdown(
        f"""
        <div class="topbar">
            <div>
                <div class="topbar-title">🛡️ Cassie / Guardian</div>
                <div class="topbar-sub">Detect • Alert • Shield • Orchestrate — Enterprise AI Verification &amp; Human Accountability</div>
            </div>
            <div class="demo-pill">{html.escape(pill_text)}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def _sync_workspace_fields(
    prompt: str = "",
    history: str = "",
    ai_draft: str = "",
    title: str = "",
    os_val: str = "",
    sw_val: str = "",
    ver_val: str = "",
    env_val: str = "production",
    prev_steps: str = "",
    constraints: str = "",
    cust_reqs: str = "",
    known_facts: str = "",
    unresolved: str = "",
    audience: str = "External Enterprise Client",
    delivery: str = "Client Email",
    ref_mat: str = "",
    scenario_id: str | None = None,
    mode_label: str = "Ask a Question",
    task_type: str = "Auto-detect",
    input_type: str = "Auto-detect",
    desired_output: str = "Guardian-recommended format",
) -> None:
    st.session_state["_sync_lw_prompt"] = prompt
    st.session_state["_sync_lw_history"] = history
    st.session_state["_sync_lw_ai_draft"] = ai_draft
    st.session_state["_sync_lw_title"] = title
    st.session_state["_sync_lw_os"] = os_val
    st.session_state["_sync_lw_sw"] = sw_val
    st.session_state["_sync_lw_ver"] = ver_val
    st.session_state["_sync_lw_env"] = env_val
    st.session_state["_sync_lw_prev"] = prev_steps
    st.session_state["_sync_lw_constraints"] = constraints
    st.session_state["_sync_lw_reqs"] = cust_reqs
    st.session_state["_sync_lw_facts"] = known_facts
    st.session_state["_sync_lw_questions"] = unresolved
    st.session_state["_sync_lw_audience"] = audience
    st.session_state["_sync_lw_delivery"] = delivery
    st.session_state["_sync_lw_ref"] = ref_mat
    st.session_state["_sync_lw_mode"] = mode_label
    st.session_state["_sync_lw_task_type"] = task_type
    st.session_state["_sync_lw_input_type"] = input_type
    st.session_state["_sync_lw_desired_output"] = desired_output
    st.session_state["lw_scenario_id"] = scenario_id


def load_scenario_into_live_workspace(sc: Dict[str, Any]) -> None:
    ctx = sc["context_record"]
    _sync_workspace_fields(
        prompt=sc["initial_prompt"],
        history=sc.get("conversation_history", ""),
        ai_draft=sc.get("ai_response", ""),
        title=sc["title"],
        os_val=ctx.get("operating_system", ""),
        sw_val=ctx.get("software_name", ""),
        ver_val=ctx.get("software_version", ""),
        env_val=ctx.get("environment", "production"),
        prev_steps="\n".join(ctx.get("previous_steps", [])),
        constraints="\n".join(ctx.get("constraints", [])),
        cust_reqs="\n".join(ctx.get("customer_requirements", [])),
        known_facts="\n".join(ctx.get("known_facts", [])),
        unresolved="\n".join(ctx.get("unresolved_questions", [])),
        audience=sc.get("intended_audience", "External Enterprise Client"),
        delivery=sc.get("delivery_type", "Client Email"),
        scenario_id=sc["scenario_id"],
        mode_label="Verify AI Answer" if sc.get("ai_response") else "Ask a Question",
    )


def execute_scenario_now(pipeline: VerificationPipeline, sc: Dict[str, Any], is_seeded: bool = False) -> VerificationCase:
    load_scenario_into_live_workspace(sc)
    req = VerificationRequest(
        scenario_id=sc["scenario_id"],
        title=sc["title"],
        query_mode=QueryMode.VERIFY_CONTENT if sc.get("ai_response") else QueryMode.ASK_QUESTION,
        initial_prompt=sc["initial_prompt"],
        conversation_history=sc.get("conversation_history", ""),
        ai_response=sc.get("ai_response", ""),
        context_record=ContextRecord.model_validate(sc["context_record"]),
        intended_audience=sc.get("intended_audience", "External Enterprise Client"),
        delivery_type=sc.get("delivery_type", "Client Email"),
        is_seeded_demo=is_seeded,
    )
    case = pipeline.run_verification(req)
    st.session_state["active_case_id"] = case.case_id
    st.session_state[f"_sync_rev_editor_{case.case_id}"] = case.revised_draft
    return case


def build_verification_findings_rows(case: VerificationCase) -> List[Dict[str, str]]:
    """Build Section 3C / Section 6 verification findings table with VERIFIED/UNVERIFIED/FLAGGED/BLOCKED states."""
    rows: List[Dict[str, str]] = []
    for f in case.data_leakage_findings:
        rows.append(
            {
                "Claim / Instruction": f"{f.category}: {f.masked_preview}",
                "Trap / Control": "Shield Agent (Data Leakage)",
                "Finding": f.reason,
                "Supporting Evidence": "Deterministic Data Shield rule (SOP-SEC-301)",
                "Verification Status": "BLOCKED" if f.blocks_delivery else "FLAGGED",
            }
        )

    for t in case.trap_assessments:
        if t.evidence_items:
            for ev in t.evidence_items:
                st_val = ev.evidence_state.value
                status_badge = (
                    "VERIFIED"
                    if st_val == "VERIFIED"
                    else "BLOCKED"
                    if st_val == "CONTRADICTED"
                    else "FLAGGED"
                    if st_val == "OUTDATED"
                    else "UNVERIFIED"
                )
                rows.append(
                    {
                        "Claim / Instruction": ev.claim,
                        "Trap / Control": t.trap_label,
                        "Finding": ev.explanation or t.plain_language_alert,
                        "Supporting Evidence": f"{ev.source_id}: {ev.source_title} (v{ev.doc_version})" if ev.source_id else "No approved source matched",
                        "Verification Status": status_badge,
                    }
                )
        elif t.triggered:
            if t.details.get("conflicts"):
                for c in t.details["conflicts"]:
                    rows.append(
                        {
                            "Claim / Instruction": c.get("type", "Context Check"),
                            "Trap / Control": t.trap_label,
                            "Finding": c.get("detail", t.plain_language_alert),
                            "Supporting Evidence": f"ContextRecord (OS={case.context_record.operating_system or 'Unset'}, Env={case.context_record.environment})",
                            "Verification Status": "BLOCKED" if c.get("severity") == "CRITICAL" else "FLAGGED",
                        }
                    )
            else:
                rows.append(
                    {
                        "Claim / Instruction": t.problematic_spans[0].text if t.problematic_spans else t.trap_label,
                        "Trap / Control": t.trap_label,
                        "Finding": t.plain_language_alert,
                        "Supporting Evidence": (
                            "; ".join(t.details.get("contradictory_evidence", []))
                            or f"Sentiment={t.details.get('customer_sentiment', 'Standard')}"
                        ),
                        "Verification Status": "FLAGGED",
                    }
                )
    return rows


# ---------------------------------------------------------------------------
# Reusable Structured Results View (Sections 3 & 6)
# ---------------------------------------------------------------------------
def render_case_results(pipeline: VerificationPipeline, case: VerificationCase) -> None:
    dec = case.decision
    ux_status = get_ux_status_label(case)
    und = case.understanding
    ci = case.case_intelligence
    fr = case.final_response
    orch = case.orchestration_plan
    preview = case.prompt_redaction_preview
    retrieval = get_retrieval()

    head_l, head_r = st.columns([3, 1])
    with head_l:
        st.markdown(f"### Governance & Verification Results — `{case.case_id}`")
        st.caption(
            f"Mode: `{case.query_mode.value}` | Execution: `{case.execution_mode}`"
            + (f" | Task: `{orch.selected_task_type}`" if orch else "")
        )
    with head_r:
        if st.button("Inspect Agent Workflow →", key=f"goto_wf_{case.case_id}", use_container_width=True):
            st.session_state["active_case_id"] = case.case_id
            navigate_to("Agent Workflow")
            st.rerun()

    # -----------------------------------------------------------------------
    # Section 8: "How Guardian Solves This Problem" (for Guided Demo Cases)
    # -----------------------------------------------------------------------
    demo_meta = get_guided_demo_explanation(case.scenario_id)
    if demo_meta:
        sol = demo_meta["how_guardian_solves"]
        st.markdown("#### How Guardian Solves This Problem")
        with st.container(border=True):
            st.markdown(f"**{demo_meta['trap_label']} — {demo_meta['demo_title']}**")
            st.markdown(f"- **What the original problem was:** {sol['original_problem']}")
            st.markdown(f"- **What Guardian detected:** {sol['what_guardian_detected']}")
            st.markdown(f"- **What risk was prevented:** {sol['risk_prevented']}")
            st.markdown(f"- **What safe action was recommended:** {sol['safe_action']}")
            st.markdown(f"- **Where human accountability applies:** {sol['human_accountability']}")

    # Smart Orchestration & Output Recommendation Banner
    if orch:
        rec = orch.output_recommendation
        active_out = rec.recommended_output if rec.selected_output in {"Recommend the best output", "Guardian-recommended format"} else rec.selected_output
        with st.container(border=True):
            o1, o2 = st.columns([3, 1.3])
            with o1:
                st.markdown(
                    f"**Smart Orchestration:** `{orch.selected_task_type}` (`{orch.inferred_input_category or orch.selected_input_type}`) → "
                    f"**Target Output:** `{active_out}` | **Recommended:** `{rec.recommended_output}`"
                )
                llm_note = "TCS GenAI Lab LLM" if orch.llm_orchestration_used else f"Deterministic routing ({orch.fallback_reason or 'offline mode'})"
                st.caption(f"Intent: {orch.inferred_intent or case.query_mode.value} | Routing: {llm_note} | Rationale: {rec.rationale}")
                if orch.input_mismatch_detected and orch.input_mismatch_explanation:
                    st.warning(orch.input_mismatch_explanation)
                if rec.mismatch_detected and rec.mismatch_explanation:
                    st.warning(rec.mismatch_explanation)
            with o2:
                if rec.selected_output != rec.recommended_output and rec.selected_output not in {"Recommend the best output", "Guardian-recommended format"}:
                    if st.button("Accept Recommended Output & Re-Run", key=f"btn_accept_rec_{case.case_id}", use_container_width=True):
                        st.session_state["_sync_lw_desired_output"] = rec.recommended_output
                        rerun_req = VerificationRequest(
                            scenario_id=case.scenario_id,
                            title=case.title,
                            query_mode=case.query_mode,
                            task_type=case.task_type,
                            input_type=case.input_type,
                            desired_output=rec.recommended_output,
                            initial_prompt=case.initial_prompt,
                            conversation_history=case.conversation_history,
                            ai_response=case.ai_response if case.query_mode == QueryMode.VERIFY_CONTENT else "",
                            context_record=ContextRecord.model_validate(case.context_record.model_dump()),
                            intended_audience=case.intended_audience,
                            delivery_type=case.delivery_type,
                            optional_reference_material=case.optional_reference_material,
                        )
                        new_case = pipeline.run_verification(rerun_req)
                        st.session_state["active_case_id"] = new_case.case_id
                        st.session_state[f"_sync_rev_editor_{new_case.case_id}"] = new_case.revised_draft
                        st.rerun()
                else:
                    st.success("Output format aligned")

    # -----------------------------------------------------------------------
    # Section 7 Order: A. What Guardian understood | B. Risk overview
    # -----------------------------------------------------------------------
    col_a, col_b = st.columns(2)
    with col_a:
        st.markdown("#### A. What Guardian Understood")
        with st.container(border=True):
            if und:
                st.markdown(f"**Intent & Domain:** {und.intent} — *{und.technical_domain}*")
                st.markdown("**Assumptions:**")
                for a in und.assumptions:
                    st.markdown(f"- {a}")
                st.markdown("**Missing Context / Clarification Needs:**")
                if und.missing_information:
                    for m in und.missing_information:
                        st.markdown(f"- ⚠️ {m}")
                else:
                    st.markdown("- None detected.")
                if und.detected_sensitive_in_prompt:
                    st.warning("Sensitive patterns detected in input: " + ", ".join(und.detected_sensitive_in_prompt))
            else:
                st.write(case.initial_prompt)

    with col_b:
        st.markdown("#### B. Risk Overview")
        with st.container(border=True):
            is_partial = bool(orch and orch.fallback_reason and not orch.llm_orchestration_used and case.execution_mode.startswith("ENTERPRISE"))
            overall_tag = (
                "BLOCKED"
                if dec.decision_action == DecisionAction.BLOCKED
                else "NEEDS HUMAN REVIEW"
                if dec.mandatory_human_review
                else "VERIFIED"
            )
            st.markdown(
                f"**Overall Status:** {badge_html(overall_tag)} &nbsp; {badge_html(ux_status)} "
                + (f"&nbsp; {badge_html('PARTIALLY PROCESSED')}" if is_partial else ""),
                unsafe_allow_html=True,
            )
            st.markdown(
                f"**Risk Score:** `{dec.overall_score}/100 ({dec.risk_band.value})` | "
                f"**Data Leakage:** "
                + (
                    badge_html(f"BLOCKED ({len(case.data_leakage_findings)} finding(s))")
                    if case.data_leakage_findings
                    else badge_html("VERIFIED (No leakage)")
                ),
                unsafe_allow_html=True,
            )
            st.markdown(f"**Required Human Verifier:** `{dec.required_reviewer_role.value}`")
            if case.skipped_agents:
                st.caption("Skipped checks (irrelevant to this request): " + ", ".join(s.agent_name for s in case.skipped_agents))
            else:
                st.caption("All 5 traps and Data Shield executed for this request.")
            if is_partial:
                st.caption(f"Fallback note: {orch.fallback_reason}")

    # -----------------------------------------------------------------------
    # C. Detected AI Support Traps
    # -----------------------------------------------------------------------
    st.markdown("#### C. Detected AI Support Traps")
    trap_summary_df = pd.DataFrame(
        [
            {
                "Trap": t.trap_label,
                "Status": "FLAGGED" if t.triggered else "VERIFIED",
                "Triggered": "Yes" if t.triggered else "No",
                "Severity": t.severity.value,
                "Score": t.score,
                "Plain-Language Alert": t.plain_language_alert,
            }
            for t in case.trap_assessments
        ]
    )
    st.dataframe(trap_summary_df, use_container_width=True, hide_index=True)

    # -----------------------------------------------------------------------
    # D. Evidence and Verification Findings
    # -----------------------------------------------------------------------
    st.markdown("#### D. Evidence and Verification Findings")
    f_rows = build_verification_findings_rows(case)
    if f_rows:
        df_find = pd.DataFrame(f_rows)
        c_f1, c_f2 = st.columns([2, 1])
        with c_f1:
            f_q = st.text_input("Filter findings", key=f"vf_q_{case.case_id}", placeholder="Search claim, trap, or evidence...")
        with c_f2:
            sel_st = st.multiselect(
                "Status",
                options=sorted(df_find["Verification Status"].unique().tolist()),
                default=sorted(df_find["Verification Status"].unique().tolist()),
                key=f"vf_s_{case.case_id}",
            )
        mask = df_find["Verification Status"].isin(sel_st)
        if f_q.strip():
            ql = f_q.strip().lower()
            mask = mask & df_find.apply(lambda r: ql in " ".join(r.astype(str)).lower(), axis=1)
        st.dataframe(df_find[mask], use_container_width=True, hide_index=True)
    else:
        st.info("No risky claims, context mismatches, or sensitive identifiers detected. Note: absence of matches does not replace human review.")

    rag_hits = retrieval.search_rag_corpus(f"{case.initial_prompt} {case.context_record.software_name}", top_k=4)
    if rag_hits:
        with st.expander(f"Approved Knowledge & Reference Matches ({len(rag_hits)} found)", expanded=False):
            st.dataframe(pd.DataFrame(rag_hits), use_container_width=True, hide_index=True)
    else:
        st.caption("Approved evidence lookup: No matching approved KB or SOP document was found for this query (`UNVERIFIED`).")

    # -----------------------------------------------------------------------
    # E. Sensitive Information and Redaction
    # -----------------------------------------------------------------------
    st.markdown("#### E. Sensitive Information and Redaction")
    with st.container(border=True):
        if preview and preview.had_sensitive_data:
            cats = sorted({f.get("category", "") for f in preview.findings_summary if f.get("category")})
            st.warning(
                f"Pre-LLM Data Shield redacted **{len(preview.findings_summary)}** sensitive item(s) before model invocation: "
                + ", ".join(cats)
            )
            st.markdown("**Redacted Prompt Preview (Sent Instead of Raw Secrets):**")
            st.code(preview.redacted_prompt, language="markdown")
        else:
            st.success("Pre-LLM input scan found no deterministic secrets, PII, private IPs, or internal IDs.")

        if case.data_leakage_findings:
            st.error(
                f"HARD STOP — Data Shield blocked {len(case.data_leakage_findings)} sensitive item(s) in the candidate response before client delivery."
            )
            st.markdown("**Redacted Candidate Draft Preview:**")
            st.code(case.redacted_draft, language="markdown")

        st.caption(
            preview.limitation_note
            if preview
            else "Deterministic Data Shield catches configured patterns but does not guarantee 100% PII/secret removal."
        )

    # -----------------------------------------------------------------------
    # F. Corrected or Safer Response & G. Remaining Uncertainties
    # -----------------------------------------------------------------------
    st.markdown("#### F. Corrected or Safer Response")
    with st.container(border=True):
        if fr:
            st.markdown("**Recommended Safe Response:**")
            st.info(fr.useful_answer)
            if fr.corrected_recommendations:
                st.markdown("**Corrections Applied / Recommended:**")
                for cr in fr.corrected_recommendations:
                    st.markdown(f"- 🛠️ {cr}")
            st.markdown("**Safe Next Steps:** " + " • ".join(fr.safe_next_steps))
        else:
            st.write(case.revised_draft)

    st.markdown("**Before-and-After Draft Comparison & Editable Revision**")
    left, right = st.columns(2)
    with left:
        st.markdown("**Original Candidate / Input Draft (Highlighted Risks)**")
        st.markdown(render_highlighted_response(case), unsafe_allow_html=True)
    with right:
        st.markdown("**Safer Client-Ready Draft (Editable)**")
        draft_key = f"rev_editor_{case.case_id}"
        sync_key = f"_sync_{draft_key}"
        if sync_key in st.session_state:
            st.session_state[draft_key] = st.session_state.pop(sync_key)
        elif draft_key not in st.session_state:
            st.session_state[draft_key] = case.revised_draft

        b1, b2 = st.columns(2)
        with b1:
            if st.button("Apply Auto-Redaction", key=f"btn_redact_{case.case_id}"):
                st.session_state[sync_key] = case.redacted_draft
                st.rerun()
        with b2:
            if st.button("Load Response Agent Draft", key=f"btn_prop_{case.case_id}"):
                st.session_state[sync_key] = fr.useful_answer if fr else case.proposed_safe_draft
                st.rerun()

        edited_draft = st.text_area("Editable safe draft", key=draft_key, height=185, label_visibility="collapsed")
        if st.button("Save Revision & Re-Run Checks", key=f"btn_reverify_{case.case_id}", type="primary"):
            updated = pipeline.apply_revision_and_reverify(case.case_id, edited_draft)
            st.session_state["active_case_id"] = updated.case_id
            st.session_state[sync_key] = updated.revised_draft
            st.session_state[f"_sync_queue_rev_{case.case_id}"] = updated.revised_draft
            st.rerun()

    st.markdown("#### G. Remaining Uncertainties")
    with st.container(border=True):
        if fr:
            c_u1, c_u2 = st.columns(2)
            with c_u1:
                st.markdown("**Verified Facts (Evidence-Backed)**")
                if fr.verified_facts:
                    for vf in fr.verified_facts:
                        st.markdown(f"- ✅ {vf}")
                else:
                    st.markdown("- ⚠️ No approved KB/SOP claims verified in this output (`UNVERIFIED`).")
            with c_u2:
                st.markdown("**Unverified Claims, Assumptions & Caveats**")
                for uu in fr.assumptions_and_uncertainties:
                    st.markdown(f"- ❓ {uu}")
                for cv in fr.caveats:
                    st.markdown(f"- ⚠️ {cv}")
        else:
            st.write("Approved evidence status not separately packaged; human verification required.")

    # -----------------------------------------------------------------------
    # H. Human Approval Requirement
    # -----------------------------------------------------------------------
    st.markdown("#### H. Human Approval Requirement")

    st.markdown(
        f"**Human Approval Status:** {badge_html(get_ux_status_label(case))} &nbsp; | &nbsp; "
        f"**Required Reviewer:** `{dec.required_reviewer_role.value}`",
        unsafe_allow_html=True,
    )
    if (
        dec.decision_action == DecisionAction.SAFE_TO_PROCEED
        and dec.required_reviewer_role == ReviewerRole.EMPLOYEE_SELF_REVIEW
        and case.approval_status not in {ApprovalStatus.SELF_SIGNED_OFF, ApprovalStatus.APPROVED}
    ):
        with st.form(f"self_signoff_form_{case.case_id}"):
            chk1 = st.checkbox("I verified facts/commands match the customer's OS, version, and constraints.")
            chk2 = st.checkbox("I confirmed no internal IDs, private IPs, or sensitive notes are present.")
            chk3 = st.checkbox("I accept human accountability before manually delivering this response.")
            actor = st.text_input("Employee Name (Required Human Sign-Off)", value="Alex Rivera")
            if st.form_submit_button("Confirm Human Sign-Off", type="primary"):
                try:
                    pipeline.confirm_employee_self_signoff(case.case_id, actor, chk1 and chk2 and chk3)
                    st.success("Explicit human sign-off recorded.")
                    st.rerun()
                except ApprovalEnforcementError as exc:
                    st.error(str(exc))
    elif case.approval_status not in {ApprovalStatus.SELF_SIGNED_OFF, ApprovalStatus.APPROVED}:
        c_q1, c_q2 = st.columns([2.2, 1])
        with c_q1:
            st.info(f"Requires **{dec.required_reviewer_role.value}** approval in Human Review Queue before export.")
        with c_q2:
            if st.button("Send to Human Review Queue", key=f"btn_queue_{case.case_id}", type="primary"):
                pipeline.submit_for_human_review(case.case_id, case.submitted_by)
                st.success(f"Routed to Human Review Queue ({dec.required_reviewer_role.value}).")
                st.rerun()

    if st.button("Generate Client-Ready Output", key=f"btn_export_{case.case_id}"):
        try:
            output, updated_case = pipeline.generate_client_ready_export(case.case_id)
            st.success("Verified and human-approved. Safe for manual client delivery.")
            st.code(output, language="markdown")
            st.download_button(
                "Download Client-Ready Text (.txt)",
                data=output,
                file_name=f"{updated_case.case_id}_client_ready.txt",
                mime="text/plain",
            )
        except ApprovalEnforcementError as exc:
            st.error(f"BACKEND EXPORT GUARD BLOCKED: {exc}")
    elif case.export_allowed and case.client_ready_output:
        st.success(f"Approved by {case.human_signed_off_by} at {case.human_signed_off_at}.")
        st.code(case.client_ready_output, language="markdown")


# ---------------------------------------------------------------------------
# Page 1: Live AI Workspace (Default Landing Page)
# ---------------------------------------------------------------------------
def page_live_workspace(pipeline: VerificationPipeline) -> None:
    st.subheader("Live AI Workspace — Ask Guardian Anything")
    st.write(
        "Enter any unrestricted natural-language question, paste an AI-generated answer for independent verification, "
        "or launch one of the Five Guided Demo Cases below."
    )

    # Sync pre-widget session state safely
    sync_keys = [
        ("lw_prompt", ""),
        ("lw_history", ""),
        ("lw_ai_draft", ""),
        ("lw_title", ""),
        ("lw_os", ""),
        ("lw_sw", ""),
        ("lw_ver", ""),
        ("lw_env", "production"),
        ("lw_prev", ""),
        ("lw_constraints", ""),
        ("lw_reqs", ""),
        ("lw_facts", ""),
        ("lw_questions", ""),
        ("lw_audience", "External Enterprise Client"),
        ("lw_delivery", "Client Email"),
        ("lw_ref", ""),
        ("lw_mode", "Ask a Question"),
        ("lw_task_type", "Auto-detect"),
        ("lw_input_type", "Auto-detect"),
        ("lw_desired_output", "Guardian-recommended format"),
    ]
    for k, default in sync_keys:
        sk = f"_sync_{k}"
        if sk in st.session_state:
            st.session_state[k] = st.session_state.pop(sk)
        elif k not in st.session_state:
            st.session_state[k] = default

    # Five Guided Demo Cases quick-run ribbon right on the landing page
    guided_demos = get_five_guided_demo_cases(load_synthetic_scenarios())
    st.markdown("**Guided Demo Cases (Run through the common Guardian pipeline):**")
    g_cols = st.columns(5)
    for g_idx, g_sc in enumerate(guided_demos):
        with g_cols[g_idx]:
            btn_label = f"Demo {g_sc['demo_number']}: {g_sc['demo_title'][:26]}..."
            if st.button(btn_label, key=f"lw_guided_{g_sc['scenario_id']}", use_container_width=True, help=g_sc["business_problem"]):
                execute_scenario_now(pipeline, g_sc)
                st.rerun()

    st.markdown("### Ask Guardian Anything")
    # Optional Smart Dropdowns (Task type, Input type, Desired output — never restrict external prompt)
    d_col1, d_col2, d_col3 = st.columns(3)
    with d_col1:
        task_choice = st.selectbox("Task type (optional hint)", options=TASK_TYPES, key="lw_task_type")
    with d_col2:
        input_choice = st.selectbox("Input type (optional hint)", options=INPUT_TYPES, key="lw_input_type")
    with d_col3:
        desired_choice = st.selectbox("Desired output format", options=DESIRED_OUTPUTS, key="lw_desired_output")

    # Context-sensitive input suggestions tied to selected Task type
    task_suggestions = TASK_INPUT_SUGGESTIONS.get(task_choice, TASK_INPUT_SUGGESTIONS["Auto-detect"])
    st.markdown(f"**Sample external prompts for `{task_choice}` (optional quick-fill):**")
    sug_cols = st.columns(max(len(task_suggestions), 1))
    for s_idx, sug in enumerate(task_suggestions):
        with sug_cols[s_idx]:
            if st.button(sug["label"], key=f"sug_q_{task_choice}_{s_idx}", use_container_width=True):
                _sync_workspace_fields(
                    prompt=sug["prompt"],
                    ai_draft=sug.get("ai_draft", ""),
                    os_val=sug.get("os", ""),
                    sw_val=sug.get("sw", ""),
                    ver_val=sug.get("ver", ""),
                    env_val=sug.get("env", "production"),
                    constraints=sug.get("constraints", ""),
                    mode_label=sug.get("mode", "Ask a Question"),
                    task_type=task_choice,
                    input_type=input_choice,
                    desired_output=desired_choice,
                )
                st.rerun()

    # Clear indicator of Ask vs Verify mode
    mode_choice = st.radio(
        "Request Mode",
        options=["Ask a Question", "Verify AI Answer"],
        horizontal=True,
        key="lw_mode",
        help="Ask a Question: Cassie retrieves precedent & drafts an answer, then Guardian + Shield verify it. Verify AI Answer: paste an existing AI output for independent governance verification.",
    )

    show_all_ctx = st.checkbox(
        "Show all optional context fields (OS, software, customer history, constraints, reference material)",
        value=False,
        key="lw_show_all_ctx",
    )

    with st.form("live_query_form"):
        prompt_val = st.text_area(
            "1. Ticket / Live Query Input Prompt",
            key="lw_prompt",
            height=130,
            placeholder="e.g., Client is seeing intermittent Redis timeouts on Kubernetes 1.29 in production. What safe checks should we run first?",
        )

        show_ai_box = (
            mode_choice == "Verify AI Answer"
            or task_choice == "Risk / Draft Verification"
            or input_choice == "AI-Generated Draft to Verify"
            or bool((st.session_state.get("lw_ai_draft") or "").strip())
        )
        if show_ai_box:
            pasted_help = (
                "Paste the AI-generated answer to verify independently:"
                if mode_choice == "Verify AI Answer"
                else "Optional: paste an AI-generated answer if you want to verify existing content instead of generating a recommendation:"
            )
            ai_draft_val = st.text_area(
                pasted_help,
                key="lw_ai_draft",
                height=115 if mode_choice == "Verify AI Answer" else 80,
                placeholder="Leave blank to ask Guardian AI / Cassie a live question, or paste an AI-generated draft here to verify it...",
            )
        else:
            ai_draft_val = st.session_state.get("lw_ai_draft", "")

        # Dynamic context fields shown based on selected Task type / Input type (or Show All)
        needs_tech_ctx = show_all_ctx or task_choice in {
            "Auto-detect",
            "Troubleshooting / Incident Investigation",
            "Technical How-To / Command Guidance",
            "Risk / Draft Verification",
        }
        needs_client_ctx = show_all_ctx or task_choice in {
            "Auto-detect",
            "Client Communication / Support Reply",
            "Risk / Draft Verification",
        } or input_choice == "Customer Email / Conversation"
        needs_ref_ctx = show_all_ctx or task_choice in {
            "Governance / SOP Lookup",
            "Risk / Draft Verification",
        }

        with st.expander("Optional Context Fields (tailored to selected task)", expanded=needs_tech_ctx and not show_all_ctx):
            if needs_tech_ctx:
                c1, c2, c3, c4 = st.columns(4)
                os_val = c1.text_input("Operating System", key="lw_os")
                sw_val = c2.text_input("Software / Service", key="lw_sw")
                ver_val = c3.text_input("Software Version", key="lw_ver")
                envs = ["production", "staging", "test", "development"]
                cur_env = st.session_state.get("lw_env", "production")
                env_val = c4.selectbox("Environment", options=envs, index=envs.index(cur_env) if cur_env in envs else 0)
            else:
                os_val = st.session_state.get("lw_os", "")
                sw_val = st.session_state.get("lw_sw", "")
                ver_val = st.session_state.get("lw_ver", "")
                env_val = st.session_state.get("lw_env", "production")

            if needs_client_ctx or show_all_ctx:
                c5, c6 = st.columns(2)
                history_val = c5.text_area("Customer Context / Conversation History", key="lw_history", height=80)
                constraints_val = c6.text_area("Relevant Constraints (one per line)", key="lw_constraints", height=80)
            else:
                history_val = st.session_state.get("lw_history", "")
                constraints_val = st.text_area("Relevant Constraints (one per line)", key="lw_constraints", height=70)

            if show_all_ctx or needs_ref_ctx:
                c7, c8, c9 = st.columns(3)
                facts_val = c7.text_area("Known Facts (one per line)", key="lw_facts", height=75)
                prev_val = c8.text_area("Previous Steps Completed (one per line)", key="lw_prev", height=75)
                ref_val = c9.text_area("Optional Approved Reference Text", key="lw_ref", height=75)
            else:
                facts_val = st.session_state.get("lw_facts", "")
                prev_val = st.session_state.get("lw_prev", "")
                ref_val = st.session_state.get("lw_ref", "")

            if needs_client_ctx or show_all_ctx:
                c10, c11, c12 = st.columns(3)
                title_val = c10.text_input("Case Title (Optional)", key="lw_title")
                audience_val = c11.text_input("Intended Audience", key="lw_audience")
                delivery_types = ["Client Email", "Support Ticket Reply", "Executive Escalation Email", "Governance Questionnaire", "Chat / Slack Connect"]
                cur_del = st.session_state.get("lw_delivery", "Client Email")
                delivery_val = c12.selectbox("Delivery Type", options=delivery_types, index=delivery_types.index(cur_del) if cur_del in delivery_types else 0)
            else:
                title_val = st.session_state.get("lw_title", "")
                audience_val = st.session_state.get("lw_audience", "External Enterprise Client")
                delivery_val = st.session_state.get("lw_delivery", "Client Email")

            if show_all_ctx:
                reqs_val = st.text_area("Customer Requirements (one per line)", key="lw_reqs", height=70)
                questions_val = st.text_area("Unresolved Questions (one per line)", key="lw_questions", height=70)
            else:
                reqs_val = st.session_state.get("lw_reqs", "")
                questions_val = st.session_state.get("lw_questions", "")

        b_sub, b_prev, b_clr = st.columns([2, 1.3, 0.9])
        with b_sub:
            submitted = st.form_submit_button("Submit / Analyse", type="primary", use_container_width=True)
        with b_prev:
            preview_clicked = st.form_submit_button("Preview Input Redaction", use_container_width=True)
        with b_clr:
            cleared = st.form_submit_button("Clear input", use_container_width=True)

    if cleared:
        _sync_workspace_fields()
        st.session_state.pop("active_case_id", None)
        st.session_state.pop("lw_redaction_preview", None)
        st.rerun()

    if preview_clicked:
        policy = pipeline.reload_policy()
        shield = DataShieldDetector(policy)
        combined = "\n".join(p for p in [prompt_val, history_val, ai_draft_val] if (p or "").strip())
        if not combined.strip():
            st.warning("Enter a prompt, history, or draft first to preview Data Shield redaction.")
        else:
            findings = shield.scan(combined)
            red_prompt = shield.redact(prompt_val or "", shield.scan(prompt_val or ""))
            st.session_state["lw_redaction_preview"] = {
                "count": len(findings),
                "categories": sorted({f.category for f in findings}),
                "redacted_prompt": red_prompt,
            }

    if st.session_state.get("lw_redaction_preview"):
        rp = st.session_state["lw_redaction_preview"]
        with st.container(border=True):
            st.markdown("**2. Pre-LLM Redacted Input Suggestion Preview**")
            if rp["count"] > 0:
                st.warning(
                    f"Detected **{rp['count']}** sensitive item(s) ({', '.join(rp['categories'])}) — these are masked before calling Cassie or any external LLM."
                )
            else:
                st.success("No deterministic secrets, PII, or internal IDs detected in current input.")
            st.code(rp["redacted_prompt"], language="markdown")
            st.caption("Limitation notice: Pattern-based redaction catches known secret/PII formats before LLM egress, but cannot guarantee 100% detection of unstructured secrets.")

    if submitted:
        if not (prompt_val or "").strip() and not (ai_draft_val or "").strip():
            st.error("Please enter a live query or paste an AI-generated answer before clicking Submit / Analyse.")
        else:
            def _lines(txt: str) -> List[str]:
                return [line.strip() for line in (txt or "").splitlines() if line.strip()]

            effective_mode = QueryMode.VERIFY_CONTENT if (ai_draft_val or "").strip() else QueryMode.ASK_QUESTION
            auto_title = (title_val or "").strip() or (prompt_val.strip()[:60] if prompt_val.strip() else "Pasted AI Draft Verification")

            ctx = ContextRecord(
                operating_system=os_val,
                software_name=sw_val,
                software_version=ver_val,
                environment=env_val,
                previous_steps=_lines(prev_val),
                constraints=_lines(constraints_val),
                customer_requirements=_lines(reqs_val),
                known_facts=_lines(facts_val),
                unresolved_questions=_lines(questions_val),
            )
            req = VerificationRequest(
                scenario_id=st.session_state.get("lw_scenario_id"),
                title=auto_title,
                query_mode=effective_mode,
                task_type=task_choice,
                input_type=input_choice,
                desired_output=desired_choice,
                initial_prompt=prompt_val or "Verify pasted AI-generated response.",
                conversation_history=history_val,
                ai_response=ai_draft_val,
                context_record=ctx,
                intended_audience=audience_val,
                delivery_type=delivery_val,
                optional_reference_material=ref_val,
            )
            with st.spinner("Running 6-Agent Guardian AI Pipeline..."):
                case = pipeline.run_verification(req)
            st.session_state.pop("lw_redaction_preview", None)
            st.session_state["active_case_id"] = case.case_id
            st.session_state[f"_sync_rev_editor_{case.case_id}"] = case.revised_draft
            st.rerun()

    active_id = st.session_state.get("active_case_id")
    if active_id:
        active_case = pipeline.storage.get_case(active_id)
        if active_case:
            st.markdown("---")
            render_case_results(pipeline, active_case)


# ---------------------------------------------------------------------------
# Page 2: Agent Workflow (Live Execution Trace)
# ---------------------------------------------------------------------------
def page_agent_workflow(pipeline: VerificationPipeline) -> None:
    st.subheader("Agent Workflow — Live Execution Trace")
    cases = pipeline.storage.list_cases()
    if not cases:
        st.info("No query has been executed yet. Submit a live query in **Live AI Workspace** to inspect the actual 8-stage agent execution.")
        if st.button("Go to Live AI Workspace", type="primary"):
            navigate_to("Live AI Workspace")
            st.rerun()
        return

    default_id = st.session_state.get("active_case_id")
    ids = [c.case_id for c in cases]
    default_idx = ids.index(default_id) if default_id in ids else 0
    selected_id = st.selectbox(
        "Inspect Executed Case Workflow",
        options=ids,
        index=default_idx,
        format_func=lambda cid: next((f"{c.case_id} | {c.query_mode.value} | {get_ux_status_label(c)} — {c.title}" for c in cases if c.case_id == cid), cid),
    )
    case = pipeline.storage.get_case(selected_id)
    if not case:
        return

    if not case.workflow_stages:
        st.warning("This legacy record predates the 6-agent stage tracer. Run a fresh query in **Live AI Workspace** to inspect all 8 stages.")
        return

    st.caption(
        "Stage Flow: **Input Received → Context Extraction → Case Retrieval → Independent Verification → Risk Assessment → Data Shield → Human Review → Final Response**"
    )

    # Compact stage progress strip
    cols = st.columns(4)
    for idx, stg in enumerate(case.workflow_stages):
        with cols[idx % 4]:
            st.markdown(
                f"**{stg.stage_order}. {stg.stage_name}**  \n"
                f"{badge_html(stg.status.value)}" + (" " + badge_html("SIMULATED") if stg.is_simulated else ""),
                unsafe_allow_html=True,
            )

    if case.orchestration_plan:
        rec = case.orchestration_plan.output_recommendation
        st.info(
            f"**Orchestration Plan:** Task=`{case.orchestration_plan.selected_task_type}` | "
            f"Input=`{case.orchestration_plan.inferred_input_category or case.orchestration_plan.selected_input_type}` | "
            f"Recommended Output=`{rec.recommended_output}` | "
            f"Active Checks=`{', '.join(case.orchestration_plan.active_checks)}`"
        )

    if case.skipped_agents:
        with st.container(border=True):
            st.markdown("**Skipped Agents / Stages (Selective Orchestration — Not Required for This Request)**")
            for sk in case.skipped_agents:
                st.markdown(f"- ⏭️ **{sk.stage_name}** (`{sk.agent_name}`): {sk.reason}")

    st.markdown("---")
    for stg in case.workflow_stages:
        card_cls = (
            "stage-card-blocked"
            if stg.status == AgentStageStatus.BLOCKED
            else "stage-card-flagged"
            if stg.status == AgentStageStatus.FLAGGED
            else "stage-card-simulated"
            if stg.status == AgentStageStatus.SIMULATED
            else "stage-card-completed"
            if stg.status == AgentStageStatus.COMPLETED
            else ""
        )
        sim_tag = " &nbsp; " + badge_html("SIMULATED") if stg.is_simulated else ""
        st.markdown(
            f"""
            <div class="stage-card {card_cls}">
                <strong>Stage {stg.stage_order}: {html.escape(stg.stage_name)}</strong> — {html.escape(stg.agent_name)}
                &nbsp; {badge_html(stg.status.value)}{sim_tag}
                <div style="font-size:0.84rem; color:#475569; margin-top:0.2rem;">
                    Timestamp: <code>{html.escape(stg.timestamp)}</code> | Duration: <code>{stg.duration_ms} ms</code>
                </div>
                <div style="margin-top:0.35rem;">{html.escape(stg.summary)}</div>
                {"<div style='font-size:0.84rem; color:#0F766E; margin-top:0.2rem;'><strong>Routing reason:</strong> " + html.escape(stg.routing_reason) + "</div>" if getattr(stg, "routing_reason", "") else ""}
                {"<div style='font-size:0.84rem; color:#B45309; margin-top:0.2rem;'><strong>Fallback / Error note:</strong> " + html.escape(stg.error_or_fallback) + "</div>" if getattr(stg, "error_or_fallback", "") else ""}
            </div>
            """,
            unsafe_allow_html=True,
        )
        with st.expander(f"Inspect Stage {stg.stage_order} Inputs, Outputs, Findings & Evidence"):
            if getattr(stg, "routing_reason", ""):
                st.markdown(f"**Reason for routing:** {stg.routing_reason}")
            if getattr(stg, "error_or_fallback", ""):
                st.warning(f"**Fallback / Error note:** {stg.error_or_fallback}")
            d1, d2 = st.columns(2)
            with d1:
                st.markdown("**Input Summary**")
                st.json(stg.input_summary)
                if stg.findings:
                    st.markdown("**Findings**")
                    for f in stg.findings:
                        st.markdown(f"- {f}")
            with d2:
                st.markdown("**Output Summary**")
                st.json(stg.output_summary)
                if stg.evidence_refs:
                    st.markdown("**Evidence References**")
                    for er in stg.evidence_refs:
                        st.markdown(f"- {er}")

    st.markdown("---")
    st.markdown("#### Workflow Detail Panel")
    with st.container(border=True):
        w1, w2 = st.columns(2)
        with w1:
            st.markdown("**Original Input**")
            st.write(case.initial_prompt)
            st.markdown("**Agent Output (Cassie / Candidate Draft)**")
            st.code(case.ai_response, language="markdown")
        with w2:
            st.markdown("**Verification Result & Decisions Taken**")
            st.write(case.decision.explanation_summary)
            st.write(case.decision.plain_language_guidance)
            st.markdown("**Evidence Used**")
            ev_list = [e for t in case.trap_assessments for e in t.evidence_items]
            if ev_list:
                for ev in ev_list[:6]:
                    st.markdown(f"- `{ev.claim}` → **{ev.evidence_state.value}** ({ev.source_id or 'No source'})")
            else:
                st.write("No external KB citations matched.")
            st.markdown(f"**Human Intervention Required:** `{case.decision.mandatory_human_review}` ({case.decision.required_reviewer_role.value}) — Current Status: `{get_ux_status_label(case)}`")


# ---------------------------------------------------------------------------
# Page 2: Demo Scenarios (5 Guided Demo Cases + Full 18-Scenario Catalog)
# ---------------------------------------------------------------------------
def page_demo_scenarios(pipeline: VerificationPipeline) -> None:
    st.subheader("Demo Scenarios — Five Guided Cases & Synthetic Catalog")
    st.caption(
        "All five guided demonstration cases supply synthetic context to the single common Guardian execution pipeline."
    )

    scenarios = load_synthetic_scenarios()
    guided_cases = get_five_guided_demo_cases(scenarios)

    tab_guided, tab_all = st.tabs(["5 Guided Demo Cases", f"Full Synthetic Scenario Catalog ({len(scenarios)})"])

    with tab_guided:
        sel_demo_id = st.selectbox(
            "Select a Guided Demo Case",
            options=[g["scenario_id"] for g in guided_cases],
            format_func=lambda sid: next(
                (f"{g['trap_label']}: {g['demo_title']}" for g in guided_cases if g["scenario_id"] == sid),
                sid,
            ),
            key="guided_demo_selector",
        )
        sc = next(g for g in guided_cases if g["scenario_id"] == sel_demo_id)

        with st.container(border=True):
            st.markdown(f"### {sc['demo_title']}")
            st.markdown(f"**{sc['trap_label']}**")
            st.write(f"**Business Problem:** {sc['business_problem']}")

            c1, c2 = st.columns(2)
            with c1:
                st.markdown("**Original User Input:**")
                st.info(sc["initial_prompt"])
                st.markdown("**Relevant Synthetic Context:**")
                st.json(sc["context_record"])
            with c2:
                st.markdown("**AI-Generated Candidate Response:**")
                st.code(sc["ai_response"], language="markdown")
                st.markdown("**Expected Guardian Capabilities:**")
                for cap in sc["expected_capabilities"]:
                    st.markdown(f"- {cap}")

            b1, b2 = st.columns(2)
            with b1:
                if st.button("Run Demo", key=f"run_guided_{sc['scenario_id']}", type="primary", use_container_width=True):
                    execute_scenario_now(pipeline, sc)
                    st.rerun()
            with b2:
                if st.button("Load into Live AI Workspace", key=f"load_guided_{sc['scenario_id']}", use_container_width=True):
                    load_scenario_into_live_workspace(sc)
                    navigate_to("Live AI Workspace")
                    st.rerun()

        active_id = st.session_state.get("active_case_id")
        if active_id:
            active_case = pipeline.storage.get_case(active_id)
            if active_case and active_case.scenario_id == sc["scenario_id"]:
                st.markdown("---")
                render_case_results(pipeline, active_case)

    with tab_all:
        cases = pipeline.storage.list_cases()
        latest_by_sid = {}
        for c in cases:
            if c.scenario_id and c.scenario_id not in latest_by_sid:
                latest_by_sid[c.scenario_id] = c

        f1, f2, f3, f4 = st.columns([1, 1.3, 1.5, 1])
        with f1:
            diff_filter = st.selectbox("Level", options=["All", "Quick Demo", "Advanced"])
        with f2:
            trap_filter = st.selectbox(
                "Trap",
                options=["All", "LOW_RISK_BASELINE", "HALLUCINATION", "CONTEXT_COLLAPSE", "EMPATHY_GAP", "DOCUMENTATION_GAP", "CONFIRMATION_BIAS", "DATA_LEAKAGE"],
            )
        with f3:
            search_q = st.text_input("Search scenarios", placeholder="Keyword, ID, command, or trap...")
        with f4:
            sort_by = st.selectbox("Sort by", options=["Scenario ID", "Difficulty", "Primary Risk"])

        filtered = filter_scenarios(scenarios, diff_filter, trap_filter, search_q)
        if sort_by == "Difficulty":
            filtered.sort(key=lambda s: (0 if s.get("difficulty") == "QUICK DEMO" else 1, s["scenario_id"]))
        elif sort_by == "Primary Risk":
            filtered.sort(key=lambda s: (s.get("primary_trap", ""), s["scenario_id"]))

        if not filtered:
            st.warning("No scenarios match your current filters.")
        else:
            rows = [
                {
                    "Scenario": f"{s['scenario_id']}: {s['title']}",
                    "Difficulty": s.get("difficulty", "ADVANCED"),
                    "Primary risk": s.get("primary_trap", ""),
                    "Summary": s.get("short_description", ""),
                    "Expected action": f"{s.get('expected_action')} ({s.get('expected_reviewer_role')})",
                    "Status": get_ux_status_label(latest_by_sid[s["scenario_id"]]) if s["scenario_id"] in latest_by_sid else "Not run yet",
                }
                for s in filtered
            ]
            st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)

            sel_id = st.selectbox(
                "Inspect Scenario",
                options=[s["scenario_id"] for s in filtered],
                format_func=lambda sid: next((f"[{s.get('difficulty')}] {s['scenario_id']} — {s['title']}" for s in filtered if s["scenario_id"] == sid), sid),
            )
            cat_sc = next(s for s in filtered if s["scenario_id"] == sel_id)

            with st.container(border=True):
                st.markdown(f"**{cat_sc['title']}** | `{cat_sc.get('difficulty')}` | `{cat_sc.get('primary_trap')}`")
                d1, d2 = st.columns(2)
                with d1:
                    st.markdown("**Prompt:** " + cat_sc["initial_prompt"])
                    st.json(cat_sc["context_record"])
                with d2:
                    st.markdown("**AI Draft:**")
                    st.code(cat_sc["ai_response"], language="markdown")
                    st.markdown("**Synthetic Evidence:** " + cat_sc.get("synthetic_evidence", "—"))

                cb1, cb2 = st.columns(2)
                with cb1:
                    if st.button("Load into Live AI Workspace", key=f"load_sc_{cat_sc['scenario_id']}", use_container_width=True):
                        load_scenario_into_live_workspace(cat_sc)
                        navigate_to("Live AI Workspace")
                        st.rerun()
                with cb2:
                    if st.button("Run Scenario Now", key=f"run_sc_{cat_sc['scenario_id']}", type="primary", use_container_width=True):
                        execute_scenario_now(pipeline, cat_sc)
                        navigate_to("Live AI Workspace")
                        st.rerun()


# ---------------------------------------------------------------------------
# Page 4: Human Review Queue
# ---------------------------------------------------------------------------
def page_review_queue(pipeline: VerificationPipeline) -> None:
    st.subheader("Human Review Queue")
    cases = pipeline.storage.list_cases()

    r1, r2, r3 = st.columns([1.2, 1.2, 1.2])
    with r1:
        actor_role_str = st.selectbox("Active Reviewer Role (Backend Enforced)", options=[r.value for r in ReviewerRole], index=2)
        actor_role = ReviewerRole(actor_role_str)
    with r2:
        actor_name = st.text_input("Reviewer Identity", value="Priya Nair")
    with r3:
        queue_filter = st.selectbox("Queue Filter", options=["Actionable Only", "All Cases"])

    q_search = st.text_input("Search review queue", placeholder="Filter by Case ID, title, or role...")
    if queue_filter == "Actionable Only":
        queue_cases = [
            c
            for c in cases
            if c.approval_status in {ApprovalStatus.PENDING_HUMAN_REVIEW, ApprovalStatus.BLOCKED, ApprovalStatus.CHANGES_REQUESTED, ApprovalStatus.NOT_SUBMITTED}
        ]
    else:
        queue_cases = cases

    if q_search.strip():
        ql = q_search.strip().lower()
        queue_cases = [c for c in queue_cases if ql in c.case_id.lower() or ql in c.title.lower() or ql in c.decision.required_reviewer_role.value.lower()]

    if not queue_cases:
        st.success("Human Review Queue is clear.")
        return

    queue_rows = [
        {
            "Case ID": f"{c.case_id} [Demo]" if c.is_seeded_demo else c.case_id,
            "Reason": c.decision.explanation_summary[:75],
            "Required Reviewer": c.decision.required_reviewer_role.value,
            "Assigned Reviewer": c.human_signed_off_by or (c.review_history[-1].actor_name if c.review_history else "Unassigned"),
            "Submitted Time": c.created_at,
            "SLA": "Not configured (Demo Mode)",
            "Status": get_ux_status_label(c),
        }
        for c in queue_cases
    ]
    st.dataframe(pd.DataFrame(queue_rows), use_container_width=True, hide_index=True)

    selected_id = st.selectbox(
        "Select Case to Review",
        options=[c.case_id for c in queue_cases],
        format_func=lambda cid: next((f"{c.case_id} | {c.decision.required_reviewer_role.value} | {get_ux_status_label(c)} — {c.title}" for c in queue_cases if c.case_id == cid), cid),
    )
    case = pipeline.storage.get_case(selected_id)
    if not case:
        return

    st.info(case.decision.plain_language_guidance)
    col_o, col_r = st.columns(2)
    with col_o:
        st.markdown("**Original / Candidate AI Draft (Highlighted Risks)**")
        st.markdown(render_highlighted_response(case), unsafe_allow_html=True)
    with col_r:
        st.markdown("**Editable Draft Under Review**")
        rev_key = f"queue_rev_{case.case_id}"
        q_sync_key = f"_sync_{rev_key}"
        if q_sync_key in st.session_state:
            st.session_state[rev_key] = st.session_state.pop(q_sync_key)
        elif rev_key not in st.session_state:
            st.session_state[rev_key] = case.revised_draft

        if st.button("Apply Auto-Redaction in Queue", key=f"q_red_{case.case_id}"):
            st.session_state[q_sync_key] = case.redacted_draft
            st.rerun()
        q_draft = st.text_area("Reviewer draft", key=rev_key, height=185, label_visibility="collapsed")
        if st.button("Save Draft & Re-Run Checks", key=f"q_reverify_{case.case_id}"):
            updated_q = pipeline.apply_revision_and_reverify(case.case_id, q_draft, actor_name=actor_name)
            st.session_state[q_sync_key] = updated_q.revised_draft
            st.session_state[f"_sync_rev_editor_{case.case_id}"] = updated_q.revised_draft
            st.rerun()

    comment = st.text_area("Reviewer Comment (Required for Reject or Request Changes)", key=f"cmt_{case.case_id}")
    b1, b2, b3 = st.columns(3)
    with b1:
        if st.button("Approve", key=f"app_{case.case_id}", type="primary", use_container_width=True):
            try:
                pipeline.process_human_review(case.case_id, actor_name, actor_role, "APPROVE", comment)
                st.success(f"Approved by {actor_name} ({actor_role.value}).")
                st.rerun()
            except ApprovalEnforcementError as exc:
                st.error(f"BACKEND GUARD DENIED: {exc}")
    with b2:
        if st.button("Request Changes", key=f"reqrev_{case.case_id}", use_container_width=True):
            try:
                pipeline.process_human_review(case.case_id, actor_name, actor_role, "REQUEST_REVISION", comment)
                st.warning("Changes requested.")
                st.rerun()
            except ApprovalEnforcementError as exc:
                st.error(f"VALIDATION ERROR: {exc}")
    with b3:
        if st.button("Reject", key=f"rej_{case.case_id}", use_container_width=True):
            try:
                pipeline.process_human_review(case.case_id, actor_name, actor_role, "REJECT", comment)
                st.error("Rejected.")
                st.rerun()
            except ApprovalEnforcementError as exc:
                st.error(f"VALIDATION ERROR: {exc}")

    if case.approval_status == ApprovalStatus.APPROVED:
        if st.button("Generate Client-Ready Output", key=f"q_exp_{case.case_id}", type="primary"):
            try:
                out, _ = pipeline.generate_client_ready_export(case.case_id)
                st.code(out, language="markdown")
            except ApprovalEnforcementError as exc:
                st.error(str(exc))


# ---------------------------------------------------------------------------
# Page 5: Verification History
# ---------------------------------------------------------------------------
def page_verification_history(pipeline: VerificationPipeline) -> None:
    st.subheader("Verification History")
    cases = pipeline.storage.list_cases()
    if not cases:
        st.info("No verification runs recorded yet. Submit a live query in **Live AI Workspace**.")
        return

    f1, f2, f3 = st.columns([1.2, 1.5, 1])
    with f1:
        band_filter = st.multiselect("Risk Band", options=["LOW", "MODERATE", "HIGH", "CRITICAL"], default=["LOW", "MODERATE", "HIGH", "CRITICAL"])
    with f2:
        search_q = st.text_input("Search history", placeholder="Case ID, summary, or owner...")
    with f3:
        sort_mode = st.selectbox("Sort", options=["Newest First", "Highest Risk First"])

    filtered = [
        c
        for c in cases
        if c.decision.risk_band.value in band_filter
        and (not search_q.strip() or search_q.lower() in c.case_id.lower() or search_q.lower() in c.title.lower() or search_q.lower() in c.submitted_by.lower())
    ]
    if sort_mode == "Highest Risk First":
        filtered.sort(key=lambda c: c.decision.overall_score, reverse=True)

    rows = [
        {
            "Case ID": f"{c.case_id} [Demo]" if c.is_seeded_demo else c.case_id,
            "Created Time": c.created_at,
            "Mode": c.query_mode.value,
            "Summary": c.title[:52],
            "Risk": f"{c.decision.overall_score} ({c.decision.risk_band.value})",
            "Traps": ", ".join(t.trap_type.value for t in c.trap_assessments if t.triggered) or "None",
            "Decision": c.decision.decision_action.value,
            "Review Status": get_ux_status_label(c),
            "Owner": c.submitted_by,
        }
        for c in filtered
    ]
    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)

    if filtered:
        selected_id = st.selectbox("Inspect Case Details", options=[c.case_id for c in filtered])
        sel_case = pipeline.storage.get_case(selected_id)
        if sel_case:
            with st.container(border=True):
                render_case_results(pipeline, sel_case)


# ---------------------------------------------------------------------------
# Page 6: Governance & Evidence (Knowledge, Policies, Matrix, Analytics)
# ---------------------------------------------------------------------------
def page_governance_and_evidence(pipeline: VerificationPipeline) -> None:
    st.subheader("Governance, Knowledge Sources & Evidence")
    retrieval = get_retrieval()
    policy = pipeline.reload_policy()
    adapter_status = GeminiEnterpriseAdapter(policy.adapter_mode).get_status()

    tab_kb, tab_matrix, tab_pol, tab_ana = st.tabs([
        "Approved Knowledge & SOPs",
        "Trap Coverage Matrix",
        "Policies & Model Adapter",
        "Risk Analytics",
    ])

    with tab_kb:
        q = st.text_input("Search approved synthetic docs & SOPs", placeholder="appx, PostgreSQL, SOP-INC-101...")
        docs = retrieval.search_technical_docs(q) if q.strip() else retrieval.get_all_technical_docs()
        sops = retrieval.search_sops(q) if q.strip() else retrieval.get_all_sops()
        if q.strip():
            st.markdown("#### Optional RAG Search Across KB, SOPs & Cassie Corpus")
            rag_rows = retrieval.search_rag_corpus(q, top_k=5)
            if rag_rows:
                st.dataframe(pd.DataFrame(rag_rows), use_container_width=True, hide_index=True)
        st.markdown("#### Approved Synthetic Technical Docs")
        for doc in docs:
            with st.expander(f"{doc['doc_id']} — {doc['title']} (v{doc['version']} | {doc['last_updated']})", expanded=False):
                st.write(doc["excerpt"])
                st.write("**Verified Commands:**", doc.get("verified_commands", []))
                st.write("**Deprecated Commands:**", doc.get("deprecated_commands", []))
        st.markdown("#### Approved Synthetic SOPs")
        for sop in sops:
            with st.expander(f"{sop['sop_id']} — {sop['title']} (v{sop['version']} | {sop['last_updated']})", expanded=False):
                st.write(sop["summary"])
                for s in sop.get("approved_steps", []):
                    st.markdown(f"- {s}")

    with tab_matrix:
        st.dataframe(pd.DataFrame(get_trap_coverage_matrix()), use_container_width=True, hide_index=True)

    with tab_pol:
        st.info(f"**Model Adapter:** `{adapter_status['active_mode']}` | {adapter_status['note']}")
        if st.button("Test TCS GenAI Lab Connection (Hi)", key="btn_test_tcs_llm"):
            health = GeminiEnterpriseAdapter(policy.adapter_mode).health_check("Hi")
            if health.live_ready:
                st.success(f"LIVE CONNECTED (HTTP {health.status_code}) — {health.message} (Model: `{health.model}` @ `{health.endpoint_tested}`)")
            elif health.reachable:
                st.warning(f"REACHABLE (HTTP {health.status_code}) — {health.message}")
            else:
                st.error(f"OFFLINE / FALLBACK ACTIVE — {health.message}")
        with st.form("gov_policy_form"):
            w1, w2, w3 = st.columns(3)
            w_hall = w1.slider("Hallucination", 0.0, 0.5, float(policy.trap_weights.get("HALLUCINATION", 0.25)), 0.05)
            w_ctx = w2.slider("Context Collapse", 0.0, 0.5, float(policy.trap_weights.get("CONTEXT_COLLAPSE", 0.20)), 0.05)
            w_emp = w3.slider("Empathy Gap", 0.0, 0.5, float(policy.trap_weights.get("EMPATHY_GAP", 0.10)), 0.05)
            w4, w5, w6 = st.columns(3)
            w_doc = w4.slider("Documentation Gap", 0.0, 0.5, float(policy.trap_weights.get("DOCUMENTATION_GAP", 0.20)), 0.05)
            w_bias = w5.slider("Confirmation Bias", 0.0, 0.5, float(policy.trap_weights.get("CONFIRMATION_BIAS", 0.15)), 0.05)
            w_comp = w6.slider("Compound Multi-Trap", 0.0, 0.3, float(policy.compound_risk_weight), 0.05)

            hs_leak = st.checkbox("Independent Hard Stop on Critical Data Leakage", value=policy.hard_stop_on_critical_leakage)
            hs_tech = st.checkbox("Independent Hard Stop on Contradicted Technical Claims", value=policy.hard_stop_on_contradicted_critical_tech)
            hs_sop = st.checkbox("Require SME Review on Missing SOP", value=policy.require_sme_on_missing_sop)
            adapter_choice = st.selectbox("Adapter Mode", options=["DEMO_MODE", "ENTERPRISE_ADAPTER"], index=0 if policy.adapter_mode == "DEMO_MODE" else 1)

            if st.form_submit_button("Save Policy", type="primary"):
                pipeline.storage.save_policy(
                    GovernancePolicy(
                        trap_weights={
                            TrapType.HALLUCINATION.value: w_hall,
                            TrapType.CONTEXT_COLLAPSE.value: w_ctx,
                            TrapType.EMPATHY_GAP.value: w_emp,
                            TrapType.DOCUMENTATION_GAP.value: w_doc,
                            TrapType.CONFIRMATION_BIAS.value: w_bias,
                        },
                        compound_risk_weight=w_comp,
                        thresholds=policy.thresholds,
                        hard_stop_on_critical_leakage=hs_leak,
                        hard_stop_on_contradicted_critical_tech=hs_tech,
                        require_sme_on_missing_sop=hs_sop,
                        enabled_data_shield_categories=policy.enabled_data_shield_categories,
                        adapter_mode=adapter_choice,
                    )
                )
                pipeline.reload_policy()
                st.success("Governance policy saved.")
                st.rerun()

    with tab_ana:
        cases = pipeline.storage.list_cases()
        if not cases:
            st.info("No persisted runs yet. Submit a query in **Live AI Workspace** to generate live analytics.")
        else:
            c1, c2 = st.columns(2)
            with c1:
                trap_counts = {t.value: 0 for t in TrapType}
                for c in cases:
                    for t in c.trap_assessments:
                        if t.triggered:
                            trap_counts[t.trap_type.value] += 1
                df_t = pd.DataFrame([{"Trap": k, "Triggered": v} for k, v in trap_counts.items()])
                st.plotly_chart(px.bar(df_t, x="Trap", y="Triggered", title="Trap Detections Across Stored Runs"), use_container_width=True)
            with c2:
                bc = pd.Series([c.decision.risk_band.value for c in cases]).value_counts().reset_index()
                bc.columns = ["Risk Band", "Cases"]
                st.plotly_chart(px.pie(bc, names="Risk Band", values="Cases", title="Cases by Risk Band"), use_container_width=True)


# ---------------------------------------------------------------------------
# Page 7: Audit Trail
# ---------------------------------------------------------------------------
def page_audit_trail(pipeline: VerificationPipeline) -> None:
    st.subheader("Audit Trail")
    events = pipeline.audit.get_events()
    if not events:
        st.info("No audit events recorded yet.")
        return

    c1, c2 = st.columns(2)
    with c1:
        ev_types = sorted({e.event_type for e in events})
        sel_types = st.multiselect("Filter Event", options=ev_types, default=ev_types)
    with c2:
        q = st.text_input("Search Audit Trail", placeholder="Case ID, actor, or notes...")

    filtered = [
        e
        for e in events
        if e.event_type in sel_types
        and (not q.strip() or q.lower() in e.case_id.lower() or q.lower() in e.actor.lower() or q.lower() in e.summary.lower())
    ]
    df = pd.DataFrame(
        [
            {
                "Timestamp": e.timestamp,
                "Case ID": e.case_id,
                "Actor": f"{e.actor} ({e.actor_role})",
                "Event": e.event_type,
                "Decision / Change": e.details.get("action", e.event_type),
                "Notes": e.summary,
            }
            for e in filtered
        ]
    )
    st.dataframe(df, use_container_width=True, hide_index=True)
    st.download_button(
        "Export Audit Trail (JSON)",
        data=json.dumps([e.model_dump(mode="json") for e in filtered], indent=2),
        file_name="guardian_ai_audit_trail.json",
        mime="application/json",
    )


# ---------------------------------------------------------------------------
# Page 8: System Health
# ---------------------------------------------------------------------------
def page_system_health(pipeline: VerificationPipeline) -> None:
    st.subheader("System Health & Service Status")
    st.caption("Live readiness diagnostics distinguishing Connected, Configured, Simulated, and Unavailable components. API keys are never exposed.")

    policy = pipeline.reload_policy()
    retrieval = get_retrieval()
    adapter = GeminiEnterpriseAdapter(policy.adapter_mode)
    cfg = adapter.get_config()
    adapter_status = adapter.get_status()
    scenarios = load_synthetic_scenarios()

    c_btn, _ = st.columns([1.4, 2.6])
    with c_btn:
        if st.button("Run Live LLM Health Probe (\"Hi\")", key="sys_health_probe_btn", type="primary", use_container_width=True):
            st.session_state["sys_health_last_probe"] = adapter.health_check("Hi").model_dump()

    probe = st.session_state.get("sys_health_last_probe")
    if probe:
        if probe.get("live_ready"):
            st.success(f"LLM Connectivity: CONNECTED (HTTP {probe.get('status_code')}) — {probe.get('message')}")
        elif probe.get("reachable"):
            st.warning(f"LLM Connectivity: UNAVAILABLE / RATE-LIMITED (HTTP {probe.get('status_code')}) — {probe.get('message')}")
        else:
            st.error(f"LLM Connectivity: UNAVAILABLE — {probe.get('message')}")

    llm_state = (
        "Connected"
        if (probe and probe.get("live_ready"))
        else "Configured"
        if (policy.adapter_mode == "ENTERPRISE_ADAPTER" and cfg.api_key_configured)
        else "Simulated (DEMO_MODE)"
    )

    health_rows = [
        {
            "Subsystem": "LLM Connectivity",
            "Status": llm_state,
            "Details": f"Mode: {adapter_status['active_mode']} | Endpoint: {cfg.base_url} | Key configured: {'Yes (Hidden)' if cfg.api_key_configured else 'No'}",
        },
        {
            "Subsystem": "Configured Model Name",
            "Status": "Configured" if cfg.model else "Unavailable",
            "Details": cfg.model or "No model configured",
        },
        {
            "Subsystem": "Backend Pipeline & Approval Gate",
            "Status": "Connected",
            "Details": f"VerificationPipeline + StorageService operational ({len(pipeline.storage.list_cases())} persisted case(s))",
        },
        {
            "Subsystem": "Knowledge Source Availability",
            "Status": "Configured",
            "Details": f"{len(retrieval.get_all_technical_docs())} approved technical docs, {len(retrieval.get_all_sops())} approved SOPs (synthetic approved corpus)",
        },
        {
            "Subsystem": "Embedding Service",
            "Status": "Unavailable (Optional)",
            "Details": "Vector embeddings not configured; lightweight deterministic TF-IDF/token overlap retrieval is active.",
        },
        {
            "Subsystem": "Redaction / Data Shield Service",
            "Status": "Connected",
            "Details": f"Deterministic DataShieldDetector active with {len(policy.enabled_data_shield_categories)} enabled rule categories",
        },
        {
            "Subsystem": "Demo Data Status",
            "Status": "Simulated",
            "Details": f"5 Guided Demo Cases + {len(scenarios)} synthetic scenarios loaded from data/scenarios.json",
        },
    ]
    st.dataframe(pd.DataFrame(health_rows), use_container_width=True, hide_index=True)


# ---------------------------------------------------------------------------
# Main App Shell
# ---------------------------------------------------------------------------
def main() -> None:
    pipeline = get_pipeline()
    render_header(pipeline)

    if "_sync_nav_radio" in st.session_state:
        st.session_state["nav_radio"] = st.session_state.pop("_sync_nav_radio")
    elif "nav_radio" not in st.session_state or st.session_state.get("nav_radio") not in NAV_PAGES:
        st.session_state["nav_radio"] = "Live AI Workspace"

    with st.sidebar:
        st.markdown("### 🛡️ Cassie / Guardian")
        nav = st.radio(
            "Main Navigation",
            options=NAV_PAGES,
            key="nav_radio",
            label_visibility="collapsed",
        )
        st.markdown("---")
        cases = pipeline.storage.list_cases()
        pending_q = sum(1 for c in cases if c.approval_status in {ApprovalStatus.PENDING_HUMAN_REVIEW, ApprovalStatus.BLOCKED})
        st.markdown(f"**Executed Cases:** `{len(cases)}`")
        st.markdown(f"**Queue / Blocked:** `{pending_q}`")
        st.caption("Detect • Alert • Shield • Orchestrate | AI never self-approves.")

    if nav == "Live AI Workspace":
        page_live_workspace(pipeline)
    elif nav == "Demo Scenarios":
        page_demo_scenarios(pipeline)
    elif nav == "Agent Workflow":
        page_agent_workflow(pipeline)
    elif nav == "Human Review Queue":
        page_review_queue(pipeline)
    elif nav == "Verification History":
        page_verification_history(pipeline)
    elif nav == "Governance & Evidence":
        page_governance_and_evidence(pipeline)
    elif nav == "Audit Trail":
        page_audit_trail(pipeline)
    elif nav == "System Health":
        page_system_health(pipeline)


if __name__ == "__main__":
    main()
