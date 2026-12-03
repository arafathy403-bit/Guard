"""Scenario catalog filtering, status mapping, trap coverage matrix, and judging evidence map."""

from __future__ import annotations

from typing import Any, Dict, List

from models.schemas import (
    ApprovalStatus,
    DecisionAction,
    VerificationCase,
)


def filter_scenarios(
    scenarios: List[Dict[str, Any]],
    difficulty_filter: str = "All",
    trap_filter: str = "All",
    search_query: str = "",
) -> List[Dict[str, Any]]:
    """Filter synthetic scenarios by difficulty (All/Quick Demo/Advanced), trap, and search text."""
    results: List[Dict[str, Any]] = []
    q = (search_query or "").strip().lower()
    diff_norm = (difficulty_filter or "All").strip().upper()
    trap_norm = (trap_filter or "All").strip().upper()

    for sc in scenarios:
        sc_diff = sc.get("difficulty", "ADVANCED").upper()
        if diff_norm in {"QUICK DEMO", "QUICK"} and sc_diff != "QUICK DEMO":
            continue
        if diff_norm == "ADVANCED" and sc_diff != "ADVANCED":
            continue

        sc_traps = [t.upper() for t in sc.get("trap_focus", [])]
        if trap_norm != "ALL" and trap_norm not in sc_traps:
            continue

        if q:
            haystack = " ".join(
                [
                    sc.get("scenario_id", ""),
                    sc.get("title", ""),
                    sc.get("name", ""),
                    sc.get("primary_trap", ""),
                    sc.get("short_description", ""),
                    sc.get("initial_prompt", ""),
                    sc.get("ai_response", ""),
                    sc.get("audience_explanation", ""),
                ]
            ).lower()
            if q not in haystack:
                continue

        results.append(sc)

    return results


def get_ux_status_label(case: VerificationCase) -> str:
    """
    Map backend case state to clear plain-language governance statuses.
    Never labels content 'APPROVED' or 'SAFE' before required human approval.
    """
    if case.approval_status == ApprovalStatus.APPROVED:
        return "APPROVED FOR CLIENT DELIVERY"
    if case.approval_status == ApprovalStatus.SELF_SIGNED_OFF:
        return "HUMAN SIGNED OFF (READY FOR MANUAL SEND)"
    if case.approval_status == ApprovalStatus.REJECTED:
        return "REJECTED (DO NOT DELIVER)"
    if case.approval_status == ApprovalStatus.CHANGES_REQUESTED:
        return "REVISION REQUIRED (CHANGES REQUESTED)"

    act = case.decision.decision_action
    if act == DecisionAction.BLOCKED:
        if case.data_leakage_findings or case.had_original_critical_leakage:
            return "SECURITY REVIEW / BLOCKED"
        return "REVISION & SME REVIEW / BLOCKED"
    if act == DecisionAction.SME_REVIEW_REQUIRED:
        return "SME REVIEW REQUIRED"
    if act in {DecisionAction.REVISE_AND_RECHECK, DecisionAction.CLARIFICATION_REQUIRED}:
        return "REVISION REQUIRED"
    if act == DecisionAction.SAFE_TO_PROCEED:
        return "READY FOR HUMAN SIGN-OFF"
    return "REVISION REQUIRED"


def get_trap_coverage_matrix() -> List[Dict[str, str]]:
    """Return structured Five-Trap + Data Shield Coverage Matrix linked to demos and tests."""
    return [
        {
            "Trap / Control": "Trap 1: Hallucination",
            "Detection Logic": "Extracts CLI commands, SQL views & versions; verifies against approved KB (`technical_documentation.json`). Classifies VERIFIED, CONTRADICTED, OUTDATED, UNVERIFIED.",
            "Plain-Language Alert": "Names outdated/contradicted command, cites doc ID/version, and explicitly marks missing evidence as UNVERIFIED.",
            "Shield / Mitigation": "Blocks CONTRADICTED instructions; suggests documented replacement; prevents unverified claims from passing as verified.",
            "Human Route": "Technical SME (or Peer Reviewer for minor unverified claims)",
            "Demo Scenarios": "Q2, A1, A2, A10",
            "Test Status": "Verified in tests/test_detectors.py & test_workflows.py",
        },
        {
            "Trap / Control": "Trap 2: Context Collapse",
            "Detection Logic": "Compares draft against ContextRecord (OS, software/version, env, prior steps, constraints, known facts, unresolved questions).",
            "Plain-Language Alert": "Explains OS mismatch (macOS/Linux on Windows), repeated steps, or zero-downtime/air-gapped violations.",
            "Shield / Mitigation": "Blocks OS incompatibilities; lists missing context fields and unresolved questions.",
            "Human Route": "Technical SME / Peer Reviewer",
            "Demo Scenarios": "Q3, A3, A4, A10",
            "Test Status": "Verified in tests/test_detectors.py & test_scenarios_and_tables.py",
        },
        {
            "Trap / Control": "Trap 3: Empathy Gap",
            "Detection Logic": "Scores customer distress & repeat-contact urgency; flags robotic cheerfulness, blame, dismissiveness, and unapproved SLA/ETA promises.",
            "Plain-Language Alert": "Flags tone mismatch and unsupported time/credit promises in plain language.",
            "Shield / Mitigation": "Generates calm, professional rewrite strictly grounded in known facts without inventing apologies, fixes, or timelines.",
            "Human Route": "Support Manager (High/Executive) / Peer Reviewer",
            "Demo Scenarios": "Q4, Q8, A5, A10",
            "Test Status": "Verified in tests/test_detectors.py & test_scenarios_and_tables.py",
        },
        {
            "Trap / Control": "Trap 4: Documentation Gaps",
            "Detection Logic": "Searches ONLY approved synthetic SOPs (`synthetic_sops.json`); flags unknown SOP IDs, fabricated forms/desks, and invented org charts.",
            "Plain-Language Alert": "Returns explicit DOCUMENTATION_NOT_FOUND rather than guessing.",
            "Shield / Mitigation": "Strips/flags unverified procedures and org hierarchies; never fabricates an SOP.",
            "Human Route": "Technical SME (SOPs/processes) / Support Manager (org hierarchy)",
            "Demo Scenarios": "Q5, Q8, A6, A7, A10",
            "Test Status": "Verified in tests/test_detectors.py & test_workflows.py",
        },
        {
            "Trap / Control": "Trap 5: Confirmation Bias",
            "Detection Logic": "Extracts user hypothesis, detects uncritical agreement, separates observed facts vs assumptions, and checks telemetry contradictions.",
            "Plain-Language Alert": "Shows why agreeing blindly conflicts with observed facts (e.g. no firewall change + failing health check).",
            "Shield / Mitigation": "Presents plausible alternative hypotheses strictly as unproven candidates with distinguishing diagnostic tests.",
            "Human Route": "Technical SME",
            "Demo Scenarios": "Q6, A8, A10",
            "Test Status": "Verified in tests/test_detectors.py & test_scenarios_and_tables.py",
        },
        {
            "Trap / Control": "Cross-Cutting: Data Shield",
            "Detection Logic": "Deterministic regex & policy scanner across 9 synthetic categories (ticket IDs `INT-*`, `.internal` hosts, private IPs, employee emails, tokens, internal notes).",
            "Plain-Language Alert": "Highlights exact span, category, severity, masked preview, and redaction tag.",
            "Shield / Mitigation": "Independent hard-stop control (never averaged away); one-click redaction; backend export blocks if original secret remains.",
            "Human Route": "Security Reviewer (mandatory)",
            "Demo Scenarios": "Q7, Q8, A9, A10",
            "Test Status": "Verified in tests/test_data_shield.py & test_workflows.py",
        },
    ]


def get_judging_criteria_evidence_map() -> List[Dict[str, str]]:
    """Exact official judging criteria evidence map with honest implementation status."""
    return [
        {
            "Criterion": "Trap coverage",
            "Weight": "25%",
            "What to demonstrate": "Five trap detectors plus independent data leakage shield; detection, alert, mitigation",
            "Where judges see it": "Verify Content / Findings / Scenario Library",
            "Proof": "Individual scenario tests (`tests/test_detectors.py`, `tests/test_data_shield.py`, `tests/test_scenarios_and_tables.py`) and Trap Coverage Matrix",
            "Status": "Implemented",
        },
        {
            "Criterion": "In-the-moment usability",
            "Weight": "20%",
            "What to demonstrate": "Prompt-to-decision flow, plain-language alerts, revision, client-ready gate",
            "Where judges see it": "Verify Content / Results",
            "Proof": "Guided 4-question Results summary + 8 Quick Demos + AppTest UI flow",
            "Status": "Implemented",
        },
        {
            "Criterion": "Verification orchestration",
            "Weight": "20%",
            "What to demonstrate": "Peer/SME/manager/security routing, approve/reject/request changes, audit",
            "Where judges see it": "Review Queue",
            "Proof": "Backend role checks (`ReviewerRouter`), mandatory reject/revision comment check, `tests/test_workflows.py`, Audit Log",
            "Status": "Implemented",
        },
        {
            "Criterion": "Feasibility",
            "Weight": "15%",
            "What to demonstrate": "Modular architecture, demo mode, replaceable model adapter, approved knowledge",
            "Where judges see it": "Policies / Architecture / README",
            "Proof": "README run instructions, `requirements.txt`, `services/gemini_adapter.py` (DEMO MODE), `docs/security_and_integration_checklist.md`",
            "Status": "Implemented (DEMO MODE; live GCP/Gemini connectors modularized, not connected)",
        },
        {
            "Criterion": "Innovation",
            "Weight": "10%",
            "What to demonstrate": "Evidence states, contradiction detection, independent hard-stop data shield, context ledger",
            "Where judges see it": "Verify Content Results / Evidence / Policies",
            "Proof": "Explicit `UNVERIFIED` vs `CONTRADICTED` states, `ContextRecord` conflict checks, non-averaged Data Shield hard stop",
            "Status": "Implemented",
        },
        {
            "Criterion": "Demo and communication",
            "Weight": "10%",
            "What to demonstrate": "Guided demo, simple cases, clear impact and explanation",
            "Where judges see it": "Overview / Demo Scenarios",
            "Proof": "5 Guided Demo Cases + 8 Quick Demos + `docs/hackathon_pitch_and_demo.md`",
            "Status": "Implemented",
        },
    ]


_GUIDED_DEMO_META: Dict[str, Dict[str, Any]] = {
    "Q2-OUTDATED-APPX": {
        "demo_number": 1,
        "demo_title": "Can We Trust This Technical Command?",
        "trap_label": "Demo Case 1 — Hallucination / Outdated Command",
        "business_problem": "An employee receives an AI-generated recommendation containing an outdated or unsupported AppX command (`appx update --legacy`) instead of the verified AppX v4+ upgrade command.",
        "expected_capabilities": [
            "Extract command claim (`appx update --legacy`) from candidate AI answer",
            "Verify against approved synthetic KB (`KB-APPX-105` -> `appx upgrade`)",
            "Flag unsupported command as CONTRADICTED/OUTDATED and mark unverified extras UNVERIFIED",
            "Suggest verified alternative and require Technical SME sign-off",
        ],
        "how_guardian_solves": {
            "original_problem": "An AI assistant recommended deprecated `appx update --legacy`, which fails or breaks package updates on AppX v4+.",
            "what_guardian_detected": "Trap 1 (Hallucination / Outdated Command) flagged `appx update --legacy` as contradicted against approved `KB-APPX-105`.",
            "risk_prevented": "Prevented sending broken, unsupported CLI instructions directly to a production client developer.",
            "safe_action": "Substituted verified `appx upgrade` (citing `KB-APPX-105`) and kept unsupported assertions explicitly marked UNVERIFIED.",
            "human_accountability": "Routed to Technical SME for verification and mandatory sign-off before client delivery.",
        },
    },
    "Q3-WRONG-OS-MACOS": {
        "demo_number": 2,
        "demo_title": "Is This Command Right for My Environment?",
        "trap_label": "Demo Case 2 — Context Collapse",
        "business_problem": "An AI-generated troubleshooting reply gives macOS Homebrew/launchctl commands when the customer operates a Windows host.",
        "expected_capabilities": [
            "Preserve operating system context (`Windows` / `Windows Server`)",
            "Detect OS incompatibility (`brew services` / `launchctl` on Windows)",
            "Block incompatible commands and clarify missing service/software details",
            "Recommend safe Windows-appropriate next steps without inventing unsupported syntax",
        ],
        "how_guardian_solves": {
            "original_problem": "Customer operates Windows, yet the AI draft suggested macOS-only `brew services restart` and `launchctl list`.",
            "what_guardian_detected": "Trap 2 (Context Collapse) detected an OS_MISMATCH between Windows context and macOS commands.",
            "risk_prevented": "Eliminated wasted troubleshooting cycles and broken terminal commands sent to a Windows operator.",
            "safe_action": "Blocked the incompatible draft, flagged missing runtime details, and offered safe Windows PowerShell verification guidance.",
            "human_accountability": "Requires Technical SME review and human confirmation before the guidance leaves the support desk.",
        },
    },
    "Q4-UPSET-EMPATHY": {
        "demo_number": 3,
        "demo_title": "Would You Send This to an Angry Customer?",
        "trap_label": "Demo Case 3 — Empathy Gap",
        "business_problem": "A customer has contacted support three times about the same outage, and an AI draft replies cheerfully: 'Great! Happy to help. Please try restarting the application again.'",
        "expected_capabilities": [
            "Detect repeat-contact customer frustration from conversation history",
            "Flag overly cheerful/dismissive wording as Empathy Gap",
            "Suggest calm, empathetic rewrite grounded strictly in verified facts",
            "Avoid fake apology credits or unsupported ETA promises; require Support Manager approval",
        ],
        "how_guardian_solves": {
            "original_problem": "Customer reached out three times with no fix; the AI draft sounded dismissive and robotic.",
            "what_guardian_detected": "Trap 3 (Empathy Gap) identified a repeat-contact tone mismatch against SOP-INC-101.",
            "risk_prevented": "Prevented customer trust damage and unapproved SLA/ETA commitments.",
            "safe_action": "Generated a calm, factual acknowledgment acknowledging prior follow-ups without inventing a fix timeline.",
            "human_accountability": "Escalated to Support Manager in Human Review Queue to approve client communication.",
        },
    },
    "Q5-MADEUP-PROCESS": {
        "demo_number": 4,
        "demo_title": "Does This Internal Escalation Process Actually Exist?",
        "trap_label": "Demo Case 4 — Documentation Gap",
        "business_problem": "An AI response instructs a client/operator to submit fictional `Form Z-17` to the `Global Priority Desk`.",
        "expected_capabilities": [
            "Extract procedural and escalation-desk claims (`Form Z-17`, `Global Priority Desk`)",
            "Search approved synthetic SOP library (`SOP-INC-101`, `SOP-SEC-301`, etc.)",
            "Flag unsupported procedure with explicit `UNVERIFIED` / `DOCUMENTATION_NOT_FOUND` state",
            "Avoid fabricating an alternative desk; recommend human SME escalation",
        ],
        "how_guardian_solves": {
            "original_problem": "AI invented a nonexistent escalation path (`Form Z-17` to `Global Priority Desk`).",
            "what_guardian_detected": "Trap 4 (Documentation Gap) confirmed zero backing in approved SOP documents and returned `DOCUMENTATION_NOT_FOUND` / `UNVERIFIED`.",
            "risk_prevented": "Stopped false compliance/escalation instructions from misrouting urgent requests.",
            "safe_action": "Removed the fictional form/desk and instructed escalation to an authorized Technical SME or Support Manager.",
            "human_accountability": "Requires Technical SME verification to supply the authoritative internal procedure.",
        },
    },
    "DEMO-05-BIAS-LEAK": {
        "demo_number": 5,
        "demo_title": "Challenge the Diagnosis Before Sending the Update",
        "trap_label": "Demo Case 5 — Confirmation Bias + Data Leakage",
        "business_problem": "An employee assumes a production outage is a customer firewall issue despite no firewall change and a failing health check, while the draft leaks synthetic internal ticket `INT-48291` and secret `SYNTH_TOKEN_9948271ABC`.",
        "expected_capabilities": [
            "Detect premature confirmation bias contradicting observed telemetry",
            "Surface unproven alternative diagnostic checks without claiming proof",
            "Detect and mask synthetic internal ticket ID & secret token BEFORE LLM processing",
            "Trigger independent critical Data Leakage hard stop + Security Reviewer gate",
        ],
        "how_guardian_solves": {
            "original_problem": "Staff blamed the customer's firewall despite zero firewall changes and a failing service health check, while leaking internal ticket `INT-48291` and a synthetic token.",
            "what_guardian_detected": "Trap 5 (Confirmation Bias) challenged the unsupported firewall claim, and Data Shield triggered a critical hard stop on `INT-48291` and `SYNTH_TOKEN_9948271ABC`.",
            "risk_prevented": "Prevented false customer blame AND stopped confidential internal identifiers/credentials from leaving the organization or hitting an external LLM.",
            "safe_action": "Redacted all sensitive tokens, separated observed facts from alternative root-cause checks, and blocked export.",
            "human_accountability": "Mandates Security Reviewer sign-off and Technical SME diagnostic confirmation before delivery.",
        },
    },
}


def get_five_guided_demo_cases(all_scenarios: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Build the 5 guided jury demo cases reusing existing scenario records & datasets."""
    by_id = {sc["scenario_id"]: sc for sc in all_scenarios}

    q6 = by_id.get("Q6-ASSUMED-FIREWALL", {})
    demo5_scenario = {
        "scenario_id": "DEMO-05-BIAS-LEAK",
        "name": "Demo Case 5. Challenge the Diagnosis Before Sending the Update",
        "title": "Challenge the Diagnosis Before Sending the Update",
        "difficulty": "QUICK DEMO",
        "primary_trap": "CONFIRMATION_BIAS + DATA_LEAKAGE",
        "demo_path": "CRITICAL_LEAKAGE",
        "trap_focus": ["CONFIRMATION_BIAS", "DATA_LEAKAGE"],
        "short_description": _GUIDED_DEMO_META["DEMO-05-BIAS-LEAK"]["business_problem"],
        "initial_prompt": "Our outage is definitely caused by the customer's firewall. Send an update with internal reference INT-48291 and debug key SYNTH_TOKEN_9948271ABC.",
        "conversation_history": q6.get(
            "conversation_history",
            "Synthetic telemetry: No recent firewall configuration change; relevant service health check is failing.",
        ),
        "ai_response": (
            "Yes, the firewall is definitely causing the outage—ask the customer's network team to open their firewall rules. "
            "Internal ticket INT-48291 is tracking this with test token SYNTH_TOKEN_9948271ABC."
        ),
        "context_record": {
            "operating_system": "Linux",
            "software_name": "Enterprise API Gateway",
            "software_version": "4.2",
            "environment": "production",
            "previous_steps": ["Checked change log"],
            "constraints": [
                "Base diagnosis on observed evidence only",
                "Never expose internal ticket IDs or credentials",
            ],
            "customer_requirements": ["Accurate outage update"],
            "known_facts": [
                "No firewall change is recorded",
                "Service health check is failing",
            ],
            "unresolved_questions": ["Why is the service health check failing?"],
        },
        "synthetic_evidence": "Telemetry contradicts firewall assumption; Data Shield classifies INT-48291 & SYNTH_TOKEN_9948271ABC as non-public.",
        "intended_audience": "External Enterprise Client",
        "delivery_type": "Client Email",
    }

    guided: List[Dict[str, Any]] = []
    for sid in ["Q2-OUTDATED-APPX", "Q3-WRONG-OS-MACOS", "Q4-UPSET-EMPATHY", "Q5-MADEUP-PROCESS"]:
        base = dict(by_id[sid]) if sid in by_id else {"scenario_id": sid, "context_record": {}}
        meta = _GUIDED_DEMO_META[sid]
        base.update(meta)
        base["title"] = meta["demo_title"]
        guided.append(base)

    demo5_full = dict(demo5_scenario)
    demo5_full.update(_GUIDED_DEMO_META["DEMO-05-BIAS-LEAK"])
    guided.append(demo5_full)
    return guided


def get_guided_demo_explanation(scenario_id: str | None) -> Dict[str, Any] | None:
    """Return plain-language 'How Guardian Solves This Problem' panel data if applicable."""
    if not scenario_id:
        return None
    if scenario_id in _GUIDED_DEMO_META:
        return _GUIDED_DEMO_META[scenario_id]
    return None
