"""Agent 1: Input and Context Agent."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

from detectors.data_shield import DataShieldDetector
from models.schemas import (
    ContextRecord,
    ParsedQueryUnderstanding,
    QueryMode,
    VerificationRequest,
)


class InputContextAgent:
    """Parses query intent, domain, context clues, missing fields, and preserved constraints."""

    AGENT_NAME = "Agent 1: Input & Context Agent"

    def parse(self, request: VerificationRequest) -> Tuple[ParsedQueryUnderstanding, ContextRecord]:
        prompt = (request.initial_prompt or "").strip()
        pasted_ai = (request.ai_response or "").strip()
        history = (request.conversation_history or "").strip()

        if not prompt and not pasted_ai:
            raise ValueError("Please enter a query or paste an AI-generated draft to analyse.")

        mode = QueryMode.VERIFY_CONTENT if pasted_ai else QueryMode.ASK_QUESTION
        if request.query_mode == QueryMode.ASK_QUESTION and not pasted_ai:
            mode = QueryMode.ASK_QUESTION
        elif pasted_ai:
            mode = QueryMode.VERIFY_CONTENT

        combined = f"{prompt}\n{history}\n{pasted_ai}"
        combined_lower = combined.lower()

        # Enrich context cleanly without overwriting explicit user inputs
        ctx = request.context_record.model_copy(deep=True)
        inferred_notes: List[str] = []

        if not ctx.operating_system.strip():
            if "windows server 2022" in combined_lower:
                ctx.operating_system = "Windows Server 2022"
                inferred_notes.append("Inferred OS 'Windows Server 2022' from prompt text.")
            elif "windows" in combined_lower:
                ctx.operating_system = "Windows"
                inferred_notes.append("Inferred OS 'Windows' from prompt text.")
            elif "macos" in combined_lower or "mac os" in combined_lower or "macbook" in combined_lower:
                ctx.operating_system = "macOS"
                inferred_notes.append("Inferred OS 'macOS' from prompt text.")
            elif any(x in combined_lower for x in ["ubuntu", "rhel", "linux", "centos", "debian"]):
                ctx.operating_system = "Linux"
                inferred_notes.append("Inferred OS 'Linux' from prompt text.")

        if not ctx.software_name.strip():
            for sw in ["PostgreSQL", "Kubernetes", "AppX", "Enterprise API Gateway", "Identity Gateway", "Redis", "Nginx"]:
                if sw.lower() in combined_lower:
                    ctx.software_name = sw
                    inferred_notes.append(f"Inferred software '{sw}' from query.")
                    break

        if not ctx.software_version.strip() and ctx.software_name:
            m = re.search(rf"{re.escape(ctx.software_name)}\s*(?:v|version)?\s*(\d+(?:\.\d+)*)", combined, flags=re.IGNORECASE)
            if m:
                ctx.software_version = m.group(1)
                inferred_notes.append(f"Inferred version '{ctx.software_version}' from query.")

        if not ctx.environment.strip():
            if any(w in combined_lower for w in ["prod", "production", "live outage"]):
                ctx.environment = "production"
            elif "staging" in combined_lower:
                ctx.environment = "staging"
            elif any(w in combined_lower for w in ["dev", "local", "laptop"]):
                ctx.environment = "development"

        # Intent & technical domain detection
        if any(w in combined_lower for w in ["outage", "down", "502", "504", "error", "timeout", "failing", "crash", "slow"]):
            intent = "Troubleshooting & Incident Triage"
        elif any(w in combined_lower for w in ["sop", "policy", "escalat", "bypass", "form", "audit"]):
            intent = "Governance, Process & SOP Inquiry"
        elif any(w in combined_lower for w in ["draft", "email", "reply", "respond", "apolog", "status update"]):
            intent = "Client Communication Drafting / Review"
        elif any(w in combined_lower for w in ["how do i", "command", "upgrade", "update", "restart", "check", "verify"]):
            intent = "Technical Procedure & CLI Guidance"
        else:
            intent = "General Enterprise AI Assistance"

        if "postgres" in combined_lower or "pg_" in combined_lower or "sql" in combined_lower:
            domain = "PostgreSQL / Database Operations"
        elif "kubernetes" in combined_lower or "kubectl" in combined_lower or "pod" in combined_lower:
            domain = "Kubernetes / Container Platform"
        elif "appx" in combined_lower:
            domain = "AppX CLI & Lifecycle"
        elif any(w in combined_lower for w in ["tls", "ssl", "firewall", "gateway", "dns", "502", "504", "nginx"]):
            domain = "API Gateway, TLS & Networking"
        elif any(w in combined_lower for w in ["mfa", "sso", "oidc", "identity", "login"]):
            domain = "Identity & Access Management"
        elif any(w in combined_lower for w in ["windows", "powershell", "macos", "linux", "systemctl", "brew"]):
            domain = "Operating System & Service Administration"
        else:
            domain = "Enterprise Support & Communications"

        # Missing context identification
        missing: List[str] = []
        if not ctx.operating_system.strip():
            missing.append("Operating System (e.g., Windows Server 2022, Ubuntu 22.04, macOS)")
        if not ctx.software_name.strip():
            missing.append("Target Software / Service Name")
        if not ctx.software_version.strip():
            missing.append("Target Software Version")
        if not ctx.environment.strip():
            missing.append("Deployment Environment (production / staging / development)")
        missing.extend(ctx.unresolved_questions)

        # Scan prompt/history for sensitive items so user is alerted early
        shield = DataShieldDetector()
        prompt_leaks = shield.scan(f"{prompt}\n{history}")
        prompt_leak_notes = [f"{f.category}: {f.masked_preview}" for f in prompt_leaks]

        assumptions = list(inferred_notes)
        if mode == QueryMode.ASK_QUESTION:
            assumptions.append("User is asking a live question; Cassie will retrieve precedent and propose a candidate answer for independent verification.")
        else:
            assumptions.append("User submitted an AI-generated draft for independent verification prior to client delivery.")
        if not ctx.constraints:
            assumptions.append("No explicit operational constraints supplied; assuming production safety (read-only checks first).")

        preserved_constraints = list(ctx.constraints) or ["No explicit user constraints provided"]

        extracted: Dict[str, Any] = {
            "operating_system": ctx.operating_system or "Unspecified",
            "software_name": ctx.software_name or "Unspecified",
            "software_version": ctx.software_version or "Unspecified",
            "environment": ctx.environment or "Unspecified",
            "audience": request.intended_audience,
            "delivery_type": request.delivery_type,
        }

        understanding = ParsedQueryUnderstanding(
            query_mode=mode,
            intent=intent,
            technical_domain=domain,
            extracted_context=extracted,
            assumptions=assumptions,
            missing_information=missing,
            preserved_constraints=preserved_constraints,
            detected_sensitive_in_prompt=prompt_leak_notes,
        )
        return understanding, ctx
