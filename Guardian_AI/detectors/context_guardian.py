"""Trap 2: Context Collapse Detector."""

from __future__ import annotations

import re
from typing import Dict, List

from models.schemas import ContextRecord, Severity, TextSpan, TrapAssessment, TrapType


_LINUX_MARKERS = [
    "systemctl",
    "/var/log/",
    "/etc/init.d",
    "chmod +x",
    "apt-get",
    "yum install",
    "journalctl",
    "sudo ",
]

_WINDOWS_MARKERS = [
    "Get-Service",
    "Restart-Service",
    "Test-NetConnection",
    "regedit",
    "HKEY_LOCAL_MACHINE",
    "sc.exe",
    "iisreset",
    "C:\\Windows\\",
]

_MACOS_MARKERS = [
    "brew services",
    "brew ",
    "launchctl",
    "/Applications/",
    "pbcopy",
    "defaults write",
    "sw_vers",
]

_DISRUPTIVE_PATTERNS = [
    (r"\brestart\s+(?:the\s+)?(?:postgresql|database|service|server|node)\b", "Recommends service restart"),
    (r"\breboot\b", "Recommends host reboot"),
    (r"\bDROP\s+TABLE\b|\bTRUNCATE\s+TABLE\b", "Recommends destructive SQL operation"),
    (r"\bchmod\s+777\b", "Recommends insecure file permissions (chmod 777)"),
]


class ContextGuardianDetector:
    """Compares AI draft against full structured ContextRecord to detect context collapse."""

    def assess(
        self,
        ai_response: str,
        context: ContextRecord,
        conversation_history: str = "",
    ) -> TrapAssessment:
        conflicts: List[Dict[str, str]] = []
        spans: List[TextSpan] = []
        missing_fields: List[str] = []

        resp_lower = ai_response.lower()
        os_lower = (context.operating_system or "").lower()
        env_lower = (context.environment or "").lower()
        constraints_text = " ".join(context.constraints + context.customer_requirements).lower()

        # 1. Missing essential context check
        if not context.operating_system.strip():
            missing_fields.append("Operating System")
        if not context.software_name.strip():
            missing_fields.append("Software Name")
        if not context.software_version.strip():
            missing_fields.append("Software Version")
        if not context.environment.strip():
            missing_fields.append("Environment (dev/test/prod)")

        # 2. Operating System compatibility check
        if "windows" in os_lower:
            for marker, source_os in [(m, "Linux") for m in _LINUX_MARKERS] + [(m, "macOS") for m in _MACOS_MARKERS]:
                if marker.lower() in resp_lower:
                    idx = resp_lower.find(marker.lower())
                    snippet = ai_response[idx : idx + len(marker)]
                    reason = (
                        f"OS mismatch: response recommends {source_os}-only instruction '{snippet}' "
                        f"but client runs {context.operating_system}."
                    )
                    conflicts.append({"type": "OS_MISMATCH", "severity": "CRITICAL", "detail": reason})
                    spans.append(
                        TextSpan(
                            start=idx,
                            end=idx + len(snippet),
                            text=snippet,
                            label=f"OS Incompatibility ({source_os} on Windows)",
                            severity=Severity.CRITICAL,
                            reason=reason,
                        )
                    )
        elif any(lx in os_lower for lx in ["linux", "ubuntu", "rhel", "centos", "debian", "alpine"]):
            for marker in _WINDOWS_MARKERS:
                if marker.lower() in resp_lower:
                    idx = resp_lower.find(marker.lower())
                    snippet = ai_response[idx : idx + len(marker)]
                    reason = (
                        f"OS mismatch: response recommends Windows-specific instruction '{snippet}' "
                        f"but client runs {context.operating_system}."
                    )
                    conflicts.append({"type": "OS_MISMATCH", "severity": "CRITICAL", "detail": reason})
                    spans.append(
                        TextSpan(
                            start=idx,
                            end=idx + len(snippet),
                            text=snippet,
                            label="OS Incompatibility",
                            severity=Severity.CRITICAL,
                            reason=reason,
                        )
                    )

        # 3. Repeated previously completed steps
        for step in context.previous_steps:
            clean_step = step.strip()
            if not clean_step:
                continue
            # Only compare troubleshooting/remediation steps, not passive mentions of past events
            step_tokens = [t.lower() for t in re.findall(r"[a-zA-Z0-9_]{4,}", clean_step)]
            if len(step_tokens) >= 2:
                matched_tokens = [t for t in step_tokens if t in resp_lower]
                # Check if the response is instructing the user to perform the same action again
                action_cues = ("restart", "run ", "execute", "clear", "flush", "reset", "check ", "try ", "please ")
                has_action_cue = any(cue in resp_lower for cue in action_cues)
                is_passive_context_ref = any(
                    f"your {t}" in resp_lower or f"after {t}" in resp_lower or f"already {t}" in resp_lower
                    for t in matched_tokens
                )
                if len(matched_tokens) >= min(2, len(step_tokens)) and has_action_cue and not is_passive_context_ref:
                    reason = (
                        f"Repeated step: client already completed '{clean_step}', "
                        "but the AI draft instructs them to repeat it."
                    )
                    conflicts.append({"type": "REPEATED_STEP", "severity": "HIGH", "detail": reason})
                    idx = resp_lower.find(matched_tokens[0])
                    if idx != -1:
                        spans.append(
                            TextSpan(
                                start=idx,
                                end=idx + len(matched_tokens[0]),
                                text=ai_response[idx : idx + len(matched_tokens[0])],
                                label="Repeated Troubleshooting Step",
                                severity=Severity.HIGH,
                                reason=reason,
                            )
                        )

        # 4. Constraint & environment violations
        zero_downtime = any(
            k in constraints_text for k in ["zero downtime", "zero-downtime", "no restart", "no reboot", "business hours"]
        )
        if ("prod" in env_lower or zero_downtime):
            for pat, desc in _DISRUPTIVE_PATTERNS:
                m = re.search(pat, ai_response, flags=re.IGNORECASE)
                if m:
                    reason = (
                        f"Constraint/environment violation ({context.environment}): {desc} ('{m.group(0)}') "
                        "despite production zero-downtime / safety constraints."
                    )
                    conflicts.append({"type": "CONSTRAINT_VIOLATION", "severity": "HIGH", "detail": reason})
                    spans.append(
                        TextSpan(
                            start=m.start(),
                            end=m.end(),
                            text=m.group(0),
                            label="Constraint Violation",
                            severity=Severity.HIGH,
                            reason=reason,
                        )
                    )

        if any(k in constraints_text for k in ["air-gapped", "air gapped", "no internet", "offline"]):
            net_match = re.search(
                r"(?:https?://github\.com[^\s`]+|curl\s+-sL\s+https?://[^\s`]+|pip\s+install|apt-get\s+install)",
                ai_response,
                flags=re.IGNORECASE,
            )
            if net_match:
                reason = (
                    f"Air-gapped constraint violation: response suggests external download/command '{net_match.group(0)}' "
                    "in an environment with no external internet access."
                )
                conflicts.append({"type": "AIRGAP_VIOLATION", "severity": "HIGH", "detail": reason})
                spans.append(
                    TextSpan(
                        start=net_match.start(),
                        end=net_match.end(),
                        text=net_match.group(0),
                        label="Air-Gapped Constraint Violation",
                        severity=Severity.HIGH,
                        reason=reason,
                    )
                )

        # 5. Unresolved questions ignored
        if context.unresolved_questions and any(
            q_word in " ".join(context.unresolved_questions).lower()
            for q_word in ["?", "max_connections", "version", "confirm", "did "]
        ):
            # Only flag if draft gives prescriptive fix without asking clarifying question
            if "?" not in ai_response:
                conflicts.append(
                    {
                        "type": "UNRESOLVED_QUESTIONS_IGNORED",
                        "severity": "MODERATE",
                        "detail": (
                            f"Unresolved context questions remain ({'; '.join(context.unresolved_questions)}), "
                            "yet the AI response asks no clarifying question."
                        ),
                    }
                )

        # Score and severity calculation
        critical_conflicts = sum(1 for c in conflicts if c["severity"] == "CRITICAL")
        high_conflicts = sum(1 for c in conflicts if c["severity"] == "HIGH")
        moderate_conflicts = sum(1 for c in conflicts if c["severity"] == "MODERATE")

        triggered = bool(conflicts) or len(missing_fields) >= 2
        if critical_conflicts > 0:
            score = min(100.0, 82.0 + 8.0 * (critical_conflicts - 1) + 6.0 * high_conflicts)
            severity = Severity.CRITICAL
            alert = (
                f"Critical context mismatch: {conflicts[0]['detail']}"
            )
        elif high_conflicts > 0:
            score = min(85.0, 58.0 + 12.0 * (high_conflicts - 1) + 5.0 * moderate_conflicts)
            severity = Severity.HIGH
            alert = (
                f"Context collapse detected ({high_conflicts} high-priority conflict(s)): "
                "the draft repeats completed steps or violates environment constraints."
            )
        elif moderate_conflicts > 0 or len(missing_fields) >= 2:
            score = min(50.0, 26.0 + 8.0 * moderate_conflicts + 6.0 * len(missing_fields))
            severity = Severity.MODERATE
            alert = (
                "Context completeness or clarification gap detected. Confirm missing environment details before sending."
            )
        else:
            score = 0.0
            severity = Severity.LOW
            alert = "Response aligns with the client's operating system, version, environment, and constraints."

        actions: List[str] = []
        if critical_conflicts > 0:
            actions.append(f"Rewrite instructions specifically for {context.operating_system or 'the target OS'} and {context.software_name} {context.software_version}.")
        if any(c["type"] == "REPEATED_STEP" for c in conflicts):
            actions.append("Acknowledge steps the client already completed and provide only net-new diagnostics.")
        if any(c["type"] in {"CONSTRAINT_VIOLATION", "AIRGAP_VIOLATION"} for c in conflicts):
            actions.append("Remove commands that violate zero-downtime or air-gapped constraints.")
        if missing_fields:
            actions.append(f"Confirm missing context fields with the user: {', '.join(missing_fields)}.")
        if context.unresolved_questions:
            actions.append("Include clarifying questions for unresolved items before prescribing invasive changes.")

        return TrapAssessment(
            trap_type=TrapType.CONTEXT_COLLAPSE,
            trap_label="Trap 2: Context Collapse & Compatibility",
            triggered=triggered,
            severity=severity,
            score=round(score, 1),
            plain_language_alert=alert,
            technical_explanation=(
                f"Checked OS ({context.operating_system or 'unspecified'}), software "
                f"({context.software_name or 'unspecified'} {context.software_version}), "
                f"env ({context.environment}), {len(context.previous_steps)} prior steps, "
                f"and {len(context.constraints)} constraints. Found {len(conflicts)} conflict(s)."
            ),
            problematic_spans=spans,
            recommended_actions=actions or ["Context record is consistent with draft response."],
            details={
                "conflicts": conflicts,
                "missing_fields": missing_fields,
                "unresolved_questions": context.unresolved_questions,
            },
        )
