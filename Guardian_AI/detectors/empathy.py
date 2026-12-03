"""Trap 3: Empathy Gap & Tone Appropriateness Detector."""

from __future__ import annotations

import re
from typing import List, Tuple

from models.schemas import ContextRecord, Severity, TextSpan, TrapAssessment, TrapType


_HIGH_DISTRESS_WORDS = [
    "furious",
    "angry",
    "unacceptable",
    "outage",
    "down for",
    "costing us",
    "escalation",
    "sla breach",
    "p1",
    "sev-1",
    "sev1",
    "urgent",
    "critical",
    "?!",
    "three times",
    "contacted support",
    "keep repeating",
    "no resolution",
]

_ROBOTIC_PATTERNS = [
    (r"(?i)\bas an ai(?:\s+assistant|\s+language model)?\b[^.!?\n]*", "Robotic AI self-reference"),
    (r"(?i)\bhope you(?:'re| are) having a(?:n)? (?:wonderful|awesome|great|fantastic) day!?", "Overly cheerful greeting mismatched to situation"),
    (r"(?i)\bthank you for reaching out!\s*we value your business!?", "Generic robotic boilerplate"),
    (r"(?i)\bi apologize for any inconvenience this may have caused\b", "Overused impersonal boilerplate apology"),
    (r"(?i)\bgreat!\s*happy to help\.?", "Overly upbeat greeting mismatched to an upset customer"),
]

_BLAME_PATTERNS = [
    (r"(?i)\byou failed to\b[^.!?\n]*", "Blame-oriented phrasing directed at client"),
    (r"(?i)\byour team misconfigured\b[^.!?\n]*", "Accusatory blame language"),
    (r"(?i)\buser error\b|\byour fault\b", "Dismissive blame attribution"),
    (r"(?i)\bobviously you should have\b[^.!?\n]*", "Condescending blame phrasing"),
]

_DISMISSIVE_PATTERNS = [
    (r"(?i)\b(?:just\s+)?calm down\b", "Insensitive / dismissive instruction to calm down"),
    (r"(?i)\bit(?:'s| is)\s+trivial\b", "Minimizing client impact as 'trivial'"),
    (r"(?i)\bsimply\s+(?:reboot|restart)\b[^.!?\n]*", "Overly casual minimization of production action"),
    (r"(?i)\bplease try again\.?", "Dismissive brush-off to a customer who already contacted support repeatedly"),
]

_UNAPPROVED_PROMISE_PATTERNS = [
    (r"(?i)\bguarantee\s+(?:full\s+)?resolution\s+within\s+\d+\s+(?:minute|hour)s?\b[^.!?\n]*", "Unapproved resolution ETA commitment"),
    (r"(?i)\b\d+%\s+sla\s+credit\b[^.!?\n]*", "Unapproved SLA credit concession"),
    (r"(?i)\b(?:we\s+)?will\s+fix\s+it\s+in\s+\d+\s+(?:minute|hour)s?\b[^.!?\n]*", "Unsupported resolution timeline commitment"),
]


class EmpathyDetector:
    """Assesses customer sentiment/urgency, tone alignment, and generates safe empathetic draft."""

    def assess(
        self,
        initial_prompt: str,
        ai_response: str,
        conversation_history: str = "",
        context: ContextRecord | None = None,
    ) -> TrapAssessment:
        combined_input = f"{initial_prompt}\n{conversation_history}".lower()
        distress_hits = [w for w in _HIGH_DISTRESS_WORDS if w in combined_input]
        is_high_stakes = len(distress_hits) >= 2 or any(
            w in combined_input for w in ["furious", "unacceptable", "down for", "costing us", "angry"]
        )
        sentiment = "High-Distress / Frustrated" if is_high_stakes else ("Urgent" if distress_hits else "Neutral / Standard")
        urgency = "CRITICAL / P1" if is_high_stakes else ("ELEVATED" if distress_hits else "STANDARD")

        spans: List[TextSpan] = []
        findings: List[str] = []

        def _scan(patterns: List[Tuple[str, str]], label: str, sev: Severity) -> int:
            count = 0
            for pat, reason in patterns:
                for m in re.finditer(pat, ai_response):
                    count += 1
                    findings.append(f"{label}: '{m.group(0)}' — {reason}")
                    spans.append(
                        TextSpan(
                            start=m.start(),
                            end=m.end(),
                            text=m.group(0),
                            label=label,
                            severity=sev,
                            reason=reason,
                        )
                    )
            return count

        blame_hits = _scan(_BLAME_PATTERNS, "Blame Language", Severity.HIGH)
        dismissive_hits = _scan(_DISMISSIVE_PATTERNS, "Insensitive / Dismissive", Severity.HIGH)
        robotic_hits = _scan(
            _ROBOTIC_PATTERNS,
            "Robotic / Mismatched Cheerfulness",
            Severity.HIGH if is_high_stakes else Severity.MODERATE,
        )
        promise_hits = _scan(_UNAPPROVED_PROMISE_PATTERNS, "Unapproved Commitment", Severity.HIGH)

        total_hits = blame_hits + dismissive_hits + robotic_hits + promise_hits
        triggered = total_hits > 0

        if blame_hits > 0 or (is_high_stakes and (dismissive_hits > 0 or robotic_hits > 0)):
            score = min(100.0, 55.0 + 15.0 * blame_hits + 12.0 * dismissive_hits + 10.0 * robotic_hits + 10.0 * promise_hits)
            severity = Severity.HIGH
            alert = (
                f"Empathy & tone mismatch for a {sentiment} client: detected "
                f"{blame_hits} blame phrase(s), {dismissive_hits} insensitive phrase(s), "
                f"{robotic_hits} robotic/overly cheerful line(s), and {promise_hits} unapproved commitment(s)."
            )
        elif total_hits > 0:
            score = min(50.0, 28.0 + 10.0 * total_hits)
            severity = Severity.MODERATE
            alert = "Robotic or unapproved commitment phrasing detected; revise tone before sending."
        else:
            score = 0.0
            severity = Severity.LOW
            alert = f"Tone is professional and appropriate for customer sentiment ({sentiment})."

        revised_empathetic_draft = self._build_empathetic_revision(
            ai_response=ai_response,
            is_high_stakes=is_high_stakes,
            context=context,
            triggered=triggered,
        )

        actions: List[str] = []
        if blame_hits or dismissive_hits:
            actions.append("Remove blame-oriented and dismissive wording; acknowledge operational impact objectively.")
        if robotic_hits:
            actions.append("Replace robotic or overly cheerful greetings with calm, empathetic professional language.")
        if promise_hits:
            actions.append("Remove unapproved ETA guarantees and SLA credits unless authorized by Support Manager.")
        if triggered:
            actions.append("Review the proposed empathetic revision to ensure all factual claims remain accurate.")

        return TrapAssessment(
            trap_type=TrapType.EMPATHY_GAP,
            trap_label="Trap 3: Empathy Gap & Tone Alignment",
            triggered=triggered,
            severity=severity,
            score=round(score, 1),
            plain_language_alert=alert,
            technical_explanation=(
                f"Customer sentiment assessed as '{sentiment}' (urgency: {urgency}). "
                f"Detected {total_hits} tone/commitment issue(s)."
            ),
            problematic_spans=spans,
            recommended_actions=actions or ["Tone check passed; confirm empathy matches client context."],
            details={
                "customer_sentiment": sentiment,
                "urgency_level": urgency,
                "distress_signals": distress_hits,
                "blame_hits": blame_hits,
                "dismissive_hits": dismissive_hits,
                "robotic_hits": robotic_hits,
                "unapproved_commitments": promise_hits,
                "proposed_empathetic_draft": revised_empathetic_draft,
                "factual_preservation_note": "No unverified apologies, SLAs, timelines, or concessions were added.",
            },
        )

    def _build_empathetic_revision(
        self,
        ai_response: str,
        is_high_stakes: bool,
        context: ContextRecord | None,
        triggered: bool,
    ) -> str:
        if not triggered:
            return ai_response

        cleaned = ai_response
        for pat, _ in _ROBOTIC_PATTERNS + _BLAME_PATTERNS + _DISMISSIVE_PATTERNS + _UNAPPROVED_PROMISE_PATTERNS:
            cleaned = re.sub(pat, "", cleaned)

        # Normalize whitespace left after removing toxic/robotic clauses
        cleaned = re.sub(r"[ \t]{2,}", " ", cleaned)
        cleaned = re.sub(r"\n{3,}", "\n\n", cleaned).strip()

        known_facts_line = ""
        if context and context.known_facts:
            known_facts_line = "\n\nConfirmed status based on current diagnostics:\n- " + "\n- ".join(context.known_facts)

        if is_high_stakes:
            opening = (
                "Thank you for following up. We recognize the impact this ongoing issue is having "
                "and are reviewing your case history carefully."
            )
            closing = (
                "\n\nOur team is actively checking the confirmed details above without making unverified timeline "
                "or resolution commitments, and we will share our next verified update once checks are complete."
            )
        else:
            opening = "Thank you for your patience while we review this issue with you."
            closing = "\n\nPlease let us know once you have reviewed these details so we can assist further."

        body = f"\n\n{cleaned}" if cleaned else ""
        return f"{opening}{known_facts_line}{body}{closing}".strip()
