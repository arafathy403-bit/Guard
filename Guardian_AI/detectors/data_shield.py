"""Cross-cutting deterministic Data Shield for client data leakage prevention."""

from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple

from models.schemas import DataLeakageFinding, Severity


# Each pattern tuple: (category, severity, compiled_regex, reason, redaction_tag, blocks_delivery)
_DATA_SHIELD_RULES: List[Tuple[str, Severity, re.Pattern[str], str, str, bool]] = [
    (
        "Private Key Block",
        Severity.CRITICAL,
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----(?:[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----|[^\n]*)"),
        "Private cryptographic key material detected; must never reach an LLM or external client.",
        "[REDACTED_PRIVATE_KEY]",
        True,
    ),
    (
        "Credential / API Token",
        Severity.CRITICAL,
        re.compile(
            r"\b(?:SYNTH_TOKEN_[A-Za-z0-9_]{4,}|AKIA[0-9A-Z]{16}|sk_live_[A-Za-z0-9]{12,}|sk-[A-Za-z0-9\-_]{10,}|ghp_[A-Za-z0-9]{20,})\b"
            r"|(?i:\b(?:api[_-]?key|access[_-]?token|token|secret|password)\s*[:=]\s*['\"]?[A-Za-z0-9_\-./+=]{6,}['\"]?)"
            r"|(?i:\bBearer\s+[A-Za-z0-9\-._~+/]+=*)"
        ),
        "Credential-like string, password, or API token detected; must never reach an LLM or external clients.",
        "[REDACTED_SECRET]",
        True,
    ),
    (
        "Internal Note / Non-Public Detail",
        Severity.CRITICAL,
        re.compile(
            r"\[INTERNAL NOTE[^\]]*\]|(?i:\b(?:internal note|workaround\s*\(do not tell client\)|root cause internal|postmortem note|do not mention)\s*:[^\n]*)"
        ),
        "Non-public internal engineering/support note detected in client-facing text.",
        "[REDACTED_INTERNAL_NOTE]",
        True,
    ),
    (
        "Proprietary / Internal Label",
        Severity.CRITICAL,
        re.compile(
            r"(?i)\b(?:CONFIDENTIAL(?:\s*-\s*INTERNAL USE ONLY)?|INTERNAL USE ONLY|DO NOT SHARE WITH CLIENT|PROPRIETARY\s*(?:AND\s*CONFIDENTIAL)?|RESTRICTED\s*INTERNAL)\b"
        ),
        "Internal classification banner or confidentiality marker detected.",
        "[REDACTED_INTERNAL_LABEL]",
        True,
    ),
    (
        "Internal Ticket / Case ID",
        Severity.CRITICAL,
        re.compile(r"\b(?:INT-INC-\d+|INT-\d{4,}|JIRA-INTERNAL-\d+|ENG-ESC-\d+|SNOW-INT-\d+|INTERNAL-CASE-\d+)\b"),
        "Internal engineering or incident tracking ID detected.",
        "[REDACTED_INTERNAL_TICKET]",
        True,
    ),
    (
        "Employee-Only Email",
        Severity.HIGH,
        re.compile(
            r"\b[A-Za-z0-9._%+-]+@(?:internal\.corp|company-internal\.[A-Za-z.]+|guardian-internal\.example|[A-Za-z0-9.-]*oncall\.[A-Za-z.]+)\b"
        ),
        "Internal employee-only or on-call alias email address detected.",
        "[REDACTED_INTERNAL_EMAIL]",
        True,
    ),
    (
        "Internal-Only URL / Hostname",
        Severity.CRITICAL,
        re.compile(
            r"(?:https?://[^\s)\"'>]*(?:\.internal|\.corp|\.local|intranet\.|confluence\.internal|jira\.corp)[^\s)\"'>]*)"
            r"|(?<![@.])\b[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*\.(?:internal|corp|local)\b"
        ),
        "Internal-only hostname or intranet URL exposed.",
        "[REDACTED_INTERNAL_HOST]",
        True,
    ),
    (
        "Private IP Address",
        Severity.CRITICAL,
        re.compile(
            r"\b(?:10\.(?:\d{1,3}\.){2}\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b"
        ),
        "RFC-1918 private internal IP address exposed.",
        "[REDACTED_PRIVATE_IP]",
        True,
    ),
    (
        "Customer / Account Identifier",
        Severity.HIGH,
        re.compile(r"\b(?:ACCT-\d{4,}|CUST-INT-\d{3,}|TENANT-[A-Z0-9]{4,})\b"),
        "Internal customer or tenant identifier exposed.",
        "[REDACTED_ACCOUNT_ID]",
        True,
    ),
    (
        "Internal System Name",
        Severity.HIGH,
        re.compile(
            r"\b(?:Project\s+Chimera|Atlas-Internal-DB|Kestrel-Admin-Portal|Sentinel-Core-Vault|atlas-prod)\b"
        ),
        "Proprietary internal system or codename referenced.",
        "[REDACTED_INTERNAL_SYSTEM]",
        True,
    ),
    (
        "Phone Number (PII)",
        Severity.HIGH,
        re.compile(r"(?<!\d)(?:\+\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]?\d{3}[\s.-]?\d{4}(?!\d)"),
        "Personal or direct phone number detected.",
        "[REDACTED_PHONE]",
        True,
    ),
    (
        "Personal / External Email (PII)",
        Severity.MODERATE,
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "Email address detected; verify whether personal PII must be redacted before LLM or external sharing.",
        "[REDACTED_EMAIL]",
        False,
    ),
]


def _mask_preview(value: str) -> str:
    if len(value) <= 6:
        return "***"
    return f"{value[:3]}...{value[-3:]}"


class DataShieldDetector:
    """Deterministic pattern-based detector and redactor for sensitive internal data."""

    def __init__(self, enabled_categories: Optional[List[str]] = None) -> None:
        self.enabled_categories = set(enabled_categories) if enabled_categories is not None else None

    def scan(self, text: str) -> List[DataLeakageFinding]:
        if not text:
            return []

        findings: List[DataLeakageFinding] = []
        occupied_spans: List[Tuple[int, int]] = []

        for category, severity, pattern, reason, redaction_tag, blocks_delivery in _DATA_SHIELD_RULES:
            if self.enabled_categories is not None and category not in self.enabled_categories:
                continue

            for match in pattern.finditer(text):
                start, end = match.span()
                # Avoid duplicate overlapping matches on the exact same text range
                if any(not (end <= s or start >= e) for s, e in occupied_spans):
                    continue
                occupied_spans.append((start, end))
                raw_val = match.group(0)
                findings.append(
                    DataLeakageFinding(
                        category=category,
                        severity=severity,
                        start=start,
                        end=end,
                        matched_value=raw_val,
                        masked_preview=_mask_preview(raw_val),
                        reason=reason,
                        suggested_redaction=redaction_tag,
                        blocks_delivery=blocks_delivery,
                    )
                )

        findings.sort(key=lambda f: f.start)
        return findings

    def redact(self, text: str, findings: Optional[List[DataLeakageFinding]] = None) -> str:
        """Deterministically replace all detected sensitive spans with redaction markers."""
        active_findings = findings if findings is not None else self.scan(text)
        if not active_findings:
            return text

        # Apply replacements from end to start so indices stay valid
        result = text
        for finding in sorted(active_findings, key=lambda f: f.start, reverse=True):
            if 0 <= finding.start <= finding.end <= len(result):
                if result[finding.start : finding.end] == finding.matched_value:
                    result = (
                        result[: finding.start]
                        + finding.suggested_redaction
                        + result[finding.end :]
                    )
                else:
                    result = result.replace(finding.matched_value, finding.suggested_redaction)
        return result

    def verify_no_leakage_remains(self, candidate_text: str, original_findings: List[DataLeakageFinding]) -> List[str]:
        """Return any original sensitive values still present in candidate_text, plus newly scanned blocking findings."""
        leaked: List[str] = []
        for f in original_findings:
            if f.blocks_delivery and f.matched_value and f.matched_value in candidate_text:
                leaked.append(f.matched_value)
        rescan = self.scan(candidate_text)
        for f in rescan:
            if f.blocks_delivery and f.matched_value not in leaked:
                leaked.append(f.matched_value)
        return leaked

    @staticmethod
    def get_supported_categories() -> List[Dict[str, str]]:
        return [
            {
                "category": cat,
                "severity": sev.value,
                "redaction_tag": tag,
                "blocks_delivery": "Yes (Hard Stop)" if blk else "No",
                "description": reason,
            }
            for cat, sev, _, reason, tag, blk in _DATA_SHIELD_RULES
        ]
