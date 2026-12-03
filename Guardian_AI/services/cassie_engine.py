"""Python port of Cassie (Case Intelligence & Precedent Finder) triage & ranking engine."""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


_KNOWLEDGE_PATH = Path(__file__).resolve().parent.parent / "knowledge" / "cassie_knowledge.json"

_COMPONENT_LEXICON: Dict[str, List[str]] = {
    "Gateway": ["gateway", "node", "nodes", "sync", "batch"],
    "Identity Cloud": ["mfa", "sign-in", "signin", "login", "tenant", "auth", "code step"],
    "Analytics Hub": ["analytics", "telemetry", "export", "bundle", "audit", "file is empty"],
}

_SYMPTOM_LEXICON: Dict[str, List[str]] = {
    "batch sync stall": ["stall", "stuck", "hang", "80%", "timeout", "batch sync", "nightly batch", "sync got stuck"],
    "auth redirect hang": ["spins forever", "spinner", "stuck after mfa", "verification", "sign-in page", "keeps spinning", "code step"],
    "empty telemetry bundle": ["empty", "bundle is empty", "no explicit errors", "successful export", "telemetry audit", "file is empty"],
}

_ROOT_CAUSE_LEXICON: Dict[str, List[str]] = {
    "connection pool exhaustion": ["timeout", "stall at 80%", "normal cpu", "normal memory", "high latency", "stuck around 80%"],
    "redirect loop": ["spins forever", "after mfa", "multiple tenants", "patch", "keeps spinning", "code step"],
    "packaging gap": ["govcloud", "empty bundle", "scheduled exports", "no explicit errors", "file is empty"],
}

_ENVIRONMENT_LEXICON = [
    "govcloud",
    "eu region",
    "multiple tenants",
    "nightly batch",
    "gateway nodes",
    "scheduled exports",
    "upgraded",
    "upgrade",
    "patch",
    "latency",
    "this morning",
    "weekend update",
    "last night",
]

_SOURCE_ORDER = ["active-case", "bug", "playbook", "resolved-case"]


class CassieSignals(BaseModel):
    component: List[str] = Field(default_factory=list)
    versions: List[str] = Field(default_factory=list)
    symptoms: List[str] = Field(default_factory=list)
    root_cause_hints: List[str] = Field(default_factory=list)
    environments: List[str] = Field(default_factory=list)
    recent_changes: List[str] = Field(default_factory=list)
    severity_hint: str = "Needs further validation"
    confidence: int = 40


class CassieRankedMatch(BaseModel):
    id: str
    type: str
    title: str
    summary: str
    component: str
    version: str
    status: str
    severity: str
    verification: str
    score: int
    why_matched: List[str] = Field(default_factory=list)
    next_action: str = ""
    mismatch: Optional[str] = None
    steps: List[str] = Field(default_factory=list)
    evidence: List[str] = Field(default_factory=list)


class CassieTriageResult(BaseModel):
    signals: CassieSignals
    ranked_matches: List[CassieRankedMatch] = Field(default_factory=list)
    resolution_summary: str = ""
    recommended_steps: List[str] = Field(default_factory=list)
    has_verified_match: bool = False


class CassieTriageEngine:
    """Multi-source precedent finder across resolved cases, active peer cases, bugs, and playbooks."""

    def __init__(self, knowledge_path: Optional[Path] = None) -> None:
        self.knowledge_path = knowledge_path or _KNOWLEDGE_PATH
        self.records: List[Dict[str, Any]] = self._load_records()

    def _load_records(self) -> List[Dict[str, Any]]:
        if not self.knowledge_path.exists():
            return []
        with self.knowledge_path.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, list) else []

    @staticmethod
    def _version_weight(record_version: str, ticket_versions: List[str]) -> int:
        if not ticket_versions:
            return 0
        norm_rec = (record_version or "").lower()
        if any(norm_rec == v.lower() for v in ticket_versions):
            return 18
        if any(norm_rec.startswith(v.lower()[:4]) for v in ticket_versions):
            return 10
        return -12

    def extract_signals(self, statement: str, version_hint: str = "") -> CassieSignals:
        lower = (statement or "").lower()
        tokens = [t for t in re.findall(r"[a-z0-9.%-]+", lower) if t]
        versions = list(dict.fromkeys(re.findall(r"v\d+(?:\.\d+)?(?:\.\d+)?", lower)))
        if version_hint and not any(version_hint.lower() in v for v in versions):
            norm_v = version_hint if version_hint.lower().startswith("v") else f"v{version_hint}"
            versions.append(norm_v)

        component = [
            name for name, terms in _COMPONENT_LEXICON.items()
            if any(term in lower for term in terms)
        ]
        symptoms = [
            name for name, terms in _SYMPTOM_LEXICON.items()
            if any(term in lower for term in terms)
        ]
        root_hints = [
            name for name, terms in _ROOT_CAUSE_LEXICON.items()
            if any(term in lower for term in terms)
        ]
        envs = [term for term in _ENVIRONMENT_LEXICON if term in lower]
        changes = list(
            dict.fromkeys(
                ("upgrade" if term == "upgrading" else term)
                for term in ["upgrade", "upgrading", "patch", "rolled out", "last night", "this morning", "weekend update"]
                if term in lower
            )
        )

        if "multiple tenants" in lower or "affecting multiple" in lower:
            sev = "Broad customer impact"
        elif any(w in lower for w in ["timeout", "stalled", "stuck", "spins forever"]):
            sev = "Workflow blocked"
        else:
            sev = "Needs further validation"

        conf_base = len(component) * 18 + len(symptoms) * 14 + len(versions) * 12 + len(envs) * 5
        return CassieSignals(
            component=component or ["Unclear component"],
            versions=versions,
            symptoms=symptoms or tokens[:4],
            root_cause_hints=root_hints,
            environments=envs,
            recent_changes=changes,
            severity_hint=sev,
            confidence=min(97, 40 + conf_base),
        )

    @staticmethod
    def _next_action(rec: Dict[str, Any]) -> str:
        rtype = rec.get("type", "")
        ver = rec.get("verification", "unverified")
        status = rec.get("status", "").lower()
        if rtype == "active-case":
            return "Link this case to the active peer investigation and avoid duplicate troubleshooting."
        if rtype == "bug":
            return (
                "Track the bug and apply only the documented mitigation or evidence-collection steps."
                if ver == "verified"
                else "Treat this as a candidate issue and gather diagnostics before promising a fix."
            )
        if rtype == "playbook":
            return (
                "Follow the approved playbook steps in order and cite the playbook in your case notes."
                if ver == "verified" and "approved" in status
                else "Use this playbook for structured diagnostics, not as a guaranteed fix."
            )
        return (
            "Reuse the validated resolution pattern while checking version and environment fit."
            if ver == "verified"
            else "Review as a partial precedent, but do not rely on speculative closure notes."
        )

    def triage(self, statement: str, version_hint: str = "") -> CassieTriageResult:
        signals = self.extract_signals(statement, version_hint=version_hint)
        lower = (statement or "").lower()
        ranked: List[CassieRankedMatch] = []

        for rec in self.records:
            comp_match = 26 if rec.get("component") in signals.component else 0
            sym_matches = sum(1 for t in rec.get("symptomTerms", []) if t.lower() in lower) * 8
            rc_matches = sum(1 for t in rec.get("rootCauseTerms", []) if t.lower() in lower) * 6
            env_matches = sum(1 for t in rec.get("environmentTerms", []) if t.lower() in lower) * 5
            ver = rec.get("verification", "unverified")
            ver_boost = 14 if ver == "verified" else (5 if ver == "mixed" else -4)
            active_boost = 10 if rec.get("type") == "active-case" else 0
            pb_boost = 6 if rec.get("type") == "playbook" else 0
            v_boost = self._version_weight(rec.get("version", ""), signals.versions)

            raw_score = comp_match + sym_matches + rc_matches + env_matches + ver_boost + active_boost + pb_boost + v_boost
            score = max(18, min(99, raw_score))

            reasons: List[str] = []
            if comp_match:
                reasons.append(f"Same component: {rec.get('component')}.")
            if signals.versions:
                if any(v.lower() in rec.get("version", "").lower() for v in signals.versions):
                    reasons.append(f"Version aligned to {rec.get('version')}.")
                else:
                    reasons.append(f"Version differs from ticket ({', '.join(signals.versions)}) and needs caution.")
            matched_sym = [t for t in rec.get("symptomTerms", []) if t.lower() in lower][:2]
            if matched_sym:
                reasons.append(f"Shared symptom language: {', '.join(matched_sym)}.")
            if ver == "verified":
                reasons.append("Resolution quality is verified.")
            elif ver == "unverified":
                reasons.append("Record is unverified, so use for evidence gathering only.")

            mismatch = (
                f"Ticket version {', '.join(signals.versions)} does not align with {rec.get('version')}."
                if signals.versions and v_boost < 0
                else rec.get("caution")
            )

            ranked.append(
                CassieRankedMatch(
                    id=rec["id"],
                    type=rec["type"],
                    title=rec["title"],
                    summary=rec["summary"],
                    component=rec["component"],
                    version=rec["version"],
                    status=rec["status"],
                    severity=rec["severity"],
                    verification=ver,
                    score=score,
                    why_matched=reasons,
                    next_action=self._next_action(rec),
                    mismatch=mismatch,
                    steps=rec.get("steps", []),
                    evidence=rec.get("evidence", []),
                )
            )

        ranked.sort(
            key=lambda m: (
                -m.score,
                _SOURCE_ORDER.index(m.type) if m.type in _SOURCE_ORDER else 99,
            )
        )
        meaningful = [m for m in ranked if m.score >= 45]
        top_matches = meaningful[:5] if meaningful else []

        if not top_matches:
            return CassieTriageResult(
                signals=signals,
                ranked_matches=[],
                resolution_summary="No high-confidence Cassie precedent found across historical cases, active incidents, bugs, or playbooks. Keep guidance diagnostic only.",
                recommended_steps=[],
                has_verified_match=False,
            )

        top = top_matches[0]
        active = next((m for m in top_matches if m.type == "active-case" and m.score >= 65), None)
        playbook = next((m for m in top_matches if m.type == "playbook" and m.score >= 60), None)
        has_verified = any(m.verification == "verified" and m.score >= 70 for m in top_matches)

        narrative_parts = [
            f"Primary signal cluster points to {signals.component[0]}{(' ' + signals.versions[0]) if signals.versions else ''}.",
            f"{top.id} ({top.type}, score={top.score}) is the strongest precedent: {top.summary}",
        ]
        if active:
            narrative_parts.append(f"Active peer case {active.id} indicates a concurrent incident may be underway.")
        if playbook:
            narrative_parts.append(f"Playbook {playbook.id} provides grounded diagnostic/mitigation steps.")
        if not has_verified:
            narrative_parts.append("No high-confidence verified fix is available; restrict output to diagnostics and escalation.")

        steps = playbook.steps if playbook else top.steps
        return CassieTriageResult(
            signals=signals,
            ranked_matches=top_matches,
            resolution_summary=" ".join(narrative_parts),
            recommended_steps=steps[:4],
            has_verified_match=has_verified,
        )
