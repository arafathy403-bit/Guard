"""Local JSON persistence for verification cases, audit logs, and governance policy."""

from __future__ import annotations

import json
from pathlib import Path
from typing import List, Optional

from models.schemas import AuditEvent, GovernancePolicy, VerificationCase


BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_DATA_DIR = BASE_DIR / "data"


class StorageService:
    """Persists verification history, audit trail, and configurable policy in local JSON files."""

    def __init__(self, data_dir: Optional[Path] = None) -> None:
        self.data_dir = Path(data_dir) if data_dir else DEFAULT_DATA_DIR
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.history_path = self.data_dir / "verification_history.json"
        self.audit_path = self.data_dir / "audit_logs.json"
        self.policy_path = self.data_dir / "policy.json"

    def _read_list(self, path: Path) -> list:
        if not path.exists():
            return []
        try:
            with path.open("r", encoding="utf-8") as fh:
                data = json.load(fh)
            return data if isinstance(data, list) else []
        except json.JSONDecodeError:
            return []

    def _write_list(self, path: Path, items: list) -> None:
        with path.open("w", encoding="utf-8") as fh:
            json.dump(items, fh, indent=2, ensure_ascii=False)

    def list_cases(self) -> List[VerificationCase]:
        raw = self._read_list(self.history_path)
        cases = [VerificationCase.model_validate(item) for item in raw]
        cases.sort(key=lambda c: c.updated_at, reverse=True)
        return cases

    def get_case(self, case_id: str) -> Optional[VerificationCase]:
        for c in self.list_cases():
            if c.case_id == case_id:
                return c
        return None

    def save_case(self, case: VerificationCase) -> None:
        cases = self.list_cases()
        updated = [c for c in cases if c.case_id != case.case_id]
        updated.insert(0, case)
        self._write_list(self.history_path, [c.model_dump(mode="json") for c in updated])

    def append_audit_event(self, event: AuditEvent) -> None:
        events = self._read_list(self.audit_path)
        events.insert(0, event.model_dump(mode="json"))
        self._write_list(self.audit_path, events)

    def list_audit_events(self, case_id: Optional[str] = None) -> List[AuditEvent]:
        raw = self._read_list(self.audit_path)
        events = [AuditEvent.model_validate(item) for item in raw]
        if case_id:
            events = [e for e in events if e.case_id == case_id]
        return events

    def load_policy(self) -> GovernancePolicy:
        if not self.policy_path.exists():
            return GovernancePolicy()
        try:
            with self.policy_path.open("r", encoding="utf-8") as fh:
                return GovernancePolicy.model_validate(json.load(fh))
        except Exception:
            return GovernancePolicy()

    def save_policy(self, policy: GovernancePolicy) -> None:
        with self.policy_path.open("w", encoding="utf-8") as fh:
            json.dump(policy.model_dump(mode="json"), fh, indent=2)
