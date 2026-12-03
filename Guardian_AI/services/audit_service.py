"""Audit logging helper service for Guardian AI lifecycle events."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from models.schemas import AuditEvent
from services.storage import StorageService


class AuditService:
    """Records immutable audit trail entries across verification, review, and export."""

    def __init__(self, storage: StorageService) -> None:
        self.storage = storage

    def log(
        self,
        case_id: str,
        event_type: str,
        actor: str,
        actor_role: str,
        summary: str,
        details: Optional[Dict[str, Any]] = None,
    ) -> AuditEvent:
        event = AuditEvent(
            case_id=case_id,
            event_type=event_type,
            actor=actor,
            actor_role=actor_role,
            summary=summary,
            details=details or {},
        )
        self.storage.append_audit_event(event)
        return event

    def get_events(self, case_id: Optional[str] = None) -> List[AuditEvent]:
        return self.storage.list_audit_events(case_id=case_id)
