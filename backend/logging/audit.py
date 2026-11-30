"""Security audit logger storing minimal event metadata without raw biometric leakage (F07, Section 13)."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from backend.storage.database import StorageRepository


class AuditLogger:
    """Records authentication, enrollment, anti-spoofing, and administrative events."""

    def __init__(self, repo: StorageRepository) -> None:
        self.repo = repo

    def record(
        self,
        event_type: str,
        modality: str,
        result: str,
        reason: str,
        user_id: Optional[str] = None,
        user_name: Optional[str] = None,
        face_score: Optional[float] = None,
        voice_score: Optional[float] = None,
        latency_ms: Optional[float] = None,
        iot_dispatched: bool = False,
    ) -> Dict[str, Any]:
        return self.repo.add_log(
            event_type=event_type,
            modality=modality,
            result=result,
            reason=reason,
            user_id=user_id,
            user_name=user_name,
            face_score=face_score,
            voice_score=voice_score,
            latency_ms=latency_ms,
            iot_dispatched=iot_dispatched,
        )

    def recent(
        self,
        limit: int = 100,
        user_id: Optional[str] = None,
        result_filter: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        return self.repo.list_logs(limit=limit, user_id=user_id, result_filter=result_filter)
