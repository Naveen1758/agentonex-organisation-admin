"""SHA-256 cryptographic hash-chained audit ledger."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

GENESIS_HASH = "0" * 64


@dataclass(frozen=True)
class AuditRecord:
    """Immutable audit log entry linked to its predecessor via SHA-256."""

    tenant_id: str | None
    actor_id: str
    action: str
    payload: dict[str, Any]
    prev_hash: str
    record_hash: str
    created_at: str


def compute_record_hash(
    tenant_id: str | None,
    actor_id: str,
    action: str,
    payload: dict[str, Any],
    prev_hash: str,
    created_at: str,
) -> str:
    """Compute deterministic SHA-256 digest chaining the current event to prev_hash."""
    canonical = json.dumps(
        {
            "tenant_id": tenant_id,
            "actor_id": actor_id,
            "action": action,
            "payload": payload,
            "prev_hash": prev_hash,
            "created_at": created_at,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class InMemoryAuditLedger:
    """Hash-chained ledger store (mirrors PostgreSQL audit_ledger trigger invariants)."""

    def __init__(self) -> None:
        self._records: list[AuditRecord] = []

    @property
    def records(self) -> list[AuditRecord]:
        return list(self._records)

    def append(
        self,
        actor_id: str,
        action: str,
        payload: dict[str, Any],
        tenant_id: str | None = None,
    ) -> AuditRecord:
        prev_hash = self._records[-1].record_hash if self._records else GENESIS_HASH
        created_at = datetime.now(timezone.utc).isoformat()
        rec_hash = compute_record_hash(
            tenant_id=tenant_id,
            actor_id=actor_id,
            action=action,
            payload=payload,
            prev_hash=prev_hash,
            created_at=created_at,
        )
        record = AuditRecord(
            tenant_id=tenant_id,
            actor_id=actor_id,
            action=action,
            payload=payload,
            prev_hash=prev_hash,
            record_hash=rec_hash,
            created_at=created_at,
        )
        self._records.append(record)
        return record

    def verify_integrity(self) -> bool:
        """Verify every link in the SHA-256 chain is untampered."""
        expected_prev = GENESIS_HASH
        for rec in self._records:
            if rec.prev_hash != expected_prev:
                return False
            recomputed = compute_record_hash(
                tenant_id=rec.tenant_id,
                actor_id=rec.actor_id,
                action=rec.action,
                payload=rec.payload,
                prev_hash=rec.prev_hash,
                created_at=rec.created_at,
            )
            if rec.record_hash != recomputed:
                return False
            expected_prev = rec.record_hash
        return True
