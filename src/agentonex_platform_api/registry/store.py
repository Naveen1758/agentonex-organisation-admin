"""Storage for registered subdomain permission manifests (Postgres, or in-memory for tests/dev)."""
from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from importlib import resources
from typing import Any, Protocol

from sqlalchemy import Engine, text

from agentonex_authz.registry import manifest_checksum, validate_manifest
from agentonex_platform_api.db.database import scoped_rls_connection

# Manifests owned by platform-api itself (Portal / Layer 1 and Observability).
_OWN_MANIFESTS = ("portal.json", "observability.json")


class ManifestStore(Protocol):
    def upsert(self, manifest: dict[str, Any]) -> dict[str, Any]: ...
    def list(self) -> list[dict[str, Any]]: ...


def _record(manifest: dict[str, Any], checksum: str, registered_at: str, updated_at: str, changed: bool) -> dict[str, Any]:
    sub = manifest["subdomain"]
    return {
        "subdomain_code": sub["code"],
        "layer_code": sub["layer_code"],
        "service": sub["service"],
        "version": manifest["version"],
        "checksum": checksum,
        "registered_at": registered_at,
        "updated_at": updated_at,
        "changed": changed,
        "manifest": manifest,
    }


class InMemoryManifestStore:
    def __init__(self) -> None:
        self._items: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()

    def upsert(self, manifest: dict[str, Any]) -> dict[str, Any]:
        checksum = manifest_checksum(manifest)
        now = datetime.now(timezone.utc).isoformat()
        code = manifest["subdomain"]["code"]
        with self._lock:
            prev = self._items.get(code)
            if prev and prev["checksum"] == checksum:
                return {**prev, "changed": False}
            rec = _record(manifest, checksum, prev["registered_at"] if prev else now, now, True)
            self._items[code] = rec
            return rec

    def list(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(v) for v in self._items.values()]


class PostgresManifestStore:
    def __init__(self, engine: Engine) -> None:
        self._engine = engine

    def upsert(self, manifest: dict[str, Any]) -> dict[str, Any]:
        checksum = manifest_checksum(manifest)
        sub = manifest["subdomain"]
        with scoped_rls_connection(self._engine, role="SUPER_ADMIN") as conn:
            row = conn.execute(
                text(
                    "INSERT INTO permission_registry_manifests "
                    "(subdomain_code, layer_code, service, version, checksum, manifest) "
                    "VALUES (:code, :layer, :service, :version, :checksum, CAST(:manifest AS jsonb)) "
                    "ON CONFLICT (subdomain_code) DO UPDATE SET "
                    "layer_code = EXCLUDED.layer_code, service = EXCLUDED.service, version = EXCLUDED.version, "
                    "checksum = EXCLUDED.checksum, manifest = EXCLUDED.manifest, updated_at = NOW() "
                    "WHERE permission_registry_manifests.checksum <> EXCLUDED.checksum "
                    "RETURNING registered_at, updated_at"
                ),
                {
                    "code": sub["code"], "layer": sub["layer_code"], "service": sub["service"],
                    "version": manifest["version"], "checksum": checksum, "manifest": json.dumps(manifest),
                },
            ).fetchone()
            if row is None:  # unchanged checksum: nothing written
                existing = conn.execute(
                    text("SELECT registered_at, updated_at FROM permission_registry_manifests WHERE subdomain_code = :c"),
                    {"c": sub["code"]},
                ).fetchone()
                return _record(manifest, checksum, existing[0].isoformat(), existing[1].isoformat(), False)
            return _record(manifest, checksum, row[0].isoformat(), row[1].isoformat(), True)

    def list(self) -> list[dict[str, Any]]:
        with scoped_rls_connection(self._engine, role="SUPER_ADMIN") as conn:
            rows = conn.execute(
                text(
                    "SELECT manifest, checksum, registered_at, updated_at FROM permission_registry_manifests "
                    "ORDER BY layer_code, subdomain_code"
                )
            ).fetchall()
        out = []
        for manifest, checksum, reg, upd in rows:
            m = manifest if isinstance(manifest, dict) else json.loads(manifest)
            out.append(_record(m, checksum, reg.isoformat(), upd.isoformat(), False))
        return out


def load_own_manifests() -> list[dict[str, Any]]:
    """Validated manifests that ship inside platform-api."""
    pkg = resources.files("agentonex_platform_api") / "permission_manifests"
    return [validate_manifest(json.loads((pkg / name).read_text(encoding="utf-8"))) for name in _OWN_MANIFESTS]
