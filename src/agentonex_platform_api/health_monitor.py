"""Measurements behind the platform admin's Health & Storage panel.

Storage is the size of the files each organisation holds (BI documents, Studio knowledge files and execution
artifacts). Database rows and vector indexes are not attributed to organisations; database sizes are shown separately.
A source that cannot be read is reported as unavailable rather than as zero.
"""
from __future__ import annotations

import os
import shutil
import socket
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from time import perf_counter
from typing import Any
from urllib.parse import urlparse

import httpx
from sqlalchemy import text

from agentonex_platform_api.db.database import scoped_rls_connection

HOST_SCOPE = "HOST"
GB = 1024**3

_STUDIO_QUERY = """
SELECT t.control_plane_tenant_id::text, SUM(f.bytes) FROM (
    SELECT tenant_id::text AS tenant_id, size_bytes AS bytes FROM knowledge_documents
    UNION ALL
    SELECT tenant_id::text, size_bytes FROM execution_stored_artifacts WHERE deleted_at IS NULL
) f LEFT JOIN tenants t ON t.id::text = f.tenant_id
GROUP BY 1
"""

# Every stored version is a file on disk; documents without version rows are counted once.
_BUSINESS_QUERY = """
SELECT t.control_plane_tenant_id::text, SUM(f.bytes) FROM (
    SELECT tenant_id::text AS tenant_id, file_size AS bytes FROM business_knowledge_document_versions
    UNION ALL
    SELECT d.tenant_id::text, d.file_size FROM business_knowledge_documents d
    WHERE NOT EXISTS (SELECT 1 FROM business_knowledge_document_versions v WHERE v.document_id = d.id)
) f LEFT JOIN business_tenants t ON t.id::text = f.tenant_id
GROUP BY 1
"""

_SOURCES = (
    ("Studio files", "STUDIO_DATABASE_URL", "agento", _STUDIO_QUERY),
    ("BI documents", "BUSINESS_DATABASE_URL", "agento_business", _BUSINESS_QUERY),
)


def measure_tenant_bytes() -> tuple[dict[str, int], list[dict[str, Any]]]:
    """(bytes per control-plane organisation id, status of each source)."""
    import psycopg

    totals: dict[str, int] = {}
    sources = []
    for label, env_key, database, query in _SOURCES:
        dsn = os.getenv(env_key, "").strip() or f"postgresql://agento:password@127.0.0.1:5432/{database}"
        dsn = dsn.replace("+asyncpg", "").replace("+psycopg", "")
        try:
            with psycopg.connect(dsn, connect_timeout=2) as conn:
                unlinked = 0
                for tenant_id, size in conn.execute(query).fetchall():
                    if tenant_id is None:  # files of an app tenant that no platform organisation is linked to
                        unlinked += int(size or 0)
                    else:
                        totals[str(tenant_id)] = totals.get(str(tenant_id), 0) + int(size or 0)
            sources.append({"name": label, "available": True, "unlinked_bytes": unlinked})
        except Exception:  # noqa: BLE001
            sources.append({"name": label, "available": False})
    return totals, sources


def disk_usage() -> tuple[str, int, int]:
    """(volume, used bytes, total bytes) of HEALTH_DISK_PATH, or of the volume the platform runs from.

    Set HEALTH_DISK_PATH when a server keeps its data on a different drive from the code.
    """
    volume = os.getenv("HEALTH_DISK_PATH", "").strip() or Path(__file__).resolve().anchor or "/"
    du = shutil.disk_usage(volume)
    return volume, du.used, du.total


def record_daily(engine: Any, values: dict[str, int]) -> None:
    if engine is None or not values:
        return
    today = datetime.now(timezone.utc).date()
    with scoped_rls_connection(engine, role="SUPER_ADMIN") as conn:
        for scope, used in values.items():
            conn.execute(
                text(
                    "INSERT INTO platform_storage_daily (scope, day, used_bytes) VALUES (:s, :d, :u) "
                    "ON CONFLICT (scope, day) DO UPDATE SET used_bytes = EXCLUDED.used_bytes"
                ),
                {"s": scope, "d": today, "u": int(used)},
            )


def history(engine: Any, tenant_id: str | None = None) -> dict[str, list[tuple[date, int]]]:
    """Last 14 days of measurements per scope, oldest first. With ``tenant_id``, only that organisation's."""
    if engine is None:
        return {}
    since = datetime.now(timezone.utc).date() - timedelta(days=14)
    role = "TENANT_ADMIN" if tenant_id else "SUPER_ADMIN"
    out: dict[str, list[tuple[date, int]]] = {}
    with scoped_rls_connection(engine, role=role, tenant_id=tenant_id) as conn:
        rows = conn.execute(
            text("SELECT scope, day, used_bytes FROM platform_storage_daily WHERE day >= :since ORDER BY day"),
            {"since": since},
        )
        for scope, day, used in rows:
            out.setdefault(scope, []).append((day, int(used)))
    return out


def record_now(engine: Any) -> None:
    """Take today's measurement (used by the hourly background job)."""
    totals, sources = measure_tenant_bytes()
    values = {HOST_SCOPE: disk_usage()[1]}
    # With a source down, the totals would be too low and distort the forecast: keep the previous figure.
    if all(s["available"] for s in sources) and engine is not None:
        with scoped_rls_connection(engine, role="SUPER_ADMIN") as conn:
            for (tenant_id,) in conn.execute(text("SELECT id::text FROM tenants")):
                values[tenant_id] = totals.get(tenant_id, 0)
    record_daily(engine, values)


def _services() -> list[tuple[str, str, str]]:
    """(name, group, address). ``tcp://`` addresses are only checked for an open port."""
    env = os.getenv
    keycloak = env("KEYCLOAK_SERVER_URL", "http://localhost:8443").rstrip("/")
    return [
        ("Sign-in (Keycloak)", "Core", f"{keycloak}/realms/{env('KEYCLOAK_REALM', 'Agento')}"),
        ("PostgreSQL", "Core", env("HEALTH_POSTGRES_URL", "tcp://127.0.0.1:5432")),
        ("Redis", "Core", env("HEALTH_REDIS_URL", "tcp://127.0.0.1:6379")),
        ("BI API (Layer 2)", "Applications", env("BUSINESS_API_URL", "http://127.0.0.1:8002").rstrip("/") + "/docs"),
        ("BI web (Layer 2)", "Applications", env("HEALTH_BI_WEB_URL", "http://localhost:3100/login")),
        ("Studio API (Layers 3-4)", "Applications", env("STUDIO_API_URL", "http://127.0.0.1:8000").rstrip("/") + "/api/v1/auth/session-config"),
        ("Studio web (Layers 3-4)", "Applications", env("HEALTH_STUDIO_WEB_URL", "tcp://127.0.0.1:3000")),
        ("Presentation (Layer 5)", "Applications", env("HEALTH_APPROVALS_URL", "http://localhost:3005")),
        ("Observability (Langfuse)", "Infrastructure", env("HEALTH_LANGFUSE_URL", "http://localhost:3030/api/public/health")),
        ("Secrets (Vault)", "Infrastructure", env("HEALTH_VAULT_URL", "http://localhost:8200/v1/sys/health")),
        ("File storage (MinIO)", "Infrastructure", env("HEALTH_MINIO_URL", "http://localhost:9000/minio/health/live")),
        ("Vector search (Qdrant)", "Infrastructure", env("HEALTH_QDRANT_URL", "http://localhost:6333/healthz")),
        ("Workflow engine (Temporal)", "Infrastructure", env("HEALTH_TEMPORAL_URL", "tcp://127.0.0.1:7233")),
    ]


def _probe(service: tuple[str, str, str], client: httpx.Client) -> dict[str, Any]:
    name, group, address = service
    # "localhost" tries IPv6 first on Windows, which adds most of a second and makes healthy services look slow.
    address = address.replace("//localhost", "//127.0.0.1")
    started = perf_counter()
    try:
        if address.startswith("tcp://"):
            target = urlparse(address)
            with socket.create_connection((target.hostname, target.port), timeout=3):
                up = True
        else:
            up = client.get(address).status_code < 500
    except Exception:  # noqa: BLE001
        up = False
    return {"name": name, "group": group, "up": up, "latency_ms": round((perf_counter() - started) * 1000) if up else None}


def check_services() -> list[dict[str, Any]]:
    services = _services()
    # One client for all checks: building one per request costs most of a second and would skew the timings.
    with httpx.Client(timeout=3, follow_redirects=False) as client, ThreadPoolExecutor(max_workers=len(services)) as pool:
        return list(pool.map(lambda service: _probe(service, client), services))


def database_sizes(engine: Any) -> list[dict[str, Any]]:
    if engine is None:
        return []
    try:
        with engine.connect() as conn:
            rows = conn.execute(text(
                "SELECT datname, pg_database_size(datname) FROM pg_database "
                "WHERE NOT datistemplate AND datname <> 'postgres' AND datname NOT LIKE '%\\_test' ORDER BY 2 DESC"
            ))
            return [{"name": name, "bytes": int(size)} for name, size in rows]
    except Exception:  # noqa: BLE001
        return []
