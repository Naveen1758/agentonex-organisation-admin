"""Phase 4: Health & Storage Meters (CPU/RAM, Disk & 14-Day Alert) endpoints."""
from __future__ import annotations

import os
from datetime import datetime, timezone
from typing import Any, Literal

import psutil
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import text

from agentonex_platform_api import health_monitor as monitor
from agentonex_platform_api import server_insights as insights
from agentonex_platform_api.db.database import scoped_rls_connection
from agentonex_platform_api.security.auth import (
    AuthenticatedPrincipal,
    require_super_admin,
    require_tenant_admin,
)

router = APIRouter(tags=["Health & Storage"])


def compute_storage_forecast(
    used_gb: float,
    limit_gb: float,
    daily_points: list[float],
    span_days: int | None = None,
) -> dict[str, Any]:
    """Compute storage utilization %, 14-day growth rate, and 14-day exhaustion alert."""
    safe_limit = max(float(limit_gb), 0.001)
    safe_used = max(float(used_gb), 0.0)
    percent = round(min(100.0, (safe_used / safe_limit) * 100.0), 1)

    pts = [float(p) for p in daily_points[-14:] if p is not None]
    daily_growth_gb = 0.0
    if len(pts) >= 2:
        span = max(1, span_days or len(pts) - 1)
        daily_growth_gb = round(max(0.0, (pts[-1] - pts[0]) / span), 3)

    remaining_gb = max(0.0, safe_limit - safe_used)
    days_until_full: float | None = None
    if remaining_gb <= 0:
        days_until_full = 0.0
    elif daily_growth_gb > 0:
        days_until_full = round(remaining_gb / daily_growth_gb, 1)

    alert_level = "OK"
    if percent >= 90.0 or (days_until_full is not None and days_until_full <= 7.0):
        alert_level = "CRITICAL"
    elif percent >= 75.0 or (days_until_full is not None and days_until_full <= 14.0):
        alert_level = "WARNING"

    if alert_level == "OK":
        message = (
            f"Healthy ({percent}% used"
            + (f", ~{days_until_full} days remaining at +{daily_growth_gb} GB/day)." if days_until_full is not None else ").")
        )
    elif days_until_full is not None:
        message = (
            f"14-Day Alert: {percent}% used — projected to reach 100% in {days_until_full} days "
            f"(+{daily_growth_gb} GB/day)."
        )
    else:
        message = f"Storage Alert: {percent}% of capacity used ({round(safe_used, 2)} / {round(safe_limit, 2)} GB)."

    return {
        "used_gb": round(safe_used, 2),
        "limit_gb": round(safe_limit, 2),
        "remaining_gb": round(remaining_gb, 2),
        "percent": percent,
        "daily_growth_gb": daily_growth_gb,
        "days_until_full": days_until_full,
        "alert_level": alert_level,
        "alert_active": alert_level != "OK",
        "message": message,
    }


def _forecast(used_bytes: int, limit_gb: float, points: list) -> dict[str, Any]:
    """Forecast from dated measurements. Needs two different days before it states a growth rate."""
    values = [b / monitor.GB for _, b in points]
    span = (points[-1][0] - points[0][0]).days if len(points) >= 2 else None
    result = compute_storage_forecast(used_bytes / monitor.GB, limit_gb, values, span_days=span)
    return {**result, "used_bytes": int(used_bytes), "history_days": len(points),
            "history": [{"day": d.isoformat(), "bytes": b} for d, b in points]}


def _tenants(request: Request) -> list[dict[str, Any]]:
    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None:
        return repo.list_tenants()
    return list((getattr(request.app.state, "tenant_store", None) or {}).values())


def _host_meters() -> tuple[dict[str, Any], dict[str, Any]]:
    cpu_pct = round(float(psutil.cpu_percent(interval=0.1)), 1)
    vm = psutil.virtual_memory()
    cpu = {
        "percent": cpu_pct,
        "cores": psutil.cpu_count(logical=True) or 1,
        "status": "CRITICAL" if cpu_pct >= 85 else ("WARNING" if cpu_pct >= 70 else "OK"),
    }
    memory = {
        "used_gb": round(vm.used / monitor.GB, 2),
        "total_gb": round(vm.total / monitor.GB, 2),
        "percent": round(float(vm.percent), 1),
        "status": "CRITICAL" if vm.percent >= 90 else ("WARNING" if vm.percent >= 75 else "OK"),
    }
    return cpu, memory


def org_admin_sees_server(organisation_count: int) -> bool:
    """Whether an Organisation Admin may see the server itself.

    True on a company's own install (one organisation). On a shared install the server belongs to the
    platform operator. AGX_ORG_ADMIN_SERVER_METRICS=true/false overrides the automatic choice.
    """
    setting = os.getenv("AGX_ORG_ADMIN_SERVER_METRICS", "").strip().lower()
    if setting in ("true", "false"):
        return setting == "true"
    return organisation_count == 1


@router.get("/api/v1/admin/health-storage")
def get_platform_health_storage(
    request: Request,
    _principal: AuthenticatedPrincipal = Depends(require_super_admin),
) -> dict[str, Any]:
    """Host CPU/RAM/disk, per-organisation storage with 14-day forecast, service status and database sizes."""
    cpu, memory = _host_meters()
    engine = getattr(request.app.state, "db_engine", None)
    volume, disk_used, disk_total = monitor.disk_usage()
    # Without a database (tests, in-memory mode) there is nothing to measure.
    totals, sources = monitor.measure_tenant_bytes() if engine is not None else ({}, [])
    complete = all(s["available"] for s in sources)
    tenants = _tenants(request)

    today = {monitor.HOST_SCOPE: disk_used}
    if complete:
        today.update({t["id"]: totals.get(t["id"], 0) for t in tenants})
    monitor.record_daily(engine, today)
    past = monitor.history(engine)

    orgs = [
        {
            "tenant_id": t["id"],
            "name": t.get("name") or t["id"],
            "status": t.get("status") or "ACTIVE",
            **_forecast(totals.get(t["id"], 0), float((t.get("quotas") or {}).get("max_storage_gb") or 100), past.get(t["id"], [])),
        }
        for t in tenants
    ]

    disk = {"volume": volume, **_forecast(disk_used, disk_total / monitor.GB, past.get(monitor.HOST_SCOPE, []))}
    services = monitor.check_services() if engine is not None else []
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "health": insights.health_score(cpu["percent"], memory["percent"], disk["percent"], services),
        "cpu": cpu,
        "memory": memory,
        "disk": disk,
        "organisations": orgs,
        "sources": sources,
        "services": services,
        "databases": monitor.database_sizes(engine),
    }


def _insights(request: Request, period: str) -> dict[str, Any]:
    engine = getattr(request.app.state, "db_engine", None)
    return {
        "applications": insights.application_usage(),
        "history": insights.history(engine, period),
        "capacity": insights.capacity_inputs(engine),
    }


@router.get("/api/v1/admin/server-insights")
def get_platform_server_insights(
    request: Request,
    period: Literal["24h", "30d"] = "24h",
    _principal: AuthenticatedPrincipal = Depends(require_super_admin),
) -> dict[str, Any]:
    """Per-application usage, history graphs and capacity-planner inputs."""
    return _insights(request, period)


@router.get("/api/v1/org-admin/server-insights")
def get_org_server_insights(
    request: Request,
    period: Literal["24h", "30d"] = "24h",
    _principal: AuthenticatedPrincipal = Depends(require_tenant_admin),
) -> dict[str, Any]:
    """The same, for the admin of a company's own install only."""
    if not org_admin_sees_server(len(_tenants(request))):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="This server is managed by the platform administrator.")
    return _insights(request, period)


class StorageQuotaUpdate(BaseModel):
    max_storage_gb: int = Field(..., ge=1, le=100_000)


@router.patch("/api/v1/admin/health-storage/quota/{tenant_id}")
def update_storage_quota(
    tenant_id: str,
    payload: StorageQuotaUpdate,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_super_admin),
) -> dict[str, Any]:
    """Change one organisation's storage quota (audited)."""
    tenant = next((t for t in _tenants(request) if t["id"] == tenant_id), None)
    if tenant is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organisation not found.")
    previous = (tenant.get("quotas") or {}).get("max_storage_gb")
    engine = getattr(request.app.state, "db_engine", None)
    if engine is not None:
        with scoped_rls_connection(engine, role="SUPER_ADMIN") as conn:
            conn.execute(
                text(
                    "INSERT INTO tenant_quotas (tenant_id, max_storage_gb) VALUES (CAST(:t AS uuid), :g) "
                    "ON CONFLICT (tenant_id) DO UPDATE SET max_storage_gb = EXCLUDED.max_storage_gb, updated_at = NOW()"
                ),
                {"t": tenant_id, "g": payload.max_storage_gb},
            )
    else:
        tenant.setdefault("quotas", {})["max_storage_gb"] = payload.max_storage_gb
    request.app.state.audit_ledger.append(
        actor_id=principal.user_id,
        action="TENANT_STORAGE_QUOTA_CHANGED",
        tenant_id=tenant_id,
        payload={"from_gb": previous, "to_gb": payload.max_storage_gb},
    )
    return {"tenant_id": tenant_id, "max_storage_gb": payload.max_storage_gb}


@router.get("/api/v1/org-admin/storage-health")
def get_org_storage_health(
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_tenant_admin),
) -> dict[str, Any]:
    """Tenant-scoped storage quota meter & 14-day exhaustion alert (Org Admin)."""
    assert principal.tenant_id is not None
    repo = getattr(request.app.state, "org_repo", None)
    max_gb = 100.0
    org_name = principal.tenant_id

    if repo is not None:
        profile = repo.get_tenant_profile(principal.tenant_id)
        if profile:
            org_name = str(profile.get("name") or org_name)
            max_gb = float(profile.get("max_storage_gb") or (profile.get("quotas") or {}).get("max_storage_gb") or 100.0)

    engine = getattr(request.app.state, "db_engine", None)
    totals = monitor.measure_tenant_bytes()[0] if engine is not None else {}
    points = monitor.history(engine, tenant_id=principal.tenant_id).get(principal.tenant_id, [])
    forecast = _forecast(totals.get(principal.tenant_id, 0), max_gb, points)
    server = None
    if org_admin_sees_server(len(_tenants(request))):
        cpu, memory = _host_meters()
        volume, disk_used, disk_total = monitor.disk_usage()
        monitor.record_daily(engine, {monitor.HOST_SCOPE: disk_used})
        disk_points = monitor.history(engine).get(monitor.HOST_SCOPE, [])
        disk = {"volume": volume, **_forecast(disk_used, disk_total / monitor.GB, disk_points)}
        services = monitor.check_services() if engine is not None else []
        server = {
            "health": insights.health_score(cpu["percent"], memory["percent"], disk["percent"], services),
            "cpu": cpu,
            "memory": memory,
            "disk": disk,
            "services": services,
            "databases": monitor.database_sizes(engine),
        }
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "tenant_id": principal.tenant_id,
        "organisation_name": org_name,
        "server": server,
        **forecast,
    }
