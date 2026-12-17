"""Dedicated-deployment Layer 2-5 container On/Off & per-feature Redis pause controls."""
from __future__ import annotations

import json
import logging
import os
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict

from agentonex_authz.roles import CanonicalRole
from agentonex_platform_api.routes.health_storage import _tenants, org_admin_sees_server
from agentonex_platform_api.security.auth import (
    AuthenticatedPrincipal,
    _is_explicit_tenant_admin,
    require_authenticated_user,
)

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/v1/admin/layers", tags=["Layer Controls"])


def _require_admin(
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_authenticated_user),
) -> AuthenticatedPrincipal:
    if CanonicalRole.SUPER_ADMIN in principal.roles:
        return principal
    if _is_explicit_tenant_admin(principal):
        # These switches stop services for everyone on the server, so an organisation admin may only
        # use them when the server belongs to their organisation alone.
        if not org_admin_sees_server(len(_tenants(request))):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="This server is shared with other organisations, so only the platform administrator can turn layers on or off.",
            )
        return principal
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Organisation Admin or Super Admin role required.",
    )


# Strict server-side allowlist: Layer 1 and shared infra are never stoppable.
LAYER_ALLOWLIST: dict[str, dict[str, Any]] = {
    "layer_2": {
        "name": "Layer 2: BI & AI Transformation",
        "containers": [
            c.strip()
            for c in os.getenv("LAYER_2_CONTAINERS", "agentonex-business-api-1,agentonex-business-worker-1,agentonex-business-web-1").split(",")
            if c.strip()
        ],
        "features": {
            "bi": {
                "name": "BI Dashboards",
                "note": "Value dashboards, business cases and roadmaps are paused.",
            },
            "discovery": {
                "name": "Discovery",
                "note": "Discovery assessments, opportunities and use cases are paused.",
            },
            "knowledge": {
                "name": "Knowledge Base (RAG)",
                "note": "Knowledge Base is paused — Layer 3 & 4 RAG queries will pause.",
            },
        },
        "cross_layer_impact": "Business API and worker are stopped. Layer 3 & 4 calls to BI, Discovery and Knowledge Base fail until turned back on.",
    },
    "layer_3": {
        "name": "Layer 3: Agent Development (Studio)",
        "containers": [
            c.strip()
            for c in os.getenv("LAYER_3_CONTAINERS", "agentonex-frontend-1").split(",")
            if c.strip()
        ],
        "features": {
            "agents": {"name": "Agent Builder", "note": "Creating and editing agents is paused."},
            "prompts": {"name": "Prompt Studio", "note": "Prompt editing & testing in Studio is paused."},
            "workflows": {"name": "Workflow Designer", "note": "Workflow editing in Studio is paused (deployed L4 runs continue)."},
        },
        "cross_layer_impact": "The Studio web app is unavailable. Deployed workflows continue running.",
    },
    "layer_4": {
        "name": "Layer 4: Execution & Orchestration",
        "containers": [
            c.strip()
            for c in os.getenv("LAYER_4_CONTAINERS", "agentonex-backend-worker-1").split(",")
            if c.strip()
        ],
        "features": {
            "triggers": {"name": "Live Triggers", "note": "New manual, API and webhook runs are paused."},
            "schedules": {"name": "Scheduled Runs", "note": "Folder, email and Drive watchers are paused. Cron runs already registered in Temporal continue."},
        },
        "cross_layer_impact": "Runs stay queued in Temporal and nothing executes until the worker is back. Activity timeouts can expire.",
    },
    "layer_5": {
        "name": "Layer 5: Presentation & Approvals",
        "containers": [
            c.strip()
            for c in os.getenv("LAYER_5_CONTAINERS", "agentonex-approvals-1").split(",")
            if c.strip()
        ],
        "features": {
            "approvals": {"name": "Approval Inbox", "note": "Approval Inbox is paused — L4 workflows waiting for approval will wait."},
            "presentation": {"name": "Presentation Views", "note": "End-user presentation dashboards are paused."},
        },
        "cross_layer_impact": "Layer 4 (Execution): Workflows waiting for human approval remain paused until Layer 5 is turned back on.",
    },
    "observability": {
        "name": "Observability (Langfuse)",
        "containers": [
            c.strip()
            for c in os.getenv("OBSERVABILITY_CONTAINERS", "agentonex-langfuse-1").split(",")
            if c.strip()
        ],
        "features": {
            "traces": {
                "name": "LLM Traces & Analytics",
                "note": "Langfuse trace ingestion and observability dashboard are paused.",
            },
        },
        "cross_layer_impact": "Langfuse UI (:3030) and trace ingestion are stopped. Studio and BI workflows continue running without sending traces.",
    },
}


def _item(process: str, api: str, data: str) -> dict[str, str]:
    return {"process": process, "api": api, "data": data}


# What switching a layer off does, in the words an administrator needs before pressing the button.
# "stops" is blocked in the layer itself; "breaks" is what other layers lose because they call it.
# Keep in step with the rules in Agento app/api/layer_pause.py and agentonex-business app/core/layer_pause.py.
LAYER_IMPACT: dict[str, dict[str, list[dict[str, str]]]] = {
    "layer_2": {
        "stops": [
            _item("BI Dashboards", "/api/v1/business/value, business-cases, roadmaps", "Value dashboards, business cases and roadmaps"),
            _item("Discovery", "/api/v1/business/discovery, use-cases, opportunities", "Discovery assessments, use cases and opportunities"),
            _item("Knowledge Base (RAG)", "/api/v1/business/knowledge-bases", "Uploaded documents and search over them"),
        ],
        "breaks": [
            _item("Layer 3 · Agent Studio: agents that use the Knowledge Base", "Knowledge lookups", "Agents cannot retrieve company documents, so their answers lose that context"),
            _item("Layer 4 · Execution: workflow steps that read BI or Discovery data", "Business API calls", "Those steps fail until Layer 2 is back on"),
        ],
    },
    "layer_3": {
        "stops": [
            _item("Agent Builder", "/api/v1/projects/*/agents", "Creating and editing agents, tools and skills"),
            _item("Prompt Studio", "/api/v1/projects/*/prompts", "Prompt editing and testing"),
            _item("Workflow Designer", "/api/v1/projects/*/workflows", "Designing and saving workflows"),
        ],
        "breaks": [
            _item("Layer 2 · Business: sending a technical document to Studio", "Agento hand-off", "Agents cannot be created from a Discovery use case"),
            _item("Layer 4 · Execution: workflows that are already deployed", "Execution API", "Keep running. Only changing them is blocked"),
        ],
    },
    "layer_4": {
        "stops": [
            _item("Workflow Execution", "/api/v1/projects/*/workflows/*/execute", "Starting new workflow runs"),
            _item("Public Execution API", "/api/public/v1/execution", "Runs started by other systems"),
            _item("Triggers & Schedules", "/api/v1/automation", "Webhooks, folder, email and Drive watchers"),
            _item("Execution History", "/api/v1/executions", "Past run results and logs"),
        ],
        "breaks": [
            _item("Layer 3 · Studio: testing a workflow", "Run from Studio", "Test runs fail"),
            _item("Layer 5 · Approvals: runs waiting for a decision", "Approval requests", "Nothing new arrives, and approved runs cannot continue"),
            _item("Layer 2 · Business: reading execution results", "Execution status", "Dashboards cannot show run outcomes"),
        ],
    },
    "layer_5": {
        "stops": [
            _item("Approval Inbox", "/api/v1/approvals", "Pending, approved and rejected requests"),
            _item("Presentation Views", "/api/v1/executions/*/business-view", "End-user result dashboards"),
        ],
        "breaks": [
            _item("Layer 4 · Execution: workflows waiting for human approval", "Approval decisions", "They stay paused until Layer 5 is on again"),
        ],
    },
    "observability": {
        "stops": [
            _item("Langfuse dashboard", "Port 3030", "Traces, cost and usage analytics"),
            _item("Trace export", "Studio and Business API to Langfuse", "New traces are no longer recorded"),
        ],
        "breaks": [
            _item("Layer 3 · Layer 4: AI call history", "Tracing", "Runs and agents keep working, but new activity is not traced"),
        ],
    },
}


class ContainerActionPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: Literal["start", "stop"]


class FeatureTogglePayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool


def _controls_enabled() -> bool:
    """Layer switches affect every user of the deployment, so they exist only on single-tenant servers."""
    return (os.getenv("LAYER_CONTROLS_ENABLED") or "").strip().lower() in ("1", "true", "yes")


def _require_controls_enabled() -> None:
    if not _controls_enabled():
        raise HTTPException(status_code=403, detail="Layer controls are not enabled on this deployment.")


def _docker_proxy_url() -> str:
    """Empty means container control is off. There is deliberately no default."""
    return (os.getenv("DOCKER_PROXY_URL") or "").strip().rstrip("/")


def _docker_request(method: str, path: str, timeout: float = 5.0) -> tuple[int, Any]:
    base = _docker_proxy_url()
    if not base:
        return 0, None
    req = urllib.request.Request(f"{base}{path}", method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="ignore")
            return resp.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as exc:
        return exc.code, None
    except Exception:  # noqa: BLE001
        logger.warning("Docker proxy request failed: %s %s", method, path, exc_info=True)
        return 0, None


def _container_states() -> dict[str, bool] | None:
    """Name -> running. The list call is used because inspect would expose environment variables."""
    code, data = _docker_request("GET", "/containers/json?all=1", timeout=2.0)
    if code != 200 or not isinstance(data, list):
        return None
    return {
        str(name).lstrip("/"): item.get("State") == "running"
        for item in data
        for name in (item.get("Names") or [])
    }


def _post_containers(names: list[str], action: str) -> list[dict[str, Any]]:
    """Start or stop containers together, so a layer with several services cannot outlast the browser's wait."""

    def one(name: str) -> dict[str, Any]:
        code, _data = _docker_request("POST", f"/containers/{name}/{action}", timeout=30.0)
        # 204 = done, 304 = already in that state
        return {"container": name, "status_code": code, "ok": code in (204, 304)}

    with ThreadPoolExecutor(max_workers=max(1, min(len(names), 6))) as pool:
        return list(pool.map(one, names))


def _layer_key(layer_id: str) -> str:
    return f"layer_enabled:{layer_id}"


def _flag_key(layer_id: str, feature_id: str) -> str:
    return f"layer_feature:{layer_id}:{feature_id}"


def _memory_flags(request: Request) -> dict[str, bool]:
    flags = getattr(request.app.state, "layer_feature_flags", None)
    if flags is None:
        flags = request.app.state.layer_feature_flags = {}
    return flags


def _redis(request: Request) -> Any:
    return getattr(getattr(request.app.state, "event_bus", None), "_client", None)


def _read_bool_flag(request: Request, key: str) -> bool:
    client = _redis(request)
    if client is not None:
        try:
            val = client.get(key)
            decoded = val.decode("utf-8") if isinstance(val, bytes) else val
            _memory_flags(request)[key] = decoded != "0"
        except Exception:  # noqa: BLE001
            logger.warning("Could not read %s from Redis; using the last known value", key)
    return _memory_flags(request).get(key, True)


def _write_bool_flag(request: Request, key: str, enabled: bool) -> None:
    client = _redis(request)
    if client is not None:
        try:
            client.set(key, "1" if enabled else "0")
        except Exception as exc:  # noqa: BLE001
            logger.warning("Could not save %s to Redis", key, exc_info=True)
            raise HTTPException(status_code=503, detail="The change could not be saved. Please try again.") from exc
    _memory_flags(request)[key] = enabled


def _read_layer_enabled(request: Request, layer_id: str) -> bool:
    return _read_bool_flag(request, _layer_key(layer_id))


def _write_layer_enabled(request: Request, layer_id: str, enabled: bool) -> None:
    _write_bool_flag(request, _layer_key(layer_id), enabled)


def _read_feature_enabled(request: Request, layer_id: str, feature_id: str) -> bool:
    return _read_bool_flag(request, _flag_key(layer_id, feature_id))


def _write_feature_enabled(request: Request, layer_id: str, feature_id: str, enabled: bool) -> None:
    _write_bool_flag(request, _flag_key(layer_id, feature_id), enabled)


def _record_audit(request: Request, principal: AuthenticatedPrincipal, action: str, payload: dict[str, Any]) -> None:
    """Fail closed: an admin action that cannot be audited is not performed."""
    try:
        request.app.state.audit_ledger.append(
            actor_id=principal.user_id,
            action=action,
            payload={**({"email": principal.email} if getattr(principal, "email", None) else {}), **payload},
            tenant_id=principal.tenant_id,
        )
    except Exception as exc:  # noqa: BLE001
        logger.error("Audit write failed for %s", action, exc_info=True)
        raise HTTPException(status_code=503, detail="The audit log is unavailable, so nothing was changed.") from exc


@router.get("/status")
def get_layers_status(
    request: Request,
    _: AuthenticatedPrincipal = Depends(_require_admin),
) -> dict[str, Any]:
    if not _controls_enabled():
        return {"layers": []}
    states = _container_states()
    layers_out: list[dict[str, Any]] = []
    for layer_id, spec in LAYER_ALLOWLIST.items():
        containers = [
            {
                "name": cname,
                "running": None if states is None else states.get(cname),
                "status": "unknown" if states is None else
                "not_found" if cname not in states else "running" if states[cname] else "stopped",
            }
            for cname in spec["containers"]
        ]
        found = [c["running"] for c in containers if c["running"] is not None]
        layers_out.append(
            {
                "id": layer_id,
                "name": spec["name"],
                "enabled": _read_layer_enabled(request, layer_id),
                "container_running": any(found) if found else None,
                "containers_running": sum(1 for r in found if r),
                "containers_total": len(found),
                "partial": bool(found) and any(found) and not all(found),
                "proxy_reachable": states is not None,
                "containers": containers,
                "features": [
                    {
                        "id": fid,
                        "name": fspec["name"],
                        "note": fspec["note"],
                        "enabled": _read_feature_enabled(request, layer_id, fid),
                    }
                    for fid, fspec in spec["features"].items()
                ],
                "cross_layer_impact": spec["cross_layer_impact"],
                "impact": LAYER_IMPACT.get(layer_id, {"stops": [], "breaks": []}),
            }
        )
    return {"layers": layers_out}


@router.post("/{layer_id}/container", dependencies=[Depends(_require_controls_enabled)])
def control_layer_container(
    layer_id: str,
    payload: ContainerActionPayload,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(_require_admin),
) -> dict[str, Any]:
    spec = LAYER_ALLOWLIST.get(layer_id)
    if spec is None or not spec["containers"]:
        raise HTTPException(status_code=400, detail="This layer has no controllable containers.")
    if not _docker_proxy_url():
        raise HTTPException(status_code=409, detail="Container control is not enabled on this server.")

    action = f"layer.container.{payload.action}"
    _record_audit(request, principal, action, {"layer_id": layer_id, "containers": spec["containers"]})
    results = _post_containers(spec["containers"], payload.action)
    failed = [r["container"] for r in results if not r["ok"]]
    if failed:
        _record_audit(request, principal, f"{action}.failed", {"layer_id": layer_id, "results": results})
        raise HTTPException(status_code=502, detail=f"Could not {payload.action}: {', '.join(failed)}")
    return {"layer_id": layer_id, "action": payload.action, "results": results}


@router.patch("/{layer_id}", dependencies=[Depends(_require_controls_enabled)])
def toggle_layer(
    layer_id: str,
    payload: FeatureTogglePayload,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(_require_admin),
) -> dict[str, Any]:
    """Turn an entire layer (Layers 2-5) On or Off, stopping/starting its Docker containers when present."""
    spec = LAYER_ALLOWLIST.get(layer_id)
    if spec is None:
        raise HTTPException(status_code=400, detail="Unknown layer.")

    _record_audit(
        request,
        principal,
        "layer.toggle",
        {"layer_id": layer_id, "enabled": payload.enabled},
    )

    # Save the flag first so capabilities pause/resume even if a container call fails;
    # the status endpoint reports any container that is out of step.
    _write_layer_enabled(request, layer_id, payload.enabled)

    container_results: list[dict[str, Any]] = []
    if _docker_proxy_url() and spec["containers"]:
        states = _container_states()
        present = [cname for cname in spec["containers"] if states is not None and cname in states]
        if present:
            action = "start" if payload.enabled else "stop"
            container_results = _post_containers(present, action)
            failed = [r["container"] for r in container_results if not r["ok"]]
            if failed:
                _record_audit(
                    request,
                    principal,
                    f"layer.container.{action}.failed",
                    {"layer_id": layer_id, "results": container_results},
                )
                raise HTTPException(status_code=502, detail=f"Could not {action}: {', '.join(failed)}")
            # Record which containers actually went up or down (the switch itself is already recorded above).
            try:
                request.app.state.audit_ledger.append(
                    actor_id=principal.user_id,
                    action=f"layer.container.{action}",
                    payload={
                        **({"email": principal.email} if getattr(principal, "email", None) else {}),
                        "layer_id": layer_id,
                        "containers": [r["container"] for r in container_results],
                    },
                    tenant_id=principal.tenant_id,
                )
            except Exception:  # noqa: BLE001
                logger.error("Audit write failed for layer.container.%s", action, exc_info=True)

    return {"layer_id": layer_id, "enabled": payload.enabled, "containers": container_results}


@router.patch("/{layer_id}/features/{feature_id}", dependencies=[Depends(_require_controls_enabled)])
def toggle_layer_feature(
    layer_id: str,
    feature_id: str,
    payload: FeatureTogglePayload,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(_require_admin),
) -> dict[str, Any]:
    spec = LAYER_ALLOWLIST.get(layer_id)
    if spec is None or feature_id not in spec["features"]:
        raise HTTPException(status_code=400, detail="Unknown layer or feature.")

    _record_audit(
        request,
        principal,
        "layer.feature.toggle",
        {"layer_id": layer_id, "feature_id": feature_id, "enabled": payload.enabled},
    )
    _write_feature_enabled(request, layer_id, feature_id, payload.enabled)
    return {"layer_id": layer_id, "feature_id": feature_id, "enabled": payload.enabled}
