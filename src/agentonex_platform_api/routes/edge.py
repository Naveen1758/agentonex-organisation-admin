"""Traefik v3 ForwardAuth perimeter gate enforcing 5-Layer licensing, tenant freeze, and RLS identity."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field

from agentonex_authz.effective import effective_access
from agentonex_authz.roles import CanonicalRole
from agentonex_platform_api.routes.auth_session import _resolve_company_layers
from agentonex_platform_api.security.app_label import layer_app_name
from agentonex_platform_api.security.auth import (
    AuthenticatedPrincipal,
    require_authenticated_user,
    require_internal_service,
    resolve_principal_permissions,
    resolve_principal_resource_scopes,
)

router = APIRouter(prefix="/api/v1/edge", tags=["edge-forward-auth"])

_HOST_TO_LAYER: tuple[tuple[str, str], ...] = (
    ("admin.", "SUPER_ADMIN"),
    ("bi.", "LAYER_2"),
    ("studio.", "LAYER_3"),
    ("execution.", "LAYER_4"),
    ("presentation.", "LAYER_5"),
    ("observability.", "OBSERVABILITY"),
)


def _infer_target_layer(request: Request, explicit_layer: str | None) -> str:
    if explicit_layer:
        return explicit_layer.strip().upper()
    fwd_host = request.headers.get("X-Forwarded-Host", "").strip().lower()
    for prefix, layer_code in _HOST_TO_LAYER:
        if fwd_host.startswith(prefix) or f".{prefix}" in fwd_host:
            return layer_code
    return "LAYER_1"


@router.get("/authorize")
def authorize_edge_request(
    request: Request,
    response: Response,
    layer: str | None = Query(default=None, max_length=32),
    principal: AuthenticatedPrincipal = Depends(require_authenticated_user),
) -> dict[str, object]:
    """ForwardAuth endpoint verifying active tenant status + two-gate 5-layer licensing."""
    target = _infer_target_layer(request, layer)

    if CanonicalRole.SUPER_ADMIN in principal.roles:
        response.headers["X-AgentoNex-User-Id"] = principal.user_id
        response.headers["X-AgentoNex-Tenant-Id"] = principal.tenant_id or ""
        response.headers["X-AgentoNex-Roles"] = ",".join(sorted(r.value for r in principal.roles))
        response.headers["X-AgentoNex-Layers"] = "LAYER_1,LAYER_2,LAYER_3,LAYER_4,LAYER_5,OBSERVABILITY"
        response.headers["X-AgentoNex-Permissions"] = "*"
        return {"authorized": True, "layer": target, "scope": "SUPER_ADMIN", "permissions": ["*"]}

    if target == "SUPER_ADMIN":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="SUPER_ADMIN privileges required for Master Control Plane.",
        )

    tenant_status, company_layers = _resolve_company_layers(request, principal.tenant_id)
    if tenant_status == "FROZEN":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Organisation ingress has been frozen.",
        )

    if target not in principal.allowed_layers:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"User account lacks clearance for {target}.",
        )

    if company_layers is not None and target not in company_layers:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Organisation is not licensed for {target}.",
        )

    effective = (
        sorted(company_layers.intersection(principal.allowed_layers))
        if company_layers is not None
        else sorted(principal.allowed_layers)
    )
    resolved_permissions = sorted(resolve_principal_permissions(request, principal))
    resolved_scopes = resolve_principal_resource_scopes(request, principal)
    roles_header = sorted({*(r.value for r in principal.roles), *principal.raw_roles})
    response.headers["X-AgentoNex-User-Id"] = principal.user_id
    response.headers["X-AgentoNex-Tenant-Id"] = principal.tenant_id or ""
    response.headers["X-AgentoNex-Roles"] = ",".join(roles_header)
    response.headers["X-AgentoNex-Layers"] = ",".join(effective)
    response.headers["X-AgentoNex-Permissions"] = ",".join(resolved_permissions)
    if resolved_scopes:
        import json as _json

        response.headers["X-AgentoNex-Resource-Scopes"] = _json.dumps(resolved_scopes, separators=(",", ":"))
    return {
        "authorized": True,
        "layer": target,
        "allowed_layers": effective,
        "permissions": resolved_permissions,
        "resource_scopes": resolved_scopes,
    }


def _redis(request: Request):
    return getattr(getattr(request.app.state, "event_bus", None), "_client", None)


def _active_role_key(tenant_id: str, email: str, layer: str) -> str:
    return f"active_role:{tenant_id}:{email.strip().lower()}:{layer.strip().upper()}"


def _read_active_role(request: Request, tenant_id: str, email: str, layer: str) -> str | None:
    key = _active_role_key(tenant_id, email, layer)
    client = _redis(request)
    if client is not None:
        try:
            val = client.get(key)
            if val:
                return val.decode("utf-8") if isinstance(val, bytes) else str(val)
            return None
        except Exception:  # noqa: BLE001
            pass  # fall back to the last value this process saw
    return getattr(request.app.state, "active_roles", {}).get(key)


def _write_active_role(request: Request, tenant_id: str, email: str, layer: str, role: str | None) -> None:
    key = _active_role_key(tenant_id, email, layer)
    client = _redis(request)
    if client is not None:
        try:
            client.set(key, role) if role else client.delete(key)
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(status_code=503, detail="The role change could not be saved. Please try again.") from exc
    store = getattr(request.app.state, "active_roles", None)
    if store is None:
        store = request.app.state.active_roles = {}
    if role:
        store[key] = role
    else:
        store.pop(key, None)


def _lookup_access(request: Request, email_lower: str, tenant_id: str | None, only_role: str | None) -> dict[str, object]:
    not_found: dict[str, object] = {
        "found": False, "email": email_lower, "roles": [], "allowed_layers": [], "permissions": [], "memberships": [],
    }
    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None:
        data = repo.get_user_permissions_by_email(email_lower, tenant_id=tenant_id, only_role=only_role)
        return data if data is not None else not_found

    # In-memory fallback (tests / local dev without Postgres).
    user_store: dict[str, dict[str, dict[str, object]]] = getattr(request.app.state, "org_user_store", {})
    custom_store: dict[str, dict[str, dict[str, object]]] = getattr(request.app.state, "org_custom_role_store", {})
    tenant_store: dict[str, dict[str, object]] = getattr(request.app.state, "tenant_store", {})

    matches = [
        (tid, rec)
        for tid, members in user_store.items()
        for rec in members.values()
        if str(rec.get("email", "")).lower() == email_lower
    ]
    memberships = [{"tenant_id": tid, "status": str(rec.get("status", "ACTIVE"))} for tid, rec in matches]
    if tenant_id is not None:
        matches = [m for m in matches if m[0] == tenant_id]
    matches.sort(key=lambda m: str(m[1].get("status", "ACTIVE")).upper() != "ACTIVE")
    if not matches:
        return {**not_found, "memberships": memberships}

    tid, rec = matches[0]
    roles = [str(r) for r in (rec.get("roles") or [])]  # type: ignore[union-attr]
    all_roles = list(roles)
    active_role = None
    if only_role:
        active_role = next((x for x in roles if x.strip().lower() == only_role.strip().lower()), None)
        if active_role is not None:
            roles = [active_role]
    user_layers = {str(l) for l in (rec.get("allowed_layers") or [])}  # type: ignore[union-attr]
    tenant_rec = next((t for t in tenant_store.values() if t.get("id") == tid), None)
    tenant_layers = (
        {str(l) for l in (tenant_rec.get("allowed_layers") or [])}  # type: ignore[union-attr]
        if tenant_rec
        else user_layers
    )
    # Records created through the API are keyed by "role"; older fixtures use "name".
    customs = {
        str(cr.get("role") or cr.get("name") or "").lower(): cr for cr in custom_store.get(tid, {}).values()
    }
    access = effective_access(roles, customs)
    return {
        "found": True,
        "user_id": rec.get("id"),
        "email": email_lower,
        "tenant_id": tid,
        "status": rec.get("status", "ACTIVE"),
        "roles": roles,
        "all_roles": all_roles,
        "active_role": active_role,
        "allowed_layers": sorted(user_layers.intersection(tenant_layers)),
        "permissions": access["permissions"],
        "resource_scopes": access["resource_scopes"],
        "memberships": memberships,
    }


@router.get("/user-permissions", dependencies=[Depends(require_internal_service)])
def resolve_user_permissions_for_layer_service(
    request: Request,
    email: str = Query(..., min_length=3, max_length=255),
    tenant_id: str | None = Query(default=None, max_length=64),
    layer: str | None = Query(default=None, max_length=32),
) -> dict[str, object]:
    """Internal control-plane lookup returning a user's Role Builder permissions & layer clearances.

    ``tenant_id`` selects one organisation for members of several. Without it the user's active membership is
    used (most recent first); ``memberships`` lists every organisation the user belongs to.

    With ``layer``, a role the member chose to work as in that layer (see ``/active-role``) limits the answer to
    that role. The choice is only honoured while the member still holds the role.
    """
    email_lower = email.strip().lower()
    data = _lookup_access(request, email_lower, tenant_id, None)
    if layer and data.get("found") and data.get("tenant_id"):
        chosen = _read_active_role(request, str(data["tenant_id"]), email_lower, layer)
        if chosen:
            limited = _lookup_access(request, email_lower, str(data["tenant_id"]), chosen)
            if limited.get("active_role"):
                return limited
    return data


class ActiveRolePayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str = Field(min_length=3, max_length=255)
    tenant_id: str | None = Field(default=None, max_length=64)
    layer: str = Field(min_length=1, max_length=32)
    role: str | None = Field(default=None, max_length=128)


@router.put("/active-role", dependencies=[Depends(require_internal_service)])
def set_active_role(payload: ActiveRolePayload, request: Request) -> dict[str, object]:
    """Let a member choose which one of their own roles applies in one layer (or clear the choice with null).

    Called by a layer service for the user it has already authenticated. It can only narrow access: the role must be
    one the member already holds, so a choice never adds anything.
    """
    email_lower = payload.email.strip().lower()
    layer = payload.layer.strip().upper()
    if layer not in {"LAYER_2", "LAYER_3", "LAYER_4", "LAYER_5"}:
        raise HTTPException(status_code=400, detail="Unknown layer.")
    data = _lookup_access(request, email_lower, payload.tenant_id, None)
    if not data.get("found") or not data.get("tenant_id"):
        raise HTTPException(status_code=404, detail="Member not found.")
    if str(data.get("status", "ACTIVE")).upper() != "ACTIVE":
        raise HTTPException(status_code=403, detail="Account or organisation is suspended.")
    held = [str(r) for r in (data.get("all_roles") or data.get("roles") or [])]
    role = None
    if payload.role:
        role = next((r for r in held if r.strip().lower() == payload.role.strip().lower()), None)
        if role is None:
            raise HTTPException(status_code=403, detail="You do not hold that role.")
    tenant_id = str(data["tenant_id"])
    try:
        request.app.state.audit_ledger.append(
            actor_id=str(data.get("user_id") or email_lower),
            action="ORG_ACTIVE_ROLE_CHANGED",
            tenant_id=tenant_id,
            payload={"email": email_lower, "layer": layer, "app": layer_app_name(layer), "role": role},
        )
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=503, detail="The audit log is unavailable, so nothing was changed.") from exc
    _write_active_role(request, tenant_id, email_lower, layer, role)
    return _lookup_access(request, email_lower, tenant_id, role) if role else data
