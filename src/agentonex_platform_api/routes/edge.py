"""Traefik v3 ForwardAuth perimeter gate enforcing 5-Layer licensing, tenant freeze, and RLS identity."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status

from agentonex_authz.roles import CanonicalRole
from agentonex_platform_api.routes.auth_session import _resolve_company_layers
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


@router.get("/user-permissions", dependencies=[Depends(require_internal_service)])
def resolve_user_permissions_for_layer_service(
    request: Request,
    email: str = Query(..., min_length=3, max_length=255),
) -> dict[str, object]:
    """Internal control-plane lookup returning a user's Role Builder permissions & layer clearances."""
    email_lower = email.strip().lower()
    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None:
        data = repo.get_user_permissions_by_email(email_lower)
        if data is None:
            return {"found": False, "email": email_lower, "roles": [], "allowed_layers": [], "permissions": []}
        return data

    # In-memory fallback for unit tests
    from agentonex_authz.mapping import ROLE_PERMISSIONS
    from agentonex_authz.roles import normalize_role

    user_store: dict[str, dict[str, dict[str, object]]] = getattr(request.app.state, "org_user_store", {})
    custom_store: dict[str, dict[str, dict[str, object]]] = getattr(request.app.state, "org_custom_role_store", {})
    tenant_store: dict[str, dict[str, object]] = getattr(request.app.state, "tenant_store", {})

    for tid, members in user_store.items():
        for rec in members.values():
            if str(rec.get("email", "")).lower() == email_lower:
                roles = [str(r) for r in (rec.get("roles") or [])]  # type: ignore[union-attr]
                user_layers = {str(l) for l in (rec.get("allowed_layers") or [])}  # type: ignore[union-attr]
                tenant_rec = next((t for t in tenant_store.values() if t.get("id") == tid), None)
                tenant_layers = (
                    {str(l) for l in (tenant_rec.get("allowed_layers") or [])}  # type: ignore[union-attr]
                    if tenant_rec
                    else user_layers
                )
                perms: set[str] = set()
                for r in roles:
                    try:
                        canon = normalize_role(r)
                    except ValueError:
                        canon = None
                    if canon is not None:
                        perms.update(p.value for p in ROLE_PERMISSIONS.get(canon, set()))
                role_keys = {r.lower() for r in roles}
                for cr in custom_store.get(tid, {}).values():
                    # Records created through the API are keyed by "role"; older fixtures use "name".
                    cr_name = str(cr.get("role") or cr.get("name") or "").lower()
                    if cr_name in role_keys:
                        for p in cr.get("permissions") or []:  # type: ignore[union-attr]
                            s = str(p).strip()
                            if s and not s.startswith("platform:"):
                                perms.add(s)
                return {
                    "found": True,
                    "user_id": rec.get("id"),
                    "email": email_lower,
                    "tenant_id": tid,
                    "status": rec.get("status", "ACTIVE"),
                    "roles": roles,
                    "allowed_layers": sorted(user_layers.intersection(tenant_layers)),
                    "permissions": sorted(perms),
                }

    return {"found": False, "email": email_lower, "roles": [], "allowed_layers": [], "permissions": []}
