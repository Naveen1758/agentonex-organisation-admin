"""Platform Admin tenant provisioning, 5-layer permission allocation, and freeze routes."""
from __future__ import annotations

import uuid
from typing import Any, Protocol

from fastapi import APIRouter, Depends, HTTPException, Request, status

from agentonex_authz.roles import CanonicalRole
from agentonex_contracts.tenant import CreateTenantRequest
from agentonex_platform_api.integrations.langfuse_sync import sync_tenant_to_langfuse
from agentonex_platform_api.security.auth import (
    AuthenticatedPrincipal,
    require_super_admin,
)

router = APIRouter(prefix="/api/v1/admin/tenants", tags=["platform-admin-tenants"])

CANONICAL_TENANT_ROLES: tuple[str, ...] = tuple(
    r.value
    for r in (
        CanonicalRole.TENANT_ADMIN,
        CanonicalRole.BI_ANALYST,
        CanonicalRole.BI_VALIDATOR,
        CanonicalRole.AGENT_DEVELOPER,
        CanonicalRole.OPERATOR,
        CanonicalRole.APPROVER,
        CanonicalRole.PUBLISHER,
        CanonicalRole.VIEWER,
    )
)


class EventBus(Protocol):
    """Redis 7 Pub/Sub abstraction for broadcasting layer & freeze events."""

    def publish(self, channel: str, message: dict[str, Any]) -> None: ...


class InMemoryEventBus:
    """Test-friendly event bus recording published authz events."""

    def __init__(self) -> None:
        self.events: list[tuple[str, dict[str, Any]]] = []

    def publish(self, channel: str, message: dict[str, Any]) -> None:
        self.events.append((channel, message))


@router.post("", status_code=status.HTTP_201_CREATED)
def create_organisation(
    payload: CreateTenantRequest,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_super_admin),
) -> dict[str, Any]:
    """Provision a new tenant, seed 8 canonical roles, allocate 5 layers, and log SHA-256 audit."""
    repo = getattr(request.app.state, "org_repo", None)
    store: dict[str, dict[str, Any]] = request.app.state.tenant_store
    slug_exists = repo.tenant_slug_exists(payload.slug) if repo is not None else payload.slug in store
    if slug_exists:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Tenant slug '{payload.slug}' already exists.",
        )

    tenant_id = str(uuid.uuid4())
    allowed_layers = payload.layers.enabled_layer_codes()

    tenant_record = {
        "id": tenant_id,
        "name": payload.name,
        "slug": payload.slug,
        "industry": payload.industry,
        "region": payload.region,
        "status": "ACTIVE",
        "root_admin": {
            "name": payload.root_admin_name,
            "email": str(payload.root_admin_email),
            "role": CanonicalRole.TENANT_ADMIN.value,
            "auth_mode": payload.auth_mode,
        },
        "seeded_roles": list(CANONICAL_TENANT_ROLES),
        "layers": payload.layers.model_dump(),
        "allowed_layers": allowed_layers,
        "quotas": payload.quotas.model_dump(),
    }
    if repo is not None:
        repo.create_tenant(tenant_record)
        try:
            sync_tenant_to_langfuse(
                tenant_id=tenant_id,
                tenant_name=payload.name,
                members=[
                    {
                        "email": str(payload.root_admin_email),
                        "name": payload.root_admin_name,
                        "roles": [CanonicalRole.TENANT_ADMIN.value],
                    }
                ],
            )
        except Exception:  # noqa: BLE001
            pass
    else:
        store[payload.slug] = tenant_record

    # Broadcast to Traefik & downstream layers (<50ms)
    event_bus: EventBus = request.app.state.event_bus
    event_bus.publish(
        "agentonex:authz:events",
        {
            "event": "TENANT_PROVISIONED",
            "tenant_id": tenant_id,
            "slug": payload.slug,
            "allowed_layers": allowed_layers,
        },
    )

    # Append to SHA-256 tamper-proof audit ledger
    audit_entry = request.app.state.audit_ledger.append(
        actor_id=principal.user_id,
        action="TENANT_CREATED",
        tenant_id=tenant_id,
        payload={
            "slug": payload.slug,
            "allowed_layers": allowed_layers,
            "root_admin_email": str(payload.root_admin_email),
        },
    )

    return {
        "tenant": tenant_record,
        "audit_hash": audit_entry.record_hash,
    }


@router.get("")
def list_organisations(
    request: Request,
    _: AuthenticatedPrincipal = Depends(require_super_admin),
) -> dict[str, Any]:
    """List all provisioned organisations."""
    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None:
        return {"tenants": repo.list_tenants()}
    store: dict[str, dict[str, Any]] = request.app.state.tenant_store
    return {"tenants": list(store.values())}


@router.post("/{slug}/freeze")
def freeze_organisation(
    slug: str,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_super_admin),
) -> dict[str, Any]:
    """1-click emergency freeze switch suspending tenant ingress and execution workers."""
    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None:
        tenant_id = repo.freeze_tenant(slug)
        if tenant_id is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Tenant not found.")
    else:
        store: dict[str, dict[str, Any]] = request.app.state.tenant_store
        if slug not in store:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Tenant not found.")
        store[slug]["status"] = "FROZEN"
        tenant_id = store[slug]["id"]

    request.app.state.event_bus.publish(
        "agentonex:authz:events",
        {
            "event": "TENANT_FROZEN",
            "tenant_id": tenant_id,
            "slug": slug,
        },
    )
    audit_entry = request.app.state.audit_ledger.append(
        actor_id=principal.user_id,
        action="TENANT_FROZEN",
        tenant_id=tenant_id,
        payload={"slug": slug},
    )
    return {"slug": slug, "status": "FROZEN", "audit_hash": audit_entry.record_hash}
