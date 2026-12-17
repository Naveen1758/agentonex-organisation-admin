"""Dynamic permission registry API.

Subdomain services register their permission manifests here (service-to-service, internal token); the
Role Builder reads the merged catalog. Nothing about any subdomain's features is hardcoded in this service.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException, Request, status

from agentonex_authz.permissions import FIVE_LAYER_CRUDX_CATALOG
from agentonex_authz.registry import (
    VALID_LAYER_CODES,
    ManifestError,
    implied_view_codes,
    manifest_permission_codes,
    manifest_to_layer_section,
    validate_manifest,
)
from agentonex_platform_api.secret_permissions import SECRET_LAYERS, implied_secret_view_codes, secret_module
from agentonex_platform_api.security.auth import (
    AuthenticatedPrincipal,
    require_internal_service,
    require_tenant_admin,
)

router = APIRouter(prefix="/api/v1/registry", tags=["permission-registry"])


def registered_manifests(request: Request) -> list[dict[str, Any]]:
    """Validated manifests currently registered (empty when the store is unavailable)."""
    store = getattr(request.app.state, "manifest_store", None)
    if store is None:
        return []
    return [rec["manifest"] for rec in store.list()]


def registered_permission_codes(request: Request) -> frozenset[str]:
    return manifest_permission_codes(registered_manifests(request))


def registry_coverage(request: Request) -> tuple[bool, frozenset[str]]:
    """(every layer has a registered manifest, all registered permission codes)."""
    manifests = registered_manifests(request)
    layers = {m["subdomain"]["layer_code"] for m in manifests}
    return VALID_LAYER_CODES <= layers, manifest_permission_codes(manifests)


def apply_parent_child_rules(request: Request, permissions: list[str]) -> list[str]:
    """Server-side parent/child rule: any action on a subfeature also needs its view action.

    The Role Builder applies the same rule, but the server is the authority, so it is enforced on every save.
    """
    implied = [
        *implied_view_codes(registered_manifests(request), permissions),
        *implied_secret_view_codes(permissions),
    ]
    return [*permissions, *implied] if implied else list(permissions)


def assert_scopes_name_their_items(scopes: dict[str, dict[str, Any]]) -> None:
    """A "selected items only" scope must name at least one item, or the role would silently grant nothing."""
    empty = sorted(
        f"{layer}/{resource}"
        for layer, res_map in scopes.items()
        for resource, sel in res_map.items()
        if str(sel.get("mode", "")).upper() == "SELECTED" and not sel.get("ids")
    )
    if empty:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Pick at least one item, or choose 'All', for: {', '.join(empty)}.",
        )


def assert_resource_scopes_registered(request: Request, scopes: dict[str, dict[str, Any]]) -> None:
    """Reject resource scopes naming resource types that a registered layer does not declare.

    Layers that have not registered yet are not checked (their resource types are unknown, not invalid).
    """
    declared: dict[str, set[str]] = {}
    for manifest in registered_manifests(request):
        layer = manifest["subdomain"]["layer_code"]
        declared.setdefault(layer, set()).update(rt["key"] for rt in manifest["resource_types"])
    for layer, res_map in scopes.items():
        if layer not in declared:
            continue
        unknown = sorted(set(res_map) - declared[layer])
        if unknown:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Resource types not declared by {layer}: {', '.join(unknown)}.",
            )


def build_layer_catalog(request: Request, licensed_layers: set[str]) -> list[dict[str, Any]]:
    """Role Builder catalog: registered manifests, falling back to the legacy catalog for unregistered layers."""
    by_layer: dict[str, list[dict[str, Any]]] = {}
    for manifest in registered_manifests(request):
        by_layer.setdefault(manifest["subdomain"]["layer_code"], []).append(manifest_to_layer_section(manifest))

    layers: list[dict[str, Any]] = []
    known_order = [str(layer["layer_code"]) for layer in FIVE_LAYER_CRUDX_CATALOG]
    extra = sorted(code for code in by_layer if code not in known_order)
    for layer_code in [*known_order, *extra]:
        sections = by_layer.get(layer_code)
        if sections:
            head = sections[0]
            layers.append({
                **head,
                "subdomains": [
                    {"code": s["subdomain_code"], "service": s["service"], "version": s["manifest_version"]}
                    for s in sections
                ],
                "modules": [m for s in sections for m in s["modules"]],
                "resource_types": [rt for s in sections for rt in s["resource_types"]],
                "source": "registry",
                "licensed": layer_code in licensed_layers,
            })
        else:
            legacy = next((dict(lay) for lay in FIVE_LAYER_CRUDX_CATALOG if lay["layer_code"] == layer_code), None)
            if legacy is not None:
                layers.append({**legacy, "source": "legacy", "licensed": layer_code in licensed_layers})
    for layer in layers:
        if layer["layer_code"] in SECRET_LAYERS:
            layer["modules"] = [*layer["modules"], secret_module(str(layer["layer_code"]))]
    return layers


@router.post("/manifests", dependencies=[Depends(require_internal_service)])
def register_manifest(request: Request, payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
    """Register or update a subdomain's permission manifest (idempotent; unchanged manifests are no-ops)."""
    try:
        manifest = validate_manifest(payload)
    except ManifestError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
    rec = request.app.state.manifest_store.upsert(manifest)
    if rec["changed"]:
        request.app.state.audit_ledger.append(
            actor_id=f"service:{manifest['subdomain']['service']}",
            action="PERMISSION_MANIFEST_REGISTERED",
            tenant_id=None,
            payload={
                "subdomain": rec["subdomain_code"],
                "version": rec["version"],
                "checksum": rec["checksum"],
                "codes": len(manifest_permission_codes([manifest])),
            },
        )
    return {k: v for k, v in rec.items() if k != "manifest"}


@router.get("/manifests")
def list_manifests(
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_tenant_admin),
) -> dict[str, Any]:
    """Registered subdomain manifests (full feature trees) for the Role Builder."""
    store = request.app.state.manifest_store
    items = store.list()
    return {"items": items, "total": len(items)}
