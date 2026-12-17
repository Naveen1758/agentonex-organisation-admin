"""Organisation Admin (TENANT_ADMIN) Phase 2 routes: users, roles, settings, usage, cost, and audit."""
from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import re
import secrets
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, Response, UploadFile, status
from openpyxl import Workbook, load_workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.datavalidation import DataValidation
from pydantic import BaseModel, Field, ValidationError

from agentonex_authz.effective import effective_access, granting_roles
from agentonex_platform_api.secret_permissions import SECRET_PERMISSION_CODES
from agentonex_authz.evaluators import check_permission_match
from agentonex_authz.custom_roles import expand_permission_wildcards, invalid_custom_role_permissions
from agentonex_authz.mapping import ROLE_PERMISSIONS
from agentonex_authz.role_assignment import Denial, RoleRef, check_role_assignment
from agentonex_authz.scopes import RoleScope
from agentonex_authz.permissions import FIVE_LAYER_CRUDX_CATALOG
from agentonex_authz.roles import CanonicalRole, TENANT_ROLES, normalize_role
from agentonex_platform_api.integrations.keycloak_sync import KeycloakAccountExistsError
from agentonex_platform_api.integrations.langfuse_sync import sync_tenant_to_langfuse
from agentonex_platform_api.integrations.resource_catalog import OrgResourceCatalogClient
from agentonex_platform_api.routes.global_integrations import resolve_active_global_smtp
from agentonex_platform_api.routes.registry import (
    apply_parent_child_rules,
    assert_resource_scopes_registered,
    assert_scopes_name_their_items,
    build_layer_catalog,
    registered_manifests,
    registry_coverage,
)
from agentonex_contracts.org_admin import (
    BulkUserRow,
    OrgCustomRoleCreate,
    OrgCustomRoleUpdate,
    OrgInvitationCreate,
    OrgSecuritySettingsUpdate,
    OrgSmtpSettingsUpdate,
    OrgSmtpTestRequest,
    OrgUserCreate,
    OrgUserUpdate,
    sanitize_csv_cell,
)
from agentonex_platform_api.security.client_ip import client_ip
from agentonex_platform_api.security.outbound_guard import is_blocked_host
from agentonex_platform_api.security.app_label import app_label
from agentonex_platform_api.security.audit import GENESIS_HASH, compute_record_hash
from agentonex_platform_api.security.auth import (
    AuthenticatedPrincipal,
    org_granted_permissions,
    require_org_permission,
)
from agentonex_platform_api.security.passwords import hash_invite_password, validate_password_strength
from agentonex_platform_api.security.secrets import decrypt_secret, encrypt_secret
from agentonex_platform_api.security.totp import (
    build_otpauth_uri,
    generate_totp_secret,
    verify_totp_code,
)

router = APIRouter(prefix="/api/v1/org-admin", tags=["organisation-admin"])



_OBSERVABILITY_URL = os.getenv(
    "OBSERVABILITY_URL",
    "https://observability.agentonex.ai/project/cmuz5mskc0006hhrv6ov5j3no",
)

_ROLE_METADATA: dict[CanonicalRole, tuple[str, list[str]]] = {
    CanonicalRole.TENANT_ADMIN: (
        "Full organisation governance: manage employees, 5-layer access, security settings, and company audit logs.",
        ["LAYER_1", "LAYER_2", "LAYER_3", "LAYER_4", "LAYER_5", "OBSERVABILITY"],
    ),
    CanonicalRole.BI_ANALYST: (
        "Discover business pain points, mine processes, search knowledge bases, and design BI dashboards.",
        ["LAYER_1", "LAYER_2", "LAYER_5"],
    ),
    CanonicalRole.BI_VALIDATOR: (
        "Validate BI outputs, certify test runs, and review compliance metrics before rollout.",
        ["LAYER_1", "LAYER_2", "LAYER_5", "OBSERVABILITY"],
    ),
    CanonicalRole.AGENT_DEVELOPER: (
        "Build, configure, and version AI agents, workflows, and prompt templates in Studio.",
        ["LAYER_1", "LAYER_3", "OBSERVABILITY"],
    ),
    CanonicalRole.OPERATOR: (
        "Run published agents and workflows, inspect runtime traces, and manage triggers/schedules.",
        ["LAYER_1", "LAYER_4", "LAYER_5", "OBSERVABILITY"],
    ),
    CanonicalRole.APPROVER: (
        "Review pending execution approvals, human-in-the-loop escalations, and publishing sign-offs.",
        ["LAYER_1", "LAYER_4", "LAYER_5"],
    ),
    CanonicalRole.PUBLISHER: (
        "Package, sign, and promote validated agent/workflow versions into active production.",
        ["LAYER_1", "LAYER_3", "LAYER_4"],
    ),
    CanonicalRole.VIEWER: (
        "Read-only access to shared portal screens, approved presentation dashboards, and reports.",
        ["LAYER_1", "LAYER_5"],
    ),
}


class BulkUploadRequest(BaseModel):
    """CSV payload submitted by Organisation Admin for bulk employee provisioning."""

    csv_text: str = Field(..., min_length=1, max_length=1_000_000)


class TotpVerifyRequest(BaseModel):
    """6-digit Authenticator verification payload for Organisation Admin TOTP setup."""

    code: str = Field(..., min_length=6, max_length=8)


class TotpDisableRequest(BaseModel):
    """Current authenticator code, required to turn off an active authenticator."""

    code: str | None = Field(default=None, min_length=6, max_length=8)


_MFA_MAX_FAILURES = 5
_MFA_LOCK_SECONDS = 15 * 60


def _mfa_failures(request: Request) -> dict[tuple[str, str], list[float]]:
    store = getattr(request.app.state, "mfa_failures", None)
    if store is None:
        store = {}
        request.app.state.mfa_failures = store
    return store


def _mfa_guard(request: Request, principal: AuthenticatedPrincipal) -> None:
    """Block further code guesses for a while after too many wrong ones (per admin, per organisation)."""
    key = (str(principal.tenant_id), str(principal.user_id))
    now = time.time()
    recent = [t for t in _mfa_failures(request).get(key, []) if now - t < _MFA_LOCK_SECONDS]
    _mfa_failures(request)[key] = recent
    if len(recent) >= _MFA_MAX_FAILURES:
        wait = max(1, int(_MFA_LOCK_SECONDS - (now - recent[0])))
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many wrong codes. Try again in {max(1, wait // 60)} minute(s).",
            headers={"Retry-After": str(wait)},
        )


def _mfa_record_failure(request: Request, principal: AuthenticatedPrincipal) -> None:
    key = (str(principal.tenant_id), str(principal.user_id))
    _mfa_failures(request).setdefault(key, []).append(time.time())
    request.app.state.audit_ledger.append(
        actor_id=principal.user_id,
        action="AUTH_MFA_FAILED",
        tenant_id=principal.tenant_id,
        payload={"username": principal.email, "ip": client_ip(request), "app": app_label(request)},
    )


def _get_tenant_profile(request: Request, tenant_id: str) -> dict[str, Any]:
    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None:
        profile = repo.get_tenant_profile(tenant_id)
        if profile is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Organisation record not found for current tenant.",
            )
        return profile

    store: dict[str, dict[str, Any]] = request.app.state.tenant_store
    for record in store.values():
        if record.get("id") == tenant_id:
            users = _mem_tenant_users(request, tenant_id)
            return {**record, "tenant_id": tenant_id, "user_count": len(users)}
    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail="Organisation record not found for current tenant.",
    )


def _mem_tenant_users(request: Request, tenant_id: str) -> dict[str, dict[str, Any]]:
    store: dict[str, dict[str, dict[str, Any]]] = request.app.state.org_user_store
    return store.setdefault(tenant_id, {})


def _mem_tenant_custom_roles(request: Request, tenant_id: str) -> dict[str, dict[str, Any]]:
    store: dict[str, dict[str, dict[str, Any]]] = request.app.state.org_custom_role_store
    return store.setdefault(tenant_id, {})


def _infer_layers_from_permissions(permissions: list[str], licensed_layers: list[str]) -> list[str]:
    inferred: set[str] = {"LAYER_1"}
    for perm in permissions:
        p = perm.lower()
        if p.startswith(("portal:", "user:", "member:", "role:", "tenant:", "billing:", "subscription:")):
            inferred.add("LAYER_1")
        if p.startswith(
            ("knowledge:", "bi:", "discovery:", "opportunity:", "business_case:", "solution:", "technical_document:", "integration:", "transformation:")
        ):
            inferred.add("LAYER_2")
        if p.startswith(("workspace:", "agent:", "agents:", "prompt:", "tool:", "provider:", "studio:", "variable:", "skill:", "guardrail:")):
            inferred.add("LAYER_3")
        if p.startswith(("workflow:", "workflows:", "automation:", "publishing:", "version:", "template:", "sdk:", "orchestrator:")) or (
            p.startswith("execution:") and p not in {"execution:approve", "execution:claim", "execution:view_logs"}
        ):
            inferred.add("LAYER_4")
        if p.startswith(("dashboard:", "presentation:", "delegation:", "approval:")) or p in {"execution:approve", "execution:claim", "execution:*"}:
            inferred.add("LAYER_5")
        if p.startswith(("audit:", "trace:", "observability:")) or p in {"execution:read", "execution:view_logs", "execution:*"}:
            inferred.add("OBSERVABILITY")
        if p in {"tenant:*", "*:read", "*:view"}:
            inferred.update({"LAYER_1", "LAYER_2", "LAYER_3", "LAYER_4", "LAYER_5", "OBSERVABILITY"})
    licensed_set = set(licensed_layers)
    ordered = ["LAYER_1", "LAYER_2", "LAYER_3", "LAYER_4", "LAYER_5", "OBSERVABILITY"]
    result = [layer for layer in ordered if layer in inferred and layer in licensed_set]
    return result or ["LAYER_1"]


def _get_custom_roles_for_tenant(request: Request, tenant_id: str) -> list[dict[str, Any]]:
    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None:
        return repo.list_custom_roles(tenant_id)
    return list(_mem_tenant_custom_roles(request, tenant_id).values())


def _builtin_override_rows(request: Request, tenant_id: str) -> dict[str, dict[str, Any]]:
    """This organisation's edits of built-in roles, keyed by the built-in role name (upper case)."""
    return {
        str(r["role"]).upper(): r
        for r in _get_custom_roles_for_tenant(request, tenant_id)
        if r.get("is_override") and str(r["role"]).upper() in {x.value for x in TENANT_ROLES}
    }


def _store_builtin_override(
    request: Request,
    tenant_id: str,
    role: str,
    *,
    description: str,
    permissions: list[str],
    layers: list[str],
    hidden: bool,
) -> dict[str, Any]:
    """Create or replace this organisation's version of a built-in role (or hide it)."""
    existing = _builtin_override_rows(request, tenant_id).get(role.upper())
    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None:
        if existing is not None:
            return repo.update_custom_role(
                tenant_id=tenant_id,
                role_name=role,
                description=description,
                permissions=permissions,
                allowed_layers=layers,
                resource_scopes={},
                is_hidden=hidden,
            )
        return repo.create_custom_role(
            tenant_id=tenant_id,
            name=role,
            description=description,
            permissions=permissions,
            allowed_layers=layers,
            resource_scopes={},
            is_override=True,
            is_hidden=hidden,
        )
    now_iso = datetime.now(timezone.utc).isoformat()
    record = {
        "id": (existing or {}).get("id") or str(uuid.uuid4()),
        "role": role,
        "description": description,
        "base_role": None,
        "permissions": permissions,
        "layers": layers,
        "resource_scopes": {},
        "is_system": False,
        "is_override": True,
        "is_hidden": hidden,
        "created_at": (existing or {}).get("created_at") or now_iso,
        "updated_at": now_iso,
    }
    _mem_tenant_custom_roles(request, tenant_id)[role.lower()] = record
    return record


def _builtin_role_in_use(request: Request, principal: AuthenticatedPrincipal, role: str) -> str | None:
    """Why a built-in role cannot be removed from the organisation, or None when nobody holds or awaits it."""
    assert principal.tenant_id is not None
    for inv in list_org_invitations(request=request, principal=principal)["items"]:
        if inv.get("status") == "PENDING" and any(r.lower() == role.lower() for r in inv.get("roles", [])):
            return "Cannot remove this role while a pending invitation uses it. Revoke the invitation first."
    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None:
        held = repo.count_role_assignments(principal.tenant_id, role) > 0
    else:
        users = _mem_tenant_users(request, principal.tenant_id).values()
        held = any(any(r.lower() == role.lower() for r in u["roles"]) for u in users)
    return "Cannot remove this role while it is assigned to one or more members." if held else None


def _actor_is_org_admin(principal: AuthenticatedPrincipal) -> bool:
    return CanonicalRole.SUPER_ADMIN in principal.roles or (
        CanonicalRole.TENANT_ADMIN in principal.roles
        and CanonicalRole.TENANT_ADMIN.value in {r.upper() for r in principal.raw_roles}
    )


def _is_admin_role_name(name: str) -> bool:
    try:
        return normalize_role(name) == CanonicalRole.TENANT_ADMIN
    except ValueError:
        return False


def _role_permission_codes(request: Request, tenant_id: str, role_name: str) -> set[str]:
    """Concrete permission codes a built-in or custom role grants (wildcards expanded)."""
    custom = {r["role"].lower(): r for r in _get_custom_roles_for_tenant(request, tenant_id)}
    rec = custom.get(role_name.lower())
    if rec is not None:
        return {str(p).strip().lower() for p in rec.get("permissions") or []}
    try:
        perms = ROLE_PERMISSIONS.get(normalize_role(role_name), set())
    except ValueError:
        return set()
    codes = {p for p in perms if "*" not in p and not p.startswith("platform:")}
    codes.update(expand_permission_wildcards([p for p in perms if "*" in p]))
    return codes


def _assert_actor_may_grant(
    request: Request,
    principal: AuthenticatedPrincipal,
    *,
    permissions: list[str] | None = None,
    role_names: list[str] | None = None,
) -> None:
    """A member who is not an Organisation Admin can only hand out permissions they hold themselves."""
    if _actor_is_org_admin(principal):
        return
    assert principal.tenant_id is not None
    if any(_is_admin_role_name(r) for r in role_names or []):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only an Organisation Admin can assign the Organisation Admin role.",
        )
    wanted = {str(p).strip().lower() for p in permissions or []}
    for role in role_names or []:
        wanted |= _role_permission_codes(request, principal.tenant_id, role)
    held = set(org_granted_permissions(request, principal))
    missing = sorted(c for c in wanted if not check_permission_match(held, c))
    if missing:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You can only grant permissions you hold yourself. Not held: " + ", ".join(missing[:12]),
        )


def _assert_actor_may_manage_member(principal: AuthenticatedPrincipal, record: dict[str, Any] | None) -> None:
    """Only an Organisation Admin may change, suspend or remove another Organisation Admin."""
    if record is None or _actor_is_org_admin(principal):
        return
    if any(_is_admin_role_name(str(r)) for r in record.get("roles") or []):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only an Organisation Admin can change or remove another Organisation Admin.",
        )


def _assert_roles_exist_for_tenant(
    request: Request,
    tenant_id: str,
    role_names: list[str],
    principal: AuthenticatedPrincipal,
) -> list[str]:
    """Resolve role names for this organisation and authorise assigning them (shared assignment matrix)."""
    builtin_names = {r.value for r in TENANT_ROLES}
    custom_roles = {r["role"].lower(): r["role"] for r in _get_custom_roles_for_tenant(request, tenant_id)}
    missing = [r for r in role_names if r not in builtin_names and r.lower() not in custom_roles]
    if missing:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Unknown role(s) for this organisation: {', '.join(missing)}.",
        )
    removed = [
        r
        for r in role_names
        if (_builtin_override_rows(request, tenant_id).get(r.upper()) or {}).get("is_hidden")
    ]
    if removed:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Role(s) removed from this organisation: {', '.join(removed)}. Restore them in Roles & Permissions first.",
        )
    resolved = [custom_roles[r.lower()] if r.lower() in custom_roles else r for r in role_names]
    _assert_actor_may_grant(request, principal, role_names=resolved)
    decision = check_role_assignment(
        requester_is_super_admin=CanonicalRole.SUPER_ADMIN in principal.roles,
        requester_tenant_id=principal.tenant_id,
        target_user_tenant_id=tenant_id,
        roles=[
            # Built-in tenant roles are shared by every organisation; custom roles belong to this one.
            RoleRef(name=r, scope=RoleScope.TENANT.value, tenant_id=None if r in builtin_names else tenant_id)
            for r in resolved
        ],
    )
    if not decision.allowed:
        code = status.HTTP_404_NOT_FOUND if decision.denial == Denial.CROSS_TENANT else status.HTTP_403_FORBIDDEN
        raise HTTPException(status_code=code, detail=decision.message)
    return resolved


def _resolve_role_default_layers(
    request: Request,
    tenant_id: str,
    role_names: list[str],
    licensed_layers: list[str],
) -> list[str]:
    """Infer licensed default layers from assigned built-in or custom roles."""
    licensed_set = set(licensed_layers)
    custom_map = {r["role"].lower(): list(r.get("layers", [])) for r in _get_custom_roles_for_tenant(request, tenant_id)}
    inferred: set[str] = set()
    for role_name in role_names:
        if role_name.lower() in custom_map:
            inferred.update(custom_map[role_name.lower()])
            continue
        try:
            canon = CanonicalRole(role_name)
        except ValueError:
            canon = None
        if canon is not None and canon in _ROLE_METADATA:
            inferred.update(_ROLE_METADATA[canon][1])
    ordered = ["LAYER_1", "LAYER_2", "LAYER_3", "LAYER_4", "LAYER_5", "OBSERVABILITY"]
    resolved = [layer for layer in ordered if layer in inferred and layer in licensed_set]
    if resolved:
        return resolved
    return ["LAYER_1"] if "LAYER_1" in licensed_set else licensed_layers[:1]


def _assert_assignable_permissions(request: Request, permissions: list[str] | None) -> None:
    """Reject wildcard, platform, and unknown permission codes in custom roles (anti-escalation).

    Known codes = every code declared by a registered subdomain manifest, plus built-in role codes. Unknown codes
    are rejected only once every layer has registered a manifest; before that a code may belong to a
    subdomain that has not registered yet, so only wildcard and platform codes are rejected.
    """
    if not permissions:
        return
    complete, registry_codes = registry_coverage(request)
    bad = invalid_custom_role_permissions(permissions, extra_known=registry_codes | SECRET_PERMISSION_CODES, known_only=complete)
    if bad:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Permission codes not assignable to a custom role: {', '.join(sorted(set(bad))[:20])}",
        )


def _assert_codes_known_for_layers(request: Request, permissions: list[str] | None, layers: list[str] | None) -> None:
    """A role limited to layers that have all registered their permissions may only use codes those layers declare.

    This closes the gap left by the looser check above: a typo such as "porject:update" would otherwise save a role
    that silently does nothing. Roles that include a layer which has not registered yet are not checked here.
    """
    if not permissions or not layers or set(layers) <= {"LAYER_1"}:
        return  # no layer was chosen (LAYER_1 is the default): nothing to judge the codes against
    registered = {m["subdomain"]["layer_code"] for m in registered_manifests(request)}
    if not set(layers) <= registered:
        return
    _, codes = registry_coverage(request)
    bad = invalid_custom_role_permissions(permissions, extra_known=codes | SECRET_PERMISSION_CODES, known_only=True)
    if bad:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Permission codes that {', '.join(sorted(set(layers)))} does not offer: {', '.join(sorted(set(bad))[:20])}",
        )


def _assert_layers_licensed(requested_layers: list[str], licensed_layers: list[str]) -> None:
    licensed_set = set(licensed_layers)
    disallowed = [layer for layer in requested_layers if layer not in licensed_set]
    if disallowed:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Organisation is not licensed for layer(s): {', '.join(disallowed)}.",
        )


def _get_security_settings_dict(request: Request, tenant_id: str) -> dict[str, Any]:
    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None:
        return repo.get_security_settings(tenant_id)
    store: dict[str, dict[str, Any]] = request.app.state.org_settings_store
    return store.setdefault(
        tenant_id,
        {
            "tenant_id": tenant_id,
            "enforce_totp_mfa": False,
            "session_timeout_minutes": 60,
            "auth_mode": "OIDC_TOTP",
            "saml_idp_entity_id": None,
            "saml_sso_url": None,
            "allowed_email_domains": [],
        },
    )


def _assert_email_domain_allowed(email: str, settings: dict[str, Any]) -> None:
    allowed = settings.get("allowed_email_domains") or []
    if not allowed:
        return
    domain = email.rsplit("@", 1)[-1].lower()
    if domain not in allowed:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Email domain '{domain}' is outside organisation allowed domains.",
        )


_NAME_BAD_CHARS = set('<>"$%&!#?][}{@)(+;:*~/\\|^=')


def _assert_person_name_ok(*names: str | None) -> None:
    """Refuse names the identity provider would reject, so the admin sees a clear 422, not a 502."""
    for n in names:
        if n and any(ch in _NAME_BAD_CHARS for ch in n.lstrip("'")):
            raise HTTPException(
                status_code=422,
                detail="Names cannot contain special characters such as = + @ < > \" ( ) ; : / \\.",
            )


def _sync_keycloak_user_or_502(
    request: Request,
    *,
    email: str,
    first_name: str,
    last_name: str,
    enabled: bool = True,
    password: str | None = None,
    temporary_password: bool = False,
) -> dict[str, Any]:
    """Provision a new Keycloak user, or link (never modify) an existing one.

    Organisation Admins must not be able to reset the password, rename, or re-enable an identity that
    already exists, because that identity may belong to another organisation or to the platform itself.
    """
    _assert_person_name_ok(first_name, last_name)
    try:
        return request.app.state.keycloak_sync.upsert_user(
            email=email,
            first_name=first_name,
            last_name=last_name,
            enabled=enabled,
            password=password,
            temporary_password=temporary_password,
            update_existing=False,
        )
    except KeycloakAccountExistsError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Identity provider user sync failed: {exc}",
        ) from exc


def _find_org_user(request: Request, tenant_id: str, user_id: str) -> dict[str, Any] | None:
    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None:
        return next((u for u in repo.list_users(tenant_id) if str(u.get("id")) == user_id), None)
    return _mem_tenant_users(request, tenant_id).get(user_id)


def _is_self(record: dict[str, Any] | None, principal: AuthenticatedPrincipal, user_id: str) -> bool:
    """True when the target member record is the signed-in admin (record id, Keycloak sub, or email)."""
    if user_id == principal.user_id:
        return True
    if record is None:
        return False
    if record.get("keycloak_user_id") and str(record["keycloak_user_id"]) == principal.user_id:
        return True
    return bool(principal.email and str(record.get("email", "")).lower() == principal.email.lower())


def _has_other_active_memberships(request: Request, tenant_id: str, record: dict[str, Any]) -> bool:
    """Whether this identity is an active member of any other organisation."""
    email = str(record.get("email") or "").lower()
    kc_id = str(record.get("keycloak_user_id") or "")
    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None:
        memberships = repo.resolve_active_memberships_by_identity(
            keycloak_user_id=kc_id, email=email, email_verified=bool(email)
        )
        return any(str(m.get("tenant_id")) != tenant_id for m in memberships)
    all_users: dict[str, dict[str, dict[str, Any]]] = getattr(request.app.state, "org_user_store", {})
    return any(
        str(u.get("email", "")).lower() == email and u.get("status") == "ACTIVE"
        for tid, members in all_users.items()
        if tid != tenant_id
        for u in members.values()
    )


def _restore_identity_removed_by_org(request: Request, principal: AuthenticatedPrincipal, email_lower: str) -> None:
    """Re-enable a login that was disabled when *this* organisation removed the member.

    Existing identities are otherwise never modified by an Organisation Admin, so without this a removed
    member who is added or invited again could not sign in.
    """
    assert principal.tenant_id is not None
    kc = request.app.state.keycloak_sync
    find_user = getattr(kc, "find_user", None)
    if not callable(find_user):
        return
    try:
        account = find_user(email_lower)
        if account is None or account.get("enabled", True):
            return
        removed = get_org_audit_log(request=request, action="ORG_USER_DELETED", limit=None, principal=principal)["items"]
        if not any(str((e.get("payload") or {}).get("email", "")).lower() == email_lower for e in removed):
            return
        record = {"email": email_lower, "keycloak_user_id": account["id"]}
        if _has_other_active_memberships(request, principal.tenant_id, record):
            return
        kc.set_user_enabled(account["id"], True, email=email_lower)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Identity provider user sync failed: {exc}",
        ) from exc


def _assert_not_already_member(request: Request, tenant_id: str, email_lower: str) -> None:
    repo = getattr(request.app.state, "org_repo", None)
    users = repo.list_users(tenant_id, search=email_lower) if repo is not None else _mem_tenant_users(request, tenant_id).values()
    if any(str(u.get("email", "")).lower() == email_lower for u in users):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"User '{email_lower}' is already a member of this organisation. Edit their roles in Members.",
        )


def _build_usage_and_cost_rows(
    request: Request,
    tenant_id: str,
    profile: dict[str, Any],
    period_month: str,
) -> list[dict[str, Any]]:
    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None:
        rows = repo.get_usage_snapshots(tenant_id, period_month)
        if rows:
            return rows
    else:
        custom = request.app.state.org_usage_store.get((tenant_id, period_month))
        if custom:
            return custom

    # Default baseline telemetry snapshot anchored to active users & licensed layers
    user_count = int(profile.get("user_count", 0))
    return [
        {
            "layer_code": code,
            "active_users": user_count if code == "LAYER_1" else 0,
            "active_agents": 0,
            "active_bi_dashboards": 0,
            "workflow_runs": 0,
            "tokens_consumed": 0,
            "storage_used_gb": 0.0,
            "llm_cost_usd": 0.0,
            "infra_cost_usd": 0.0,
            "integration_cost_usd": 0.0,
        }
        for code in profile.get("allowed_layers", ["LAYER_1"])
    ]


def _sync_org_langfuse_state(
    request: Request,
    tenant_id: str,
    tenant_name: str,
    *,
    extra_members: list[dict[str, Any]] | None = None,
    user_passwords: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Sync the organisation, its Agento projects, and active members into Langfuse."""
    repo = getattr(request.app.state, "org_repo", None)
    members_raw = repo.list_users(tenant_id) if repo is not None else list(_mem_tenant_users(request, tenant_id).values())
    members: list[dict[str, Any]] = []
    seen_emails: set[str] = set()
    for m in members_raw:
        if str(m.get("status", "ACTIVE")).upper() != "ACTIVE":
            continue
        em = str(m.get("email") or "").strip().lower()
        if not em or em in seen_emails:
            continue
        seen_emails.add(em)
        full_name = f"{m.get('first_name') or ''} {m.get('last_name') or ''}".strip() or em.split("@")[0]
        members.append({"email": em, "name": full_name, "roles": list(m.get("roles") or [])})
    for m in extra_members or []:
        em = str(m.get("email") or "").strip().lower()
        if em and em not in seen_emails:
            seen_emails.add(em)
            members.append(m)
    return sync_tenant_to_langfuse(
        tenant_id=tenant_id,
        tenant_name=tenant_name,
        members=members,
        user_passwords=user_passwords,
    )


_OBS_CACHE_SECONDS = 300


def _observability_url_for(request: Request, principal: AuthenticatedPrincipal, profile: dict[str, Any]) -> str:
    """The organisation's Observability link, without making the page wait for it.

    Looking it up means a call to the Observability service, which can take seconds or time out. The answer is
    remembered for a few minutes and refreshed in the background, so opening the console never waits on it.
    """
    tenant_id = str(principal.tenant_id)
    cache: dict[str, dict[str, Any]] = request.app.state.__dict__.setdefault("obs_url_cache", {})
    entry = cache.get(tenant_id)
    now = time.time()
    if entry is not None and now - entry["at"] < _OBS_CACHE_SECONDS:
        return str(entry["url"])
    if getattr(request.app.state, "org_repo", None) is None:
        return _OBSERVABILITY_URL
    if entry is None or not entry.get("running"):
        cache[tenant_id] = {"at": entry["at"] if entry else 0.0, "url": entry["url"] if entry else _OBSERVABILITY_URL, "running": True}
        name = profile["name"]
        member = {"email": principal.email or "", "name": (principal.email or "Admin").split("@")[0], "roles": [r.value for r in principal.roles]}

        def refresh() -> None:
            url = cache[tenant_id]["url"]
            try:
                state = _sync_org_langfuse_state(request, tenant_id, name, extra_members=[member])
                if state.get("connected") and state.get("organization", {}).get("default_project_url"):
                    url = str(state["organization"]["default_project_url"])
            except Exception:  # noqa: BLE001
                pass
            cache[tenant_id] = {"at": time.time(), "url": url, "running": False}

        threading.Thread(target=refresh, daemon=True, name="obs-url-refresh").start()
    return str(cache[tenant_id]["url"])


@router.get("/profile")
def get_org_profile(
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_org_permission(console_access=True)),
) -> dict[str, Any]:
    """Return the organisation's 5-layer + Observability entitlements and quotas."""
    assert principal.tenant_id is not None
    profile = _get_tenant_profile(request, principal.tenant_id)
    obs_url = _observability_url_for(request, principal, profile)
    return {
        "tenant_id": profile["tenant_id"],
        "name": profile["name"],
        "slug": profile["slug"],
        "industry": profile["industry"],
        "region": profile["region"],
        "status": profile["status"],
        "layers": profile["layers"],
        "allowed_layers": profile["allowed_layers"],
        "quotas": profile["quotas"],
        "observability_url": obs_url,
        "user_count": profile["user_count"],
    }


@router.get("/observability")
def get_org_observability(
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_org_permission("observability:traces:read")),
) -> dict[str, Any]:
    """Return auto-synced Langfuse organisation, projects, API keys, and Keycloak SSO details."""
    assert principal.tenant_id is not None
    profile = _get_tenant_profile(request, principal.tenant_id)
    return _sync_org_langfuse_state(
        request,
        principal.tenant_id,
        profile["name"],
        extra_members=[
            {
                "email": principal.email or "",
                "name": (principal.email or "Admin").split("@")[0],
                "roles": [r.value for r in principal.roles],
            }
        ],
    )


@router.post("/observability/sync")
def sync_org_observability(
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_org_permission("observability:console:launch")),
) -> dict[str, Any]:
    """Explicitly re-sync the organisation, projects, and Keycloak-backed users to Langfuse."""
    assert principal.tenant_id is not None
    profile = _get_tenant_profile(request, principal.tenant_id)
    result = _sync_org_langfuse_state(
        request,
        principal.tenant_id,
        profile["name"],
        extra_members=[
            {
                "email": principal.email or "",
                "name": (principal.email or "Admin").split("@")[0],
                "roles": [r.value for r in principal.roles],
            }
        ],
    )
    request.app.state.audit_ledger.append(
        actor_id=principal.user_id,
        action="OBSERVABILITY_LANGFUSE_SYNCED",
        tenant_id=principal.tenant_id,
        payload={"connected": result.get("connected"), "project_count": len(result.get("projects", []))},
    )
    return result


def _build_usage_history(
    request: Request,
    tenant_id: str,
    current_month: str,
    current_rows: list[dict[str, Any]],
    months: int = 6,
) -> list[dict[str, Any]]:
    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None:
        history = repo.get_usage_history(tenant_id, months=months, up_to_month=current_month)
        if history:
            return history
    else:
        store: dict[tuple[str, str], list[dict[str, Any]]] = getattr(request.app.state, "org_usage_store", {})
        grouped: list[dict[str, Any]] = []
        for (tid, pm), rows in store.items():
            if tid != tenant_id or pm > current_month:
                continue
            llm = round(sum(float(r.get("llm_cost_usd", 0.0)) for r in rows), 4)
            infra = round(sum(float(r.get("infra_cost_usd", 0.0)) for r in rows), 4)
            integ = round(sum(float(r.get("integration_cost_usd", 0.0)) for r in rows), 4)
            grouped.append(
                {
                    "period_month": pm,
                    "tokens_consumed": sum(int(r.get("tokens_consumed", 0)) for r in rows),
                    "workflow_runs": sum(int(r.get("workflow_runs", 0)) for r in rows),
                    "llm_cost_usd": llm,
                    "infra_cost_usd": infra,
                    "integration_cost_usd": integ,
                    "total_cost_usd": round(llm + infra + integ, 4),
                }
            )
        if grouped:
            grouped.sort(key=lambda item: item["period_month"])
            return grouped[-months:]

    llm = round(sum(float(r.get("llm_cost_usd", 0.0)) for r in current_rows), 4)
    infra = round(sum(float(r.get("infra_cost_usd", 0.0)) for r in current_rows), 4)
    integ = round(sum(float(r.get("integration_cost_usd", 0.0)) for r in current_rows), 4)
    return [
        {
            "period_month": current_month,
            "tokens_consumed": sum(int(r.get("tokens_consumed", 0)) for r in current_rows),
            "workflow_runs": sum(int(r.get("workflow_runs", 0)) for r in current_rows),
            "llm_cost_usd": llm,
            "infra_cost_usd": infra,
            "integration_cost_usd": integ,
            "total_cost_usd": round(llm + infra + integ, 4),
        }
    ]


@router.get("/dashboard")
def get_org_dashboard(
    request: Request,
    period_month: str | None = Query(default=None, pattern=r"^\d{4}-\d{2}$"),
    principal: AuthenticatedPrincipal = Depends(require_org_permission("dashboard:read")),
) -> dict[str, Any]:
    """Return aggregated executive dashboard metrics for the Organisation Admin."""
    assert principal.tenant_id is not None
    tenant_id = principal.tenant_id
    month = period_month or datetime.now(timezone.utc).strftime("%Y-%m")

    profile = _get_tenant_profile(request, tenant_id)
    users = list_org_users(request=request, search=None, principal=principal)["items"]
    roles_catalog = list_org_roles(request=request, principal=principal)["items"]
    invitations = list_org_invitations(request=request, principal=principal)["items"]
    settings = _get_security_settings_dict(request, tenant_id)
    mfa_status = get_org_mfa_status(request=request, principal=principal)
    smtp_settings = _get_smtp_dict(request, tenant_id, include_secret=False)
    chain_status = verify_org_audit_chain(request=request, principal=principal)
    recent_audit = get_org_audit_log(request=request, action=None, limit=10, principal=principal)["items"][:10]

    rows = _build_usage_and_cost_rows(request, tenant_id, profile, month)
    history = _build_usage_history(request, tenant_id, month, rows, months=6)

    active_users = sum(1 for u in users if u.get("status") == "ACTIVE")
    suspended_users = sum(1 for u in users if u.get("status") == "SUSPENDED")
    mfa_enrolled_users = sum(1 for u in users if u.get("mfa_enabled"))
    mfa_adoption_pct = round((mfa_enrolled_users / len(users)) * 100, 1) if users else 0.0

    inv_counts = {"PENDING": 0, "ACCEPTED": 0, "REVOKED": 0, "EXPIRED": 0}
    for inv in invitations:
        st = str(inv.get("status", "PENDING")).upper()
        inv_counts[st] = inv_counts.get(st, 0) + 1

    role_counts: dict[str, int] = {str(r["role"]): 0 for r in roles_catalog}
    layer_member_counts: dict[str, int] = {code: 0 for code in profile.get("allowed_layers", ["LAYER_1"])}
    for u in users:
        for rname in u.get("roles") or []:
            role_counts[rname] = role_counts.get(rname, 0) + 1
        for lcode in u.get("allowed_layers") or []:
            layer_member_counts[lcode] = layer_member_counts.get(lcode, 0) + 1

    role_distribution = [
        {
            "role": r["role"],
            "is_system": r.get("is_system", True) is not False,
            "member_count": role_counts.get(str(r["role"]), 0),
        }
        for r in roles_catalog
    ]

    quotas = profile["quotas"]
    llm_cost = round(sum(float(r["llm_cost_usd"]) for r in rows), 4)
    infra_cost = round(sum(float(r["infra_cost_usd"]) for r in rows), 4)
    integration_cost = round(sum(float(r["integration_cost_usd"]) for r in rows), 4)
    total_cost = round(llm_cost + infra_cost + integration_cost, 4)

    return {
        "tenant_id": tenant_id,
        "period_month": month,
        "profile": {
            "tenant_id": profile["tenant_id"],
            "name": profile["name"],
            "slug": profile["slug"],
            "industry": profile["industry"],
            "region": profile["region"],
            "status": profile["status"],
            "allowed_layers": profile["allowed_layers"],
            "quotas": quotas,
            "observability_url": _OBSERVABILITY_URL,
            "user_count": len(users),
        },
        "workforce": {
            "total_members": len(users),
            "active_members": active_users,
            "suspended_members": suspended_users,
            "mfa_enrolled_members": mfa_enrolled_users,
            "mfa_adoption_pct": mfa_adoption_pct,
            "custom_roles_count": sum(1 for r in roles_catalog if r.get("is_system") is False),
            "system_roles_count": sum(1 for r in roles_catalog if r.get("is_system", True) is not False),
            "invitations": inv_counts,
            "role_distribution": role_distribution,
            "layer_member_counts": layer_member_counts,
        },
        "usage": {
            "tokens_consumed": sum(int(r["tokens_consumed"]) for r in rows),
            "monthly_token_cap": quotas["monthly_token_cap"],
            "active_agents": sum(int(r["active_agents"]) for r in rows),
            "max_agents": quotas["max_agents"],
            "active_bi_dashboards": sum(int(r["active_bi_dashboards"]) for r in rows),
            "max_bi_dashboards": quotas["max_bi_dashboards"],
            "workflow_runs": sum(int(r["workflow_runs"]) for r in rows),
            "max_concurrent_workflows": quotas["max_concurrent_workflows"],
            "storage_used_gb": round(sum(float(r["storage_used_gb"]) for r in rows), 2),
            "max_storage_gb": quotas["max_storage_gb"],
            "layers": rows,
        },
        "cost": {
            "total_cost_usd": total_cost,
            "llm_cost_usd": llm_cost,
            "infra_cost_usd": infra_cost,
            "integration_cost_usd": integration_cost,
            "by_layer": rows,
        },
        "history": history,
        "security_posture": {
            "enforce_totp_mfa": bool(settings.get("enforce_totp_mfa", False)),
            "admin_mfa_enrolled": bool(mfa_status.get("enrolled", False)),
            "auth_mode": settings.get("auth_mode", "OIDC_TOTP"),
            "domain_restriction_enabled": len(settings.get("allowed_email_domains") or []) > 0,
            "allowed_email_domains": settings.get("allowed_email_domains") or [],
            "session_timeout_minutes": int(settings.get("session_timeout_minutes", 60)),
            "smtp_enabled": bool(smtp_settings.get("enabled", False)),
            "audit_chain_verified": bool(chain_status.get("verified", True)),
            "audit_records_checked": int(chain_status.get("tenant_records_checked", 0)),
        },
        "recent_audit": recent_audit,
    }


@router.get("/permissions-catalog")
def get_org_permissions_catalog(
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_org_permission("role:read")),
) -> dict[str, Any]:
    """Return the authoritative 5-Layer + Observability CRUDX permission matrix."""
    assert principal.tenant_id is not None
    profile = _get_tenant_profile(request, principal.tenant_id)
    licensed = set(profile.get("allowed_layers", ["LAYER_1"]))
    return {"layers": build_layer_catalog(request, licensed)}


@router.get("/resources-catalog")
def get_org_resources_catalog(
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_org_permission("role:read")),
) -> dict[str, Any]:
    """Return selectable Layer 2-5 resources (Workflows, Projects, KBs, Use Cases, Tools) for Role Wizard."""
    assert principal.tenant_id is not None
    has_db = getattr(request.app.state, "db_engine", None) is not None
    return OrgResourceCatalogClient().fetch_catalog(
        principal.tenant_id,
        allow_local_db=has_db,
        admin_email=principal.email,
    )


@router.get("/roles")
def list_org_roles(
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_org_permission("role:read")),
) -> dict[str, Any]:
    """Return the 8 canonical built-in tenant roles plus any custom roles created for this tenant."""
    assert principal.tenant_id is not None
    items: list[dict[str, Any]] = []
    overrides = _builtin_override_rows(request, principal.tenant_id)
    hidden: list[str] = []
    for role in sorted(_ROLE_METADATA.keys(), key=lambda r: r.value):
        desc, layers = _ROLE_METADATA[role]
        perms = sorted(ROLE_PERMISSIONS.get(role, set()))
        override = overrides.get(role.value)
        if override is not None and override.get("is_hidden"):
            hidden.append(role.value)
            continue
        if override is not None:
            desc = str(override.get("description") or desc)
            layers = list(override.get("layers") or layers)
            perms = sorted(override.get("permissions") or [])
        items.append(
            {
                "role": role.value,
                "description": desc,
                "layers": layers,
                "permissions": perms,
                "is_system": True,
                "customized": override is not None,
                "protected": role == CanonicalRole.TENANT_ADMIN,
                "editable_permissions": sorted(expand_permission_wildcards(perms)),
            }
        )
    custom_items = [r for r in _get_custom_roles_for_tenant(request, principal.tenant_id) if not r.get("is_override")]
    items.extend(custom_items)
    return {"items": items, "total": len(items), "hidden_roles": hidden}


@router.post("/roles", status_code=status.HTTP_201_CREATED)
def create_org_custom_role(
    payload: OrgCustomRoleCreate,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_org_permission("role:create")),
) -> dict[str, Any]:
    """Create a custom Studio-style role with granular permissions inside caller's tenant."""
    assert principal.tenant_id is not None
    if payload.name.strip().upper() in {r.value for r in TENANT_ROLES}:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"'{payload.name}' is a built-in role name. Edit the built-in role instead, or choose another name.",
        )
    if not payload.permissions and not payload.base_role:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Grant at least one permission. A role with no permissions gives its members nothing.",
        )
    _assert_assignable_permissions(request, payload.permissions)
    _assert_actor_may_grant(request, principal, permissions=payload.permissions)
    profile = _get_tenant_profile(request, principal.tenant_id)
    layers = payload.allowed_layers
    # Layers are guessed from the permission names only when the caller did not name any. A caller who asks for
    # exactly one layer (even Portal) gets exactly that layer.
    if "allowed_layers" not in payload.model_fields_set and payload.permissions:
        layers = _infer_layers_from_permissions(payload.permissions, profile["allowed_layers"])
    _assert_one_layer(layers)
    _assert_layers_licensed(layers, profile["allowed_layers"])
    _assert_codes_known_for_layers(request, payload.permissions, layers)

    scopes_dict = {
        layer: {res: sel.model_dump() for res, sel in res_map.items()}
        for layer, res_map in payload.resource_scopes.items()
    }
    assert_scopes_name_their_items(scopes_dict)
    assert_resource_scopes_registered(request, scopes_dict)
    permissions = apply_parent_child_rules(request, payload.permissions)
    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None:
        try:
            role_record = repo.create_custom_role(
                tenant_id=principal.tenant_id,
                name=payload.name,
                description=payload.description,
                permissions=permissions,
                allowed_layers=layers,
                base_role=payload.base_role,
                resource_scopes=scopes_dict,
            )
        except FileExistsError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
        # Slow (seconds) and not needed for the answer: run it after the response is on its way.
        def _bg_sync(tenant_id: str = principal.tenant_id, tenant_name: str = profile["name"]) -> None:
            try:
                _sync_org_langfuse_state(request, tenant_id, tenant_name)
            except Exception:  # noqa: BLE001
                pass

        threading.Thread(target=_bg_sync, daemon=True).start()
    else:
        store = _mem_tenant_custom_roles(request, principal.tenant_id)
        if any(r["role"].lower() == payload.name.lower() for r in store.values()):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Custom role '{payload.name}' already exists in this organisation.",
            )
        now_iso = datetime.now(timezone.utc).isoformat()
        role_record = {
            "id": str(uuid.uuid4()),
            "role": payload.name,
            "description": payload.description,
            "base_role": payload.base_role,
            "permissions": permissions,
            "layers": layers,
            "resource_scopes": scopes_dict,
            "is_system": False,
            "created_at": now_iso,
            "updated_at": now_iso,
        }
        store[payload.name.lower()] = role_record

    audit_entry = request.app.state.audit_ledger.append(
        actor_id=principal.user_id,
        action="ORG_ROLE_CREATED",
        tenant_id=principal.tenant_id,
        payload={
            "role": role_record["role"],
            "permissions": role_record["permissions"],
            "layers": role_record["layers"],
            "resource_scopes": role_record.get("resource_scopes") or {},
        },
    )
    return {"role": role_record, "audit_hash": audit_entry.record_hash}


@router.patch("/roles/{role_name}")
def update_org_custom_role(
    role_name: str,
    payload: OrgCustomRoleUpdate,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_org_permission("role:update")),
) -> dict[str, Any]:
    """Update permissions or description on a custom tenant role, or this organisation's version of a built-in role."""
    assert principal.tenant_id is not None
    if role_name.upper() in {r.value for r in TENANT_ROLES}:
        return _edit_builtin_role(role_name.upper(), payload, request, principal)
    _assert_assignable_permissions(request, payload.permissions)
    _assert_actor_may_grant(request, principal, permissions=payload.permissions)
    profile = _get_tenant_profile(request, principal.tenant_id)
    current = next(
        (r for r in _get_custom_roles_for_tenant(request, principal.tenant_id) if str(r["role"]).lower() == role_name.lower()),
        None,
    )
    current_layers = [str(l) for l in (current or {}).get("layers", [])]
    next_layers = payload.allowed_layers
    if next_layers is not None:
        _assert_layers_licensed(next_layers, profile["allowed_layers"])
    elif payload.permissions is not None:
        # A one-layer role stays in its layer; only an older multi-layer role has its layers guessed again.
        next_layers = current_layers if len(current_layers) == 1 else _infer_layers_from_permissions(payload.permissions, profile["allowed_layers"])
    if next_layers is not None and len(set(next_layers)) != 1:
        # An older role that already spans several layers may be edited within those layers, never widened.
        if not (len(current_layers) > 1 and set(next_layers) <= set(current_layers)):
            _assert_one_layer(next_layers)
    _assert_codes_known_for_layers(request, payload.permissions, next_layers)

    scopes_dict = (
        {
            layer: {res: sel.model_dump() for res, sel in res_map.items()}
            for layer, res_map in payload.resource_scopes.items()
        }
        if payload.resource_scopes is not None
        else None
    )
    if scopes_dict is not None:
        assert_scopes_name_their_items(scopes_dict)
        assert_resource_scopes_registered(request, scopes_dict)
    permissions = apply_parent_child_rules(request, payload.permissions) if payload.permissions is not None else None
    # Omitted base_role keeps the current one; an explicit null clears it ("" tells the store to).
    next_base = payload.base_role
    if next_base is None and "base_role" in payload.model_fields_set:
        next_base = ""
    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None:
        updated = repo.update_custom_role(
            tenant_id=principal.tenant_id,
            role_name=role_name,
            description=payload.description,
            permissions=permissions,
            allowed_layers=next_layers,
            base_role=next_base,
            resource_scopes=scopes_dict,
        )
        if updated is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Custom role not found.")
    else:
        store = _mem_tenant_custom_roles(request, principal.tenant_id)
        existing = store.get(role_name.lower())
        if existing is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Custom role not found.")
        if payload.description is not None:
            existing["description"] = payload.description
        if next_base is not None:
            existing["base_role"] = next_base or None
        if permissions is not None:
            existing["permissions"] = permissions
        if next_layers is not None:
            existing["layers"] = next_layers
        if scopes_dict is not None:
            existing["resource_scopes"] = scopes_dict
        existing["updated_at"] = datetime.now(timezone.utc).isoformat()
        updated = existing

    audit_entry = request.app.state.audit_ledger.append(
        actor_id=principal.user_id,
        action="ORG_ROLE_UPDATED",
        tenant_id=principal.tenant_id,
        payload={
            "role": updated["role"],
            "permissions": updated["permissions"],
            "layers": updated["layers"],
            "resource_scopes": updated.get("resource_scopes") or {},
        },
    )
    return {"role": updated, "audit_hash": audit_entry.record_hash}


def _assert_builtin_editable(role: str) -> None:
    if _is_admin_role_name(role):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="The Organisation Admin role cannot be edited or removed, so the organisation cannot lock itself out.",
        )


def _edit_builtin_role(
    role: str,
    payload: OrgCustomRoleUpdate,
    request: Request,
    principal: AuthenticatedPrincipal,
) -> dict[str, Any]:
    """Save this organisation's version of a built-in role. Other organisations keep the default."""
    assert principal.tenant_id is not None
    _assert_builtin_editable(role)
    current = next((r for r in list_org_roles(request=request, principal=principal)["items"] if r["role"] == role), None)
    if current is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Role not found or removed from this organisation.")
    permissions = payload.permissions
    if permissions is None:
        permissions = expand_permission_wildcards(current["permissions"])
    _assert_assignable_permissions(request, permissions)
    _assert_actor_may_grant(request, principal, permissions=permissions)
    profile = _get_tenant_profile(request, principal.tenant_id)
    layers = payload.allowed_layers or _infer_layers_from_permissions(permissions, profile["allowed_layers"])
    _assert_layers_licensed(layers, profile["allowed_layers"])
    permissions = apply_parent_child_rules(request, permissions)
    record = _store_builtin_override(
        request,
        principal.tenant_id,
        role,
        description=payload.description if payload.description is not None else str(current.get("description") or ""),
        permissions=permissions,
        layers=layers,
        hidden=False,
    )
    audit_entry = request.app.state.audit_ledger.append(
        actor_id=principal.user_id,
        action="ORG_BUILTIN_ROLE_EDITED",
        tenant_id=principal.tenant_id,
        payload={"role": role, "permissions": permissions, "layers": layers},
    )
    return {"role": {**record, "is_system": True, "customized": True}, "audit_hash": audit_entry.record_hash}


def _remove_builtin_role(role: str, request: Request, principal: AuthenticatedPrincipal) -> dict[str, Any]:
    """Hide a built-in role in this organisation. Nobody may hold it or be invited to it."""
    assert principal.tenant_id is not None
    _assert_builtin_editable(role)
    reason = _builtin_role_in_use(request, principal, role)
    if reason:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=reason)
    _store_builtin_override(
        request,
        principal.tenant_id,
        role,
        description="",
        permissions=[],  # fails closed if a member still resolves to it
        layers=["LAYER_1"],
        hidden=True,
    )
    audit_entry = request.app.state.audit_ledger.append(
        actor_id=principal.user_id,
        action="ORG_BUILTIN_ROLE_REMOVED",
        tenant_id=principal.tenant_id,
        payload={"role": role},
    )
    return {"deleted": True, "role": role, "audit_hash": audit_entry.record_hash}


@router.post("/roles/{role_name}/reset")
def reset_org_builtin_role(
    role_name: str,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_org_permission("role:update")),
) -> dict[str, Any]:
    """Undo this organisation's edit of a built-in role, or restore a removed one, back to the default."""
    assert principal.tenant_id is not None
    role = role_name.upper()
    if role not in {r.value for r in TENANT_ROLES}:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Only built-in roles can be reset.")
    if _builtin_override_rows(request, principal.tenant_id).get(role) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="This role is already at its default.")
    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None:
        repo.delete_custom_role(principal.tenant_id, role, ignore_in_use=True)
    else:
        _mem_tenant_custom_roles(request, principal.tenant_id).pop(role.lower(), None)
    audit_entry = request.app.state.audit_ledger.append(
        actor_id=principal.user_id,
        action="ORG_BUILTIN_ROLE_RESET",
        tenant_id=principal.tenant_id,
        payload={"role": role},
    )
    return {"reset": True, "role": role, "audit_hash": audit_entry.record_hash}


@router.delete("/roles/{role_name}")
def delete_org_custom_role(
    role_name: str,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_org_permission("role:delete")),
) -> dict[str, Any]:
    """Delete a custom role if not currently assigned to any member; a built-in role is removed from this organisation."""
    assert principal.tenant_id is not None
    if role_name.upper() in {r.value for r in TENANT_ROLES}:
        return _remove_builtin_role(role_name.upper(), request, principal)

    # A role promised by an open invitation must not vanish before it is accepted.
    pending = list_org_invitations(request=request, principal=principal)["items"]
    if any(
        inv.get("status") == "PENDING" and any(r.lower() == role_name.lower() for r in inv.get("roles", []))
        for inv in pending
    ):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot delete custom role while a pending invitation uses it. Revoke the invitation first.",
        )

    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None:
        outcome = repo.delete_custom_role(principal.tenant_id, role_name)
        if outcome == "not_found":
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Custom role not found.")
        if outcome == "in_use":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Cannot delete custom role while it is assigned to one or more members.",
            )
    else:
        store = _mem_tenant_custom_roles(request, principal.tenant_id)
        if role_name.lower() not in store:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Custom role not found.")
        users = _mem_tenant_users(request, principal.tenant_id).values()
        if any(any(r.lower() == role_name.lower() for r in u["roles"]) for u in users):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Cannot delete custom role while it is assigned to one or more members.",
            )
        del store[role_name.lower()]

    audit_entry = request.app.state.audit_ledger.append(
        actor_id=principal.user_id,
        action="ORG_ROLE_DELETED",
        tenant_id=principal.tenant_id,
        payload={"role": role_name},
    )
    return {"deleted": True, "role": role_name, "audit_hash": audit_entry.record_hash}


class OrgRoleDuplicateRequest(BaseModel):
    """Payload to clone an existing built-in or custom role."""

    new_name: str = Field(..., min_length=2, max_length=64)
    description: str | None = Field(default=None, max_length=255)


@router.post("/roles/{role_name}/duplicate", status_code=status.HTTP_201_CREATED)
def duplicate_org_role(
    role_name: str,
    payload: OrgRoleDuplicateRequest,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_org_permission("role:create")),
) -> dict[str, Any]:
    """Clone an existing built-in or custom role into a new custom role."""
    assert principal.tenant_id is not None
    all_roles = list_org_roles(request=request, principal=principal)["items"]
    source = next((r for r in all_roles if str(r["role"]).lower() == role_name.lower()), None)
    if source is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Source role not found.")
    if len(source.get("layers") or []) > 1 and not _multi_layer_roles_allowed():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="This role spans several layers. Use Split by layer first, then duplicate the role of the layer you need.",
        )
    try:
        create_payload = OrgCustomRoleCreate(
            name=payload.new_name,
            description=payload.description if payload.description is not None else f"Copy of {source['role']}: {source.get('description', '')}".strip()[:255],
            base_role=source["role"] if source.get("is_system") else source.get("base_role"),
            # Built-in roles may hold wildcards; a custom copy gets the concrete codes they cover.
            permissions=expand_permission_wildcards(source.get("permissions") or []),
            allowed_layers=list(source.get("layers") or ["LAYER_1"]),
            resource_scopes=source.get("resource_scopes") or {},
        )
    except ValidationError as exc:
        # A reserved or malformed new name is the caller's mistake: answer 422, not a server error.
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=[{"loc": ["body", "new_name"], "msg": str(e["msg"]).removeprefix("Value error, ")} for e in exc.errors()],
        ) from exc
    return create_org_custom_role(payload=create_payload, request=request, principal=principal)


def _multi_layer_roles_allowed() -> bool:
    """Escape hatch for an organisation that still depends on roles spanning layers (off by default)."""
    return os.getenv("ALLOW_MULTI_LAYER_CUSTOM_ROLES", "").strip().lower() in ("1", "true", "yes", "on")


def _assert_one_layer(layers: list[str] | None) -> None:
    """A custom role belongs to exactly one layer."""
    if _multi_layer_roles_allowed():
        return
    if layers is not None and len(set(layers)) != 1:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="A role belongs to one layer. Create one role per layer instead.",
        )


_LAYER_NAME_SUFFIX = {
    "LAYER_1": "PORTAL",
    "LAYER_2": "BI",
    "LAYER_3": "STUDIO",
    "LAYER_4": "ORCHESTRATOR",
    "LAYER_5": "PRESENTATION",
    "OBSERVABILITY": "OBSERVABILITY",
}


def _layer_permission_codes(request: Request, layer_code: str, licensed: set[str]) -> set[str]:
    """Every permission code one layer offers (the role builder's own list for that layer)."""
    for layer in build_layer_catalog(request, licensed):
        if str(layer["layer_code"]) != layer_code:
            continue
        codes: set[str] = set()
        for module in layer.get("modules", []):
            for op in module.get("operations") or []:
                codes.add(str(op["code"]))
            for spec in (module.get("crudx") or {}).values():
                codes.add(str(spec["code"]))
        return codes
    return set()


def _split_role(request: Request, principal: AuthenticatedPrincipal, source: dict[str, Any], all_roles: list[dict[str, Any]]) -> dict[str, Any]:
    """Create one custom role per layer from `source` (which must span several layers)."""
    layers = [str(l) for l in (source.get("layers") or [])]
    profile = _get_tenant_profile(request, principal.tenant_id)
    licensed = set(profile.get("allowed_layers", ["LAYER_1"]))
    granted = set(expand_permission_wildcards(source.get("permissions") or []))
    existing = {str(r["role"]).lower() for r in all_roles}
    scopes = source.get("resource_scopes") or {}
    created: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    for layer in layers:
        suffix = _LAYER_NAME_SUFFIX.get(layer, layer)
        new_name = f"{source['role']}_{suffix}"[:64]
        if layer not in licensed:
            skipped.append({"layer": layer, "reason": "Layer is not part of your organisation's plan."})
            continue
        perms = sorted(granted & _layer_permission_codes(request, layer, licensed))
        if not perms:
            skipped.append({"layer": layer, "reason": "The role grants nothing in this layer."})
            continue
        if new_name.lower() in existing:
            skipped.append({"layer": layer, "reason": f"A role called {new_name} already exists."})
            continue
        payload = OrgCustomRoleCreate(
            name=new_name,
            description=f"{source['role']}: {suffix.title()} layer only"[:255],
            base_role=source["role"] if source.get("is_system") else source.get("base_role"),
            permissions=perms,
            allowed_layers=[layer],
            resource_scopes={layer: scopes[layer]} if layer in scopes else {},
        )
        try:
            result = create_org_custom_role(payload=payload, request=request, principal=principal)
        except HTTPException as exc:
            skipped.append({"layer": layer, "reason": str(exc.detail)})
            continue
        existing.add(new_name.lower())
        created.append({"role": (result.get("role") or {}).get("role", new_name), "layer": layer, "permissions": len(perms)})
    return {"source": source["role"], "created": created, "skipped": skipped}


@router.post("/roles/{role_name}/split-by-layer", status_code=status.HTTP_201_CREATED)
def split_org_role_by_layer(
    role_name: str,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_org_permission("role:create")),
) -> dict[str, Any]:
    """Make one custom role per layer from a role that spans several layers.

    The original role and every member's assignment stay exactly as they are. The new roles (for example
    AGENT_DEVELOPER_STUDIO) hold only that layer's permissions and item limits, so together they grant what the
    original granted. The admin moves members over when ready and may then remove the original.
    """
    assert principal.tenant_id is not None
    all_roles = list_org_roles(request=request, principal=principal)["items"]
    source = next((r for r in all_roles if str(r["role"]).lower() == role_name.lower()), None)
    if source is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Source role not found.")
    if len(source.get("layers") or []) < 2:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="This role already belongs to a single layer; there is nothing to split."
        )
    return _split_role(request, principal, source, all_roles)


@router.post("/roles/{role_name}/merge-split")
def merge_org_split_roles(
    role_name: str,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_org_permission("role:delete")),
) -> dict[str, Any]:
    """Merge split per-layer custom roles (e.g. TENANT_ADMIN_BI, TENANT_ADMIN_STUDIO) back into `role_name`."""
    assert principal.tenant_id is not None
    all_roles = list_org_roles(request=request, principal=principal)["items"]
    source = next((r for r in all_roles if str(r["role"]).lower() == role_name.lower()), None)
    if source is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Source role not found.")
    if source.get("is_system") is False:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Split and merge are only supported for built-in admin roles.",
        )

    canonical_source = str(source["role"])
    prefix = f"{canonical_source}_".lower()
    split_children = [
        str(r["role"])
        for r in all_roles
        if r.get("is_system") is False
        and str(r.get("base_role") or "").lower() == canonical_source.lower()
        and str(r["role"]).lower().startswith(prefix)
    ]
    if not split_children:
        return {"source": canonical_source, "merged": [], "reassigned_users": 0}

    repo = getattr(request.app.state, "org_repo", None)
    split_lower = {name.lower() for name in split_children}
    reassigned_users = 0

    if repo is not None:
        for u in repo.list_users(principal.tenant_id):
            roles = [str(r) for r in (u.get("roles") or [])]
            if any(r.lower() in split_lower for r in roles):
                remaining = [r for r in roles if r.lower() not in split_lower]
                if not any(r.lower() == canonical_source.lower() for r in remaining):
                    remaining.append(canonical_source)
                repo.update_user(principal.tenant_id, u["id"], roles=remaining)
                reassigned_users += 1
        for child_name in split_children:
            repo.delete_custom_role(principal.tenant_id, child_name, ignore_in_use=True)
    else:
        for u in _mem_tenant_users(request, principal.tenant_id).values():
            roles = [str(r) for r in (u.get("roles") or [])]
            if any(r.lower() in split_lower for r in roles):
                remaining = [r for r in roles if r.lower() not in split_lower]
                if not any(r.lower() == canonical_source.lower() for r in remaining):
                    remaining.append(canonical_source)
                u["roles"] = remaining
                reassigned_users += 1
        store = _mem_tenant_custom_roles(request, principal.tenant_id)
        for child_name in split_children:
            store.pop(child_name.lower(), None)

    request.app.state.audit_ledger.append(
        actor_id=principal.user_id,
        action="ORG_ROLES_MERGED",
        tenant_id=principal.tenant_id,
        payload={"source": canonical_source, "merged": split_children, "reassigned_users": reassigned_users},
    )
    return {"source": canonical_source, "merged": split_children, "reassigned_users": reassigned_users}


# The layer each default role belongs to. The organisation administrator role stays whole (it owns the account).
_DEFAULT_ROLE_LAYER: dict[CanonicalRole, str] = {
    CanonicalRole.BI_ANALYST: "LAYER_2",
    CanonicalRole.BI_VALIDATOR: "LAYER_2",
    CanonicalRole.AGENT_DEVELOPER: "LAYER_3",
    CanonicalRole.PUBLISHER: "LAYER_4",
    CanonicalRole.OPERATOR: "LAYER_4",
    CanonicalRole.APPROVER: "LAYER_5",
    CanonicalRole.VIEWER: "LAYER_1",
}


@router.post("/roles/one-layer-defaults")
def make_default_roles_one_layer(
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_org_permission("role:update")),
) -> dict[str, Any]:
    """Narrow each default role to its own layer, for this organisation only.

    Each role keeps only the permissions it already had in that layer and drops the layers it had besides. Other
    organisations keep the defaults, and every role can be put back with Reset. Members keep their role names, but
    what a role grants becomes smaller where it used to reach several layers.
    """
    assert principal.tenant_id is not None
    profile = _get_tenant_profile(request, principal.tenant_id)
    licensed = set(profile.get("allowed_layers", ["LAYER_1"]))
    current = {r["role"]: r for r in list_org_roles(request=request, principal=principal)["items"] if r.get("is_system")}
    changed: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    for role, layer in _DEFAULT_ROLE_LAYER.items():
        item = current.get(role.value)
        if item is None:
            skipped.append({"role": role.value, "reason": "Removed from this organisation."})
            continue
        if layer not in licensed:
            skipped.append({"role": role.value, "reason": "Its layer is not part of your organisation's plan."})
            continue
        perms = sorted(set(expand_permission_wildcards(item.get("permissions") or [])) & _layer_permission_codes(request, layer, licensed))
        if not perms:
            skipped.append({"role": role.value, "reason": "It grants nothing in its layer."})
            continue
        if item.get("layers") == [layer] and sorted(item.get("editable_permissions") or []) == perms:
            continue  # already done
        _edit_builtin_role(role.value, OrgCustomRoleUpdate(permissions=perms, allowed_layers=[layer]), request, principal)
        changed.append({"role": role.value, "layer": layer, "permissions": len(perms)})
    return {"changed": changed, "skipped": skipped}


@router.get("/roles/{role_name}/users")
def list_org_role_users(
    role_name: str,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_org_permission("role:read", "user:read")),
) -> dict[str, Any]:
    """List organisation members currently assigned to the specified role."""
    assert principal.tenant_id is not None
    users = list_org_users(request=request, search=None, principal=principal)["items"]
    matched = [
        u for u in users
        if any(str(r).lower() == role_name.lower() for r in (u.get("roles") or []))
    ]
    return {"role": role_name, "items": matched, "total": len(matched)}


@router.get("/users")
def list_org_users(
    request: Request,
    search: str | None = Query(default=None, max_length=120),
    principal: AuthenticatedPrincipal = Depends(require_org_permission("user:read")),
) -> dict[str, Any]:
    """List users belonging exclusively to the Organisation Admin's tenant."""
    assert principal.tenant_id is not None
    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None:
        users = repo.list_users(principal.tenant_id, search=search)
        return {"items": users, "total": len(users)}

    users = list(_mem_tenant_users(request, principal.tenant_id).values())
    if search:
        q = search.strip().lower()
        users = [
            u
            for u in users
            if q in u["email"].lower()
            or q in u["first_name"].lower()
            or q in u["last_name"].lower()
        ]
    return {"items": users, "total": len(users)}


@router.post("/users", status_code=status.HTTP_201_CREATED)
def create_org_user(
    payload: OrgUserCreate,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_org_permission("user:create")),
) -> dict[str, Any]:
    """Create a user in PostgreSQL + optional Keycloak sync after validating role & layer gates."""
    assert principal.tenant_id is not None
    profile = _get_tenant_profile(request, principal.tenant_id)
    _assert_layers_licensed(payload.allowed_layers, profile["allowed_layers"])

    settings = _get_security_settings_dict(request, principal.tenant_id)
    email_lower = str(payload.email).lower()
    _assert_email_domain_allowed(email_lower, settings)

    # Validate everything locally before any identity-provider side effects.
    role_names = _assert_roles_exist_for_tenant(request, principal.tenant_id, list(payload.roles), principal)
    _assert_not_already_member(request, principal.tenant_id, email_lower)
    if payload.password:
        validate_password_strength(payload.password, email_lower)

    kc_sync = _sync_keycloak_user_or_502(
        request,
        email=email_lower,
        first_name=payload.first_name,
        last_name=payload.last_name,
        enabled=True,
        password=payload.password,
        temporary_password=payload.must_change_password,
    )
    _restore_identity_removed_by_org(request, principal, email_lower)
    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None:
        try:
            user_record = repo.create_user(
                tenant_id=principal.tenant_id,
                actor_id=principal.user_id,
                email=email_lower,
                first_name=payload.first_name,
                last_name=payload.last_name,
                roles=role_names,
                allowed_layers=payload.allowed_layers,
                mfa_required=payload.mfa_required,
                keycloak_user_id=kc_sync.get("keycloak_user_id"),
                must_change_password=payload.must_change_password,
            )
        except FileExistsError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
        try:
            _sync_org_langfuse_state(
                request,
                principal.tenant_id,
                profile["name"],
                user_passwords={email_lower: payload.password} if payload.password else None,
            )
        except Exception:  # noqa: BLE001
            pass
    else:
        users = _mem_tenant_users(request, principal.tenant_id)
        if any(u["email"].lower() == email_lower for u in users.values()):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"User '{email_lower}' already exists in this organisation.",
            )
        user_id = str(uuid.uuid4())
        now_iso = datetime.now(timezone.utc).isoformat()
        user_record = {
            "id": user_id,
            "tenant_id": principal.tenant_id,
            "keycloak_user_id": kc_sync.get("keycloak_user_id"),
            "email": email_lower,
            "first_name": payload.first_name,
            "last_name": payload.last_name,
            "roles": role_names,
            "allowed_layers": payload.allowed_layers,
            "mfa_required": payload.mfa_required,
            "mfa_enabled": False,
            "must_change_password": payload.must_change_password,
            "status": "ACTIVE",
            "created_at": now_iso,
            "updated_at": now_iso,
        }
        users[user_id] = user_record

    audit_entry = request.app.state.audit_ledger.append(
        actor_id=principal.user_id,
        action="ORG_USER_CREATED",
        tenant_id=principal.tenant_id,
        payload={
            "user_id": user_record["id"],
            "email": email_lower,
            "roles": role_names,
            "allowed_layers": payload.allowed_layers,
            "keycloak_sync": kc_sync.get("status"),
        },
    )
    return {"user": user_record, "audit_hash": audit_entry.record_hash, "keycloak_sync": kc_sync}


@router.get("/users/{user_id}/effective-permissions")
def get_org_user_effective_permissions(
    user_id: str,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_org_permission("user:read")),
) -> dict[str, Any]:
    """What a member can actually do: merged permissions, resource scopes, layers, and which role grants what.

    Computed with the same resolver the subdomains receive, so this view matches enforcement.
    """
    assert principal.tenant_id is not None
    record = _find_org_user(request, principal.tenant_id, user_id)
    if record is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Member not found.")
    profile = _get_tenant_profile(request, principal.tenant_id)
    licensed = set(profile.get("allowed_layers") or [])
    roles = [str(r) for r in (record.get("roles") or [])]
    customs = {str(r["role"]).lower(): r for r in _get_custom_roles_for_tenant(request, principal.tenant_id)}
    access = effective_access(roles, customs)
    user_layers = {str(l) for l in (record.get("allowed_layers") or [])}
    effective_layers = sorted(user_layers & licensed)
    member_active = str(record.get("status", "ACTIVE")).upper() == "ACTIVE"
    tenant_active = str(profile.get("status", "ACTIVE")).upper() not in {"FROZEN", "SUSPENDED"}

    granted = set(access["permissions"])
    tree: list[dict[str, Any]] = []
    for layer in build_layer_catalog(request, licensed):
        layer_code = str(layer["layer_code"])
        modules_out = []
        for mod in layer["modules"]:
            ops = mod.get("operations") or [
                {"action": op, "label": op, "code": spec["code"], "aliases": spec.get("aliases", [])}
                for op, spec in mod["crudx"].items()
            ]
            actions = []
            for op in ops:
                # Services enforce the action's own code. A legacy alias counts only when held literally: matching it
                # by rule would show "Edit" to a create-only role (both alias `<resource>:write`).
                aliases = op.get("aliases", [])
                if check_permission_match(granted, op["code"]) or any(a in granted for a in aliases):
                    codes = [op["code"], *[a for a in aliases if a in granted]]
                    by = sorted({r for c in codes for r in granting_roles(access["roles"], c)})
                    actions.append({"action": op["action"], "label": op.get("label", op["action"]),
                                    "code": op["code"], "granted_by": by})
            if actions:
                modules_out.append({"id": mod["id"], "node_id": mod.get("node_id"), "category": mod.get("category"),
                                    "name": mod["name"], "actions": actions})
        if modules_out:
            tree.append({
                "layer_code": layer_code,
                "label": layer["label"],
                "layer_enabled": layer_code in effective_layers,
                "resource_scopes": access["resource_scopes"].get(layer_code, {}),
                "modules": modules_out,
            })

    return {
        "user": {
            "id": record.get("id"),
            "email": record.get("email"),
            "name": f"{record.get('first_name', '')} {record.get('last_name', '')}".strip(),
            "status": record.get("status", "ACTIVE"),
        },
        # A suspended member or frozen organisation gets nothing, whatever the roles say.
        "effective_status": "ACTIVE" if member_active and tenant_active else "SUSPENDED",
        "roles": access["roles"],
        "layers": {"assigned": sorted(user_layers), "licensed": sorted(licensed), "effective": effective_layers},
        "permissions": access["permissions"],
        "resource_scopes": access["resource_scopes"],
        "tree": tree,
    }


@router.patch("/users/{user_id}")
def update_org_user(
    user_id: str,
    payload: OrgUserUpdate,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_org_permission("user:update")),
) -> dict[str, Any]:
    """Update roles, 5-layer access, or status with immediate Redis + Keycloak enforcement."""
    assert principal.tenant_id is not None
    profile = _get_tenant_profile(request, principal.tenant_id)
    if payload.allowed_layers is not None:
        _assert_layers_licensed(payload.allowed_layers, profile["allowed_layers"])

    role_names = list(payload.roles) if payload.roles is not None else None
    if role_names is not None:
        role_names = _assert_roles_exist_for_tenant(request, principal.tenant_id, role_names, principal)
    target_before = _find_org_user(request, principal.tenant_id, user_id)
    _assert_actor_may_manage_member(principal, target_before)
    if _is_self(target_before, principal, user_id) and (
        payload.status == "SUSPENDED"
        or (role_names is not None and CanonicalRole.TENANT_ADMIN.value not in role_names)
    ):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Organisation Admin cannot suspend or remove TENANT_ADMIN role from their own active account.",
        )
    repo = getattr(request.app.state, "org_repo", None)

    if repo is not None:
        user_record = repo.update_user(
            tenant_id=principal.tenant_id,
            user_id=user_id,
            actor_id=principal.user_id,
            first_name=payload.first_name,
            last_name=payload.last_name,
            roles=role_names,
            allowed_layers=payload.allowed_layers,
            status_value=payload.status,
            mfa_required=payload.mfa_required,
        )
        if user_record is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="User not found in this organisation.",
            )
    else:
        users = _mem_tenant_users(request, principal.tenant_id)
        user_record = users.get(user_id)
        if user_record is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="User not found in this organisation.",
            )
        if payload.allowed_layers is not None:
            user_record["allowed_layers"] = payload.allowed_layers
        if payload.first_name is not None:
            user_record["first_name"] = payload.first_name
        if payload.last_name is not None:
            user_record["last_name"] = payload.last_name
        if role_names is not None:
            user_record["roles"] = role_names
        if payload.status is not None:
            user_record["status"] = payload.status
        if payload.mfa_required is not None:
            user_record["mfa_required"] = payload.mfa_required
        user_record["updated_at"] = datetime.now(timezone.utc).isoformat()

    # Suspension is tenant-scoped (Redis blacklist on this membership id). The shared Keycloak identity is
    # only disabled/re-enabled when this organisation is the member's sole active membership, so one
    # organisation cannot lock a person out of the other organisations they belong to.
    if payload.status in ("SUSPENDED", "ACTIVE"):
        shared_identity = _has_other_active_memberships(request, principal.tenant_id, user_record)
        if payload.status == "SUSPENDED":
            request.app.state.blacklist_store.suspend_user(user_id)
        else:
            unsuspend = getattr(request.app.state.blacklist_store, "unsuspend_user", None)
            if callable(unsuspend):
                unsuspend(user_id)
        if not shared_identity:
            request.app.state.keycloak_sync.set_user_enabled(
                user_record.get("keycloak_user_id"),
                payload.status == "ACTIVE",
                email=user_record.get("email"),
            )

    audit_entry = request.app.state.audit_ledger.append(
        actor_id=principal.user_id,
        action="ORG_USER_UPDATED",
        tenant_id=principal.tenant_id,
        payload={
            "user_id": user_id,
            "status": user_record["status"],
            "roles": user_record["roles"],
            "allowed_layers": user_record["allowed_layers"],
        },
    )
    return {"user": user_record, "audit_hash": audit_entry.record_hash}


@router.delete("/users/{user_id}")
def delete_org_user(
    user_id: str,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_org_permission("user:delete")),
) -> dict[str, Any]:
    """Remove a member from this organisation, revoke sessions, and log SHA-256 audit."""
    assert principal.tenant_id is not None
    target = _find_org_user(request, principal.tenant_id, user_id)
    _assert_actor_may_manage_member(principal, target)
    if _is_self(target, principal, user_id):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Organisation Admin cannot delete their own active account.",
        )

    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None:
        deleted = repo.delete_user(tenant_id=principal.tenant_id, user_id=user_id)
        if deleted is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found in this organisation.")
    else:
        users = _mem_tenant_users(request, principal.tenant_id)
        rec = users.pop(user_id, None)
        if rec is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found in this organisation.")
        inv_store = _mem_tenant_invitations(request, principal.tenant_id)
        email_lower = str(rec.get("email", "")).lower()
        for inv_id in [k for k, v in inv_store.items() if str(v.get("email", "")).lower() == email_lower]:
            inv_store.pop(inv_id, None)
        all_users: dict[str, dict[str, dict[str, Any]]] = getattr(request.app.state, "org_user_store", {})
        has_other = any(
            str(u.get("email", "")).lower() == email_lower
            for tid, members in all_users.items()
            if tid != principal.tenant_id
            for u in members.values()
        )
        deleted = {
            "id": user_id,
            "email": str(rec.get("email", "")),
            "keycloak_user_id": rec.get("keycloak_user_id"),
            "has_other_orgs": has_other,
        }

    request.app.state.blacklist_store.suspend_user(user_id)
    if not deleted.get("has_other_orgs") and (deleted.get("keycloak_user_id") or deleted.get("email")):
        kc_sync = request.app.state.keycloak_sync
        if hasattr(kc_sync, "delete_user"):
            kc_sync.delete_user(
                deleted.get("keycloak_user_id"),
                email=deleted.get("email"),
            )
        elif deleted.get("keycloak_user_id"):
            kc_sync.set_user_enabled(
                deleted.get("keycloak_user_id"),
                False,
                email=deleted.get("email"),
            )

    audit_entry = request.app.state.audit_ledger.append(
        actor_id=principal.user_id,
        action="ORG_USER_DELETED",
        tenant_id=principal.tenant_id,
        payload={"user_id": user_id, "email": deleted["email"]},
    )
    event_bus = getattr(request.app.state, "event_bus", None)
    if event_bus is not None:
        event_bus.publish(
            f"org:{principal.tenant_id}:users",
            {"event": "USER_DELETED", "user_id": user_id, "email": deleted["email"]},
        )
    return {
        "deleted": True,
        "user_id": user_id,
        "email": deleted["email"],
        "audit_hash": audit_entry.record_hash,
    }


_MAX_BULK_FILE_BYTES = 5 * 1024 * 1024


def _split_multi_cell(raw: str) -> list[str]:
    return [part.strip() for part in re.split(r"[|,]", raw) if part.strip()]


def _collect_org_role_catalog(request: Request, tenant_id: str) -> list[dict[str, Any]]:
    """Return custom roles (first) + built-in roles available to this organisation."""
    custom_items = sorted(
        _get_custom_roles_for_tenant(request, tenant_id),
        key=lambda r: str(r.get("role", "")).lower(),
    )
    catalog: list[dict[str, Any]] = [
        {
            "role": str(item["role"]),
            "type": "Custom",
            "description": str(item.get("description") or ""),
            "layers": list(item.get("layers") or ["LAYER_1"]),
            "permissions": sorted(str(p) for p in (item.get("permissions") or [])),
        }
        for item in custom_items
        if not item.get("is_override")
    ]
    overrides = _builtin_override_rows(request, tenant_id)
    for role in sorted(_ROLE_METADATA.keys(), key=lambda r: r.value):
        desc, layers = _ROLE_METADATA[role]
        permissions = sorted(ROLE_PERMISSIONS.get(role, set()))
        override = overrides.get(role.value)
        if override is not None and override.get("is_hidden"):
            continue
        if override is not None:
            desc = str(override.get("description") or desc)
            layers = list(override.get("layers") or layers)
            permissions = sorted(override.get("permissions") or [])
        catalog.append(
            {
                "role": role.value,
                "type": "Built-in",
                "description": desc,
                "layers": list(layers),
                "permissions": permissions,
            }
        )
    return catalog


def _process_bulk_user_rows(
    raw_rows: list[tuple[int, dict[str, str]]],
    request: Request,
    principal: AuthenticatedPrincipal,
    profile: dict[str, Any],
    settings: dict[str, Any],
    repo: Any,
    source_label: str,
) -> dict[str, Any]:
    """Validate, sanitize, provision, and audit-log bulk member rows."""
    assert principal.tenant_id is not None
    created: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    licensed_layers: list[str] = list(profile.get("allowed_layers") or ["LAYER_1"])

    for row_num, raw_row in raw_rows:
        norm = {str(k).strip().lower(): str(v or "").strip() for k, v in raw_row.items() if k is not None}
        if not any(norm.values()):
            continue
        email_val = norm.get("email", "")
        first_val = norm.get("first_name", "")
        last_val = norm.get("last_name", "")
        roles_cell = norm.get("roles") or norm.get("role") or "VIEWER"
        layers_cell = norm.get("allowed_layers") or norm.get("layers") or ""
        try:
            roles_raw = _split_multi_cell(roles_cell) or ["VIEWER"]
            canonical_roles = _assert_roles_exist_for_tenant(request, principal.tenant_id, roles_raw, principal)
            layers_raw = (
                _split_multi_cell(layers_cell)
                if layers_cell
                else _resolve_role_default_layers(request, principal.tenant_id, canonical_roles, licensed_layers)
            )
            parsed = BulkUserRow(
                email=email_val,
                first_name=first_val,
                last_name=last_val,
                roles=canonical_roles,  # type: ignore[arg-type]
                allowed_layers=layers_raw,
            )
            _assert_layers_licensed(parsed.allowed_layers, licensed_layers)
            email_lower = str(parsed.email).lower()
            _assert_email_domain_allowed(email_lower, settings)
            role_names = list(parsed.roles)
            _assert_not_already_member(request, principal.tenant_id, email_lower)

            kc_sync = request.app.state.keycloak_sync.upsert_user(
                email=email_lower,
                first_name=parsed.first_name,
                last_name=parsed.last_name,
                enabled=True,
                update_existing=False,
            )
            _restore_identity_removed_by_org(request, principal, email_lower)

            if repo is not None:
                user_record = repo.create_user(
                    tenant_id=principal.tenant_id,
                    actor_id=principal.user_id,
                    email=email_lower,
                    first_name=parsed.first_name,
                    last_name=parsed.last_name,
                    roles=role_names,
                    allowed_layers=parsed.allowed_layers,
                    mfa_required=bool(settings.get("enforce_totp_mfa", False)),
                    keycloak_user_id=kc_sync.get("keycloak_user_id"),
                )
            else:
                users = _mem_tenant_users(request, principal.tenant_id)
                if any(u["email"].lower() == email_lower for u in users.values()):
                    raise ValueError(f"Duplicate email '{email_lower}'.")
                user_id = str(uuid.uuid4())
                now_iso = datetime.now(timezone.utc).isoformat()
                user_record = {
                    "id": user_id,
                    "tenant_id": principal.tenant_id,
                    "keycloak_user_id": kc_sync.get("keycloak_user_id"),
                    "email": email_lower,
                    "first_name": parsed.first_name,
                    "last_name": parsed.last_name,
                    "roles": role_names,
                    "allowed_layers": parsed.allowed_layers,
                    "mfa_required": bool(settings.get("enforce_totp_mfa", False)),
                    "mfa_enabled": False,
                    "status": "ACTIVE",
                    "created_at": now_iso,
                    "updated_at": now_iso,
                }
                users[user_id] = user_record
            created.append(user_record)
        except Exception as exc:  # noqa: BLE001
            detail = getattr(exc, "detail", str(exc))
            errors.append({"row": row_num, "email": email_val, "error": detail})

    audit_entry = request.app.state.audit_ledger.append(
        actor_id=principal.user_id,
        action="ORG_USERS_BULK_UPLOADED",
        tenant_id=principal.tenant_id,
        payload={
            "source": source_label,
            "created_count": len(created),
            "error_count": len(errors),
        },
    )
    return {
        "created_count": len(created),
        "error_count": len(errors),
        "created": created,
        "errors": errors,
        "audit_hash": audit_entry.record_hash,
    }


@router.get("/users/bulk-template")
def download_org_bulk_template(
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_org_permission("user:create")),
) -> Response:
    """Generate a branded Excel (.xlsx) bulk-import template with role dropdowns scoped to this organisation."""
    assert principal.tenant_id is not None
    profile = _get_tenant_profile(request, principal.tenant_id)
    role_catalog = _collect_org_role_catalog(request, principal.tenant_id)
    licensed_layers: list[str] = list(profile.get("allowed_layers") or ["LAYER_1"])
    org_name = str(profile.get("name") or "Organisation")
    licensed_set = set(licensed_layers)
    layer_order = ["LAYER_1", "LAYER_2", "LAYER_3", "LAYER_4", "LAYER_5", "OBSERVABILITY"]

    # Only offer roles this admin may actually assign; the upload applies the same check, so a role they cannot
    # assign would fail row by row. Those roles are still listed in the reference, marked as not assignable.
    for item in role_catalog:
        try:
            _assert_roles_exist_for_tenant(request, principal.tenant_id, [item["role"]], principal)
            item["assignable"] = True
        except HTTPException:
            item["assignable"] = False
        item["effective_layers"] = [layer for layer in layer_order if layer in item["layers"] and layer in licensed_set]
    role_catalog.sort(key=lambda it: not it["assignable"])  # stable: custom first within each group
    assignable_count = sum(1 for it in role_catalog if it["assignable"])

    wb = Workbook()
    ws_members = wb.active
    ws_members.title = "Members"
    ws_members.views.sheetView[0].showGridLines = True

    thin_slate = Side(border_style="thin", color="E2E8F0")
    med_orange = Side(border_style="medium", color="FDBA74")
    cell_border = Border(left=thin_slate, right=thin_slate, top=thin_slate, bottom=thin_slate)
    banner_fill = PatternFill(start_color="0F172A", end_color="0F172A", fill_type="solid")
    sub_fill = PatternFill(start_color="FFF7ED", end_color="FFF7ED", fill_type="solid")
    ref_sub_fill = PatternFill(start_color="F1F5F9", end_color="F1F5F9", fill_type="solid")
    header_fill = PatternFill(start_color="EA580C", end_color="EA580C", fill_type="solid")
    ref_header_fill = PatternFill(start_color="1E293B", end_color="1E293B", fill_type="solid")
    zebra_fill = PatternFill(start_color="F8FAFC", end_color="F8FAFC", fill_type="solid")
    custom_badge_fill = PatternFill(start_color="ECFDF5", end_color="ECFDF5", fill_type="solid")
    builtin_badge_fill = PatternFill(start_color="F1F5F9", end_color="F1F5F9", fill_type="solid")
    layer_badge_fill = PatternFill(start_color="FFF7ED", end_color="FFF7ED", fill_type="solid")

    # Row 1: Brand Title Banner
    ws_members.merge_cells("A1:D1")
    ws_members["A1"] = f"AgentoNex — {org_name}  •  Bulk Member Import Template"
    ws_members["A1"].fill = banner_fill
    ws_members["A1"].font = Font(color="FFFFFF", bold=True, size=13)
    ws_members["A1"].alignment = Alignment(vertical="center", horizontal="left", indent=1)
    ws_members.row_dimensions[1].height = 32

    # Row 2: Instructions Banner
    ws_members.merge_cells("A2:D2")
    ws_members["A2"] = (
        "Fill members starting at Row 4. Pick roles from the dropdown (separate several with |); a blank role means VIEWER. "
        "Each member gets the layers their roles give, limited to what your organisation is licensed for. "
        "See the Roles_Reference and Role_Permissions sheets for what each role allows."
    )
    ws_members["A2"].fill = sub_fill
    ws_members["A2"].font = Font(color="9A3412", size=9.5, italic=True)
    ws_members["A2"].alignment = Alignment(vertical="center", horizontal="left", indent=1, wrap_text=True)
    for c_idx in range(1, 5):
        ws_members.cell(row=2, column=c_idx).border = Border(bottom=med_orange)
    ws_members.row_dimensions[2].height = 24

    # Row 3: Column Headers
    headers = ["email", "first_name", "last_name", "roles"]
    for col_idx, (title, width) in enumerate(zip(headers, (34, 20, 20, 40)), start=1):
        cell = ws_members.cell(row=3, column=col_idx, value=title)
        cell.fill = header_fill
        cell.font = Font(color="FFFFFF", bold=True, size=10.5)
        cell.alignment = Alignment(vertical="center", horizontal="left", indent=1)
        cell.border = cell_border
        ws_members.column_dimensions[get_column_letter(col_idx)].width = width
    ws_members.row_dimensions[3].height = 26
    ws_members.freeze_panes = "A4"

    # Rows 4-50: Pre-styled entry grid
    for r_idx in range(4, 51):
        ws_members.row_dimensions[r_idx].height = 21
        for c_idx in range(1, 5):
            cell = ws_members.cell(row=r_idx, column=c_idx)
            cell.border = cell_border
            cell.alignment = Alignment(vertical="center", horizontal="left", indent=1)
            cell.font = Font(color="0F172A", size=10)
            if r_idx % 2 == 1:
                cell.fill = zebra_fill

    # Sheet 2: Roles_Reference
    ws_ref = wb.create_sheet("Roles_Reference")
    ws_ref.views.sheetView[0].showGridLines = True
    ws_ref.merge_cells("A1:H1")
    ws_ref["A1"] = f"{org_name} — Organisation Roles & Licensed 5-Layer Reference"
    ws_ref["A1"].fill = banner_fill
    ws_ref["A1"].font = Font(color="FFFFFF", bold=True, size=12)
    ws_ref["A1"].alignment = Alignment(vertical="center", horizontal="left", indent=1)
    ws_ref.row_dimensions[1].height = 30

    ws_ref.merge_cells("A2:H2")
    ws_ref["A2"] = (
        "Roles you can assign are listed first (custom roles before built-in). Roles marked 'No' cannot be assigned by "
        "your account and are rejected on upload. Role names are checked as written."
    )
    ws_ref["A2"].fill = ref_sub_fill
    ws_ref["A2"].font = Font(color="475569", size=9.5, italic=True)
    ws_ref["A2"].alignment = Alignment(vertical="center", horizontal="left", indent=1)
    ws_ref.row_dimensions[2].height = 20

    ref_headers = ["Role Name", "Type", "Description", "Layers given (licensed)", "", "Licensed Layers", "Permissions", "You can assign"]
    for col_idx, (title, width) in enumerate(zip(ref_headers, (28, 13, 54, 34, 4, 24, 13, 15)), start=1):
        ws_ref.column_dimensions[get_column_letter(col_idx)].width = width
        if col_idx == 5:
            continue
        cell = ws_ref.cell(row=3, column=col_idx, value=title)
        cell.fill = ref_header_fill
        cell.font = Font(color="FFFFFF", bold=True, size=10)
        cell.alignment = Alignment(vertical="center", horizontal="left", indent=1)
        cell.border = cell_border
    ws_ref.row_dimensions[3].height = 24
    ws_ref.freeze_panes = "A4"

    for row_idx, item in enumerate(role_catalog, start=4):
        ws_ref.row_dimensions[row_idx].height = 24
        is_custom = item["type"] == "Custom"
        c1 = ws_ref.cell(row=row_idx, column=1, value=item["role"])
        c1.font = Font(color="0F172A", bold=True, size=10)
        c2 = ws_ref.cell(row=row_idx, column=2, value=item["type"])
        c2.fill = custom_badge_fill if is_custom else builtin_badge_fill
        c2.font = Font(color="047857" if is_custom else "334155", bold=True, size=9.5)
        c2.alignment = Alignment(vertical="center", horizontal="center")
        c3 = ws_ref.cell(row=row_idx, column=3, value=item["description"])
        c3.font = Font(color="334155", size=9.5)
        c3.alignment = Alignment(vertical="center", horizontal="left", wrap_text=True)
        c4 = ws_ref.cell(row=row_idx, column=4, value="|".join(item["effective_layers"]) or "(none licensed)")
        c4.font = Font(color="475569", size=9.5)
        c7 = ws_ref.cell(row=row_idx, column=7, value=len(item["permissions"]))
        c7.font = Font(color="475569", size=9.5)
        c7.alignment = Alignment(vertical="center", horizontal="center")
        c8 = ws_ref.cell(row=row_idx, column=8, value="Yes" if item["assignable"] else "No")
        c8.font = Font(color="047857" if item["assignable"] else "B91C1C", bold=True, size=9.5)
        c8.alignment = Alignment(vertical="center", horizontal="center")
        for c_obj in (c1, c2, c3, c4, c7, c8):
            c_obj.border = cell_border
            if row_idx % 2 == 1 and c_obj is not c2:
                c_obj.fill = zebra_fill

    for row_idx, layer_code in enumerate(licensed_layers, start=4):
        c6 = ws_ref.cell(row=row_idx, column=6, value=layer_code)
        c6.fill = layer_badge_fill
        c6.font = Font(color="C2410C", bold=True, size=9.5)
        c6.alignment = Alignment(vertical="center", horizontal="left", indent=1)
        c6.border = cell_border

    last_role_row = max(4, assignable_count + 3)
    roles_dv = DataValidation(
        type="list",
        formula1=f"=Roles_Reference!$A$4:$A${last_role_row}",
        allow_blank=True,
    )
    roles_dv.errorStyle = "warning"
    roles_dv.promptTitle = "Organisation Role"
    roles_dv.prompt = "Select a role for this organisation (or enter multiple separated by |)."
    roles_dv.errorTitle = "Custom / Multi-Role Entry"
    roles_dv.error = "Choose a role from the dropdown or separate multiple valid roles with |."
    ws_members.add_data_validation(roles_dv)
    roles_dv.add("D4:D500")

    # Sheet 3: one row per role and permission, so a role's access can be filtered and checked before assigning it.
    ws_perm = wb.create_sheet("Role_Permissions")
    ws_perm.merge_cells("A1:C1")
    ws_perm["A1"] = f"{org_name} — What each role allows"
    ws_perm["A1"].fill = banner_fill
    ws_perm["A1"].font = Font(color="FFFFFF", bold=True, size=12)
    ws_perm["A1"].alignment = Alignment(vertical="center", horizontal="left", indent=1)
    ws_perm.row_dimensions[1].height = 30
    for col_idx, (title, width) in enumerate(zip(("Role Name", "Area", "Permission"), (28, 20, 40)), start=1):
        cell = ws_perm.cell(row=3, column=col_idx, value=title)
        cell.fill = ref_header_fill
        cell.font = Font(color="FFFFFF", bold=True, size=10)
        cell.border = cell_border
        ws_perm.column_dimensions[get_column_letter(col_idx)].width = width
    perm_row = 4
    for item in role_catalog:
        for code in item["permissions"] or ["(no permissions)"]:
            ws_perm.cell(row=perm_row, column=1, value=item["role"]).font = Font(color="0F172A", bold=True, size=10)
            ws_perm.cell(row=perm_row, column=2, value=code.split(":", 1)[0] if ":" in code else "")
            ws_perm.cell(row=perm_row, column=3, value=code)
            perm_row += 1
    ws_perm.freeze_panes = "A4"
    ws_perm.auto_filter.ref = f"A3:C{max(perm_row - 1, 4)}"

    buffer = io.BytesIO()
    wb.save(buffer)
    slug = re.sub(r"[^a-zA-Z0-9_-]+", "-", str(profile.get("slug") or "org")).strip("-") or "org"
    return Response(
        content=buffer.getvalue(),
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f'attachment; filename="org-members-template-{slug}.xlsx"'},
    )


def _extract_rows_from_uploaded_file(filename: str, raw_bytes: bytes) -> list[tuple[int, dict[str, str]]]:
    lower_name = filename.lower()
    if lower_name.endswith(".xlsx"):
        wb = load_workbook(io.BytesIO(raw_bytes), read_only=True, data_only=False)
        try:
            ws = wb["Members"] if "Members" in wb.sheetnames else wb.active
            headers: list[str] = []
            extracted: list[tuple[int, dict[str, str]]] = []
            for excel_row_num, values in enumerate(ws.iter_rows(values_only=True), start=1):
                if not headers:
                    candidate = [str(cell).strip().lower() if cell is not None else "" for cell in values]
                    if "email" in candidate:
                        headers = candidate
                    continue
                row_dict = {
                    headers[idx]: (str(val).strip() if val is not None else "")
                    for idx, val in enumerate(values)
                    if idx < len(headers) and headers[idx]
                }
                if any(row_dict.values()):
                    extracted.append((excel_row_num, row_dict))
            return extracted
        finally:
            wb.close()

    if lower_name.endswith(".csv"):
        text_content = raw_bytes.decode("utf-8-sig")
        reader = csv.DictReader(io.StringIO(text_content.strip()))
        return [(idx, dict(raw_row)) for idx, raw_row in enumerate(reader, start=1)]

    raise HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail="Unsupported file type. Please upload the .xlsx template or a .csv file.",
    )


@router.post("/users/bulk-upload-file", status_code=status.HTTP_201_CREATED)
async def bulk_upload_org_users_file(
    request: Request,
    file: UploadFile = File(...),
    principal: AuthenticatedPrincipal = Depends(require_org_permission("user:create")),
) -> dict[str, Any]:
    """Bulk-create tenant users from an uploaded .xlsx template or .csv file."""
    assert principal.tenant_id is not None
    raw_bytes = await file.read()
    if not raw_bytes:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Uploaded file is empty.")
    if len(raw_bytes) > _MAX_BULK_FILE_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail="Uploaded file exceeds 5 MB limit.",
        )
    filename = file.filename or "upload.xlsx"
    try:
        rows = _extract_rows_from_uploaded_file(filename, raw_bytes)
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unable to parse spreadsheet '{filename}': {exc}",
        ) from exc

    if not rows:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No member rows found in the uploaded file.",
        )

    profile = _get_tenant_profile(request, principal.tenant_id)
    settings = _get_security_settings_dict(request, principal.tenant_id)
    repo = getattr(request.app.state, "org_repo", None)
    return _process_bulk_user_rows(rows, request, principal, profile, settings, repo, source_label=filename)


@router.post("/users/bulk-upload", status_code=status.HTTP_201_CREATED)
def bulk_upload_org_users(
    payload: BulkUploadRequest,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_org_permission("user:create")),
) -> dict[str, Any]:
    """Bulk-create tenant users from CSV text with formula sanitization and per-row error reporting."""
    assert principal.tenant_id is not None
    profile = _get_tenant_profile(request, principal.tenant_id)
    settings = _get_security_settings_dict(request, principal.tenant_id)
    repo = getattr(request.app.state, "org_repo", None)

    reader = csv.DictReader(io.StringIO(payload.csv_text.strip()))
    rows = [(idx, dict(raw_row)) for idx, raw_row in enumerate(reader, start=1)]
    return _process_bulk_user_rows(rows, request, principal, profile, settings, repo, source_label="csv_text")


def _portal_base_url(request: Request) -> str:
    env_url = os.getenv("PORTAL_PUBLIC_URL", "").strip()
    if env_url:
        return env_url.rstrip("/")
    origin = request.headers.get("origin", "").strip()
    if origin:
        return origin.rstrip("/")
    return "http://localhost:3200"


def _get_smtp_dict(request: Request, tenant_id: str, include_secret: bool = False) -> dict[str, Any]:
    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None:
        return repo.get_smtp_settings(tenant_id, include_secret=include_secret)
    store: dict[str, dict[str, Any]] = request.app.state.org_smtp_store
    rec = store.get(tenant_id)
    if rec is None:
        base: dict[str, Any] = {
            "tenant_id": tenant_id,
            "enabled": False,
            "smtp_host": "",
            "smtp_port": 587,
            "smtp_username": "",
            "has_password": False,
            "from_email": "",
            "from_name": "AgentoNex",
            "use_tls": True,
        }
        if include_secret:
            base["smtp_password"] = ""
        return base
    out = {k: v for k, v in rec.items() if k != "smtp_password_enc"}
    out["has_password"] = bool(rec.get("smtp_password_enc"))
    if include_secret:
        out["smtp_password"] = decrypt_secret(str(rec.get("smtp_password_enc") or ""))
    return out


def _mem_tenant_invitations(request: Request, tenant_id: str) -> dict[str, dict[str, Any]]:
    store: dict[str, dict[str, dict[str, Any]]] = request.app.state.org_invitation_store
    return store.setdefault(tenant_id, {})


@router.get("/smtp")
def get_org_smtp_settings(
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_org_permission("integration:read", console_access=True)),
) -> dict[str, Any]:
    """Retrieve SMTP email delivery configuration (password always masked)."""
    assert principal.tenant_id is not None
    _get_tenant_profile(request, principal.tenant_id)
    return _get_smtp_dict(request, principal.tenant_id, include_secret=False)


@router.put("/smtp")
def update_org_smtp_settings(
    payload: OrgSmtpSettingsUpdate,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_org_permission("integration:update")),
) -> dict[str, Any]:
    """Save per-organisation encrypted SMTP credentials for invitation emails."""
    assert principal.tenant_id is not None
    _get_tenant_profile(request, principal.tenant_id)
    data = payload.model_dump()
    if is_blocked_host(data["smtp_host"]):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="That mail server address is not allowed.",
        )
    if data["enabled"] and (not data["smtp_host"] or not data["from_email"]):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="SMTP Host and From Email are required when Organisation SMTP is enabled.",
        )

    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None:
        updated = repo.upsert_smtp_settings(principal.tenant_id, data)
    else:
        store: dict[str, dict[str, Any]] = request.app.state.org_smtp_store
        prev_enc = str((store.get(principal.tenant_id) or {}).get("smtp_password_enc") or "")
        pw_raw = data.pop("smtp_password", None)
        pw_enc = encrypt_secret(pw_raw) if pw_raw else prev_enc
        store[principal.tenant_id] = {
            "tenant_id": principal.tenant_id,
            **data,
            "smtp_password_enc": pw_enc,
            "updated_at": datetime.now(timezone.utc).isoformat(),
        }
        updated = _get_smtp_dict(request, principal.tenant_id, include_secret=False)

    audit_entry = request.app.state.audit_ledger.append(
        actor_id=principal.user_id,
        action="ORG_SMTP_UPDATED",
        tenant_id=principal.tenant_id,
        payload={
            "enabled": updated["enabled"],
            "smtp_host": updated["smtp_host"],
            "smtp_port": updated["smtp_port"],
            "from_email": updated["from_email"],
            "has_password": updated["has_password"],
        },
    )
    return {"smtp": updated, "audit_hash": audit_entry.record_hash}


@router.post("/smtp/test")
def test_org_smtp_settings(
    payload: OrgSmtpTestRequest,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_org_permission("integration:test")),
) -> dict[str, Any]:
    """Send a live diagnostic test email using saved Org SMTP or global .env SMTP."""
    assert principal.tenant_id is not None
    profile = _get_tenant_profile(request, principal.tenant_id)
    org_smtp = _get_smtp_dict(request, principal.tenant_id, include_secret=True)
    try:
        res = request.app.state.email_sender.send_test_email(
            to_email=str(payload.to_email),
            org_name=str(profile.get("name") or "AgentoNex"),
            org_smtp=org_smtp,
            global_smtp=resolve_active_global_smtp(request),
        )
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"SMTP test failed: {exc}",
        ) from exc
    return res


@router.get("/invitations")
def list_org_invitations(
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_org_permission("user:read")),
) -> dict[str, Any]:
    """List pending, accepted, expired, and revoked invitations for caller tenant."""
    assert principal.tenant_id is not None
    _get_tenant_profile(request, principal.tenant_id)
    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None:
        items = repo.list_invitations(principal.tenant_id)
    else:
        now = datetime.now(timezone.utc)
        items = []
        for inv in _mem_tenant_invitations(request, principal.tenant_id).values():
            if inv["status"] == "PENDING" and datetime.fromisoformat(inv["expires_at"]) < now:
                inv["status"] = "EXPIRED"
            items.append({k: v for k, v in inv.items() if k not in {"token_hash", "initial_password_hash"}})
        items.sort(key=lambda r: r["created_at"], reverse=True)
    return {"items": items, "total": len(items)}


@router.post("/invitations", status_code=status.HTTP_201_CREATED)
def create_org_invitation(
    payload: OrgInvitationCreate,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_org_permission("user:create")),
) -> dict[str, Any]:
    """Create a tokenized single-use email invite (optional Admin initial password never sent in email)."""
    assert principal.tenant_id is not None
    profile = _get_tenant_profile(request, principal.tenant_id)
    settings = _get_security_settings_dict(request, principal.tenant_id)
    email_lower = str(payload.email).lower()
    _assert_email_domain_allowed(email_lower, settings)

    role_names = _assert_roles_exist_for_tenant(request, principal.tenant_id, list(payload.roles), principal)
    layers = list(payload.allowed_layers)
    if layers == ["LAYER_1"] and role_names:
        layers = _resolve_role_default_layers(request, principal.tenant_id, role_names, profile["allowed_layers"])
    _assert_layers_licensed(layers, profile["allowed_layers"])
    _assert_not_already_member(request, principal.tenant_id, email_lower)

    if not payload.initial_password:
        _restore_identity_removed_by_org(request, principal, email_lower)

    password_mode = "ADMIN_INITIAL" if payload.initial_password else "SELF_SERVE"
    initial_pw_hash = hash_invite_password(payload.initial_password, email_lower) if payload.initial_password else None
    must_change = bool(payload.initial_password)

    if payload.initial_password:
        # Pre-provision temporary credential in Keycloak if enabled (user changes password on accept)
        _sync_keycloak_user_or_502(
            request,
            email=email_lower,
            first_name=payload.first_name or email_lower.split("@")[0],
            last_name=payload.last_name or "Member",
            enabled=True,
            password=payload.initial_password,
            temporary_password=True,
        )

    raw_token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None:
        try:
            inv_record = repo.create_invitation(
                tenant_id=principal.tenant_id,
                actor_id=principal.user_id,
                email=email_lower,
                first_name=payload.first_name,
                last_name=payload.last_name,
                roles=role_names,
                allowed_layers=layers,
                mfa_required=payload.mfa_required,
                token_hash=token_hash,
                password_mode=password_mode,
                initial_password_hash=initial_pw_hash,
                must_change_password=must_change,
                expires_in_days=payload.expires_in_days,
            )
        except FileExistsError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
        try:
            _sync_org_langfuse_state(
                request,
                principal.tenant_id,
                profile["name"],
                user_passwords={email_lower: payload.initial_password} if payload.initial_password else None,
            )
        except Exception:  # noqa: BLE001
            pass
    else:
        users = _mem_tenant_users(request, principal.tenant_id)
        if any(u["email"].lower() == email_lower for u in users.values()):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"User '{email_lower}' is already a member of this organisation. Edit their roles in Members.",
            )
        inv_store = _mem_tenant_invitations(request, principal.tenant_id)
        for existing in inv_store.values():
            if existing["email"].lower() == email_lower and existing["status"] == "PENDING":
                existing["status"] = "REVOKED"
        inv_id = str(uuid.uuid4())
        now = datetime.now(timezone.utc)
        expires_at = now + timedelta(days=payload.expires_in_days)
        full_rec = {
            "id": inv_id,
            "tenant_id": principal.tenant_id,
            "email": email_lower,
            "first_name": payload.first_name,
            "last_name": payload.last_name,
            "roles": role_names,
            "allowed_layers": layers,
            "mfa_required": payload.mfa_required,
            "token_hash": token_hash,
            "password_mode": password_mode,
            "initial_password_hash": initial_pw_hash,
            "must_change_password": must_change,
            "status": "PENDING",
            "expires_at": expires_at.isoformat(),
            "invited_by": principal.user_id,
            "created_at": now.isoformat(),
            "accepted_at": None,
        }
        inv_store[inv_id] = full_rec
        inv_record = {k: v for k, v in full_rec.items() if k not in {"token_hash", "initial_password_hash"}}

    invite_url = f"{_portal_base_url(request)}/invite?token={raw_token}"
    org_smtp = _get_smtp_dict(request, principal.tenant_id, include_secret=True)
    if payload.send_email:
        email_delivery = request.app.state.email_sender.send_invitation_email(
            to_email=email_lower,
            invite_url=invite_url,
            org_name=str(profile.get("name") or "AgentoNex"),
            roles=role_names,
            allowed_layers=layers,
            password_mode=password_mode,
            org_smtp=org_smtp,
            global_smtp=resolve_active_global_smtp(request),
        )
    else:
        email_delivery = {"sent": False, "mode": "skipped", "detail": "Email skipped by admin."}

    audit_entry = request.app.state.audit_ledger.append(
        actor_id=principal.user_id,
        action="ORG_INVITE_SENT",
        tenant_id=principal.tenant_id,
        payload={
            "invitation_id": inv_record["id"],
            "email": email_lower,
            "roles": role_names,
            "allowed_layers": layers,
            "password_mode": password_mode,
            "email_mode": email_delivery.get("mode"),
        },
    )
    return {
        "invitation": inv_record,
        "invite_url": invite_url,
        "email_delivery": email_delivery,
        "audit_hash": audit_entry.record_hash,
    }


@router.post("/invitations/{invite_id}/resend")
def resend_org_invitation(
    invite_id: str,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_org_permission("user:create")),
) -> dict[str, Any]:
    """Rotate token hash, refresh 7-day window, and re-send invitation email."""
    assert principal.tenant_id is not None
    profile = _get_tenant_profile(request, principal.tenant_id)
    raw_token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None:
        inv_record = repo.resend_invitation(
            tenant_id=principal.tenant_id,
            invite_id=invite_id,
            new_token_hash=token_hash,
        )
        if inv_record is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Pending invitation not found.")
    else:
        inv_store = _mem_tenant_invitations(request, principal.tenant_id)
        rec = inv_store.get(invite_id)
        if rec is None or rec["status"] not in {"PENDING", "EXPIRED"}:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Pending invitation not found.")
        rec["token_hash"] = token_hash
        rec["status"] = "PENDING"
        rec["expires_at"] = (datetime.now(timezone.utc) + timedelta(days=7)).isoformat()
        inv_record = {k: v for k, v in rec.items() if k not in {"token_hash", "initial_password_hash"}}

    invite_url = f"{_portal_base_url(request)}/invite?token={raw_token}"
    org_smtp = _get_smtp_dict(request, principal.tenant_id, include_secret=True)
    email_delivery = request.app.state.email_sender.send_invitation_email(
        to_email=inv_record["email"],
        invite_url=invite_url,
        org_name=str(profile.get("name") or "AgentoNex"),
        roles=inv_record["roles"],
        allowed_layers=inv_record["allowed_layers"],
        password_mode=inv_record["password_mode"],
        org_smtp=org_smtp,
        global_smtp=resolve_active_global_smtp(request),
    )
    audit_entry = request.app.state.audit_ledger.append(
        actor_id=principal.user_id,
        action="ORG_INVITE_RESENT",
        tenant_id=principal.tenant_id,
        payload={"invitation_id": invite_id, "email": inv_record["email"]},
    )
    return {
        "invitation": inv_record,
        "invite_url": invite_url,
        "email_delivery": email_delivery,
        "audit_hash": audit_entry.record_hash,
    }


@router.delete("/invitations/{invite_id}")
def revoke_org_invitation(
    invite_id: str,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_org_permission("user:delete")),
) -> dict[str, Any]:
    """Revoke a pending invitation so its link can no longer be used."""
    assert principal.tenant_id is not None
    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None:
        ok = repo.revoke_invitation(principal.tenant_id, invite_id)
    else:
        inv_store = _mem_tenant_invitations(request, principal.tenant_id)
        rec = inv_store.get(invite_id)
        ok = bool(rec and rec["status"] == "PENDING")
        if ok and rec is not None:
            rec["status"] = "REVOKED"
    if not ok:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Pending invitation not found.")

    audit_entry = request.app.state.audit_ledger.append(
        actor_id=principal.user_id,
        action="ORG_INVITE_REVOKED",
        tenant_id=principal.tenant_id,
        payload={"invitation_id": invite_id},
    )
    return {"revoked": True, "invitation_id": invite_id, "audit_hash": audit_entry.record_hash}


@router.get("/settings")
def get_org_security_settings(
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_org_permission(console_access=True)),
) -> dict[str, Any]:
    """Retrieve TOTP MFA, session timeout, and Enterprise SSO settings for caller tenant."""
    assert principal.tenant_id is not None
    _get_tenant_profile(request, principal.tenant_id)
    return _get_security_settings_dict(request, principal.tenant_id)


@router.patch("/settings")
def update_org_security_settings(
    payload: OrgSecuritySettingsUpdate,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_org_permission("tenant:security:manage")),
) -> dict[str, Any]:
    """Update TOTP MFA, session timeout, email domains, and SAML settings with audit trail."""
    assert principal.tenant_id is not None
    _get_tenant_profile(request, principal.tenant_id)
    # A partial body changes only the fields it names; everything else keeps its current value.
    current = _get_security_settings_dict(request, principal.tenant_id)
    merged = {k: current[k] for k in OrgSecuritySettingsUpdate.model_fields if k in current}
    merged.update(payload.model_dump(exclude_unset=True))
    settings_data = OrgSecuritySettingsUpdate(**merged).model_dump()
    if settings_data["auth_mode"] == "ENTERPRISE_SAML":
        sso_url = str(settings_data.get("saml_sso_url") or "")
        if not settings_data.get("saml_idp_entity_id") or not sso_url.lower().startswith("https://"):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Enterprise SSO needs the identity provider entity ID and an https:// sign-in URL.",
            )

    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None:
        updated = repo.upsert_security_settings(principal.tenant_id, settings_data)
    else:
        updated = {"tenant_id": principal.tenant_id, **settings_data}
        request.app.state.org_settings_store[principal.tenant_id] = updated

    audit_entry = request.app.state.audit_ledger.append(
        actor_id=principal.user_id,
        action="ORG_SETTINGS_UPDATED",
        tenant_id=principal.tenant_id,
        payload=settings_data,
    )
    return {"settings": updated, "audit_hash": audit_entry.record_hash}


@router.get("/mfa/status")
def get_org_mfa_status(
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_org_permission(console_access=True)),
) -> dict[str, Any]:
    """Return the signed-in Organisation Admin's personal 6-digit TOTP enrollment status."""
    assert principal.tenant_id is not None
    settings = _get_security_settings_dict(request, principal.tenant_id)
    repo = getattr(request.app.state, "org_repo", None)
    rec = (
        repo.get_mfa_enrollment(principal.tenant_id, principal.user_id)
        if repo is not None
        else request.app.state.org_totp_store.get((principal.tenant_id, principal.user_id))
    )
    return {
        "enforce_totp_mfa": bool(settings.get("enforce_totp_mfa", False)),
        "enrolled": bool(rec and rec.get("enrolled")),
        "has_pending_secret": bool(rec and not rec.get("enrolled")),
    }


def _totp_rotation_store(request: Request) -> dict[tuple[str, str], str]:
    store = getattr(request.app.state, "totp_rotation_store", None)
    if store is None:
        store = {}
        request.app.state.totp_rotation_store = store
    return store


@router.post("/mfa/enroll")
def enroll_org_mfa(
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_org_permission(console_access=True)),
) -> dict[str, Any]:
    """Generate a 160-bit Base32 secret & otpauth:// URI for Google/Microsoft Authenticator setup."""
    assert principal.tenant_id is not None
    profile = _get_tenant_profile(request, principal.tenant_id)
    secret = generate_totp_secret()
    repo = getattr(request.app.state, "org_repo", None)
    existing = (
        repo.get_mfa_enrollment(principal.tenant_id, principal.user_id)
        if repo is not None
        else request.app.state.org_totp_store.get((principal.tenant_id, principal.user_id))
    )
    if existing and existing.get("enrolled"):
        # Rotation: keep the active authenticator until the new secret is verified
        _totp_rotation_store(request)[(principal.tenant_id, principal.user_id)] = secret
    elif repo is not None:
        repo.upsert_mfa_enrollment(principal.tenant_id, principal.user_id, secret, enrolled=False)
    else:
        request.app.state.org_totp_store[(principal.tenant_id, principal.user_id)] = {
            "totp_secret": secret,
            "enrolled": False,
        }

    account_label = principal.email or f"{principal.user_id}@{profile['slug']}"
    return {
        "secret": secret,
        "otpauth_uri": build_otpauth_uri(secret, account_label, issuer="AgentoNex"),
        "enrolled": False,
    }


@router.post("/mfa/verify")
def verify_org_mfa(
    payload: TotpVerifyRequest,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_org_permission(console_access=True)),
) -> dict[str, Any]:
    """Verify a 6-digit Authenticator code against the pending/enrolled secret and activate TOTP."""
    assert principal.tenant_id is not None
    _mfa_guard(request, principal)
    repo = getattr(request.app.state, "org_repo", None)
    rec = (
        repo.get_mfa_enrollment(principal.tenant_id, principal.user_id)
        if repo is not None
        else request.app.state.org_totp_store.get((principal.tenant_id, principal.user_id))
    )
    rotation_key = (principal.tenant_id, principal.user_id)
    pending_rotation = _totp_rotation_store(request).get(rotation_key)
    secret = pending_rotation or (str(rec["totp_secret"]) if rec and rec.get("totp_secret") else "")
    if not secret:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No TOTP secret generated yet. Click Enable / Generate Secret first.",
        )
    if not verify_totp_code(secret, payload.code):
        _mfa_record_failure(request, principal)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid 6-digit Authenticator code. Please check your app clock and try again.",
        )

    _mfa_failures(request).pop((str(principal.tenant_id), str(principal.user_id)), None)
    _totp_rotation_store(request).pop(rotation_key, None)
    if repo is not None:
        repo.upsert_mfa_enrollment(principal.tenant_id, principal.user_id, secret, enrolled=True)
    else:
        request.app.state.org_totp_store[(principal.tenant_id, principal.user_id)] = {
            "totp_secret": secret,
            "enrolled": True,
        }

    audit_entry = request.app.state.audit_ledger.append(
        actor_id=principal.user_id,
        action="ORG_MFA_TOTP_ENROLLED",
        tenant_id=principal.tenant_id,
        payload={"enrolled": True},
    )
    return {"verified": True, "enrolled": True, "audit_hash": audit_entry.record_hash}


@router.post("/mfa/disable")
def disable_org_mfa(
    request: Request,
    payload: TotpDisableRequest | None = None,
    principal: AuthenticatedPrincipal = Depends(require_org_permission(console_access=True)),
) -> dict[str, Any]:
    """Turn off personal TOTP for the signed-in Organisation Admin; an active authenticator needs a valid code."""
    assert principal.tenant_id is not None
    repo = getattr(request.app.state, "org_repo", None)
    rec = (
        repo.get_mfa_enrollment(principal.tenant_id, principal.user_id)
        if repo is not None
        else request.app.state.org_totp_store.get((principal.tenant_id, principal.user_id))
    )
    if rec and rec.get("enrolled"):
        # A stolen session alone must not be able to remove the second factor.
        _mfa_guard(request, principal)
        code = payload.code if payload else None
        if not code:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Enter the 6-digit code from your authenticator app to turn it off.",
            )
        if not verify_totp_code(str(rec["totp_secret"]), code):
            _mfa_record_failure(request, principal)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid 6-digit Authenticator code. Please check your app clock and try again.",
            )
        _mfa_failures(request).pop((str(principal.tenant_id), str(principal.user_id)), None)
    _totp_rotation_store(request).pop((principal.tenant_id, principal.user_id), None)
    if repo is not None:
        repo.delete_mfa_enrollment(principal.tenant_id, principal.user_id)
    else:
        request.app.state.org_totp_store.pop((principal.tenant_id, principal.user_id), None)

    audit_entry = request.app.state.audit_ledger.append(
        actor_id=principal.user_id,
        action="ORG_MFA_TOTP_DISABLED",
        tenant_id=principal.tenant_id,
        payload={"enrolled": False},
    )
    return {"enrolled": False, "audit_hash": audit_entry.record_hash}


@router.get("/usage")
def get_org_usage(
    request: Request,
    period_month: str | None = Query(default=None, pattern=r"^\d{4}-\d{2}$"),
    principal: AuthenticatedPrincipal = Depends(require_org_permission("billing:read")),
) -> dict[str, Any]:
    """Return quota utilization and resource consumption across the 5 layers."""
    assert principal.tenant_id is not None
    month = period_month or datetime.now(timezone.utc).strftime("%Y-%m")
    profile = _get_tenant_profile(request, principal.tenant_id)
    quotas = profile["quotas"]
    rows = _build_usage_and_cost_rows(request, principal.tenant_id, profile, month)

    return {
        "tenant_id": principal.tenant_id,
        "period_month": month,
        "tokens_consumed": sum(r["tokens_consumed"] for r in rows),
        "monthly_token_cap": quotas["monthly_token_cap"],
        "active_agents": sum(r["active_agents"] for r in rows),
        "max_agents": quotas["max_agents"],
        "active_bi_dashboards": sum(r["active_bi_dashboards"] for r in rows),
        "max_bi_dashboards": quotas["max_bi_dashboards"],
        "workflow_runs": sum(r["workflow_runs"] for r in rows),
        "max_concurrent_workflows": quotas["max_concurrent_workflows"],
        "storage_used_gb": round(sum(r["storage_used_gb"] for r in rows), 2),
        "max_storage_gb": quotas["max_storage_gb"],
        "layers": rows,
    }


@router.get("/cost")
def get_org_cost_dashboard(
    request: Request,
    period_month: str | None = Query(default=None, pattern=r"^\d{4}-\d{2}$"),
    principal: AuthenticatedPrincipal = Depends(require_org_permission("billing:read")),
) -> dict[str, Any]:
    """Return operational COGS breakdown (LLM, infrastructure, integrations) for caller tenant."""
    assert principal.tenant_id is not None
    month = period_month or datetime.now(timezone.utc).strftime("%Y-%m")
    profile = _get_tenant_profile(request, principal.tenant_id)
    rows = _build_usage_and_cost_rows(request, principal.tenant_id, profile, month)

    llm_cost = round(sum(r["llm_cost_usd"] for r in rows), 4)
    infra_cost = round(sum(r["infra_cost_usd"] for r in rows), 4)
    integration_cost = round(sum(r["integration_cost_usd"] for r in rows), 4)
    total_cost = round(llm_cost + infra_cost + integration_cost, 4)

    return {
        "tenant_id": principal.tenant_id,
        "period_month": month,
        "breakdown": {
            "total_cost_usd": total_cost,
            "llm_cost_usd": llm_cost,
            "infra_cost_usd": infra_cost,
            "integration_cost_usd": integration_cost,
        },
        "by_layer": rows,
    }


@router.get("/audit")
def get_org_audit_log(
    request: Request,
    action: str | None = Query(default=None, max_length=128),
    limit: int | None = Query(default=2000, ge=1, le=100000),
    principal: AuthenticatedPrincipal = Depends(require_org_permission("audit:read")),
) -> dict[str, Any]:
    """Return immutable audit ledger entries scoped strictly to the caller's tenant_id (newest first, up to limit)."""
    assert principal.tenant_id is not None
    ledger = request.app.state.audit_ledger
    if hasattr(ledger, "list_for_tenant"):
        entries = ledger.list_for_tenant(principal.tenant_id, action=action, limit=limit)
        return {"items": entries, "total": len(entries)}

    entries = [
        {
            "sequence": idx,
            "tenant_id": e.tenant_id,
            "actor_id": e.actor_id,
            "action": e.action,
            "payload": e.payload,
            "prev_hash": e.prev_hash,
            "record_hash": e.record_hash,
            "created_at": e.created_at,
        }
        for idx, e in enumerate(ledger.records, start=1)
        if e.tenant_id == principal.tenant_id and (not action or e.action == action)
    ]
    newest = list(reversed(entries))
    return {"items": newest[:limit] if limit else newest, "total": len(entries)}


@router.get("/audit/verify")
def verify_org_audit_chain(
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_org_permission("audit:read")),
) -> dict[str, Any]:
    """Verify SHA-256 hash chain integrity for organisation audit records."""
    assert principal.tenant_id is not None
    ledger = request.app.state.audit_ledger
    if hasattr(ledger, "verify_chain"):
        return ledger.verify_chain(principal.tenant_id)

    expected_prev = GENESIS_HASH
    tenant_count = 0
    for idx, rec in enumerate(ledger.records, start=1):
        if rec.tenant_id == principal.tenant_id:
            tenant_count += 1
        recomputed = compute_record_hash(
            tenant_id=rec.tenant_id,
            actor_id=rec.actor_id,
            action=rec.action,
            payload=rec.payload,
            prev_hash=rec.prev_hash,
            created_at=rec.created_at,
        )
        if rec.prev_hash != expected_prev or rec.record_hash != recomputed:
            return {
                "verified": False,
                "records_checked": idx,
                "tenant_records_checked": tenant_count,
                "broken_sequence": idx,
            }
        expected_prev = rec.record_hash
    return {
        "verified": True,
        "records_checked": len(ledger.records),
        "tenant_records_checked": tenant_count,
        "broken_sequence": None,
    }


@router.get("/audit/export")
def export_org_audit_log(
    request: Request,
    format: Literal["csv", "json"] = Query(default="csv"),
    principal: AuthenticatedPrincipal = Depends(require_org_permission("audit:export")),
) -> Response:
    """Export tenant-scoped audit trail as sanitized CSV or JSON."""
    assert principal.tenant_id is not None
    entries = get_org_audit_log(request=request, action=None, limit=None, principal=principal)["items"]
    request.app.state.audit_ledger.append(
        actor_id=principal.user_id,
        action="ORG_AUDIT_EXPORTED",
        tenant_id=principal.tenant_id,
        payload={"format": format, "records": len(entries)},
    )

    if format == "json":
        return Response(
            content=json.dumps({"items": entries, "total": len(entries)}, indent=2),
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="org-audit-log.json"'},
        )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["sequence", "created_at", "action", "actor_id", "payload", "record_hash"])
    for item in entries:
        writer.writerow(
            [
                item["sequence"],
                item["created_at"],
                sanitize_csv_cell(str(item["action"])),
                sanitize_csv_cell(str(item["actor_id"])),
                sanitize_csv_cell(json.dumps(item["payload"], sort_keys=True)),
                item["record_hash"],
            ]
        )
    return Response(
        content=output.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="org-audit-log.csv"'},
    )
