"""RS256 JWT verification, Redis JTI blacklisting (<1ms), and 5-layer edge guards."""
from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any, Iterator, Protocol

import jwt
from fastapi import Depends, HTTPException, Request, status

from agentonex_authz.evaluators import check_permission_match
from agentonex_authz.mapping import ROLE_PERMISSIONS
from agentonex_authz.effective import merge_resource_scopes
from agentonex_authz.roles import CanonicalRole, normalize_role
from agentonex_platform_api.db.database import scoped_rls_connection
from agentonex_platform_api.security.cookies import (
    DEV_SELECTED_TENANT_COOKIE_NAME,
    DEV_SUPERADMIN_COOKIE_NAME,
    DEV_TENANT_COOKIE_NAME,
    SELECTED_TENANT_COOKIE_NAME,
    SUPERADMIN_COOKIE_NAME,
    TENANT_COOKIE_NAME,
)
from agentonex_platform_api.security.jwks import JwtKeyResolver


class TokenBlacklistStore(Protocol):
    """Abstraction over Redis 7 blacklist store for token JTI and user revocation."""

    def is_token_revoked(self, jti: str) -> bool: ...
    def is_user_suspended(self, user_id: str) -> bool: ...
    def revoke_token(self, jti: str, ttl_seconds: int = 900) -> None: ...
    def suspend_user(self, user_id: str) -> None: ...


class InMemoryBlacklistStore:
    """Fast in-memory blacklist store for unit testing without live Redis."""

    def __init__(self) -> None:
        self._tokens: set[str] = set()
        self._users: set[str] = set()

    def is_token_revoked(self, jti: str) -> bool:
        return jti in self._tokens

    def is_user_suspended(self, user_id: str) -> bool:
        return user_id in self._users

    def revoke_token(self, jti: str, ttl_seconds: int = 900) -> None:
        self._tokens.add(jti)

    def suspend_user(self, user_id: str) -> None:
        self._users.add(user_id)


@dataclass(frozen=True)
class AuthenticatedPrincipal:
    """Verified identity extracted from RS256 JWT."""

    user_id: str
    jti: str
    roles: frozenset[CanonicalRole]
    tenant_id: str | None
    allowed_layers: frozenset[str]
    raw_roles: frozenset[str] = frozenset()
    email: str | None = None
    email_verified: bool = False
    tenant_name: str | None = None
    must_change_password: bool = False


def extract_bearer_or_cookie(request: Request) -> str:
    """Extract JWT from Authorization header or strict host/dev session cookies."""
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        return auth_header[7:].strip()
    cookie_tok = (
        request.cookies.get(SUPERADMIN_COOKIE_NAME)
        or request.cookies.get(TENANT_COOKIE_NAME)
        or request.cookies.get(DEV_SUPERADMIN_COOKIE_NAME)
        or request.cookies.get(DEV_TENANT_COOKIE_NAME)
    )
    if cookie_tok:
        return cookie_tok
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Missing authentication token.",
    )


def decode_and_verify_jwt(
    token: str,
    public_key: str | JwtKeyResolver,
    blacklist: TokenBlacklistStore,
    algorithms: tuple[str, ...] = ("RS256",),
) -> AuthenticatedPrincipal:
    """Verify RS256 signature, expiration, and Redis JTI/user revocation status."""
    verification_key = (
        public_key.resolve_key(token) if isinstance(public_key, JwtKeyResolver) else public_key
    )
    try:
        claims = jwt.decode(
            token,
            verification_key,
            algorithms=list(algorithms),
            options={"verify_aud": False},
        )
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid or expired token: {exc}",
        ) from exc

    user_id = str(claims.get("sub", ""))
    jti = str(claims.get("jti", ""))
    if not user_id or not jti:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token missing required 'sub' or 'jti' claims.",
        )

    if blacklist.is_token_revoked(jti) or blacklist.is_user_suspended(user_id):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session has been revoked.",
        )

    ignored_kc_roles = {"offline_access", "uma_authorization"}
    top_roles = [str(r).strip() for r in (claims.get("roles") or []) if str(r).strip()]
    realm_roles = [
        str(r).strip()
        for r in ((claims.get("realm_access") or {}).get("roles") or [])
        if str(r).strip()
        and str(r).strip() not in ignored_kc_roles
        and not str(r).strip().startswith("default-roles-")
    ]
    raw_roles = frozenset([*top_roles, *realm_roles])
    normalized_set: set[CanonicalRole] = set()
    for role_value in raw_roles:
        try:
            normalized_set.add(normalize_role(role_value))
        except ValueError:
            # Tenant custom roles are preserved in raw_roles without elevating to built-in roles.
            continue
    normalized_roles = frozenset(normalized_set)
    allowed_layers = frozenset(claims.get("allowed_layers", []))
    tenant_ids_claim = claims.get("tenant_ids")
    tenant_id = (
        claims.get("tenant_id")
        or claims.get("organization_id")
        or claims.get("saml_tenant_id")
        or (tenant_ids_claim[0] if isinstance(tenant_ids_claim, list) and tenant_ids_claim else None)
    )

    return AuthenticatedPrincipal(
        user_id=user_id,
        jti=jti,
        roles=normalized_roles,
        tenant_id=tenant_id,
        allowed_layers=allowed_layers,
        raw_roles=raw_roles,
        email=str(claims["email"]).strip().lower() if claims.get("email") else None,
        email_verified=bool(claims.get("email_verified", False)),
    )


def resolve_principal_memberships(
    principal: AuthenticatedPrincipal,
    request: Request,
) -> list[dict[str, object]]:
    """Return all active non-frozen organisation memberships for this verified identity."""
    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None and hasattr(repo, "resolve_active_memberships_by_identity"):
        return list(
            repo.resolve_active_memberships_by_identity(
                keycloak_user_id=principal.user_id,
                email=principal.email,
                email_verified=principal.email_verified,
            )
        )

    user_store: dict[str, dict[str, dict[str, object]]] = getattr(request.app.state, "org_user_store", {})
    tenant_store: dict[str, dict[str, object]] = getattr(request.app.state, "tenant_store", {})
    memberships: list[dict[str, object]] = []
    for tid, users in user_store.items():
        tenant_rec = next((t for t in tenant_store.values() if t.get("id") == tid), None)
        if tenant_rec and str(tenant_rec.get("status", "ACTIVE")) == "FROZEN":
            continue
        for u in users.values():
            matches_sub = bool(u.get("keycloak_user_id")) and str(u.get("keycloak_user_id")) == principal.user_id
            matches_email = bool(
                principal.email and principal.email_verified and str(u.get("email", "")).lower() == principal.email
            )
            if (matches_sub or matches_email) and u.get("status") == "ACTIVE":
                memberships.append(
                    {
                        "user_id": u["id"],
                        "tenant_id": tid,
                        "tenant_name": str(tenant_rec.get("name", "Organisation")) if tenant_rec else "Organisation",
                        "tenant_slug": str(tenant_rec.get("slug", "")) if tenant_rec else "",
                        "email": u.get("email", ""),
                        "roles": list(u.get("roles", [])),  # type: ignore[arg-type]
                        "allowed_layers": list(u.get("allowed_layers", ["LAYER_1"])),  # type: ignore[arg-type]
                        "mfa_required": bool(u.get("mfa_required", False)),
                        "must_change_password": bool(u.get("must_change_password", False)),
                    }
                )
    return memberships


def enrich_principal_from_db(
    principal: AuthenticatedPrincipal,
    request: Request,
    preferred_tenant_id: str | None = None,
) -> AuthenticatedPrincipal:
    """Hydrate tenant_id, active org switch cookie, and DB roles for verified identities."""
    if CanonicalRole.SUPER_ADMIN in principal.roles:
        return principal

    selected_cookie = (
        preferred_tenant_id
        or request.cookies.get(SELECTED_TENANT_COOKIE_NAME)
        or request.cookies.get(DEV_SELECTED_TENANT_COOKIE_NAME)
        or ""
    ).strip()

    memberships = resolve_principal_memberships(principal, request)
    chosen: dict[str, object] | None = None
    if selected_cookie and memberships:
        chosen = next((m for m in memberships if str(m.get("tenant_id")) == selected_cookie), None)
    if chosen is None and not (principal.tenant_id and principal.roles) and memberships:
        if principal.tenant_id:
            chosen = next((m for m in memberships if str(m.get("tenant_id")) == principal.tenant_id), None)
        if chosen is None:
            chosen = memberships[0]

    if chosen is None:
        return principal

    db_user_id = str(chosen.get("user_id") or principal.user_id)
    blacklist: TokenBlacklistStore | None = getattr(request.app.state, "blacklist_store", None)
    if blacklist is not None and blacklist.is_user_suspended(db_user_id):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session has been revoked.",
        )

    db_raw_roles = frozenset(
        str(r).strip() for r in (chosen.get("roles") or []) if str(r).strip()  # type: ignore[union-attr]
    )
    # Use DB roles cleanly when switching tenants, or merge with non-empty JWT claims when hydrating initially
    is_switched = bool(selected_cookie and str(chosen.get("tenant_id")) == selected_cookie)
    merged_raw = db_raw_roles if is_switched else (principal.raw_roles | db_raw_roles)
    norm_set: set[CanonicalRole] = set() if is_switched else set(principal.roles)
    for role_val in db_raw_roles:
        try:
            norm_set.add(normalize_role(role_val))
        except ValueError:
            continue

    db_layers = frozenset(str(l) for l in (chosen.get("allowed_layers") or []))  # type: ignore[union-attr]
    return AuthenticatedPrincipal(
        user_id=principal.user_id,
        jti=principal.jti,
        roles=frozenset(norm_set),
        tenant_id=str(chosen["tenant_id"]),
        allowed_layers=db_layers if db_layers else principal.allowed_layers,
        raw_roles=merged_raw,
        email=principal.email or (str(chosen["email"]).lower() if chosen.get("email") else None),
        email_verified=principal.email_verified,
        tenant_name=str(chosen["tenant_name"]) if chosen.get("tenant_name") else None,
        must_change_password=bool(chosen.get("must_change_password", False)),
    )


def require_authenticated_user(request: Request) -> AuthenticatedPrincipal:
    """FastAPI dependency verifying RS256 signature and Redis JTI/user revocation."""
    token = extract_bearer_or_cookie(request)
    key_source = getattr(request.app.state, "key_resolver", None) or request.app.state.jwt_public_key
    blacklist = request.app.state.blacklist_store
    principal = decode_and_verify_jwt(token, key_source, blacklist)
    return enrich_principal_from_db(principal, request)


def require_super_admin(
    principal: AuthenticatedPrincipal = Depends(require_authenticated_user),
) -> AuthenticatedPrincipal:
    """FastAPI dependency enforcing Master Realm SUPER_ADMIN authority."""
    if CanonicalRole.SUPER_ADMIN not in principal.roles:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="SUPER_ADMIN privileges required for Platform Admin.",
        )
    return principal


def _is_explicit_tenant_admin(principal: AuthenticatedPrincipal) -> bool:
    """Require an explicit TENANT_ADMIN claim, blocking legacy escalation aliases."""
    return (
        CanonicalRole.TENANT_ADMIN in principal.roles
        and CanonicalRole.TENANT_ADMIN.value in {r.upper() for r in principal.raw_roles}
    )


def _assert_tenant_active(request: Request, tenant_id: str) -> None:
    """Reject Organisation Admin access if the tenant has been frozen."""
    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None:
        profile = repo.get_tenant_profile(tenant_id)
        if profile is not None and str(profile.get("status", "ACTIVE")) == "FROZEN":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Organisation ingress has been frozen.",
            )
        return

    tenant_store: dict[str, dict[str, object]] = getattr(request.app.state, "tenant_store", {})
    for record in tenant_store.values():
        if record.get("id") == tenant_id and str(record.get("status", "ACTIVE")) == "FROZEN":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Organisation ingress has been frozen.",
            )


def require_tenant_admin(
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_authenticated_user),
) -> AuthenticatedPrincipal:
    """FastAPI dependency enforcing strict Organisation Admin (TENANT_ADMIN) scoped to an active tenant_id."""
    if not _is_explicit_tenant_admin(principal):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="TENANT_ADMIN privileges required for Organisation Admin.",
        )
    if not principal.tenant_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Organisation Admin token missing tenant_id scope.",
        )
    try:
        uuid.UUID(principal.tenant_id)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Organisation Admin token has malformed tenant_id scope.",
        ) from exc
    _assert_tenant_active(request, principal.tenant_id)
    return principal


_CONSOLE_BUILTIN_ROLES = frozenset(
    r.value
    for r in (
        CanonicalRole.BI_ANALYST, CanonicalRole.BI_VALIDATOR, CanonicalRole.AGENT_DEVELOPER, CanonicalRole.PUBLISHER,
        CanonicalRole.OPERATOR, CanonicalRole.APPROVER, CanonicalRole.VIEWER,
    )
)
# Holding any of these means the member legitimately uses the organisation console.
_CONSOLE_PERMISSION_PREFIXES = (
    "user:", "role:", "billing:", "audit:", "integration:create", "integration:update", "integration:delete",
    "integration:test", "dashboard:", "observability:console", "observability:alerts:create", "observability:alerts:update",
    "observability:alerts:delete", "observability:alerts:test", "subscription:",
    "member:", "tenant:update", "tenant:write", "tenant:security", "tenant:api_key",
)


def org_granted_permissions(request: Request, principal: AuthenticatedPrincipal) -> frozenset[str]:
    """Permissions a non-admin may use in the organisation console: specific codes only.

    A global wildcard such as the Viewer role's ``*:read`` is ignored here, otherwise every viewer could
    read members, billing and the audit log. Namespace wildcards (``user:*``) and exact codes count.
    """
    granted: set[str] = set(_custom_role_permissions(request, principal))
    overridden = _overridden_builtin_roles(request, principal)
    for raw in principal.raw_roles:
        # Exact canonical names only. Legacy aliases (ORG_ADMIN, admin, ...) normalise to TENANT_ADMIN
        # in the token, and must not turn into admin permissions here. Platform roles have no console access.
        name = raw.strip()
        if name in _CONSOLE_BUILTIN_ROLES and name not in overridden:
            granted.update(ROLE_PERMISSIONS.get(CanonicalRole(name), set()))
    return frozenset(p for p in granted if not p.startswith("*") and not p.startswith("platform:"))


def has_console_access(granted: frozenset[str] | set[str]) -> bool:
    return any(p.startswith(_CONSOLE_PERMISSION_PREFIXES) for p in granted)


def console_access_fields(
    request: Request, principal: AuthenticatedPrincipal, is_org_admin: bool
) -> dict[str, object]:
    """What the portal needs to decide whether, and how much of, the organisation console to show."""
    if is_org_admin:
        return {"can_access_org_console": True, "org_console_permissions": []}
    if not principal.tenant_id or CanonicalRole.SUPER_ADMIN in principal.roles:
        return {"can_access_org_console": False, "org_console_permissions": []}
    granted = org_granted_permissions(request, principal)
    can = has_console_access(granted)
    return {"can_access_org_console": can, "org_console_permissions": sorted(granted) if can else []}


def require_org_permission(*required: str, console_access: bool = False):
    """Dependency factory: Organisation Admins pass; anyone else needs every listed permission code.

    ``console_access=True`` instead requires holding at least one organisation-console permission
    (used for a console user's own account settings such as their authenticator).
    """

    def _dependency(
        request: Request,
        principal: AuthenticatedPrincipal = Depends(require_authenticated_user),
    ) -> AuthenticatedPrincipal:
        if not principal.tenant_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Organisation token missing tenant_id scope.",
            )
        try:
            uuid.UUID(principal.tenant_id)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Organisation token has malformed tenant_id scope.",
            ) from exc
        if not _is_explicit_tenant_admin(principal):
            if CanonicalRole.SUPER_ADMIN in principal.roles:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="TENANT_ADMIN privileges required for Organisation Admin.",
                )
            granted = org_granted_permissions(request, principal)
            missing = [c for c in required if not check_permission_match(set(granted), c)]
            if missing or (console_access and not has_console_access(granted)):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"You do not have permission for this action ({', '.join(missing) or 'console access'}).",
                )
        _assert_tenant_active(request, principal.tenant_id)
        return principal

    return _dependency


def get_tenant_rls_connection(
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_tenant_admin),
) -> Iterator[object]:
    """Yield a transaction-local Postgres connection locked by app.current_tenant RLS, or None in memory mode."""
    engine = getattr(request.app.state, "db_engine", None)
    if engine is None:
        yield None
        return
    with scoped_rls_connection(engine, role="TENANT_ADMIN", tenant_id=principal.tenant_id) as conn:
        yield conn


def resolve_principal_permissions(
    request: Request,
    principal: AuthenticatedPrincipal,
) -> frozenset[str]:
    """Resolve effective permission strings across canonical roles and tenant custom roles."""
    if CanonicalRole.SUPER_ADMIN in principal.roles:
        return frozenset({"*"})

    resolved: set[str] = set()
    overridden = _overridden_builtin_roles(request, principal)
    for role in principal.roles:
        if role.value in overridden:
            continue  # this organisation edited (or removed) the role: its own permissions apply instead
        for perm in ROLE_PERMISSIONS.get(role, set()):
            if not perm.startswith("platform:"):
                resolved.add(perm)

    resolved.update(_custom_role_permissions(request, principal))
    return frozenset(resolved)


def _overridden_builtin_roles(request: Request, principal: AuthenticatedPrincipal) -> set[str]:
    """Built-in roles of the principal that their organisation has edited or removed."""
    if not principal.tenant_id or not principal.raw_roles:
        return set()
    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None and hasattr(repo, "list_custom_roles"):
        try:
            uuid.UUID(principal.tenant_id)
            rows = repo.list_custom_roles(principal.tenant_id)
        except ValueError:
            return set()
    else:
        store = getattr(request.app.state, "org_custom_role_store", {})
        rows = list(store.get(principal.tenant_id, {}).values())
    return {str(r["role"]).upper() for r in rows if r.get("is_override")}


def _custom_role_permissions(request: Request, principal: AuthenticatedPrincipal) -> list[str]:
    """Permission codes granted by this tenant's custom roles that the principal holds."""
    custom_perms: list[str] = []
    if principal.tenant_id and principal.raw_roles:
        repo = getattr(request.app.state, "org_repo", None)
        if repo is not None and hasattr(repo, "get_permissions_for_roles"):
            try:
                uuid.UUID(principal.tenant_id)
                custom_perms = repo.get_permissions_for_roles(
                    principal.tenant_id,
                    sorted(principal.raw_roles),
                )
            except ValueError:
                custom_perms = []
        else:
            custom_store: dict[str, dict[str, dict[str, object]]] = getattr(
                request.app.state, "org_custom_role_store", {}
            )
            tenant_roles = custom_store.get(principal.tenant_id, {})
            for raw_role in principal.raw_roles:
                rec = tenant_roles.get(raw_role.strip().lower())
                if rec:
                    for p in rec.get("permissions") or []:  # type: ignore[union-attr]
                        s = str(p).strip()
                        if s and not s.startswith("platform:"):
                            custom_perms.append(s)
    return custom_perms


def resolve_principal_resource_scopes(
    request: Request,
    principal: AuthenticatedPrincipal,
) -> dict[str, dict[str, dict[str, Any]]]:
    """Resolve merged per-layer resource scopes across assigned custom roles."""
    if CanonicalRole.SUPER_ADMIN in principal.roles or not principal.tenant_id or not principal.raw_roles:
        return {}
    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None and hasattr(repo, "get_resource_scopes_for_roles"):
        try:
            uuid.UUID(principal.tenant_id)
            return repo.get_resource_scopes_for_roles(principal.tenant_id, sorted(principal.raw_roles))
        except ValueError:
            return {}
    custom_store: dict[str, dict[str, dict[str, Any]]] = getattr(
        request.app.state, "org_custom_role_store", {}
    )
    tenant_roles = custom_store.get(principal.tenant_id, {})
    merged = merge_resource_scopes(
        (rec.get("resource_scopes") or {})
        for rec in (tenant_roles.get(r.strip().lower()) for r in principal.raw_roles)
        if isinstance(rec, dict)
    )
    return merged


def require_layer_enabled(layer_code: str):
    """Dependency enforcing 5-layer licensing gate for tenant subdomains."""

    def _guard(
        principal: AuthenticatedPrincipal = Depends(require_authenticated_user),
    ) -> AuthenticatedPrincipal:
        if CanonicalRole.SUPER_ADMIN in principal.roles:
            return principal
        if layer_code not in principal.allowed_layers:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Organization not licensed for {layer_code}.",
            )
        return principal

    return _guard


INTERNAL_TOKEN_HEADER = "X-Internal-Token"


def require_internal_service(request: Request) -> None:
    """Allow only subdomain services holding PLATFORM_INTERNAL_TOKEN. Fails closed when no token is configured."""
    import hmac

    expected = str(getattr(request.app.state, "internal_service_token", "") or "")
    if not expected:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Internal service endpoint disabled: PLATFORM_INTERNAL_TOKEN is not configured.",
        )
    presented = request.headers.get(INTERNAL_TOKEN_HEADER, "")
    if not presented or not hmac.compare_digest(presented.encode(), expected.encode()):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid internal service token.")
