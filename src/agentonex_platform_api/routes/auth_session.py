"""Session authentication lifecycle (/api/v1/auth/*): token exchange, OIDC login, /me, logout."""
from __future__ import annotations

import hashlib
import logging
import os
import secrets
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, Field

from agentonex_authz.roles import CanonicalRole
from agentonex_contracts.org_admin import (
    ChangePasswordRequest,
    OrgInvitationAccept,
    OrgInvitationSsoAccept,
    TenantSwitchRequest,
)
from agentonex_platform_api.security.client_ip import client_ip
from agentonex_platform_api.security.login_throttle import ensure_not_throttled, record_failed_sign_in
from agentonex_platform_api.security.app_label import app_label
from agentonex_platform_api.security.auth import (
    AuthenticatedPrincipal,
    console_access_fields,
    decode_and_verify_jwt,
    enrich_principal_from_db,
    require_authenticated_user,
    resolve_principal_memberships,
    resolve_principal_permissions,
    resolve_principal_resource_scopes,
)
from agentonex_platform_api.security.cookies import (
    clear_session_cookies,
    read_id_token_hint,
    set_id_token_hint_cookie,
    set_selected_tenant_cookie,
    set_superadmin_session_cookie,
    set_tenant_session_cookie,
)
from agentonex_platform_api.security.passwords import hash_invite_password
from agentonex_platform_api.security.totp import build_otpauth_uri, generate_totp_secret, verify_totp_code

router = APIRouter(prefix="/api/v1/auth", tags=["auth-session"])
logger = logging.getLogger(__name__)


def _tenant_for_email(request: Request, email: str) -> str | None:
    """Organisation that should see a failed sign-in for this address, if any."""
    email_lower = email.strip().lower()
    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None:
        record = repo.get_user_permissions_by_email(email_lower)
        return str(record["tenant_id"]) if record and record.get("tenant_id") else None
    for tenant_id, members in getattr(request.app.state, "org_user_store", {}).items():
        if any(str(u.get("email", "")).lower() == email_lower for u in members.values()):
            return tenant_id
    return None


def _audit_login_failure(
    request: Request,
    action: str,
    account: str,
    user_id: str | None = None,
    tenant_id: str | None = None,
) -> None:
    """Record a rejected sign-in. Never pass the password or the code.

    The attempt is already refused, so a ledger error is logged and does not change the response.
    """
    record_failed_sign_in(request)
    try:
        request.app.state.audit_ledger.append(
            actor_id=user_id or account[:128],
            action=action,
            tenant_id=tenant_id or _tenant_for_email(request, account),
            payload={"username": account, "ip": client_ip(request), "app": app_label(request)},
        )
    except Exception:  # noqa: BLE001
        logger.error("Audit write failed for %s", action, exc_info=True)


class LogoutRequest(BaseModel):
    """Where the browser should land after Keycloak has ended its own session."""

    return_to: str | None = Field(default=None, max_length=300)


class SessionExchangeRequest(BaseModel):
    """Optional JSON body containing an RS256 OIDC/session JWT to bind into an HttpOnly cookie."""

    token: str | None = None


class OidcLoginRequest(BaseModel):
    """Keycloak OIDC + 6-digit TOTP login request."""

    username: str = Field(..., min_length=2, max_length=255)
    password: str = Field(..., min_length=1, max_length=255)
    totp: str | None = Field(default=None, min_length=6, max_length=8)


class OidcMfaRequest(BaseModel):
    """Second step of an SSO login when the organisation requires a 6-digit TOTP code."""

    mfa_ticket: str = Field(..., min_length=16, max_length=128)
    totp: str = Field(..., min_length=6, max_length=8)


class OidcCallbackRequest(BaseModel):
    """Keycloak OIDC Authorization Code + PKCE callback exchange request."""

    code: str = Field(..., min_length=1, max_length=2048)
    redirect_uri: str = Field(..., min_length=1, max_length=512)
    code_verifier: str | None = Field(default=None, max_length=256)


def _resolve_company_layers(request: Request, tenant_id: str | None) -> tuple[str | None, set[str] | None]:
    """Resolve (tenant_status, licensed_layers) from Postgres or in-memory store."""
    if not tenant_id:
        return None, None

    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None:
        profile = repo.get_tenant_profile(tenant_id)
        if profile is None:
            return None, None
        return str(profile["status"]), set(profile["allowed_layers"])

    for record in request.app.state.tenant_store.values():
        if record.get("id") == tenant_id:
            return str(record.get("status", "ACTIVE")), set(record.get("allowed_layers", []))
    return None, None


def _format_memberships_public(memberships: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "tenant_id": str(m["tenant_id"]),
            "tenant_name": str(m.get("tenant_name") or "Organisation"),
            "tenant_slug": str(m.get("tenant_slug") or ""),
            "roles": list(m.get("roles") or []),
            "allowed_layers": list(m.get("allowed_layers") or ["LAYER_1"]),
        }
        for m in memberships
    ]


def _tenant_session_seconds(request: Request, tenant_id: str | None) -> int:
    """Cookie lifetime from the organisation's session setting (the token's own expiry still applies)."""
    if not tenant_id:
        return 3600
    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None:
        settings = repo.get_security_settings(tenant_id)
    else:
        settings = getattr(request.app.state, "org_settings_store", {}).get(tenant_id, {})
    return int(settings.get("session_timeout_minutes") or 60) * 60


def _bind_session_response(
    raw_token: str,
    request: Request,
    response: Response,
    preferred_tenant_id: str | None = None,
) -> dict[str, Any]:
    """Verify RS256 JWT, enforce org freeze status, bind session cookie, and compute layers."""
    key_source = getattr(request.app.state, "key_resolver", None) or request.app.state.jwt_public_key
    principal = enrich_principal_from_db(
        decode_and_verify_jwt(
            raw_token,
            key_source,
            request.app.state.blacklist_store,
        ),
        request,
        preferred_tenant_id=preferred_tenant_id,
    )

    is_super = CanonicalRole.SUPER_ADMIN in principal.roles
    memberships = [] if is_super else _format_memberships_public(resolve_principal_memberships(principal, request))
    if is_super:
        set_superadmin_session_cookie(response, raw_token)
        cookie_kind = "superadmin"
        effective_layers = sorted(principal.allowed_layers) or [
            "LAYER_1",
            "LAYER_2",
            "LAYER_3",
            "LAYER_4",
            "LAYER_5",
            "OBSERVABILITY",
        ]
    else:
        tenant_status, company_layers = _resolve_company_layers(request, principal.tenant_id)
        if tenant_status == "FROZEN":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Organisation is frozen.",
            )
        max_age = _tenant_session_seconds(request, principal.tenant_id)
        set_tenant_session_cookie(response, raw_token, max_age=max_age)
        if principal.tenant_id:
            set_selected_tenant_cookie(response, principal.tenant_id, max_age=max_age)
        cookie_kind = "tenant"
        if company_layers is not None:
            effective_layers = sorted(company_layers.intersection(principal.allowed_layers))
        else:
            effective_layers = sorted(principal.allowed_layers)

    is_org_admin = (
        not is_super
        and CanonicalRole.TENANT_ADMIN in principal.roles
        and CanonicalRole.TENANT_ADMIN.value in {r.upper() for r in principal.raw_roles}
        and bool(principal.tenant_id)
    )

    resolved_permissions = sorted(resolve_principal_permissions(request, principal))

    return {
        "authenticated": True,
        "cookie_scope": cookie_kind,
        "user_id": principal.user_id,
        "email": principal.email,
        "tenant_id": principal.tenant_id,
        "tenant_name": principal.tenant_name,
        "roles": sorted(r.value for r in principal.roles),
        "raw_roles": sorted(principal.raw_roles),
        "permissions": resolved_permissions,
        "is_org_admin": is_org_admin,
        **console_access_fields(request, principal, is_org_admin),
        "is_super_admin": is_super,
        "must_change_password": principal.must_change_password,
        "allowed_layers": effective_layers,
        "memberships": memberships,
    }


@router.get("/oidc/config")
def get_oidc_config(request: Request) -> dict[str, Any]:
    """Return public Keycloak OIDC & SAML SSO endpoint metadata for Portal /login."""
    return request.app.state.keycloak_sync.oidc_metadata()


MFA_TICKET_TTL_SECONDS = 300
MFA_TICKET_MAX_ATTEMPTS = 5


def _mfa_ticket_store(request: Request) -> dict[str, dict[str, Any]]:
    store = getattr(request.app.state, "mfa_ticket_store", None)
    if store is None:
        store = {}
        request.app.state.mfa_ticket_store = store
    return store


def _member_requires_totp(request: Request, tenant_id: str, user_id: str, email: str | None) -> bool:
    """Per-member "Require TOTP" flag set by the Organisation Admin on this tenant's membership."""
    email_lower = (email or "").strip().lower()
    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None:
        memberships = repo.resolve_active_memberships_by_identity(
            keycloak_user_id=user_id, email=email_lower, email_verified=bool(email_lower)
        )
        return any(str(m.get("tenant_id")) == tenant_id and m.get("mfa_required") for m in memberships)
    members = getattr(request.app.state, "org_user_store", {}).get(tenant_id, {})
    return any(
        bool(u.get("mfa_required"))
        and (u.get("keycloak_user_id") == user_id or str(u.get("email", "")).lower() == email_lower)
        for u in members.values()
    )


def _check_tenant_totp_policy(
    request: Request,
    tenant_id: str | None,
    user_id: str,
    submitted_totp: str | None,
    account_label: str | None = None,
) -> None:
    """Enforce 6-digit TOTP when turned ON in Organisation Admin Settings or personal MFA enrollment.

    - Enrolled user: a valid code from their authenticator is always required.
    - Org enforces TOTP but user has not enrolled yet: first-login enrollment. A pending secret is
      issued (TOTP_SETUP_REQUIRED) and the first valid code activates it. Any random 6 digits are
      never accepted.
    """
    if not tenant_id:
        return

    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None:
        sec = repo.get_security_settings(tenant_id)
        mfa_rec = repo.get_mfa_enrollment(tenant_id, user_id)
    else:
        sec = request.app.state.org_settings_store.get(tenant_id, {"enforce_totp_mfa": False})
        mfa_rec = request.app.state.org_totp_store.get((tenant_id, user_id))

    enrolled = bool(mfa_rec and mfa_rec.get("enrolled"))
    org_enforced = bool(sec.get("enforce_totp_mfa", False)) or _member_requires_totp(
        request, tenant_id, user_id, account_label
    )
    if not org_enforced and not enrolled:
        return

    code = (submitted_totp or "").strip().replace(" ", "")

    if enrolled:
        if not code:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={
                    "code": "TOTP_REQUIRED",
                    "message": "Enter the 6-digit code from your Authenticator App.",
                },
            )
        if not verify_totp_code(str(mfa_rec["totp_secret"]), code):
            _audit_login_failure(request, "AUTH_MFA_FAILED", account_label or user_id, user_id, tenant_id)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={
                    "code": "TOTP_INVALID",
                    "message": "Invalid 6-Digit Authenticator Code. Check your app and try again.",
                },
            )
        return

    # Organisation enforces TOTP but this user has no authenticator yet -> first-login enrollment
    secret = str(mfa_rec["totp_secret"]) if mfa_rec and mfa_rec.get("totp_secret") else ""
    if not secret:
        secret = generate_totp_secret()
        if repo is not None:
            repo.upsert_mfa_enrollment(tenant_id, user_id, secret, enrolled=False)
        else:
            request.app.state.org_totp_store[(tenant_id, user_id)] = {"totp_secret": secret, "enrolled": False}

    setup_info = {
        "secret": secret,
        "otpauth_uri": build_otpauth_uri(secret, account_label or user_id, issuer="AgentoNex"),
    }
    if not code:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "code": "TOTP_SETUP_REQUIRED",
                "message": (
                    "Your organisation requires a 6-digit Authenticator code. Add this key to Google/Microsoft "
                    "Authenticator, then enter the 6-digit code it shows."
                ),
                **setup_info,
            },
        )
    if not verify_totp_code(secret, code):
        _audit_login_failure(request, "AUTH_MFA_FAILED", account_label or user_id, user_id, tenant_id)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "code": "TOTP_INVALID",
                "message": "Invalid 6-Digit Authenticator Code. Check your app and try again.",
                **setup_info,
            },
        )

    if repo is not None:
        repo.upsert_mfa_enrollment(tenant_id, user_id, secret, enrolled=True)
    else:
        request.app.state.org_totp_store[(tenant_id, user_id)] = {"totp_secret": secret, "enrolled": True}
    request.app.state.audit_ledger.append(
        actor_id=user_id,
        action="ORG_MFA_TOTP_ENROLLED",
        tenant_id=tenant_id,
        payload={"enrolled": True, "method": "login_enrollment"},
    )


@router.post("/oidc/login")
def oidc_login(
    payload: OidcLoginRequest,
    request: Request,
    response: Response,
) -> dict[str, Any]:
    """Authenticate credentials + conditional 6-digit TOTP via Keycloak OIDC and bind cookie."""
    ensure_not_throttled(request)
    try:
        token_payload = request.app.state.keycloak_sync.authenticate_oidc(
            username=payload.username,
            password=payload.password,
            totp=payload.totp,
        )
    except PermissionError as exc:
        _audit_login_failure(request, "AUTH_LOGIN_FAILED", payload.username)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Keycloak OIDC endpoint unavailable: {exc}",
        ) from exc

    access_token = str(token_payload.get("access_token", "")).strip()
    if not access_token:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Keycloak OIDC response missing access_token.",
        )

    key_source = getattr(request.app.state, "key_resolver", None) or request.app.state.jwt_public_key
    principal = enrich_principal_from_db(
        decode_and_verify_jwt(
            access_token,
            key_source,
            request.app.state.blacklist_store,
        ),
        request,
    )
    _check_tenant_totp_policy(
        request,
        principal.tenant_id,
        principal.user_id,
        payload.totp,
        account_label=principal.email or payload.username,
    )

    session_info = _bind_session_response(access_token, request, response)
    if token_payload.get("id_token"):
        set_id_token_hint_cookie(response, str(token_payload["id_token"]))
    request.app.state.audit_ledger.append(
        actor_id=session_info["user_id"],
        action="AUTH_OIDC_LOGIN",
        tenant_id=session_info["tenant_id"],
        payload={"username": payload.username, "cookie_scope": session_info["cookie_scope"], "ip": client_ip(request), "app": app_label(request), "roles": session_info["raw_roles"]},
    )
    return session_info


@router.post("/oidc/callback")
def oidc_callback(
    payload: OidcCallbackRequest,
    request: Request,
    response: Response,
) -> dict[str, Any]:
    """Exchange Keycloak OIDC/SAML broker authorization code for a verified session cookie."""
    try:
        token_payload = request.app.state.keycloak_sync.exchange_code(
            code=payload.code,
            redirect_uri=payload.redirect_uri,
            code_verifier=payload.code_verifier,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Keycloak token exchange unavailable: {exc}",
        ) from exc

    access_token = str(token_payload.get("access_token", "")).strip()
    if not access_token:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Keycloak token response missing access_token.",
        )

    # SSO logins must satisfy the same organisation TOTP policy as password logins.
    key_source = getattr(request.app.state, "key_resolver", None) or request.app.state.jwt_public_key
    principal = enrich_principal_from_db(
        decode_and_verify_jwt(access_token, key_source, request.app.state.blacklist_store),
        request,
    )
    try:
        _check_tenant_totp_policy(
            request,
            principal.tenant_id,
            principal.user_id,
            None,
            account_label=principal.email,
        )
    except HTTPException as exc:
        detail = exc.detail if isinstance(exc.detail, dict) else None
        if detail is None or detail.get("code") not in ("TOTP_REQUIRED", "TOTP_SETUP_REQUIRED"):
            raise
        store = _mfa_ticket_store(request)
        now = time.monotonic()
        for k in [k for k, v in store.items() if v["expires"] < now]:
            store.pop(k, None)
        ticket = secrets.token_urlsafe(32)
        store[ticket] = {
            "access_token": access_token,
            "id_token": str(token_payload.get("id_token") or ""),
            "tenant_id": principal.tenant_id,
            "user_id": principal.user_id,
            "email": principal.email,
            "attempts": 0,
            "expires": now + MFA_TICKET_TTL_SECONDS,
        }
        raise HTTPException(status_code=exc.status_code, detail={**detail, "mfa_ticket": ticket}) from exc

    return _complete_sso_session(access_token, request, response, str(token_payload.get("id_token") or ""))


def _complete_sso_session(
    access_token: str, request: Request, response: Response, id_token: str = ""
) -> dict[str, Any]:
    session_info = _bind_session_response(access_token, request, response)
    if id_token:
        set_id_token_hint_cookie(response, id_token)
    request.app.state.audit_ledger.append(
        actor_id=session_info["user_id"],
        action="AUTH_SSO_LOGIN",
        tenant_id=session_info["tenant_id"],
        payload={"cookie_scope": session_info["cookie_scope"], "ip": client_ip(request), "app": app_label(request), "roles": session_info["raw_roles"]},
    )
    return session_info


@router.post("/oidc/mfa")
def oidc_sso_mfa(
    payload: OidcMfaRequest,
    request: Request,
    response: Response,
) -> dict[str, Any]:
    """Complete an SSO login by verifying the 6-digit TOTP code bound to a short-lived MFA ticket."""
    ensure_not_throttled(request)
    store = _mfa_ticket_store(request)
    entry = store.get(payload.mfa_ticket)
    if entry is None or entry["expires"] < time.monotonic():
        store.pop(payload.mfa_ticket, None)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "MFA_TICKET_EXPIRED", "message": "Sign-in session expired. Please sign in again."},
        )
    entry["attempts"] += 1
    if entry["attempts"] > MFA_TICKET_MAX_ATTEMPTS:
        store.pop(payload.mfa_ticket, None)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "MFA_TICKET_EXPIRED", "message": "Too many invalid codes. Please sign in again."},
        )

    _check_tenant_totp_policy(
        request,
        entry["tenant_id"],
        entry["user_id"],
        payload.totp,
        account_label=entry.get("email"),
    )
    store.pop(payload.mfa_ticket, None)
    return _complete_sso_session(str(entry["access_token"]), request, response, str(entry.get("id_token") or ""))


@router.post("/session")
def exchange_session_cookie(
    request: Request,
    response: Response,
    payload: SessionExchangeRequest | None = None,
) -> dict[str, Any]:
    """Verify RS256 JWT and bind __Host-agx_superadmin_session or __Host-agx_tenant_session cookie."""
    auth_header = request.headers.get("Authorization", "")
    raw_token = (
        auth_header[7:].strip()
        if auth_header.startswith("Bearer ")
        else (payload.token.strip() if payload and payload.token else "")
    )
    if not raw_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Bearer token or JSON token required for session exchange.",
        )

    return _bind_session_response(raw_token, request, response)


@router.get("/me")
def get_current_session(
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_authenticated_user),
) -> dict[str, Any]:
    """Return identity metadata extracted from the verified RS256 session."""
    is_super = CanonicalRole.SUPER_ADMIN in principal.roles
    is_org_admin = (
        not is_super
        and CanonicalRole.TENANT_ADMIN in principal.roles
        and CanonicalRole.TENANT_ADMIN.value in {r.upper() for r in principal.raw_roles}
        and bool(principal.tenant_id)
    )
    resolved_permissions = sorted(resolve_principal_permissions(request, principal))
    resolved_scopes = resolve_principal_resource_scopes(request, principal)
    memberships = [] if is_super else _format_memberships_public(resolve_principal_memberships(principal, request))
    return {
        "user_id": principal.user_id,
        "email": principal.email,
        "tenant_id": principal.tenant_id,
        "tenant_name": principal.tenant_name,
        "roles": sorted(r.value for r in principal.roles),
        "raw_roles": sorted(principal.raw_roles),
        "permissions": resolved_permissions,
        "resource_scopes": resolved_scopes,
        "is_org_admin": is_org_admin,
        **console_access_fields(request, principal, is_org_admin),
        "is_super_admin": is_super,
        "must_change_password": principal.must_change_password,
        "allowed_layers": sorted(principal.allowed_layers),
        "memberships": memberships,
    }


def _find_mem_invitation_by_hash(request: Request, token_hash: str) -> tuple[str, dict[str, Any]] | None:
    inv_store: dict[str, dict[str, dict[str, Any]]] = getattr(request.app.state, "org_invitation_store", {})
    for tid, records in inv_store.items():
        for rec in records.values():
            if rec.get("token_hash") == token_hash:
                return tid, rec
    return None


@router.get("/invitations/verify")
def verify_invitation_token(
    request: Request,
    token: str = Query(..., min_length=16, max_length=256),
) -> dict[str, Any]:
    """Return non-sensitive preview of a single-use email invitation for /invite onboarding UI."""
    token_hash = hashlib.sha256(token.strip().encode("utf-8")).hexdigest()
    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None:
        inv = repo.get_invitation_by_token_hash(token_hash)
        if inv is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Invitation link is invalid.")
        exp = inv["expires_at"]
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        if inv["status"] == "PENDING" and exp < datetime.now(timezone.utc):
            inv["status"] = "EXPIRED"
        org_name = str(inv.get("org_name") or "Organisation")
    else:
        found = _find_mem_invitation_by_hash(request, token_hash)
        if found is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Invitation link is invalid.")
        tid, rec = found
        exp = datetime.fromisoformat(str(rec["expires_at"]))
        if rec["status"] == "PENDING" and exp < datetime.now(timezone.utc):
            rec["status"] = "EXPIRED"
        inv = dict(rec)
        tenant_rec = next((t for t in request.app.state.tenant_store.values() if t.get("id") == tid), None)
        org_name = str(tenant_rec.get("name") or "Organisation") if tenant_rec else "Organisation"

    account_exists = False
    find_user = getattr(getattr(request.app.state, "keycloak_sync", None), "find_user", None)
    if callable(find_user):
        try:
            kc_acc = find_user(str(inv["email"]).lower())
            if kc_acc is not None:
                provisioned_by_invite = (
                    str(inv.get("password_mode", "SELF_SERVE")) == "ADMIN_INITIAL"
                    and "UPDATE_PASSWORD" in (kc_acc.get("required_actions") or [])
                )
                account_exists = not provisioned_by_invite
        except Exception:  # noqa: BLE001
            account_exists = False

    return {
        "valid": inv["status"] == "PENDING",
        "status": inv["status"],
        "org_name": org_name,
        "tenant_id": inv["tenant_id"],
        "email": inv["email"],
        "first_name": inv.get("first_name", ""),
        "last_name": inv.get("last_name", ""),
        "roles": inv["roles"],
        "allowed_layers": inv["allowed_layers"],
        "password_mode": inv.get("password_mode", "SELF_SERVE"),
        "must_change_password": bool(inv.get("must_change_password", False)),
        "account_exists": account_exists,
    }


def _mem_accept_invitation(
    request: Request,
    *,
    token_hash: str,
    first_name: str,
    last_name: str,
    keycloak_user_id: str | None = None,
) -> dict[str, Any]:
    import uuid

    found = _find_mem_invitation_by_hash(request, token_hash)
    if found is None:
        raise KeyError("Invitation link is invalid.")
    tid, rec = found
    tenant_rec = next((t for t in request.app.state.tenant_store.values() if t.get("id") == tid), None)
    if tenant_rec and tenant_rec.get("status") == "FROZEN":
        raise PermissionError("Organisation ingress is frozen.")
    if rec["status"] != "PENDING":
        raise ValueError(f"Invitation is already {rec['status'].lower()}.")
    exp = datetime.fromisoformat(str(rec["expires_at"]))
    if exp < datetime.now(timezone.utc):
        rec["status"] = "EXPIRED"
        raise ValueError("Invitation link has expired.")

    fn = first_name.strip() or str(rec.get("first_name") or "") or str(rec["email"]).split("@")[0]
    ln = last_name.strip() or str(rec.get("last_name") or "") or "Member"
    users = request.app.state.org_user_store.setdefault(tid, {})
    existing = next((u for u in users.values() if u["email"].lower() == rec["email"].lower()), None)
    now_iso = datetime.now(timezone.utc).isoformat()
    if existing:
        existing["status"] = "ACTIVE"
        existing["must_change_password"] = False
        if keycloak_user_id:
            existing["keycloak_user_id"] = keycloak_user_id
        existing["updated_at"] = now_iso
        uid = existing["id"]
    else:
        uid = str(uuid.uuid4())
        users[uid] = {
            "id": uid,
            "tenant_id": tid,
            "keycloak_user_id": keycloak_user_id,
            "email": rec["email"],
            "first_name": fn,
            "last_name": ln,
            "roles": list(rec["roles"]),
            "allowed_layers": list(rec["allowed_layers"]),
            "mfa_required": bool(rec.get("mfa_required", False)),
            "mfa_enabled": False,
            "must_change_password": False,
            "status": "ACTIVE",
            "created_at": now_iso,
            "updated_at": now_iso,
        }
    rec["status"] = "ACCEPTED"
    rec["must_change_password"] = False
    rec["accepted_at"] = now_iso
    return {
        "user_id": uid,
        "tenant_id": tid,
        "org_name": str(tenant_rec.get("name") or "Organisation") if tenant_rec else "Organisation",
        "email": rec["email"],
        "first_name": fn,
        "last_name": ln,
        "roles": list(rec["roles"]),
        "allowed_layers": list(rec["allowed_layers"]),
    }


def _assert_invite_may_set_password(request: Request, token_hash: str) -> None:
    """Block password-based acceptance from overwriting the password of a pre-existing identity.

    The inviting admin receives the invite URL, so allowing it to set a password on an account that
    already exists would let any organisation admin take over any user (or platform admin) by email.
    Password acceptance is only allowed for a brand-new account, or for an account this invite itself
    provisioned with an admin initial password that has not been changed yet (UPDATE_PASSWORD pending).
    Existing users accept by signing in with their current credentials (accept-sso).
    """
    kc = request.app.state.keycloak_sync
    find_user = getattr(kc, "find_user", None)
    if not callable(find_user):
        return
    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None:
        inv = repo.get_invitation_by_token_hash(token_hash)
    else:
        found = _find_mem_invitation_by_hash(request, token_hash)
        inv = found[1] if found else None
    if inv is None:
        return  # accept handler reports the invalid link
    try:
        account = find_user(str(inv["email"]).lower())
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Identity provider lookup failed: {exc}",
        ) from exc
    if account is None:
        return
    provisioned_by_invite = (
        str(inv.get("password_mode", "SELF_SERVE")) == "ADMIN_INITIAL"
        and "UPDATE_PASSWORD" in (account.get("required_actions") or [])
    )
    if not provisioned_by_invite:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "code": "ACCOUNT_EXISTS",
                "message": (
                    "An AgentoNex account already exists for this email. Sign in with your existing "
                    "password to accept the invitation."
                ),
            },
        )


@router.post("/invitations/accept")
def accept_invitation_with_password(
    payload: OrgInvitationAccept,
    request: Request,
    response: Response,
) -> dict[str, Any]:
    """Accept an email invitation by setting/changing a permanent password cleanly."""
    token_hash = hashlib.sha256(payload.token.strip().encode("utf-8")).hexdigest()
    # Validate strength via Argon2id helper before mutating invite state
    hash_invite_password(payload.new_password)

    repo = getattr(request.app.state, "org_repo", None)
    _assert_invite_may_set_password(request, token_hash)
    try:
        if repo is not None:
            accepted = repo.accept_invitation_atomic(
                token_hash=token_hash,
                first_name=payload.first_name,
                last_name=payload.last_name,
            )
        else:
            accepted = _mem_accept_invitation(
                request,
                token_hash=token_hash,
                first_name=payload.first_name,
                last_name=payload.last_name,
            )
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    try:
        kc_res = request.app.state.keycloak_sync.set_user_password(
            email=accepted["email"],
            new_password=payload.new_password,
            first_name=accepted["first_name"],
            last_name=accepted["last_name"],
            temporary=False,
        )
    except Exception as exc:  # noqa: BLE001
        # The link was consumed before the account was created; give it back so the person can try again.
        if repo is not None:
            repo.reopen_invitation(token_hash)
        else:
            found = _find_mem_invitation_by_hash(request, token_hash)
            if found is not None and found[1].get("status") == "ACCEPTED":
                found[1]["status"] = "PENDING"
                found[1]["accepted_at"] = None
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Failed to provision account in Keycloak identity provider: {exc}",
        ) from exc

    if kc_res.get("keycloak_user_id") and repo is not None:
        repo.mark_password_changed(accepted["email"], str(kc_res["keycloak_user_id"]))

    request.app.state.audit_ledger.append(
        actor_id=accepted["user_id"],
        action="ORG_INVITE_ACCEPTED",
        tenant_id=accepted["tenant_id"],
        payload={"email": accepted["email"], "method": "password"},
    )

    # Automatically issue authenticated session when Keycloak live auth succeeds, unless this member must
    # pass the organisation's authenticator step: that happens at the normal sign-in, never skipped here.
    sec = (
        repo.get_security_settings(accepted["tenant_id"])
        if repo is not None
        else request.app.state.org_settings_store.get(accepted["tenant_id"], {})
    )
    mfa_required = bool(sec.get("enforce_totp_mfa", False)) or _member_requires_totp(
        request, accepted["tenant_id"], str(kc_res.get("keycloak_user_id") or accepted["user_id"]), accepted["email"]
    )
    if mfa_required:
        return {
            "accepted": True,
            "signed_in": False,
            "mfa_required": True,
            "email": accepted["email"],
            "tenant_id": accepted["tenant_id"],
            "org_name": accepted["org_name"],
            "roles": accepted["roles"],
            "allowed_layers": accepted["allowed_layers"],
        }

    if request.app.state.keycloak_sync.enabled:
        try:
            tok_data = request.app.state.keycloak_sync.authenticate_oidc(
                username=accepted["email"],
                password=payload.new_password,
            )
            access_tok = str(tok_data.get("access_token", "")).strip()
            if access_tok:
                session_info = _bind_session_response(
                    access_tok,
                    request,
                    response,
                    preferred_tenant_id=accepted["tenant_id"],
                )
                return {**session_info, "accepted": True, "signed_in": True}
        except Exception:  # noqa: BLE001
            pass

    return {
        "accepted": True,
        "signed_in": False,
        "email": accepted["email"],
        "tenant_id": accepted["tenant_id"],
        "org_name": accepted["org_name"],
        "roles": accepted["roles"],
        "allowed_layers": accepted["allowed_layers"],
    }


@router.post("/invitations/accept-sso")
def accept_invitation_via_sso(
    payload: OrgInvitationSsoAccept,
    request: Request,
    response: Response,
    principal: AuthenticatedPrincipal = Depends(require_authenticated_user),
) -> dict[str, Any]:
    """Bind invited organisation membership to a verified SSO user whose email matches the invite."""
    if not principal.email or not principal.email_verified:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Verified email claim required to accept an organisation invitation via SSO.",
        )

    token_hash = hashlib.sha256(payload.token.strip().encode("utf-8")).hexdigest()
    repo = getattr(request.app.state, "org_repo", None)
    inv_preview = (
        repo.get_invitation_by_token_hash(token_hash)
        if repo is not None
        else (lambda f: f[1] if f else None)(_find_mem_invitation_by_hash(request, token_hash))
    )
    if inv_preview is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Invitation link is invalid.")
    if str(inv_preview["email"]).lower() != principal.email.lower():
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Invitation is restricted to '{inv_preview['email']}', but signed-in account is '{principal.email}'.",
        )

    try:
        if repo is not None:
            accepted = repo.accept_invitation_atomic(
                token_hash=token_hash,
                first_name="",
                last_name="",
                keycloak_user_id=principal.user_id,
            )
        else:
            accepted = _mem_accept_invitation(
                request,
                token_hash=token_hash,
                first_name="",
                last_name="",
                keycloak_user_id=principal.user_id,
            )
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    set_selected_tenant_cookie(response, accepted["tenant_id"])
    updated_principal = enrich_principal_from_db(
        principal,
        request,
        preferred_tenant_id=accepted["tenant_id"],
    )
    memberships = _format_memberships_public(resolve_principal_memberships(updated_principal, request))
    resolved_permissions = sorted(resolve_principal_permissions(request, updated_principal))
    is_org_admin = (
        CanonicalRole.TENANT_ADMIN in updated_principal.roles
        and CanonicalRole.TENANT_ADMIN.value in {r.upper() for r in updated_principal.raw_roles}
        and bool(updated_principal.tenant_id)
    )
    request.app.state.audit_ledger.append(
        actor_id=principal.user_id,
        action="ORG_INVITE_ACCEPTED",
        tenant_id=accepted["tenant_id"],
        payload={"email": accepted["email"], "method": "sso"},
    )
    return {
        "accepted": True,
        "user_id": updated_principal.user_id,
        "email": updated_principal.email,
        "tenant_id": updated_principal.tenant_id,
        "tenant_name": accepted["org_name"],
        "roles": sorted(r.value for r in updated_principal.roles),
        "raw_roles": sorted(updated_principal.raw_roles),
        "permissions": resolved_permissions,
        "is_org_admin": is_org_admin,
        **console_access_fields(request, updated_principal, is_org_admin),
        "allowed_layers": sorted(updated_principal.allowed_layers),
        "memberships": memberships,
    }


@router.post("/switch-tenant")
def switch_active_tenant(
    payload: TenantSwitchRequest,
    request: Request,
    response: Response,
    principal: AuthenticatedPrincipal = Depends(require_authenticated_user),
) -> dict[str, Any]:
    """Switch the active organisation context across multi-org memberships verified against DB."""
    if CanonicalRole.SUPER_ADMIN in principal.roles:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="SUPER_ADMIN is globally scoped.")

    memberships = resolve_principal_memberships(principal, request)
    target = next((m for m in memberships if str(m["tenant_id"]) == payload.tenant_id), None)
    if target is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not hold an active membership in that organisation.",
        )

    set_selected_tenant_cookie(response, payload.tenant_id)
    switched = enrich_principal_from_db(principal, request, preferred_tenant_id=payload.tenant_id)
    is_org_admin = (
        CanonicalRole.TENANT_ADMIN in switched.roles
        and CanonicalRole.TENANT_ADMIN.value in {r.upper() for r in switched.raw_roles}
        and bool(switched.tenant_id)
    )
    return {
        "switched": True,
        "tenant_id": switched.tenant_id,
        "tenant_name": switched.tenant_name,
        "roles": sorted(r.value for r in switched.roles),
        "raw_roles": sorted(switched.raw_roles),
        "permissions": sorted(resolve_principal_permissions(request, switched)),
        "resource_scopes": resolve_principal_resource_scopes(request, switched),
        "is_org_admin": is_org_admin,
        **console_access_fields(request, switched, is_org_admin),
        "allowed_layers": sorted(switched.allowed_layers),
        "memberships": _format_memberships_public(memberships),
    }


@router.post("/change-password")
def change_initial_password(
    payload: ChangePasswordRequest,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_authenticated_user),
) -> dict[str, Any]:
    """Allow an authenticated member with must_change_password=True to set a permanent password."""
    if not principal.email:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Session missing email claim.")
    if not principal.must_change_password:
        # Without this gate any stolen session could silently set a permanent new password.
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Password change is only available while an initial password must be replaced. "
            "Use your identity provider's account security page to change your password.",
        )
    hash_invite_password(payload.new_password)
    kc_res = request.app.state.keycloak_sync.set_user_password(
        email=principal.email,
        new_password=payload.new_password,
        temporary=False,
    )
    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None:
        repo.mark_password_changed(principal.email, str(kc_res.get("keycloak_user_id") or ""))
    else:
        for users in request.app.state.org_user_store.values():
            for u in users.values():
                if u["email"].lower() == principal.email.lower():
                    u["must_change_password"] = False
    request.app.state.audit_ledger.append(
        actor_id=principal.user_id,
        action="AUTH_PASSWORD_CHANGED",
        tenant_id=principal.tenant_id,
        payload={"email": principal.email, "ip": client_ip(request), "app": app_label(request), "roles": sorted(principal.raw_roles)},
    )
    return {"changed": True, "must_change_password": False}


@router.post("/logout")
def logout_session(
    request: Request,
    response: Response,
    payload: LogoutRequest | None = None,
    principal: AuthenticatedPrincipal = Depends(require_authenticated_user),
) -> dict[str, Any]:
    """Immediately blacklist token JTI in Redis (<1ms) and clear __Host- cookies.

    When the sign-in kept the Keycloak ID token, also returns ``end_session_url``: Keycloak's logout address with
    ``id_token_hint``, which ends the Keycloak session without its "Do you want to log out?" page. Keycloak only
    redirects to post-logout addresses registered on the client, so ``return_to`` cannot be used as an open redirect.
    """
    request.app.state.blacklist_store.revoke_token(principal.jti, ttl_seconds=3600)
    end_session_url = _keycloak_end_session_url(request, payload.return_to if payload else None)
    clear_session_cookies(response)
    request.app.state.audit_ledger.append(
        actor_id=principal.user_id,
        action="AUTH_LOGOUT",
        tenant_id=principal.tenant_id,
        payload={"jti": principal.jti, "ip": client_ip(request), "app": app_label(request), "roles": sorted(principal.raw_roles)},
    )
    return {"logged_out": True, "revoked_jti": principal.jti, "end_session_url": end_session_url}


def _keycloak_end_session_url(request: Request, return_to: str | None) -> str | None:
    id_token = read_id_token_hint(request.cookies)
    origin = (request.headers.get("origin") or "").rstrip("/")
    path = return_to or "/login"
    if not id_token or not origin.startswith(("http://", "https://")) or not path.startswith("/") or path.startswith("//"):
        return None
    kc = request.app.state.keycloak_sync
    params = {
        "id_token_hint": id_token,
        "post_logout_redirect_uri": f"{origin}{path}",
        "client_id": os.getenv("KEYCLOAK_CLIENT_ID") or "agento-web",
    }
    return f"{kc.server_url}/realms/{kc.realm}/protocol/openid-connect/logout?{urlencode(params)}"
