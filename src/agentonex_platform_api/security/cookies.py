"""Host-only cookie builders preventing cross-subdomain session leakage (RFC 6265bis)."""
from __future__ import annotations

import os

from fastapi import Response

SUPERADMIN_COOKIE_NAME = "__Host-agx_superadmin_session"
TENANT_COOKIE_NAME = "__Host-agx_tenant_session"
SELECTED_TENANT_COOKIE_NAME = "__Host-agx_selected_tenant"
DEV_SUPERADMIN_COOKIE_NAME = "agx_superadmin_session"
DEV_TENANT_COOKIE_NAME = "agx_tenant_session"
DEV_SELECTED_TENANT_COOKIE_NAME = "agx_selected_tenant"
ID_HINT_COOKIE_NAME = "__Host-agx_id_hint"
DEV_ID_HINT_COOKIE_NAME = "agx_id_hint"


def _use_secure_cookies() -> bool:
    return os.getenv("AGX_COOKIE_SECURE", "true").lower() != "false"


def _set_host_cookie(
    response: Response,
    secure_key: str,
    dev_key: str,
    token: str,
    max_age: int,
) -> None:
    is_secure = _use_secure_cookies()
    response.set_cookie(
        key=secure_key if is_secure else dev_key,
        value=token,
        max_age=max_age,
        path="/",
        domain=None,  # Mandatory for __Host- prefix: prevents sending to other subdomains
        secure=is_secure,
        httponly=True,
        samesite="strict" if is_secure else "lax",
    )


def _clear_host_cookie(response: Response, key: str, is_secure: bool) -> None:
    response.delete_cookie(
        key=key,
        path="/",
        domain=None,
        secure=is_secure,
        httponly=True,
        samesite="strict" if is_secure else "lax",
    )


def set_superadmin_session_cookie(response: Response, token: str, max_age: int = 900) -> None:
    """Attach a strict host-only session cookie for admin.agentonex.com."""
    _set_host_cookie(response, SUPERADMIN_COOKIE_NAME, DEV_SUPERADMIN_COOKIE_NAME, token, max_age)


def clear_superadmin_session_cookie(response: Response) -> None:
    """Expire the host-only SuperAdmin cookie on logout."""
    _clear_host_cookie(response, SUPERADMIN_COOKIE_NAME, is_secure=True)
    _clear_host_cookie(response, DEV_SUPERADMIN_COOKIE_NAME, is_secure=False)


def set_tenant_session_cookie(response: Response, token: str, max_age: int = 3600) -> None:
    """Attach a strict host-only session cookie for Organisation Admin & tenant portal."""
    _set_host_cookie(response, TENANT_COOKIE_NAME, DEV_TENANT_COOKIE_NAME, token, max_age)


def set_selected_tenant_cookie(response: Response, tenant_id: str, max_age: int = 3600) -> None:
    """Attach a host-only cookie recording the active switched organisation (validated against DB on use)."""
    _set_host_cookie(
        response,
        SELECTED_TENANT_COOKIE_NAME,
        DEV_SELECTED_TENANT_COOKIE_NAME,
        tenant_id,
        max_age,
    )


def set_id_token_hint_cookie(response: Response, id_token: str, max_age: int = 8 * 3600) -> None:
    """Keep the Keycloak ID token server-side-readable only (HttpOnly), so sign-out can end the Keycloak session
    without Keycloak's "Do you want to log out?" confirmation page."""
    _set_host_cookie(response, ID_HINT_COOKIE_NAME, DEV_ID_HINT_COOKIE_NAME, id_token, max_age)


def read_id_token_hint(cookies: dict[str, str]) -> str:
    return cookies.get(ID_HINT_COOKIE_NAME) or cookies.get(DEV_ID_HINT_COOKIE_NAME) or ""


def clear_session_cookies(response: Response) -> None:
    """Clear SuperAdmin, Tenant session, and selected-tenant cookies on logout."""
    _clear_host_cookie(response, SUPERADMIN_COOKIE_NAME, is_secure=True)
    _clear_host_cookie(response, TENANT_COOKIE_NAME, is_secure=True)
    _clear_host_cookie(response, SELECTED_TENANT_COOKIE_NAME, is_secure=True)
    _clear_host_cookie(response, DEV_SUPERADMIN_COOKIE_NAME, is_secure=False)
    _clear_host_cookie(response, DEV_TENANT_COOKIE_NAME, is_secure=False)
    _clear_host_cookie(response, DEV_SELECTED_TENANT_COOKIE_NAME, is_secure=False)
    _clear_host_cookie(response, ID_HINT_COOKIE_NAME, is_secure=True)
    _clear_host_cookie(response, DEV_ID_HINT_COOKIE_NAME, is_secure=False)
