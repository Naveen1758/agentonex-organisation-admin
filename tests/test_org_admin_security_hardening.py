"""Regression tests for Organisation Admin identity-safety fixes.

- Org admins cannot reset the password of (or take over) a pre-existing identity via Add Member,
  Invite-with-initial-password, or the invite-accept link they receive.
- Self-protection guards match the signed-in admin even when the member record id != Keycloak sub.
- Suspending a member who belongs to other organisations does not disable their shared identity.
- /auth/change-password is only usable while an initial password must be replaced.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlparse

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from agentonex_platform_api.integrations.keycloak_sync import KeycloakUserSync
from agentonex_platform_api.main import create_app

TENANT_A = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
TENANT_B = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"


@pytest.fixture(scope="module")
def keys() -> tuple[str, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()
    pub = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()
    return priv, pub


def _tok(priv: str, sub: str, roles: list[str], tenant_id: str | None = None, email: str | None = None) -> str:
    now = datetime.now(timezone.utc)
    claims: dict[str, object] = {
        "sub": sub,
        "jti": f"jti-{sub}-{now.timestamp()}",
        "roles": roles,
        "iat": now,
        "exp": now + timedelta(minutes=15),
    }
    if tenant_id:
        claims["tenant_id"] = tenant_id
    if email:
        claims["email"] = email
        claims["email_verified"] = True
    return jwt.encode(claims, priv, algorithm="RS256")


def _app(pub: str):
    app = create_app(jwt_public_key=pub, database_url="", redis_url="")
    for tid, slug in ((TENANT_A, "alpha"), (TENANT_B, "beta")):
        app.state.tenant_store[slug] = {
            "id": tid,
            "name": slug.title(),
            "slug": slug,
            "industry": "Tech",
            "region": "ap-south-1",
            "status": "ACTIVE",
            "allowed_layers": ["LAYER_1", "LAYER_2", "LAYER_5"],
            "layers": {},
            "quotas": {
                "monthly_token_cap": 1000,
                "max_concurrent_workflows": 1,
                "max_agents": 1,
                "max_bi_dashboards": 1,
                "max_storage_gb": 1,
            },
        }
    # The signed-in admin's membership record id deliberately differs from their Keycloak sub.
    app.state.org_user_store.setdefault(TENANT_A, {})["rec-admin"] = {
        "id": "rec-admin",
        "tenant_id": TENANT_A,
        "keycloak_user_id": "kc-admin",
        "email": "admin@alpha.com",
        "first_name": "Ada",
        "last_name": "Admin",
        "roles": ["TENANT_ADMIN"],
        "allowed_layers": ["LAYER_1"],
        "mfa_required": False,
        "mfa_enabled": False,
        "status": "ACTIVE",
        "created_at": "2026-01-01T00:00:00+00:00",
        "updated_at": "2026-01-01T00:00:00+00:00",
    }
    return app


class _ExistingAccountKeycloak:
    """httpx MockTransport for a realm in which victim@beta.com already exists."""

    def __init__(self) -> None:
        self.mutations: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/protocol/openid-connect/token"):
            return httpx.Response(200, json={"access_token": "admin-token"})
        if request.method == "GET" and path.endswith("/users"):
            if request.url.params.get("email") == "victim@beta.com":
                return httpx.Response(200, json=[{"id": "kc-victim", "enabled": True, "requiredActions": []}])
            return httpx.Response(200, json=[])
        self.mutations.append(f"{request.method} {path}")
        if request.method == "POST" and path.endswith("/users"):
            return httpx.Response(201, headers={"Location": "http://kc/admin/realms/Agento/users/kc-new"})
        return httpx.Response(204)


def _with_kc(app) -> _ExistingAccountKeycloak:
    handler = _ExistingAccountKeycloak()
    app.state.keycloak_sync = KeycloakUserSync(
        server_url="http://kc",
        realm="Agento",
        enabled=True,
        transport=httpx.MockTransport(handler),
        bi_enabled=False,
    )
    return handler


def _admin_headers(priv: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {_tok(priv, 'kc-admin', ['TENANT_ADMIN'], TENANT_A, 'admin@alpha.com')}"}


def test_add_member_cannot_reset_password_of_existing_identity(keys) -> None:
    priv, pub = keys
    app = _app(pub)
    kc = _with_kc(app)
    client = TestClient(app)
    body = {
        "email": "victim@beta.com",
        "first_name": "Evil",
        "last_name": "Rename",
        "roles": ["VIEWER"],
        "allowed_layers": ["LAYER_1"],
        "password": "AttackerChosen123!",
        "must_change_password": False,
    }
    res = client.post("/api/v1/org-admin/users", headers=_admin_headers(priv), json=body)
    assert res.status_code == 409
    assert kc.mutations == []  # no reset-password, no profile/enabled update

    # Without a password the existing identity is linked as-is (multi-org membership), never modified.
    body.pop("password")
    res_link = client.post("/api/v1/org-admin/users", headers=_admin_headers(priv), json=body)
    assert res_link.status_code == 201
    assert res_link.json()["user"]["keycloak_user_id"] == "kc-victim"
    assert kc.mutations == []


def test_invite_with_initial_password_for_existing_identity_is_rejected(keys) -> None:
    priv, pub = keys
    app = _app(pub)
    kc = _with_kc(app)
    client = TestClient(app)
    res = client.post(
        "/api/v1/org-admin/invitations",
        headers=_admin_headers(priv),
        json={"email": "victim@beta.com", "roles": ["VIEWER"], "initial_password": "AttackerChosen123!", "send_email": False},
    )
    assert res.status_code == 409
    assert kc.mutations == []


def test_admin_cannot_use_invite_link_to_set_existing_users_password(keys) -> None:
    priv, pub = keys
    app = _app(pub)
    kc = _with_kc(app)
    client = TestClient(app)
    inv = client.post(
        "/api/v1/org-admin/invitations",
        headers=_admin_headers(priv),
        json={"email": "victim@beta.com", "roles": ["VIEWER"], "send_email": False},
    )
    assert inv.status_code == 201
    token = parse_qs(urlparse(inv.json()["invite_url"]).query)["token"][0]

    res = client.post("/api/v1/auth/invitations/accept", json={"token": token, "new_password": "AttackerChosen123!"})
    assert res.status_code == 409
    assert res.json()["detail"]["code"] == "ACCOUNT_EXISTS"
    assert not any("reset-password" in m for m in kc.mutations)

    # A brand-new identity can still accept with a password.
    inv_new = client.post(
        "/api/v1/org-admin/invitations",
        headers=_admin_headers(priv),
        json={"email": "fresh@alpha.com", "roles": ["VIEWER"], "send_email": False},
    )
    token_new = parse_qs(urlparse(inv_new.json()["invite_url"]).query)["token"][0]
    ok = client.post("/api/v1/auth/invitations/accept", json={"token": token_new, "new_password": "BrandNewPass123!"})
    assert ok.status_code == 200
    assert ok.json()["accepted"] is True


def test_self_guards_match_admin_when_record_id_differs_from_sub(keys) -> None:
    priv, pub = keys
    app = _app(pub)
    client = TestClient(app)
    h = _admin_headers(priv)
    assert client.patch("/api/v1/org-admin/users/rec-admin", headers=h, json={"status": "SUSPENDED"}).status_code == 409
    assert client.patch("/api/v1/org-admin/users/rec-admin", headers=h, json={"roles": ["VIEWER"]}).status_code == 409
    assert client.delete("/api/v1/org-admin/users/rec-admin", headers=h).status_code == 409


def test_suspending_shared_member_keeps_identity_enabled_for_other_orgs(keys) -> None:
    priv, pub = keys
    app = _app(pub)
    calls: list[tuple[object, bool]] = []

    class FakeSync:
        enabled = False

        def upsert_user(self, **kwargs):
            return {"status": "created", "keycloak_user_id": "kc-shared"}

        def set_user_enabled(self, kc_id, enabled, *, email=None):
            calls.append((kc_id, enabled))
            return {"status": "updated"}

    app.state.keycloak_sync = FakeSync()
    client = TestClient(app)
    for tid, rec_id in ((TENANT_A, "rec-shared-a"), (TENANT_B, "rec-shared-b")):
        app.state.org_user_store.setdefault(tid, {})[rec_id] = {
            **app.state.org_user_store[TENANT_A]["rec-admin"],
            "id": rec_id,
            "tenant_id": tid,
            "keycloak_user_id": "kc-shared",
            "email": "shared@x.com",
            "roles": ["VIEWER"],
        }
    res = client.patch("/api/v1/org-admin/users/rec-shared-a", headers=_admin_headers(priv), json={"status": "SUSPENDED"})
    assert res.status_code == 200
    assert app.state.blacklist_store.is_user_suspended("rec-shared-a") is True
    assert calls == []  # identity still active for Beta

    # Sole membership: identity is disabled as before.
    del app.state.org_user_store[TENANT_B]["rec-shared-b"]
    client.patch("/api/v1/org-admin/users/rec-shared-a", headers=_admin_headers(priv), json={"status": "ACTIVE"})
    client.patch("/api/v1/org-admin/users/rec-shared-a", headers=_admin_headers(priv), json={"status": "SUSPENDED"})
    assert calls[-1] == ("kc-shared", False)


def test_change_password_requires_pending_initial_password(keys) -> None:
    priv, pub = keys
    app = _app(pub)
    client = TestClient(app)
    res = client.post(
        "/api/v1/auth/change-password",
        headers=_admin_headers(priv),
        json={"new_password": "Hijacked12345!"},
    )
    assert res.status_code == 403


def test_member_level_totp_requirement_is_enforced_at_login(keys) -> None:
    from fastapi import HTTPException
    from starlette.requests import Request

    from agentonex_platform_api.routes.auth_session import _check_tenant_totp_policy

    _, pub = keys
    app = _app(pub)
    request = Request({"type": "http", "app": app, "headers": []})

    # Org-wide policy off and member flag off: no code needed.
    _check_tenant_totp_policy(request, TENANT_A, "kc-admin", None, account_label="admin@alpha.com")

    app.state.org_user_store[TENANT_A]["rec-admin"]["mfa_required"] = True
    with pytest.raises(HTTPException) as exc:
        _check_tenant_totp_policy(request, TENANT_A, "kc-admin", None, account_label="admin@alpha.com")
    assert exc.value.detail["code"] == "TOTP_SETUP_REQUIRED"


def test_readding_removed_member_restores_only_logins_this_org_disabled(keys) -> None:
    priv, pub = keys
    app = _app(pub)
    enabled_calls: list[tuple[str, bool]] = []

    class FakeSync:
        enabled = False

        def upsert_user(self, **kwargs):
            return {"status": "linked_existing", "keycloak_user_id": "kc-gone"}

        def find_user(self, email):
            return {"id": "kc-gone", "enabled": False, "required_actions": []}

        def set_user_enabled(self, kc_id, enabled, *, email=None):
            enabled_calls.append((kc_id, enabled))
            return {"status": "updated"}

    app.state.keycloak_sync = FakeSync()
    client = TestClient(app)
    headers = _admin_headers(priv)
    body = {"first_name": "G", "last_name": "One", "roles": ["VIEWER"], "allowed_layers": ["LAYER_1"]}

    # A disabled account this organisation never removed stays disabled.
    first = client.post("/api/v1/org-admin/users", headers=headers, json={**body, "email": "gone@alpha.com"})
    assert first.status_code == 201
    assert enabled_calls == []

    assert client.delete(f"/api/v1/org-admin/users/{first.json()['user']['id']}", headers=headers).status_code == 200
    enabled_calls.clear()

    again = client.post("/api/v1/org-admin/users", headers=headers, json={**body, "email": "gone@alpha.com"})
    assert again.status_code == 201
    assert enabled_calls == [("kc-gone", True)]


def test_custom_role_base_can_be_cleared_and_invited_role_cannot_be_deleted(keys) -> None:
    priv, pub = keys
    client = TestClient(_app(pub))
    headers = _admin_headers(priv)
    created = client.post(
        "/api/v1/org-admin/roles", headers=headers, json={"name": "OPS_ROLE", "base_role": "VIEWER"}
    )
    assert created.status_code == 201

    kept = client.patch("/api/v1/org-admin/roles/OPS_ROLE", headers=headers, json={"description": "x"})
    assert kept.json()["role"]["base_role"] == "VIEWER"
    cleared = client.patch("/api/v1/org-admin/roles/OPS_ROLE", headers=headers, json={"base_role": None})
    assert cleared.json()["role"]["base_role"] is None

    invite = client.post(
        "/api/v1/org-admin/invitations",
        headers=headers,
        json={
            "email": "new@alpha.com",
            "first_name": "N",
            "last_name": "Ew",
            "roles": ["OPS_ROLE"],
            "allowed_layers": ["LAYER_1"],
            "send_email": False,
        },
    )
    assert invite.status_code == 201
    assert client.delete("/api/v1/org-admin/roles/OPS_ROLE", headers=headers).status_code == 409

    invite_id = invite.json()["invitation"]["id"]
    assert client.delete(f"/api/v1/org-admin/invitations/{invite_id}", headers=headers).status_code == 200
    assert client.delete("/api/v1/org-admin/roles/OPS_ROLE", headers=headers).status_code == 200


def test_session_cookie_lifetime_follows_organisation_setting(keys) -> None:
    from starlette.requests import Request

    from agentonex_platform_api.routes.auth_session import _tenant_session_seconds

    _, pub = keys
    app = _app(pub)
    request = Request({"type": "http", "app": app, "headers": []})
    assert _tenant_session_seconds(request, TENANT_A) == 3600
    app.state.org_settings_store[TENANT_A] = {"session_timeout_minutes": 15}
    assert _tenant_session_seconds(request, TENANT_A) == 900


def test_smtp_host_cannot_point_at_cloud_metadata_or_link_local_addresses() -> None:
    from test_effective_permissions import _setup
    _, client, _, _, admin_a, _ = _setup()
    put = lambda host: client.put("/api/v1/org-admin/smtp", headers=admin_a, json={"smtp_host": host, "smtp_port": 25, "from_email": "a@alpha.io"})
    assert put("169.254.169.254").status_code == 422
    assert put("metadata.google.internal").status_code == 422
    assert put("smtp.alpha.io").status_code == 200


def test_person_name_with_special_characters_is_422():
    import pytest
    from fastapi import HTTPException
    from agentonex_platform_api.routes.org_admin import _assert_person_name_ok

    for bad in ('=HYPERLINK("http://x")', "a@b", "x<y>", "'=1+1"):
        with pytest.raises(HTTPException) as e:
            _assert_person_name_ok(bad)
        assert e.value.status_code == 422
    _assert_person_name_ok("Anne-Marie", "O'Brien", "José", None)
