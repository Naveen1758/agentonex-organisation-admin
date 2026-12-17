"""Organisation-admin routes check permissions, not just the TENANT_ADMIN role, and nobody can escalate."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from agentonex_platform_api.main import create_app


@pytest.fixture(scope="module")
def keys():
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    pub = k.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    return priv, pub


def _tok(priv: str, sub: str, roles: list[str], tenant_id: str | None) -> dict[str, str]:
    now = datetime.now(timezone.utc)
    claims: dict[str, object] = {
        "sub": sub, "jti": f"jti-{sub}", "roles": roles, "iat": now, "exp": now + timedelta(minutes=15),
        "allowed_layers": ["LAYER_1", "LAYER_2"],
    }
    if tenant_id:
        claims["tenant_id"] = tenant_id
    return {"Authorization": f"Bearer {jwt.encode(claims, priv, algorithm='RS256')}"}


@pytest.fixture()
def env(keys):
    priv, pub = keys
    app = create_app(jwt_public_key=pub)
    client = TestClient(app)
    sa = _tok(priv, "super-1", ["SUPER_ADMIN"], None)
    tid = client.post(
        "/api/v1/admin/tenants", headers=sa,
        json={"name": "Perm Org", "slug": "perm-org", "root_admin_name": "Root", "root_admin_email": "root@perm.io",
              "layers": {"layer_1_portal": True, "layer_2_bi": True, "layer_5_presentation": True}},
    ).json()["tenant"]["id"]
    admin = _tok(priv, "admin-1", ["TENANT_ADMIN"], tid)

    def make_role(name: str, perms: list[str]) -> None:
        res = client.post("/api/v1/org-admin/roles", headers=admin, json={"name": name, "description": name, "permissions": perms})
        assert res.status_code == 201, res.text

    def member(role: str, sub: str) -> dict[str, str]:
        return _tok(priv, sub, [role], tid)

    return client, admin, tid, make_role, member, priv


def test_custom_role_unlocks_only_its_own_admin_area(env) -> None:
    client, admin, _, make_role, member, _ = env
    make_role("Member Reader", ["user:read"])
    h = member("Member Reader", "u-reader")
    assert client.get("/api/v1/org-admin/users", headers=h).status_code == 200
    assert client.get("/api/v1/org-admin/invitations", headers=h).status_code == 200
    for method, path in (("GET", "/audit"), ("GET", "/usage"), ("GET", "/smtp"), ("GET", "/roles"), ("GET", "/dashboard")):
        assert client.request(method, f"/api/v1/org-admin{path}", headers=h).status_code == 403, path
    assert client.post("/api/v1/org-admin/users", headers=h, json={}).status_code == 403
    # A console user may look at the sign-in policy but not change it.
    assert client.get("/api/v1/org-admin/settings", headers=h).status_code == 200
    assert client.patch("/api/v1/org-admin/settings", headers=h, json={"enforce_totp_mfa": True}).status_code == 403


def test_viewer_wildcard_does_not_open_the_admin_console(env) -> None:
    client, _, _, _, member, _ = env
    h = member("VIEWER", "u-viewer")
    for path in ("/users", "/audit", "/usage", "/roles", "/smtp"):
        assert client.get(f"/api/v1/org-admin{path}", headers=h).status_code == 403, path


def test_authenticator_routes_need_console_access(env) -> None:
    client, _, _, make_role, member, _ = env
    make_role("Member Reader", ["user:read"])
    assert client.get("/api/v1/org-admin/mfa/status", headers=member("Member Reader", "u-console")).status_code == 200
    assert client.get("/api/v1/org-admin/mfa/status", headers=member("VIEWER", "u-plain")).status_code == 403


@pytest.mark.parametrize("alias", ["ORG_ADMIN", "ORG_OWNER", "WORKSPACE_ADMIN", "BILLING_ADMIN", "admin", "owner"])
def test_legacy_admin_names_get_no_console_permissions(env, alias: str) -> None:
    client, _, _, _, member, _ = env
    h = member(alias, f"u-{alias}")
    for path in ("/users", "/audit", "/usage", "/roles", "/smtp", "/mfa/status"):
        assert client.get(f"/api/v1/org-admin{path}", headers=h).status_code == 403, (alias, path)


def test_org_admin_is_unchanged(env) -> None:
    client, admin, *_ = env
    for path in ("/users", "/audit", "/usage", "/roles", "/settings", "/profile", "/dashboard"):
        assert client.get(f"/api/v1/org-admin{path}", headers=admin).status_code == 200, path


def test_audit_export_needs_its_own_permission(env) -> None:
    client, _, _, make_role, member, _ = env
    make_role("Auditor Lite", ["audit:read"])
    h = member("Auditor Lite", "u-aud")
    assert client.get("/api/v1/org-admin/audit", headers=h).status_code == 200
    assert client.get("/api/v1/org-admin/audit/export", headers=h).status_code == 403


def test_role_builder_cannot_grant_what_it_does_not_hold(env) -> None:
    client, _, _, make_role, member, _ = env
    make_role("Role Builder", ["role:create", "role:read", "user:read"])
    h = member("Role Builder", "u-rb")
    ok = client.post("/api/v1/org-admin/roles", headers=h, json={"name": "Sub Role", "description": "x", "permissions": ["user:read"]})
    assert ok.status_code == 201, ok.text
    bad = client.post("/api/v1/org-admin/roles", headers=h, json={"name": "Super Role", "description": "x", "permissions": ["audit:export", "billing:read"]})
    assert bad.status_code == 403
    assert "audit:export" in bad.json()["detail"]


def test_member_manager_cannot_make_admins_or_touch_them(env) -> None:
    client, admin, tid, make_role, member, _ = env
    make_role("People Manager", ["user:create", "user:read", "user:update", "user:delete"])
    h = member("People Manager", "u-pm")
    new_admin = client.post(
        "/api/v1/org-admin/users", headers=h,
        json={"email": "boss@perm.io", "first_name": "B", "last_name": "B", "roles": ["TENANT_ADMIN"]},
    )
    assert new_admin.status_code == 403
    # Cannot hand out the built-in Viewer role either: it holds read rights this member does not hold.
    viewer = client.post(
        "/api/v1/org-admin/users", headers=h,
        json={"email": "v@perm.io", "first_name": "V", "last_name": "V", "roles": ["VIEWER"]},
    )
    assert viewer.status_code == 403
    # Cannot suspend or delete an Organisation Admin.
    made = client.post(
        "/api/v1/org-admin/users", headers=admin,
        json={"email": "second.admin@perm.io", "first_name": "S", "last_name": "A", "roles": ["TENANT_ADMIN"]},
    )
    assert made.status_code == 201, made.text
    root = made.json()["user"]
    assert client.patch(f"/api/v1/org-admin/users/{root['id']}", headers=h, json={"status": "SUSPENDED"}).status_code == 403
    assert client.delete(f"/api/v1/org-admin/users/{root['id']}", headers=h).status_code == 403


def test_session_tells_the_portal_who_may_open_the_console(env) -> None:
    client, admin, _, make_role, member, _ = env
    make_role("Member Reader", ["user:read", "audit:read"])

    me_admin = client.get("/api/v1/auth/me", headers=admin).json()
    assert me_admin["can_access_org_console"] is True and me_admin["is_org_admin"] is True

    me_custom = client.get("/api/v1/auth/me", headers=member("Member Reader", "u-me1")).json()
    assert me_custom["can_access_org_console"] is True and me_custom["is_org_admin"] is False
    assert {"user:read", "audit:read"} <= set(me_custom["org_console_permissions"])

    me_viewer = client.get("/api/v1/auth/me", headers=member("VIEWER", "u-me2")).json()
    assert me_viewer["can_access_org_console"] is False and me_viewer["org_console_permissions"] == []

    me_alias = client.get("/api/v1/auth/me", headers=member("ORG_ADMIN", "u-me3")).json()
    assert me_alias["can_access_org_console"] is False


def test_wizard_flow_builds_a_working_custom_admin_role(env) -> None:
    """Same steps as the Role Builder: read the catalog, tick the Organisation Admin step, save, assign, use."""
    client, admin, _, _, member, _ = env
    layers = client.get("/api/v1/org-admin/permissions-catalog", headers=admin).json()["layers"]
    l1 = next(l for l in layers if l["layer_code"] == "LAYER_1")

    # The admin step is grouped, and the groups are what the wizard shows.
    groups: dict[str, list[dict]] = {}
    for mod in l1["modules"]:
        groups.setdefault(mod["category"], []).append(mod)
    assert {"People & Access", "Organisation & Security", "Billing, Usage & Plan", "Integrations & Email"} <= set(groups)

    # Tick everything in "People & Access" plus only the sign-in policy from "Organisation & Security".
    picked = {op["code"] for m in groups["People & Access"] for op in m["operations"]}
    security = next(m for m in groups["Organisation & Security"] if m["name"] == "Sign-in & Security Policy")
    picked |= {op["code"] for op in security["operations"]}
    saved = client.post(
        "/api/v1/org-admin/roles", headers=admin,
        json={"name": "People and Security Admin", "description": "Wizard-built", "permissions": sorted(picked),
              "allowed_layers": ["LAYER_1"], "resource_scopes": {}},
    )
    assert saved.status_code == 201, saved.text
    assert "LAYER_1" in saved.json()["role"]["layers"]

    h = member("People and Security Admin", "u-wizard")
    me = client.get("/api/v1/auth/me", headers=h).json()
    assert me["can_access_org_console"] is True and me["is_org_admin"] is False

    # What the role grants works...
    assert client.get("/api/v1/org-admin/users", headers=h).status_code == 200
    assert client.get("/api/v1/org-admin/roles", headers=h).status_code == 200
    assert client.patch("/api/v1/org-admin/settings", headers=h, json={"session_timeout_minutes": 45}).status_code == 200
    # ...and what it does not grant stays closed.
    assert client.get("/api/v1/org-admin/usage", headers=h).status_code == 403
    assert client.get("/api/v1/org-admin/audit", headers=h).status_code == 403
    assert client.get("/api/v1/org-admin/smtp", headers=h).status_code == 403
    assert client.post("/api/v1/org-admin/roles", headers=h, json={"name": "Too Much", "description": "x", "permissions": ["billing:read"]}).status_code == 403
