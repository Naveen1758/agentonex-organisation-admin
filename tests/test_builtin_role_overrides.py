"""Editing, removing and resetting built-in roles for one organisation (tests/test_org_admin.py fixtures)."""
from __future__ import annotations

from fastapi.testclient import TestClient

from agentonex_platform_api.main import create_app
from tests.test_org_admin import _make_jwt, _provision_two_tenants, rsa_keypair  # noqa: F401


def _setup(rsa_keypair):  # noqa: F811
    priv_pem, pub_pem = rsa_keypair
    client = TestClient(create_app(jwt_public_key=pub_pem))
    tenant_a, tenant_b = _provision_two_tenants(client, priv_pem)
    ha = {"Authorization": f"Bearer {_make_jwt(priv_pem, 'alice-id', 'jti-ov-a', ['TENANT_ADMIN'], tenant_id=tenant_a)}"}
    hb = {"Authorization": f"Bearer {_make_jwt(priv_pem, 'bob-id', 'jti-ov-b', ['TENANT_ADMIN'], tenant_id=tenant_b)}"}
    return client, ha, hb


def _roles(client, headers):
    body = client.get("/api/v1/org-admin/roles", headers=headers).json()
    return {r["role"]: r for r in body["items"]}, body.get("hidden_roles", [])


def test_edit_built_in_role_applies_to_one_organisation_only(rsa_keypair) -> None:  # noqa: F811
    client, ha, hb = _setup(rsa_keypair)
    default_perms = _roles(client, ha)[0]["VIEWER"]["permissions"]

    res = client.patch(
        "/api/v1/org-admin/roles/VIEWER",
        headers=ha,
        json={"permissions": ["knowledge:read"], "allowed_layers": ["LAYER_1", "LAYER_2"]},
    )
    assert res.status_code == 200, res.text

    roles_a, _ = _roles(client, ha)
    assert roles_a["VIEWER"]["customized"] is True
    assert "knowledge:read" in roles_a["VIEWER"]["permissions"]
    assert roles_a["VIEWER"]["permissions"] != default_perms
    assert "VIEWER" in roles_a and sum(1 for k in roles_a if k.upper() == "VIEWER") == 1  # no duplicate row

    roles_b, _ = _roles(client, hb)  # the other organisation keeps the default
    assert roles_b["VIEWER"]["permissions"] == default_perms
    assert not roles_b["VIEWER"].get("customized")


def test_organisation_admin_role_is_protected(rsa_keypair) -> None:  # noqa: F811
    client, ha, _ = _setup(rsa_keypair)
    assert client.patch("/api/v1/org-admin/roles/TENANT_ADMIN", headers=ha, json={"permissions": ["agent:read"]}).status_code == 400
    assert client.delete("/api/v1/org-admin/roles/TENANT_ADMIN", headers=ha).status_code == 400
    assert _roles(client, ha)[0]["TENANT_ADMIN"]["protected"] is True


def test_remove_then_restore_built_in_role(rsa_keypair) -> None:  # noqa: F811
    client, ha, hb = _setup(rsa_keypair)
    assert client.delete("/api/v1/org-admin/roles/OPERATOR", headers=ha).status_code == 200
    roles, hidden = _roles(client, ha)
    assert "OPERATOR" not in roles and "OPERATOR" in hidden
    assert "OPERATOR" in _roles(client, hb)[0]  # other organisation unaffected

    # A removed role cannot be given to a member.
    res = client.post(
        "/api/v1/org-admin/users",
        headers=ha,
        json={"email": "op@alpha.com", "first_name": "Op", "last_name": "User", "roles": ["OPERATOR"], "allowed_layers": ["LAYER_1"]},
    )
    assert res.status_code == 422 and "removed" in res.text.lower()

    assert client.post("/api/v1/org-admin/roles/OPERATOR/reset", headers=ha).status_code == 200
    roles, hidden = _roles(client, ha)
    assert "OPERATOR" in roles and "OPERATOR" not in hidden


def test_role_held_by_a_member_cannot_be_removed(rsa_keypair) -> None:  # noqa: F811
    client, ha, _ = _setup(rsa_keypair)
    created = client.post(
        "/api/v1/org-admin/users",
        headers=ha,
        json={"email": "v@alpha.com", "first_name": "V", "last_name": "User", "roles": ["PUBLISHER"], "allowed_layers": ["LAYER_1"]},
    )
    assert created.status_code == 201, created.text
    res = client.delete("/api/v1/org-admin/roles/PUBLISHER", headers=ha)
    assert res.status_code in (409, 422)  # rejected: a built-in name cannot be reused


def test_custom_role_cannot_take_a_built_in_name(rsa_keypair) -> None:  # noqa: F811
    client, ha, _ = _setup(rsa_keypair)
    res = client.post(
        "/api/v1/org-admin/roles",
        headers=ha,
        json={"name": "viewer", "description": "x", "permissions": ["agent:read"], "allowed_layers": ["LAYER_1"]},
    )
    assert res.status_code in (409, 422)  # rejected: a built-in name cannot be reused


def test_reset_restores_default_permissions(rsa_keypair) -> None:  # noqa: F811
    client, ha, _ = _setup(rsa_keypair)
    default_perms = _roles(client, ha)[0]["APPROVER"]["permissions"]
    assert client.patch("/api/v1/org-admin/roles/APPROVER", headers=ha, json={"permissions": ["agent:read"]}).status_code == 200
    assert client.post("/api/v1/org-admin/roles/APPROVER/reset", headers=ha).status_code == 200
    restored = _roles(client, ha)[0]["APPROVER"]
    assert restored["permissions"] == default_perms and not restored.get("customized")
    assert client.post("/api/v1/org-admin/roles/APPROVER/reset", headers=ha).status_code == 404  # already default


def test_an_edited_built_in_role_replaces_its_default_permissions_for_members(rsa_keypair) -> None:  # noqa: F811
    priv_pem, _ = rsa_keypair
    client, ha, _ = _setup(rsa_keypair)
    viewer = {"Authorization": f"Bearer {_make_jwt(priv_pem, 'vera-id', 'jti-ov-v', ['VIEWER'], tenant_id=_tenant_of(ha, client))}"}
    before = set(client.get("/api/v1/auth/me", headers=viewer).json()["permissions"])
    assert "*:read" in before or len(before) > 3  # the default Viewer holds broad read access

    assert client.patch("/api/v1/org-admin/roles/VIEWER", headers=ha, json={"permissions": ["knowledge:read"]}).status_code == 200
    after = set(client.get("/api/v1/auth/me", headers=viewer).json()["permissions"])
    assert "knowledge:read" in after
    assert "*:read" not in after and len(after) < len(before)  # narrowed, not widened


def _tenant_of(headers, client) -> str:
    return client.get("/api/v1/org-admin/profile", headers=headers).json()["tenant_id"]
