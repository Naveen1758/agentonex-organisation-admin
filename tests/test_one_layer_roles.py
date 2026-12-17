"""A role belongs to one layer: custom roles are created and edited that way, and the default roles can be split."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from agentonex_platform_api.main import create_app
from test_custom_roles import _make_jwt, _rsa_pair

ALL_LAYERS = {"layer_1_portal": True, "layer_2_bi": True, "layer_3_studio": True, "layer_4_execution": True,
              "layer_5_presentation": True, "observability_enabled": True}


@pytest.fixture()
def env(monkeypatch):
    monkeypatch.delenv("ALLOW_MULTI_LAYER_CUSTOM_ROLES", raising=False)
    priv, pub = _rsa_pair()
    client = TestClient(create_app(jwt_public_key=pub))
    sup = {"Authorization": f"Bearer {_make_jwt(priv, 'super-1', 'jti-o1', ['SUPER_ADMIN'])}"}
    res = client.post("/api/v1/admin/tenants", headers=sup, json={
        "name": "One Layer Org", "slug": "one-layer-org", "root_admin_name": "Ona", "root_admin_email": "ona@one.io", "layers": ALL_LAYERS})
    tid = res.json()["tenant"]["id"]
    admin = {"Authorization": f"Bearer {_make_jwt(priv, 'o-1', 'jti-o2', ['TENANT_ADMIN'], tid)}"}
    return client, admin


def test_custom_role_must_have_exactly_one_layer(env):
    client, h = env
    two = client.post("/api/v1/org-admin/roles", headers=h, json={"name": "Two Layers", "permissions": ["project:read"], "allowed_layers": ["LAYER_2", "LAYER_3"]})
    assert two.status_code == 422 and "one layer" in two.text
    guessed = client.post("/api/v1/org-admin/roles", headers=h, json={"name": "Guessed", "permissions": ["knowledge:read"]})
    assert guessed.status_code == 422  # names that fit several layers are not guessed
    one = client.post("/api/v1/org-admin/roles", headers=h, json={"name": "Only Studio", "permissions": ["workspace:read"], "allowed_layers": ["LAYER_3"]})
    assert one.status_code == 201 and one.json()["role"]["layers"] == ["LAYER_3"]


def test_a_one_layer_role_cannot_be_widened_and_stays_in_its_layer(env):
    client, h = env
    assert client.post("/api/v1/org-admin/roles", headers=h, json={"name": "Only BI", "permissions": ["project:read"], "allowed_layers": ["LAYER_2"]}).status_code == 201
    widen = client.patch("/api/v1/org-admin/roles/Only BI", headers=h, json={"allowed_layers": ["LAYER_2", "LAYER_3"]})
    assert widen.status_code == 422
    # Changing only the permissions does not make the server guess new layers.
    ok = client.patch("/api/v1/org-admin/roles/Only BI", headers=h, json={"permissions": ["project:read", "knowledge:read"]})
    assert ok.status_code == 200 and ok.json()["role"]["layers"] == ["LAYER_2"]


def test_duplicating_a_multi_layer_role_points_to_split(env):
    client, h = env
    res = client.post("/api/v1/org-admin/roles/AGENT_DEVELOPER/duplicate", headers=h, json={"new_name": "Dev Copy"})
    assert res.status_code == 409 and "Split by layer" in res.text


def test_default_roles_become_one_layer_each_and_can_be_reset(env):
    client, h = env
    res = client.post("/api/v1/org-admin/roles/one-layer-defaults", headers=h)
    assert res.status_code == 200, res.text
    assert res.json()["changed"]
    roles = {r["role"]: r for r in client.get("/api/v1/org-admin/roles", headers=h).json()["items"]}
    assert len(roles) == 8  # still the same eight default roles, no extras
    assert len(roles["TENANT_ADMIN"]["layers"]) > 1  # the owner role stays whole
    for name in ("BI_ANALYST", "AGENT_DEVELOPER", "OPERATOR", "APPROVER", "VIEWER", "PUBLISHER", "BI_VALIDATOR"):
        assert len(roles[name]["layers"]) == 1 and roles[name]["customized"] is True
    assert roles["AGENT_DEVELOPER"]["layers"] == ["LAYER_3"]
    assert client.post("/api/v1/org-admin/roles/one-layer-defaults", headers=h).json()["changed"] == []  # repeatable
    # Reset puts a role back to the built-in default.
    back = client.post("/api/v1/org-admin/roles/AGENT_DEVELOPER/reset", headers=h)
    assert back.status_code in (200, 201), back.text
    after = {r["role"]: r for r in client.get("/api/v1/org-admin/roles", headers=h).json()["items"]}
    assert len(after["AGENT_DEVELOPER"]["layers"]) > 1


def test_role_without_permissions_or_base_role_is_refused(env):
    client, headers = env
    r = client.post(
        "/api/v1/org-admin/roles",
        headers=headers,
        json={"name": "QA_EMPTY", "allowed_layers": ["LAYER_3"], "permissions": []},
    )
    assert r.status_code == 422
