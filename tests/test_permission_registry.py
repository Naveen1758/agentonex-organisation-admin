"""Phase 2: dynamic permission registry (subdomain manifests -> Role Builder catalog)."""
from __future__ import annotations

import copy

from fastapi.testclient import TestClient

from agentonex_platform_api.main import create_app
from test_custom_roles import _make_jwt, _rsa_pair

TOKEN = {"X-Internal-Token": "svc-secret"}


def _manifest(code: str, layer: str, features: list[dict] | None = None) -> dict:
    return {
        "schema": "agentonex.permission-manifest/v1",
        "version": "1",
        "subdomain": {"code": code, "layer_code": layer, "label": f"{code} layer", "service": f"{code}-svc"},
        "resource_types": [{"key": "projects", "label": "Projects"}],
        "features": features
        or [
            {
                "key": "projects",
                "label": "Projects",
                "subfeatures": [
                    {
                        "key": "project_list",
                        "label": "Projects",
                        "resource_types": ["projects"],
                        "actions": [
                            {"action": "view", "code": f"{code}_project:read"},
                            {"action": "create", "code": f"{code}_project:create"},
                        ],
                    }
                ],
            }
        ],
    }


def _setup():
    priv, pub = _rsa_pair()
    client = TestClient(create_app(jwt_public_key=pub, internal_service_token="svc-secret"))
    sup = {"Authorization": f"Bearer {_make_jwt(priv, 's', 'j-s', ['SUPER_ADMIN'])}"}
    tid = client.post(
        "/api/v1/admin/tenants",
        headers=sup,
        json={
            "name": "Registry Org",
            "slug": "registry-org",
            "root_admin_name": "Rita",
            "root_admin_email": "rita@reg.io",
            "layers": {"layer_1_portal": True, "layer_2_bi": True, "layer_3_studio": True,
                       "layer_4_execution": True, "layer_5_presentation": True, "observability_enabled": True},
        },
    ).json()["tenant"]["id"]
    admin = {"Authorization": f"Bearer {_make_jwt(priv, 'a', 'j-a', ['TENANT_ADMIN'], tid)}"}
    return client, admin


def test_registration_requires_internal_token_and_valid_manifest() -> None:
    client, _ = _setup()
    m = _manifest("bi", "LAYER_2")
    assert client.post("/api/v1/registry/manifests", json=m).status_code == 401

    for broken in (
        {**m, "schema": "nope"},
        {**m, "features": []},
        _manifest("bi", "LAYER_2", [{"key": "f", "label": "F", "subfeatures": [
            {"key": "s", "label": "S", "actions": [{"action": "view", "code": "bi:*"}]}]}]),
        _manifest("bi", "LAYER_2", [{"key": "f", "label": "F", "subfeatures": [
            {"key": "s", "label": "S", "actions": [{"action": "view", "code": "platform:write"}]}]}]),
        _manifest("bi", "LAYER_2", [{"key": "f", "label": "F", "subfeatures": [
            {"key": "s", "label": "S", "resource_types": ["ghosts"], "actions": [{"action": "view", "code": "x:read"}]}]}]),
    ):
        assert client.post("/api/v1/registry/manifests", json=broken, headers=TOKEN).status_code == 422

    first = client.post("/api/v1/registry/manifests", json=m, headers=TOKEN)
    assert first.status_code == 200 and first.json()["changed"] is True
    again = client.post("/api/v1/registry/manifests", json=m, headers=TOKEN)
    assert again.json()["changed"] is False


def test_new_feature_appears_in_role_builder_catalog() -> None:
    """Scenario 7: a subdomain adds a feature; it shows up in the central Role Builder with no central change."""
    client, admin = _setup()
    catalog = client.get("/api/v1/org-admin/permissions-catalog", headers=admin).json()["layers"]
    l2 = next(lay for lay in catalog if lay["layer_code"] == "LAYER_2")
    assert l2["source"] == "legacy"  # BI has not registered yet
    portal = next(lay for lay in catalog if lay["layer_code"] == "LAYER_1")
    assert portal["source"] == "registry"  # platform-api registers its own manifest at startup

    m = _manifest("bi", "LAYER_2")
    client.post("/api/v1/registry/manifests", json=m, headers=TOKEN)
    m2 = copy.deepcopy(m)
    m2["version"] = "2"
    m2["features"].append({
        "key": "forecasting",
        "label": "Forecasting",
        "subfeatures": [{"key": "forecasts", "label": "Forecasts", "actions": [
            {"action": "view", "code": "forecast:read"}, {"action": "export", "code": "forecast:export"}]}],
    })
    assert client.post("/api/v1/registry/manifests", json=m2, headers=TOKEN).json()["changed"] is True

    l2 = next(lay for lay in client.get("/api/v1/org-admin/permissions-catalog", headers=admin).json()["layers"]
              if lay["layer_code"] == "LAYER_2")
    assert l2["source"] == "registry"
    mod = next(mod for mod in l2["modules"] if mod["node_id"] == "bi.forecasting.forecasts")
    assert mod["category"] == "Forecasting"
    assert {op["action"] for op in mod["operations"]} == {"view", "export"}
    assert mod["crudx"]["R"]["code"] == "forecast:read"

    res = client.post("/api/v1/org-admin/roles", headers=admin,
                      json={"name": "Forecaster", "permissions": ["forecast:read", "forecast:export"]})
    assert res.status_code == 201

    listed = client.get("/api/v1/registry/manifests", headers=admin).json()
    assert {i["subdomain_code"] for i in listed["items"]} >= {"portal", "observability", "bi"}


def test_unknown_codes_rejected_once_every_layer_registered() -> None:
    client, admin = _setup()
    bogus = {"name": "Bogus Role", "permissions": ["made:up"]}
    assert client.post("/api/v1/org-admin/roles", headers=admin, json=bogus).status_code == 201

    for code, layer in (("bi", "LAYER_2"), ("studio", "LAYER_3"), ("execution", "LAYER_4"), ("presentation", "LAYER_5")):
        assert client.post("/api/v1/registry/manifests", json=_manifest(code, layer), headers=TOKEN).status_code == 200

    res = client.post("/api/v1/org-admin/roles", headers=admin, json={**bogus, "name": "Bogus Two"})
    assert res.status_code == 422
    ok = client.post("/api/v1/org-admin/roles", headers=admin,
                     json={"name": "Studio Reader", "permissions": ["studio_project:read", "knowledge:read"]})
    assert ok.status_code == 201


def test_manifest_unknown_fields_rejected() -> None:
    client, _ = _setup()
    m = _manifest("bi", "LAYER_2")
    m["features"][0]["subfeatures"][0]["actions"][0]["grant_all"] = True
    assert client.post("/api/v1/registry/manifests", json=m, headers=TOKEN).status_code == 422


def test_server_enforces_view_for_child_actions_and_registered_resource_types() -> None:
    client, admin = _setup()
    client.post("/api/v1/registry/manifests", json=_manifest("bi", "LAYER_2"), headers=TOKEN)

    # Granting create without view: the server adds view (nobody can change what they cannot open).
    res = client.post("/api/v1/org-admin/roles", headers=admin,
                      json={"name": "Creator Only", "permissions": ["bi_project:create"]})
    assert res.status_code == 201
    assert set(res.json()["role"]["permissions"]) == {"bi_project:create", "bi_project:read"}

    patched = client.patch("/api/v1/org-admin/roles/Creator Only", headers=admin,
                           json={"permissions": ["bi_project:create"]})
    assert set(patched.json()["role"]["permissions"]) == {"bi_project:create", "bi_project:read"}

    # Resource scopes may only name resource types the registered layer declares.
    bad = client.post("/api/v1/org-admin/roles", headers=admin, json={
        "name": "Scoped Bad", "permissions": ["bi_project:read"],
        "resource_scopes": {"LAYER_2": {"ghosts": {"mode": "SELECTED", "ids": ["g1"]}}}})
    assert bad.status_code == 422
    good = client.post("/api/v1/org-admin/roles", headers=admin, json={
        "name": "Scoped Good", "permissions": ["bi_project:read"],
        "resource_scopes": {"LAYER_2": {"projects": {"mode": "SELECTED", "ids": ["project-a", "project-b"]}}}})
    assert good.status_code == 201
    assert good.json()["role"]["resource_scopes"]["LAYER_2"]["projects"]["ids"] == ["project-a", "project-b"]
