"""Phase 7: the ten RBAC scenarios from the specification, end to end through the Control Plane.

Each test drives the real admin APIs (role builder, invitations, assignment) and then feeds the answer of
``/edge/user-permissions`` (what BI and Agento fetch) into the shared decision functions those services enforce with:
``check_permission_match`` for features and ``resource_access_allowed`` for individual resources. The subdomains'
own tests cover that their routes call these functions (BI ``tests/test_scoped_resources.py``, Agento
``tests/security/test_role_builder_resource_scope.py``).

All data is synthetic.
"""
from __future__ import annotations

import json

from agentonex_authz import check_permission_match
from agentonex_authz.resource_access import resource_access_allowed

from test_effective_permissions import TOKEN, _lookup, _org
from test_invitations_smtp_multiorg import _make_jwt, _rsa_pair
from fastapi.testclient import TestClient
from agentonex_platform_api.main import create_app


def _sub(key: str, label: str, codes: dict[str, str], resource_types: list[str] | None = None) -> dict:
    return {"key": key, "label": label, "subfeatures": [{
        "key": "main", "label": label, **({"resource_types": resource_types} if resource_types else {}),
        "actions": [{"action": a, "code": c} for a, c in codes.items()]}]}


def _bi_manifest(version: str = "1", extra: list[dict] | None = None) -> dict:
    return {
        "schema": "agentonex.permission-manifest/v1",
        "version": version,
        "subdomain": {"code": "bi", "layer_code": "LAYER_2", "label": "BI", "service": "bi-svc"},
        "resource_types": [{"key": "projects", "label": "Projects"}],
        "features": [
            _sub("dashboard", "Dashboard", {"view": "bi_dashboard:read"}),
            _sub("projects", "Projects", {"view": "project:read", "edit": "project:update",
                                           "delete": "project:delete"}, ["projects"]),
            _sub("reports", "Reports", {"view": "report:read"}),
            _sub("analytics", "Analytics", {"view": "analytics:read"}),
            *(extra or []),
        ],
    }


def _setup():
    priv, pub = _rsa_pair()
    client = TestClient(create_app(jwt_public_key=pub, internal_service_token="svc-secret"))
    assert client.post("/api/v1/registry/manifests", json=_bi_manifest(), headers=TOKEN).status_code in (200, 201)
    sup = {"Authorization": f"Bearer {_make_jwt(priv, 'su', 'jti-su', ['SUPER_ADMIN'])}"}
    layers = {"layer_1_portal": True, "layer_2_bi": True}
    org_a = _org(client, sup, "scn-alpha", "Alpha Scenarios", "admin@alpha-scn.io", layers)
    org_b = _org(client, sup, "scn-beta", "Beta Scenarios", "admin@beta-scn.io", layers)
    admin_a = {"Authorization": f"Bearer {_make_jwt(priv, 'aa', 'jti-aa', ['TENANT_ADMIN'], org_a)}"}
    admin_b = {"Authorization": f"Bearer {_make_jwt(priv, 'bb', 'jti-bb', ['TENANT_ADMIN'], org_b)}"}
    return client, org_a, org_b, admin_a, admin_b


ANALYST_ROLE = {
    # Scenario 2: Business Intelligence only. Scenario 3: Dashboard and Projects on, Reports and Analytics off.
    "name": "BI Analyst Limited",
    "permissions": ["bi_dashboard:read", "project:update"],
    "allowed_layers": ["LAYER_2"],
    # Scenario 4: Project A and Project B only; Project B is read-only.
    "resource_scopes": {"LAYER_2": {"projects": {
        "mode": "SELECTED", "ids": ["project-a", "project-b"], "item_crudx": {"project-b": ["R"]}}}},
}


def _invite(client, admin, email, roles):
    """Scenario 1: the organisation administrator invites a user, who accepts."""
    inv = client.post("/api/v1/org-admin/invitations", headers=admin, json={
        "email": email, "first_name": "Sam", "last_name": "Test", "roles": roles,
        "allowed_layers": ["LAYER_2"], "send_email": False})
    assert inv.status_code == 201, inv.text
    token = inv.json()["invite_url"].split("token=")[-1]
    ok = client.post("/api/v1/auth/invitations/accept", json={
        "token": token, "first_name": "Sam", "last_name": "Test", "new_password": "SamStrongPass#2026"})
    assert ok.status_code == 200, ok.text


def _allowed(cp: dict, code: str) -> bool:
    return any(check_permission_match(g, code) for g in cp["permissions"])


def _project(cp: dict, pid: str, action: str) -> bool:
    return resource_access_allowed(cp["resource_scopes"], "LAYER_2", "projects", pid, action)


def test_scenarios_1_to_5_role_feature_and_resource_limits() -> None:
    client, org_a, _, admin_a, _ = _setup()
    assert client.post("/api/v1/org-admin/roles", headers=admin_a, json=ANALYST_ROLE).status_code == 201
    _invite(client, admin_a, "sam@alpha-scn.io", ["BI Analyst Limited"])
    cp = _lookup(client, "sam@alpha-scn.io", org_a)

    # 1 + 2: the invited user exists in the right org with only Layer 2.
    assert cp["found"] and cp["tenant_id"] == org_a and cp["allowed_layers"] == ["LAYER_2"]
    # 3: Dashboard and Projects allowed; Reports and Analytics denied.
    assert _allowed(cp, "bi_dashboard:read") and _allowed(cp, "project:read") and _allowed(cp, "project:update")
    assert not _allowed(cp, "report:read") and not _allowed(cp, "analytics:read")
    assert not _allowed(cp, "project:delete")
    # 4: Project A editable, Project B read-only.
    assert _project(cp, "project-a", "view") and _project(cp, "project-a", "edit")
    assert _project(cp, "project-b", "view") and not _project(cp, "project-b", "edit")
    # 5: Project C, opened by direct URL or API, is denied (BI and Agento answer 404).
    assert not _project(cp, "project-c", "view")
    assert not _project(cp, "project-c", "edit")


def test_scenario_6_disabling_a_feature_revokes_it() -> None:
    client, org_a, _, admin_a, _ = _setup()
    client.post("/api/v1/org-admin/roles", headers=admin_a, json=ANALYST_ROLE)
    _invite(client, admin_a, "sam@alpha-scn.io", ["BI Analyst Limited"])
    assert _allowed(_lookup(client, "sam@alpha-scn.io", org_a), "bi_dashboard:read")

    upd = client.patch("/api/v1/org-admin/roles/BI Analyst Limited", headers=admin_a,
                       json={"permissions": ["project:update"]})
    assert upd.status_code == 200, upd.text
    cp = _lookup(client, "sam@alpha-scn.io", org_a)  # no cache in the Control Plane: the next lookup sees it
    assert not _allowed(cp, "bi_dashboard:read")
    assert _allowed(cp, "project:update")


def test_scenario_7_new_feature_reaches_the_role_builder() -> None:
    client, _, _, admin_a, _ = _setup()
    assert "bi.forecasts.main" not in json.dumps(
        client.get("/api/v1/org-admin/permissions-catalog", headers=admin_a).json())

    v2 = _bi_manifest("2", extra=[_sub("forecasts", "Forecasts", {"view": "forecast:read"})])
    assert client.post("/api/v1/registry/manifests", json=v2, headers=TOKEN).status_code in (200, 201)
    catalog = json.dumps(client.get("/api/v1/org-admin/permissions-catalog", headers=admin_a).json())
    assert "bi.forecasts.main" in catalog and "forecast:read" in catalog

    role = {**ANALYST_ROLE, "name": "Forecast Viewer", "permissions": ["forecast:read"], "resource_scopes": {}}
    assert client.post("/api/v1/org-admin/roles", headers=admin_a, json=role).status_code == 201


def test_scenario_8_other_organisations_resources_are_denied() -> None:
    client, org_a, org_b, admin_a, admin_b = _setup()
    client.post("/api/v1/org-admin/roles", headers=admin_a, json=ANALYST_ROLE)
    _invite(client, admin_a, "sam@alpha-scn.io", ["BI Analyst Limited"])

    # The member has no access in Beta at all.
    assert not _lookup(client, "sam@alpha-scn.io", org_b)["found"]
    # Beta's administrator can neither see Alpha's member nor assign Alpha's custom role.
    users_b = client.get("/api/v1/org-admin/users", headers=admin_b).json()["items"]
    assert all(u["email"] != "sam@alpha-scn.io" for u in users_b)
    inv = client.post("/api/v1/org-admin/invitations", headers=admin_b, json={
        "email": "eve@beta-scn.io", "first_name": "Eve", "last_name": "Test", "roles": ["BI Analyst Limited"],
        "allowed_layers": ["LAYER_2"], "send_email": False})
    assert inv.status_code in (403, 404, 422)


def test_scenario_9_removing_a_role_revokes_its_permissions() -> None:
    """Permissions that only the removed role granted are revoked; another role's grants stay."""
    client, org_a, _, admin_a, _ = _setup()
    client.post("/api/v1/org-admin/roles", headers=admin_a, json=ANALYST_ROLE)
    reader = {**ANALYST_ROLE, "name": "Report Reader", "permissions": ["report:read"], "resource_scopes": {}}
    client.post("/api/v1/org-admin/roles", headers=admin_a, json=reader)
    _invite(client, admin_a, "sam@alpha-scn.io", ["BI Analyst Limited", "Report Reader"])
    uid = next(u["id"] for u in client.get("/api/v1/org-admin/users", headers=admin_a).json()["items"]
               if u["email"] == "sam@alpha-scn.io")
    assert _allowed(_lookup(client, "sam@alpha-scn.io", org_a), "project:update")

    gone = client.patch(f"/api/v1/org-admin/users/{uid}", headers=admin_a, json={"roles": ["Report Reader"]})
    assert gone.status_code == 200, gone.text
    cp = _lookup(client, "sam@alpha-scn.io", org_a)
    assert not _allowed(cp, "bi_dashboard:read") and not _allowed(cp, "project:update")
    assert _allowed(cp, "report:read")
    assert not (cp.get("resource_scopes") or {}).get("LAYER_2")  # the project limits went with the role


def test_scenario_10_parent_child_rule_is_enforced_on_save() -> None:
    """Server side of Scenario 10: a child action without its parent view is completed, never left dangling.

    Select All / Clear All / partial (tri-state) selection are UI behaviour, checked against the real catalog in the
    portal helpers (see docs/RBAC_CHANGES.md, Phase 7).
    """
    client, _, _, admin_a, _ = _setup()
    role = {**ANALYST_ROLE, "name": "Delete Only", "permissions": ["project:delete"], "resource_scopes": {}}
    saved = client.post("/api/v1/org-admin/roles", headers=admin_a, json=role)
    assert saved.status_code == 201, saved.text
    items = client.get("/api/v1/org-admin/roles", headers=admin_a).json()["items"]
    perms = next(r for r in items if r.get("role", r.get("name")) == "Delete Only")["permissions"]
    assert set(perms) == {"project:delete", "project:read"}
