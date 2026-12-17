"""Phase 4: invitations, role assignment, effective permissions, revocation and multi-org lookup."""
from __future__ import annotations

from fastapi.testclient import TestClient

from agentonex_platform_api.main import create_app
from test_invitations_smtp_multiorg import _make_jwt, _rsa_pair

TOKEN = {"X-Internal-Token": "svc-secret"}
BI_MANIFEST = {
    "schema": "agentonex.permission-manifest/v1",
    "version": "1",
    "subdomain": {"code": "bi", "layer_code": "LAYER_2", "label": "BI", "service": "bi-svc"},
    "resource_types": [{"key": "projects", "label": "Projects"}],
    "features": [
        {"key": "projects", "label": "Projects", "subfeatures": [{"key": "list", "label": "Projects",
         "resource_types": ["projects"], "actions": [
             {"action": "view", "code": "project:read"}, {"action": "edit", "code": "project:update"}]}]},
        {"key": "reports", "label": "Reports", "subfeatures": [{"key": "list", "label": "Reports", "actions": [
             {"action": "view", "code": "report:read"}]}]},
    ],
}


def _org(client, sup, slug, name, admin_email, layers):
    return client.post("/api/v1/admin/tenants", headers=sup, json={
        "name": name, "slug": slug, "root_admin_name": "Admin", "root_admin_email": admin_email,
        "layers": layers}).json()["tenant"]["id"]


def _setup():
    priv, pub = _rsa_pair()
    client = TestClient(create_app(jwt_public_key=pub, internal_service_token="svc-secret"))
    client.post("/api/v1/registry/manifests", json=BI_MANIFEST, headers=TOKEN)
    sup = {"Authorization": f"Bearer {_make_jwt(priv, 'su', 'jti-su', ['SUPER_ADMIN'])}"}
    org_a = _org(client, sup, "eff-alpha", "Alpha Effective", "admin@alpha.io",
                 {"layer_1_portal": True, "layer_2_bi": True})
    org_b = _org(client, sup, "eff-beta", "Beta Effective", "admin@beta.io",
                 {"layer_1_portal": True, "layer_2_bi": True})
    admin_a = {"Authorization": f"Bearer {_make_jwt(priv, 'aa', 'jti-aa', ['TENANT_ADMIN'], org_a)}"}
    admin_b = {"Authorization": f"Bearer {_make_jwt(priv, 'bb', 'jti-bb', ['TENANT_ADMIN'], org_b)}"}
    return priv, client, org_a, org_b, admin_a, admin_b


def _lookup(client, email, tenant_id=None):
    params = {"email": email, **({"tenant_id": tenant_id} if tenant_id else {})}
    return client.get("/api/v1/edge/user-permissions", params=params, headers=TOKEN).json()


def test_invited_user_gets_exactly_the_role_and_scope_granted() -> None:
    """Scenarios 1-4: invite a user with a BI-only role: Projects (A and B only) yes, Reports no."""
    priv, client, org_a, _, admin_a, _ = _setup()
    role = client.post("/api/v1/org-admin/roles", headers=admin_a, json={
        "name": "BI Projects", "permissions": ["project:update"], "allowed_layers": ["LAYER_2"],
        "resource_scopes": {"LAYER_2": {"projects": {"mode": "SELECTED", "ids": ["project-a", "project-b"]}}}})
    assert role.status_code == 201
    inv = client.post("/api/v1/org-admin/invitations", headers=admin_a, json={
        "email": "ivy@alpha.io", "first_name": "Ivy", "last_name": "Lee", "roles": ["BI Projects"],
        "allowed_layers": ["LAYER_2"], "send_email": False})
    assert inv.status_code == 201
    token = inv.json()["invite_url"].split("token=")[-1]
    accepted = client.post("/api/v1/auth/invitations/accept", json={
        "token": token, "first_name": "Ivy", "last_name": "Lee", "new_password": "IvyStrongPass#2026"})
    assert accepted.status_code == 200

    cp = _lookup(client, "ivy@alpha.io")
    assert cp["found"] and cp["tenant_id"] == org_a and cp["roles"] == ["BI Projects"]
    assert set(cp["permissions"]) == {"project:read", "project:update"}  # view implied by edit
    assert "report:read" not in cp["permissions"]
    assert cp["resource_scopes"]["LAYER_2"]["projects"] == {"mode": "SELECTED", "ids": ["project-a", "project-b"]}
    assert cp["allowed_layers"] == ["LAYER_2"]

    uid = next(u["id"] for u in client.get("/api/v1/org-admin/users", headers=admin_a).json()["items"]
               if u["email"] == "ivy@alpha.io")
    eff = client.get(f"/api/v1/org-admin/users/{uid}/effective-permissions", headers=admin_a).json()
    assert eff["effective_status"] == "ACTIVE"
    assert eff["permissions"] == cp["permissions"]  # admin view matches what subdomains enforce
    bi = next(layer for layer in eff["tree"] if layer["layer_code"] == "LAYER_2")
    projects = next(m for m in bi["modules"] if m["node_id"] == "bi.projects.list")
    assert {a["action"]: a["granted_by"] for a in projects["actions"]} == {
        "view": ["BI Projects"], "edit": ["BI Projects"]}
    assert all(m["node_id"] != "bi.reports.list" for m in bi["modules"])


def test_removing_a_role_revokes_only_what_it_alone_granted() -> None:
    """Scenario 9."""
    _, client, _, _, admin_a, _ = _setup()
    client.post("/api/v1/org-admin/roles", headers=admin_a, json={"name": "Project Editor", "permissions": ["project:update"]})
    client.post("/api/v1/org-admin/roles", headers=admin_a, json={"name": "Report Reader", "permissions": ["report:read", "project:read"]})
    uid = client.post("/api/v1/org-admin/users", headers=admin_a, json={
        "email": "max@alpha.io", "first_name": "Max", "last_name": "Ray",
        "roles": ["Project Editor", "Report Reader"], "allowed_layers": ["LAYER_2"]}).json()["user"]["id"]
    assert set(_lookup(client, "max@alpha.io")["permissions"]) == {"project:read", "project:update", "report:read"}

    res = client.patch(f"/api/v1/org-admin/users/{uid}", headers=admin_a, json={"roles": ["Report Reader"]})
    assert res.status_code == 200
    # project:update came only from Project Editor -> gone; project:read is still granted by Report Reader.
    assert set(_lookup(client, "max@alpha.io")["permissions"]) == {"project:read", "report:read"}
    eff = client.get(f"/api/v1/org-admin/users/{uid}/effective-permissions", headers=admin_a).json()
    assert [r["role"] for r in eff["roles"]] == ["Report Reader"]


def test_suspended_member_is_reported_suspended() -> None:
    _, client, _, _, admin_a, _ = _setup()
    uid = client.post("/api/v1/org-admin/users", headers=admin_a, json={
        "email": "sam@alpha.io", "first_name": "Sam", "last_name": "Fox", "roles": ["VIEWER"],
        "allowed_layers": ["LAYER_2"]}).json()["user"]["id"]
    assert client.patch(f"/api/v1/org-admin/users/{uid}", headers=admin_a, json={"status": "SUSPENDED"}).status_code == 200
    assert _lookup(client, "sam@alpha.io")["status"] == "SUSPENDED"
    eff = client.get(f"/api/v1/org-admin/users/{uid}/effective-permissions", headers=admin_a).json()
    assert eff["effective_status"] == "SUSPENDED"


def test_multi_org_lookup_and_cross_org_isolation() -> None:
    """Scenario 8 at the admin layer, plus org selection for members of several organisations."""
    _, client, org_a, org_b, admin_a, admin_b = _setup()
    client.post("/api/v1/org-admin/roles", headers=admin_b, json={"name": "Beta Reports", "permissions": ["report:read"]})
    for admin, roles in ((admin_a, ["VIEWER"]), (admin_b, ["Beta Reports"])):
        assert client.post("/api/v1/org-admin/users", headers=admin, json={
            "email": "multi@example.io", "first_name": "Mo", "last_name": "Lt", "roles": roles,
            "allowed_layers": ["LAYER_2"]}).status_code == 201

    in_b = _lookup(client, "multi@example.io", org_b)
    assert in_b["tenant_id"] == org_b and in_b["roles"] == ["Beta Reports"] and in_b["permissions"] == ["report:read"]
    in_a = _lookup(client, "multi@example.io", org_a)
    assert in_a["tenant_id"] == org_a and in_a["roles"] == ["VIEWER"]
    assert {m["tenant_id"] for m in in_a["memberships"]} == {org_a, org_b}
    assert _lookup(client, "multi@example.io", "33333333-3333-3333-3333-333333333333")["found"] is False

    # Org A's admin cannot read Org B's member, nor assign Org B's custom role.
    b_uid = next(u["id"] for u in client.get("/api/v1/org-admin/users", headers=admin_b).json()["items"]
                 if u["email"] == "multi@example.io")
    assert client.get(f"/api/v1/org-admin/users/{b_uid}/effective-permissions", headers=admin_a).status_code == 404
    res = client.post("/api/v1/org-admin/users", headers=admin_a, json={
        "email": "x@alpha.io", "first_name": "Xa", "last_name": "Yb", "roles": ["Beta Reports"],
        "allowed_layers": ["LAYER_2"]})
    assert res.status_code == 422


def test_effective_tree_does_not_show_edit_for_a_create_only_role() -> None:
    priv, pub = _rsa_pair()
    client = TestClient(create_app(jwt_public_key=pub, internal_service_token="svc-secret"))
    manifest = {
        "schema": "agentonex.permission-manifest/v1", "version": "1",
        "subdomain": {"code": "bi", "layer_code": "LAYER_2", "label": "BI", "service": "bi-svc"},
        "features": [{"key": "kb", "label": "Knowledge", "subfeatures": [{"key": "main", "label": "Knowledge", "actions": [
            {"action": "view", "code": "knowledge:read"},
            {"action": "create", "code": "knowledge:create", "aliases": ["knowledge:write"]},
            {"action": "edit", "code": "knowledge:update", "aliases": ["knowledge:write"]}]}]}],
    }
    assert client.post("/api/v1/registry/manifests", json=manifest, headers=TOKEN).status_code in (200, 201)
    sup = {"Authorization": f"Bearer {_make_jwt(priv, 'su', 'jti-su', ['SUPER_ADMIN'])}"}
    org = _org(client, sup, "eff-gamma", "Gamma Effective", "admin@gamma.io",
               {"layer_1_portal": True, "layer_2_bi": True})
    admin = {"Authorization": f"Bearer {_make_jwt(priv, 'gg', 'jti-gg', ['TENANT_ADMIN'], org)}"}
    assert client.post("/api/v1/org-admin/roles", headers=admin, json={
        "name": "Uploader", "description": "x", "permissions": ["knowledge:read", "knowledge:create"],
        "allowed_layers": ["LAYER_2"]}).status_code == 201
    user = client.post("/api/v1/org-admin/users", headers=admin, json={
        "email": "up@gamma.io", "first_name": "U", "last_name": "P", "roles": ["Uploader"],
        "allowed_layers": ["LAYER_2"]}).json()
    user_id = (user.get("user") or user)["id"]

    tree = client.get(f"/api/v1/org-admin/users/{user_id}/effective-permissions", headers=admin).json()["tree"]

    actions = {a["action"] for layer in tree if layer["layer_code"] == "LAYER_2"
               for mod in layer["modules"] if mod["name"] == "Knowledge" for a in mod["actions"]}
    assert actions == {"view", "create"}
