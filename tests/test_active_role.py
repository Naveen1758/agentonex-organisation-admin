"""A member with several roles can choose which one applies in one layer; it only ever narrows access."""
from __future__ import annotations

from test_effective_permissions import TOKEN, _lookup, _setup


def _member(client, admin):
    client.post("/api/v1/org-admin/roles", headers=admin, json={"name": "Project Editor", "permissions": ["project:update"]})
    client.post("/api/v1/org-admin/roles", headers=admin, json={"name": "Report Reader", "permissions": ["report:read"]})
    res = client.post("/api/v1/org-admin/users", headers=admin, json={
        "email": "max@alpha.io", "first_name": "Max", "last_name": "Ray",
        "roles": ["Project Editor", "Report Reader"], "allowed_layers": ["LAYER_2"]})
    assert res.status_code == 201


def _choose(client, role, layer="LAYER_2", email="max@alpha.io"):
    return client.put("/api/v1/edge/active-role", headers=TOKEN, json={"email": email, "layer": layer, "role": role})


def _layer_lookup(client, layer):
    return client.get("/api/v1/edge/user-permissions", headers=TOKEN, params={"email": "max@alpha.io", "layer": layer}).json()


def test_choosing_a_role_limits_that_layer_only() -> None:
    _, client, _, _, admin_a, _ = _setup()
    _member(client, admin_a)
    both = _layer_lookup(client, "LAYER_2")
    assert set(both["permissions"]) == {"project:read", "project:update", "report:read"}

    assert _choose(client, "report reader").status_code == 200
    l2 = _layer_lookup(client, "LAYER_2")
    assert l2["roles"] == ["Report Reader"] and l2["active_role"] == "Report Reader"
    assert set(l2["permissions"]) == {"report:read"}
    assert sorted(l2["all_roles"]) == ["Project Editor", "Report Reader"]  # the switcher still lists both
    # Another layer, and the plain lookup, are untouched.
    assert set(_layer_lookup(client, "LAYER_4")["permissions"]) == set(both["permissions"])
    assert set(_lookup(client, "max@alpha.io")["permissions"]) == set(both["permissions"])


def test_clearing_the_choice_restores_everything() -> None:
    _, client, _, _, admin_a, _ = _setup()
    _member(client, admin_a)
    _choose(client, "Report Reader")
    assert _choose(client, None).status_code == 200
    assert set(_layer_lookup(client, "LAYER_2")["permissions"]) == {"project:read", "project:update", "report:read"}


def test_a_role_the_member_does_not_hold_is_refused() -> None:
    _, client, _, _, admin_a, _ = _setup()
    _member(client, admin_a)
    client.post("/api/v1/org-admin/roles", headers=admin_a, json={"name": "Secret Role", "permissions": ["project:update"]})
    assert _choose(client, "Secret Role").status_code == 403
    assert _choose(client, "TENANT_ADMIN").status_code == 403
    assert set(_layer_lookup(client, "LAYER_2")["permissions"]) == {"project:read", "project:update", "report:read"}


def test_removed_role_choice_is_ignored_and_other_inputs_are_checked() -> None:
    _, client, _, _, admin_a, _ = _setup()
    _member(client, admin_a)
    _choose(client, "Report Reader")
    uid = next(u["id"] for u in client.get("/api/v1/org-admin/users", headers=admin_a).json()["items"] if u["email"] == "max@alpha.io")
    client.patch(f"/api/v1/org-admin/users/{uid}", headers=admin_a, json={"roles": ["Project Editor"]})
    after = _layer_lookup(client, "LAYER_2")
    assert after["roles"] == ["Project Editor"] and set(after["permissions"]) == {"project:read", "project:update"}
    assert _choose(client, "Project Editor", layer="LAYER_1").status_code == 400
    assert _choose(client, "Project Editor", email="nobody@alpha.io").status_code == 404


def test_only_a_trusted_service_can_choose() -> None:
    _, client, _, _, admin_a, _ = _setup()
    _member(client, admin_a)
    res = client.put("/api/v1/edge/active-role", json={"email": "max@alpha.io", "layer": "LAYER_2", "role": "Report Reader"})
    assert res.status_code in (401, 403)
