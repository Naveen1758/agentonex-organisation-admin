"""Vault settings: tenant isolation, credential handling and no silent data loss."""
from __future__ import annotations

import jwt
import pytest
from fastapi.testclient import TestClient
from hvac.exceptions import Forbidden, InvalidPath

from agentonex_platform_api import vault as vault_module
from agentonex_platform_api.main import create_app
from agentonex_platform_api.routes import vault_settings
from test_global_integrations import _make_jwt, _rsa_pair

BASE = "/api/v1/admin/vault"


class FakeKv:
    def __init__(self):
        self.data: dict[str, dict] = {}
        self.read_error: Exception | None = None

    def read_secret_version(self, path, mount_point, raise_on_deleted_version):
        if self.read_error:
            raise self.read_error
        if path not in self.data:
            raise InvalidPath()
        return {"data": {"data": dict(self.data[path])}}

    def create_or_update_secret(self, path, secret, mount_point):
        self.data[path] = dict(secret)


@pytest.fixture
def env(monkeypatch):
    kv, calls = FakeKv(), []

    def build(**kwargs):
        calls.append(kwargs)
        client = type("C", (), {})()
        client.is_authenticated = lambda: True
        client.secrets = type("S", (), {"kv": type("K", (), {"v2": kv})()})()
        return client

    monkeypatch.setattr(vault_module, "_build_client", build)
    monkeypatch.setenv("VAULT_ADDR", "http://vault:8200")
    monkeypatch.setenv("VAULT_TOKEN", "platform-token")
    priv, pub = _rsa_pair()
    client = TestClient(create_app(jwt_public_key=pub))

    def headers(role="TENANT_ADMIN", tenant="tenant-a"):
        token = _make_jwt(priv, f"u-{tenant}", f"j-{tenant}-{role}", [role], tenant_id=tenant)
        return {"Authorization": f"Bearer {token}"}

    return client, headers, kv, calls


def _config(**over):
    return {"addr": "http://vault:8200", "mount_point": "secret", "secret_path": "", **over}


@pytest.mark.parametrize("route,method", [("/test", "post"), ("/config", "put")])
def test_stored_token_is_not_sent_to_a_new_address(env, route, method):
    client, headers, _, calls = env
    res = getattr(client, method)(BASE + route, json=_config(addr="http://attacker.example"), headers=headers())
    assert res.status_code == 400
    assert calls == []


def test_new_address_uses_only_supplied_credentials(env):
    client, headers, _, calls = env
    body = _config(addr="https://own.example", token="own-token")
    assert client.post(BASE + "/test", json=body, headers=headers()).status_code == 200
    assert calls[-1]["token"] == "own-token"


def test_tenant_cannot_change_mount_with_platform_credentials(env):
    client, headers, _, _ = env
    res = client.put(BASE + "/config", json=_config(mount_point="secret/data/other"), headers=headers())
    assert res.status_code == 400


def test_path_traversal_is_rejected(env):
    client, headers, _, _ = env
    path = "agentonex/organisation/tenant-a/../tenant-b"
    res = client.get(BASE + "/secrets", params={"secret_path": path}, headers=headers())
    assert res.status_code == 400


def test_failed_read_does_not_overwrite_existing_keys(env):
    client, headers, kv, _ = env
    path = "agentonex/organisation/tenant-a"
    kv.data[path] = {"KEEP": "1"}
    kv.read_error = Forbidden()
    body = {"secrets": {"NEW": "2"}, "scope_level": "ORGANIZATION"}
    assert client.patch(BASE + "/secrets", json=body, headers=headers()).status_code == 502
    assert client.get(BASE + "/secrets", headers=headers()).status_code == 502
    assert kv.data[path] == {"KEEP": "1"}


def test_organisations_get_separate_folders(env):
    client, headers, kv, _ = env
    body = {"secrets": {"K": "v"}, "scope_level": "ORGANIZATION"}
    for tenant in ("tenant-a", "tenant-b"):
        assert client.patch(BASE + "/secrets", json=body, headers=headers(tenant=tenant)).status_code == 200
    assert set(kv.data) == {"agentonex/organisation/tenant-a", "agentonex/organisation/tenant-b"}


def test_key_containing_slash_can_be_deleted(env):
    client, headers, kv, _ = env
    kv.data["agentonex/organisation/tenant-a"] = {"a/b": "1", "c": "2"}
    res = client.delete(BASE + "/secrets/a%2Fb", params={"scope_level": "ORGANIZATION"}, headers=headers())
    assert res.status_code == 200
    assert kv.data["agentonex/organisation/tenant-a"] == {"c": "2"}


def test_custom_role_name_does_not_grant_platform_scope():
    principal = type("P", (), {"roles": frozenset(), "raw_roles": frozenset({"super_admin"})})()
    assert not vault_settings._is_super_admin(principal)


def _member(env, permissions, layers=("LAYER_1", "LAYER_2", "LAYER_3")):
    client, headers, _, _ = env
    state = client.app.state
    state.tenant_store["acme"] = {"id": "tenant-a", "slug": "acme", "allowed_layers": list(layers)}
    state.org_custom_role_store["tenant-a"] = {"keykeeper": {"role": "KeyKeeper", "name": "KeyKeeper", "permissions": permissions}}
    priv = headers.__closure__[0].cell_contents
    token = _make_jwt(priv, "member", "j-member", ["KeyKeeper"], tenant_id="tenant-a")
    return {"Authorization": f"Bearer {token}"}


def test_member_without_permission_sees_no_layers(env, monkeypatch):
    client = env[0]
    auth = _member(env, [])
    monkeypatch.setattr(vault_settings, "resolve_principal_permissions", lambda r, p: frozenset({"*:read"}))
    monkeypatch.setattr(vault_settings, "_member_layers", vault_settings._member_layers)
    assert client.get(BASE + "/access", headers=auth).json()["layers"] == []
    params = {"scope_level": "LAYER", "layer_code": "LAYER_2"}
    assert client.get(BASE + "/secrets", params=params, headers=auth).status_code == 403


def test_member_is_limited_to_granted_layers_and_actions(env, monkeypatch):
    client, _, kv, _ = env
    auth = _member(env, [])
    granted = frozenset({"secrets_layer_2:read", "secrets_layer_2:create", "secrets_layer_4:read"})
    monkeypatch.setattr(vault_settings, "resolve_principal_permissions", lambda r, p: granted)
    monkeypatch.setattr(
        vault_settings, "_member_layers", _with_layers(vault_settings._member_layers, {"LAYER_2", "LAYER_3"})
    )
    access = client.get(BASE + "/access", headers=auth).json()
    assert access["org_slug"] == "acme"
    # LAYER_4 is granted by the role but the user cannot sign in to it.
    assert [layer["code"] for layer in access["layers"]] == ["LAYER_2"]

    body = {"secrets": {"K": "v"}, "scope_level": "LAYER", "layer_code": "LAYER_2"}
    res = client.patch(BASE + "/secrets", json=body, headers=auth)
    assert res.json()["path"] == "secret/agentonex/organisation/acme/layer_2"
    # create only: changing or deleting the key is refused
    assert client.patch(BASE + "/secrets", json=body, headers=auth).status_code == 403
    params = {"scope_level": "LAYER", "layer_code": "LAYER_2"}
    assert client.delete(BASE + "/secrets/K", params=params, headers=auth).status_code == 403
    assert kv.data["agentonex/organisation/acme/layer_2"] == {"K": "v"}


@pytest.mark.parametrize(
    "params",
    [
        {"scope_level": "ORGANIZATION"},
        {"secret_path": "agentonex/organisation/acme/layer_2"},
        {"scope_level": "LAYER", "layer_code": "LAYER_1"},
        {"scope_level": "LAYER", "layer_code": "LAYER_3"},
    ],
)
def test_member_cannot_reach_other_scopes(env, monkeypatch, params):
    client = env[0]
    auth = _member(env, [])
    monkeypatch.setattr(vault_settings, "resolve_principal_permissions", lambda r, p: frozenset({"secrets_layer_2:read"}))
    assert client.get(BASE + "/secrets", params=params, headers=auth).status_code in (400, 403)
    assert client.get(BASE + "/config", headers=auth).status_code == 403


def _with_layers(original, layers):
    def wrapped(request, principal):
        object.__setattr__(principal, "allowed_layers", frozenset(layers))
        return original(request, principal)

    return wrapped


def test_role_builder_offers_secrets_on_layers_2_to_5(env):
    client, headers, _, _ = env
    request = type("R", (), {"app": client.app})()
    from agentonex_platform_api.routes.registry import apply_parent_child_rules, build_layer_catalog

    catalog = build_layer_catalog(request, set())
    with_secrets = {
        layer["layer_code"] for layer in catalog
        if any(m["name"] == "Scoped Secrets Manager" for m in layer["modules"])
    }
    assert with_secrets == {"LAYER_2", "LAYER_3", "LAYER_4", "LAYER_5"}
    assert "secrets_layer_3:read" in apply_parent_child_rules(request, ["secrets_layer_3:delete"])


def test_custom_role_permission_opens_the_layer_without_stubs(env):
    """Real permission lookup: the code ticked in Role Builder is what grants access."""
    client = env[0]
    auth = _member(env, ["secrets_layer_3:read"])
    state = client.app.state
    state.org_user_store["tenant-a"] = {}
    priv = env[1].__closure__[0].cell_contents
    token = jwt.encode(
        {
            **jwt.decode(auth["Authorization"].split()[1], options={"verify_signature": False}),
            "allowed_layers": ["LAYER_3"],
        },
        priv,
        algorithm="RS256",
    )
    access = client.get(BASE + "/access", headers={"Authorization": f"Bearer {token}"}).json()
    assert access["is_admin"] is False
    assert access["layers"] == [{"code": "LAYER_3", "actions": ["read"]}]


def test_secret_and_config_changes_are_audited_without_values(env):
    client, headers, _, _ = env
    assert client.put(BASE + "/config", json=_config(), headers=headers()).status_code == 200
    res = client.patch(BASE + "/secrets", json={"secrets": {"API_KEY": "s3cr3t-value"}}, headers=headers())
    assert res.status_code == 200
    records = client.app.state.audit_ledger.records
    assert [r.action for r in records] == ["VAULT_CONFIG_UPDATED", "VAULT_SECRETS_SAVED"]
    assert records[-1].payload["keys"] == ["API_KEY"]
    assert "s3cr3t-value" not in str([r.payload for r in records])


def test_revealing_secret_values_is_audited_without_values(env):
    client, headers, kv, _ = env
    client.put(BASE + "/config", json=_config(), headers=headers())
    client.patch(BASE + "/secrets", json={"secrets": {"API_KEY": "s3cr3t-value"}}, headers=headers())
    masked = client.get(BASE + "/secrets", headers=headers()).json()
    assert masked["items"][0]["value"] != "s3cr3t-value"
    shown = client.get(BASE + "/secrets?reveal=true", headers=headers()).json()
    assert shown["items"][0]["value"] == "s3cr3t-value"
    records = client.app.state.audit_ledger.records
    assert [r.action for r in records].count("VAULT_SECRETS_REVEALED") == 1
    assert "s3cr3t-value" not in str([r.payload for r in records])


def test_no_built_in_fallback_token_when_vault_token_is_unset(env, monkeypatch):
    client, headers, _, calls = env
    monkeypatch.delenv("VAULT_TOKEN", raising=False)
    client.get(BASE + "/secrets", headers=headers())
    assert all(c.get("token") != "dev-root-token" for c in calls)
    assert not any(c.get("token") for c in calls)


def test_secret_names_values_and_addresses_are_validated(env) -> None:
    client, headers, kv, _ = env
    h = headers()
    patch = lambda secrets: client.patch(f"{BASE}/secrets", headers=h, json={"secrets": secrets})
    assert patch({"../x": "v"}).status_code == 422          # a name is not a path
    assert patch({"a/b": "v"}).status_code == 422
    assert patch({"": "v"}).status_code == 422
    assert patch({"BIG": "x" * (64 * 1024 + 1)}).status_code == 422
    assert patch({"GOOD_KEY.1-a": "v"}).status_code == 200
    cfg = lambda **o: client.put(f"{BASE}/config", headers=h, json={"addr": "https://vault.example.com", "token": "t", **o})
    assert cfg(addr="http://169.254.169.254/latest").status_code == 400   # cloud metadata
    assert cfg(addr="http://metadata.google.internal").status_code == 400
    assert cfg(skip_verify=True).status_code == 400                       # certificate checks stay on
    assert cfg().status_code == 200


def test_certificate_checks_can_be_turned_off_only_with_an_explicit_dev_setting(env, monkeypatch) -> None:
    client, headers, _, _ = env
    monkeypatch.setenv("VAULT_ALLOW_INSECURE_TLS", "true")
    res = client.put(f"{BASE}/config", headers=headers(), json={"addr": "https://vault.example.com", "token": "t", "skip_verify": True})
    assert res.status_code == 200


class _FakeRepo:
    """Stands in for the database: what is saved here outlives the API process's own memory."""
    def __init__(self):
        self.rows, self.fail_save = {}, False

    def get_tenant_profile(self, tenant_id):
        return {"slug": tenant_id}

    def get_vault_config(self, scope_key, tenant_id):
        return dict(self.rows[scope_key]) if scope_key in self.rows else None

    def save_vault_config(self, scope_key, tenant_id, cfg):
        if self.fail_save:
            raise RuntimeError("db down")
        self.rows[scope_key] = dict(cfg)


def test_saved_vault_settings_survive_a_restart_and_are_shared_by_replicas(env) -> None:
    client, headers, _, _ = env
    repo = _FakeRepo()
    client.app.state.org_repo = repo
    h = headers()
    assert client.put(f"{BASE}/config", headers=h, json={"addr": "https://vault.example.com", "token": "super-secret"}).status_code == 200
    client.app.state.vault_configs.clear()                       # the process restarts (or another replica answers)
    got = client.get(f"{BASE}/config", headers=h).json()
    assert got["addr"] == "https://vault.example.com" and got["has_token"] is True
    assert "super-secret" not in str(got)
    assert headers(tenant="tenant-b") and client.get(f"{BASE}/config", headers=headers(tenant="tenant-b")).json()["addr"] != "https://vault.example.com"  # another org does not see it


def test_a_failed_save_changes_nothing_and_says_so(env) -> None:
    client, headers, _, _ = env
    repo = _FakeRepo(); repo.fail_save = True
    client.app.state.org_repo = repo
    h = headers()
    res = client.put(f"{BASE}/config", headers=h, json={"addr": "https://vault.example.com", "token": "t"})
    assert res.status_code == 503
    assert client.get(f"{BASE}/config", headers=h).json()["addr"] != "https://vault.example.com"


def test_vault_address_allow_list_limits_where_an_admin_can_point(env, monkeypatch) -> None:
    client, headers, _, _ = env
    monkeypatch.setenv("VAULT_ADDRESS_ALLOWLIST", "vault.company.com")
    h = headers()
    put = lambda addr: client.put(f"{BASE}/config", headers=h, json={"addr": addr, "token": "t"}).status_code
    assert put("https://vault.company.com") == 200
    assert put("http://vault:8200") == 200            # the platform's own VAULT_ADDR host is always allowed
    assert put("http://10.0.0.5:8200") == 400         # a private address that is not on the list
    assert put("http://127.0.0.1:6379") == 400
