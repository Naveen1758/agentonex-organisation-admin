import pytest
from fastapi.testclient import TestClient

from agentonex_platform_api.main import create_app
from agentonex_platform_api.routes import layer_controls

PATCH_URL = "/api/v1/admin/layers/layer_2/features/bi"
LAYER_URL = "/api/v1/admin/layers/layer_2"
CONTAINER_URL = "/api/v1/admin/layers/layer_2/container"


@pytest.fixture
def app(monkeypatch):
    monkeypatch.setenv("LAYER_CONTROLS_ENABLED", "true")
    monkeypatch.delenv("DOCKER_PROXY_URL", raising=False)
    application = create_app(database_url="", redis_url="")
    principal = layer_controls.AuthenticatedPrincipal.__new__(layer_controls.AuthenticatedPrincipal)
    object.__setattr__(principal, "user_id", "admin-1")
    object.__setattr__(principal, "tenant_id", "tenant-1")
    object.__setattr__(principal, "roles", frozenset())
    application.dependency_overrides[layer_controls._require_admin] = lambda: principal
    return application


class Ledger:
    def __init__(self, fail=False):
        self.records, self.fail = [], fail

    def append(self, actor_id, action, payload, tenant_id=None):
        if self.fail:
            raise RuntimeError("down")
        self.records.append((actor_id, action, payload, tenant_id))


def test_toggle_is_audited(app):
    app.state.audit_ledger = ledger = Ledger()
    assert TestClient(app).patch(PATCH_URL, json={"enabled": False}).status_code == 200
    assert ledger.records == [
        ("admin-1", "layer.feature.toggle", {"layer_id": "layer_2", "feature_id": "bi", "enabled": False}, "tenant-1")
    ]


def test_real_ledger_accepts_the_record(app):
    assert TestClient(app).patch(PATCH_URL, json={"enabled": False}).status_code == 200


def test_nothing_changes_when_audit_fails(app):
    app.state.audit_ledger = Ledger(fail=True)
    assert TestClient(app).patch(PATCH_URL, json={"enabled": False}).status_code == 503
    assert not getattr(app.state, "layer_feature_flags", {})


def test_failed_redis_write_is_reported(app):
    class Broken:
        def set(self, *_):
            raise ConnectionError

    app.state.event_bus = type("Bus", (), {"_client": Broken()})()
    assert TestClient(app).patch(PATCH_URL, json={"enabled": False}).status_code == 503


def test_disabled_deployment_refuses_changes(app, monkeypatch):
    monkeypatch.delenv("LAYER_CONTROLS_ENABLED")
    client = TestClient(app)
    assert client.patch(PATCH_URL, json={"enabled": False}).status_code == 403
    assert client.post(CONTAINER_URL, json={"action": "stop"}).status_code == 403
    assert client.get("/api/v1/admin/layers/status").json() == {"layers": []}


def test_container_control_is_off_without_a_proxy(app):
    assert TestClient(app).post(CONTAINER_URL, json={"action": "stop"}).status_code == 409


def test_failed_stop_is_an_error(app, monkeypatch):
    monkeypatch.setenv("DOCKER_PROXY_URL", "http://proxy.invalid")
    monkeypatch.setattr(layer_controls, "_docker_request", lambda *a, **k: (404, None))
    assert TestClient(app).post(CONTAINER_URL, json={"action": "stop"}).status_code == 502


def test_whole_layer_toggle_is_audited_and_reflected_in_status(app):
    app.state.audit_ledger = ledger = Ledger()
    client = TestClient(app)

    res = client.patch(LAYER_URL, json={"enabled": False})
    assert res.status_code == 200
    assert res.json() == {"layer_id": "layer_2", "enabled": False, "containers": []}
    assert ledger.records == [
        ("admin-1", "layer.toggle", {"layer_id": "layer_2", "enabled": False}, "tenant-1")
    ]

    status_body = client.get("/api/v1/admin/layers/status").json()
    layer2 = next(l for l in status_body["layers"] if l["id"] == "layer_2")
    assert layer2["enabled"] is False

    assert client.patch(LAYER_URL, json={"enabled": True}).status_code == 200
    status_body = client.get("/api/v1/admin/layers/status").json()
    layer2 = next(l for l in status_body["layers"] if l["id"] == "layer_2")
    assert layer2["enabled"] is True


def test_whole_layer_toggle_stops_and_starts_present_containers(app, monkeypatch):
    monkeypatch.setenv("DOCKER_PROXY_URL", "http://proxy.invalid")
    calls = []

    def fake_docker(method, path, timeout=5.0):
        calls.append((method, path))
        if path.startswith("/containers/json"):
            return 200, [{"Names": ["/agentonex-approvals-1"], "State": "running"}]
        return 204, None

    monkeypatch.setattr(layer_controls, "_docker_request", fake_docker)
    client = TestClient(app)

    res = client.patch("/api/v1/admin/layers/layer_5", json={"enabled": False})
    assert res.status_code == 200
    assert res.json()["containers"] == [{"container": "agentonex-approvals-1", "status_code": 204, "ok": True}]
    assert ("POST", "/containers/agentonex-approvals-1/stop") in calls

    res_on = client.patch("/api/v1/admin/layers/layer_5", json={"enabled": True})
    assert res_on.status_code == 200
    assert ("POST", "/containers/agentonex-approvals-1/start") in calls


def test_observability_layer_toggle_stops_and_starts_langfuse(app, monkeypatch):
    monkeypatch.setenv("DOCKER_PROXY_URL", "http://proxy.invalid")
    calls = []

    def fake_docker(method, path, timeout=5.0):
        calls.append((method, path))
        if path.startswith("/containers/json"):
            return 200, [{"Names": ["/agentonex-langfuse-1"], "State": "running"}]
        return 204, None

    monkeypatch.setattr(layer_controls, "_docker_request", fake_docker)
    client = TestClient(app)

    res = client.patch("/api/v1/admin/layers/observability", json={"enabled": False})
    assert res.status_code == 200
    assert res.json()["containers"] == [{"container": "agentonex-langfuse-1", "status_code": 204, "ok": True}]
    assert ("POST", "/containers/agentonex-langfuse-1/stop") in calls

    res_on = client.patch("/api/v1/admin/layers/observability", json={"enabled": True})
    assert res_on.status_code == 200
    assert ("POST", "/containers/agentonex-langfuse-1/start") in calls


def test_whole_layer_toggle_unknown_layer_and_disabled_deployment(app, monkeypatch):
    client = TestClient(app)
    assert client.patch("/api/v1/admin/layers/layer_99", json={"enabled": False}).status_code == 400

    monkeypatch.delenv("LAYER_CONTROLS_ENABLED")
    assert client.patch(LAYER_URL, json={"enabled": False}).status_code == 403



def test_a_half_running_layer_is_reported_as_partial(app, monkeypatch):
    monkeypatch.setenv("DOCKER_PROXY_URL", "http://proxy.invalid")
    states = [
        {"Names": ["/agentonex-business-api-1"], "State": "running"},
        {"Names": ["/agentonex-business-worker-1"], "State": "exited"},
        {"Names": ["/agentonex-business-web-1"], "State": "running"},
    ]
    monkeypatch.setattr(layer_controls, "_docker_request", lambda m, p, timeout=5.0: (200, states))
    layer2 = next(l for l in TestClient(app).get("/api/v1/admin/layers/status").json()["layers"] if l["id"] == "layer_2")
    assert (layer2["partial"], layer2["containers_running"], layer2["containers_total"]) == (True, 2, 3)


def test_turning_a_layer_on_starts_every_service_of_it(app, monkeypatch):
    monkeypatch.setenv("DOCKER_PROXY_URL", "http://proxy.invalid")
    posted = []

    def fake_docker(method, path, timeout=5.0):
        if path.startswith("/containers/json"):
            return 200, [{"Names": [f"/agentonex-business-{n}-1"], "State": "exited"} for n in ("api", "worker", "web")]
        posted.append(path)
        return 204, None

    monkeypatch.setattr(layer_controls, "_docker_request", fake_docker)
    assert TestClient(app).patch(LAYER_URL, json={"enabled": True}).status_code == 200
    assert sorted(posted) == [f"/containers/agentonex-business-{n}-1/start" for n in ("api", "web", "worker")]


def _tenant_admin_request(organisations: int):
    from types import SimpleNamespace

    request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(tenant_store={}, org_repo=None)))
    request.app.state.tenant_store = {str(i): {"id": str(i)} for i in range(organisations)}
    return request


def _org_admin():
    principal = layer_controls.AuthenticatedPrincipal.__new__(layer_controls.AuthenticatedPrincipal)
    object.__setattr__(principal, "roles", frozenset({layer_controls.CanonicalRole.TENANT_ADMIN}))
    return principal


def test_org_admin_cannot_switch_layers_on_a_shared_server(monkeypatch):
    from fastapi import HTTPException

    monkeypatch.delenv("AGX_ORG_ADMIN_SERVER_METRICS", raising=False)
    monkeypatch.setattr(layer_controls, "_is_explicit_tenant_admin", lambda p: True)
    monkeypatch.setattr(layer_controls, "_tenants", lambda r: [{}, {}])
    with pytest.raises(HTTPException) as shared:
        layer_controls._require_admin(_tenant_admin_request(2), _org_admin())
    assert shared.value.status_code == 403

    monkeypatch.setattr(layer_controls, "_tenants", lambda r: [{}])
    principal = _org_admin()
    assert layer_controls._require_admin(_tenant_admin_request(1), principal) is principal


def test_status_tells_the_admin_what_each_layer_stops_and_breaks(app):
    layers = TestClient(app).get("/api/v1/admin/layers/status").json()["layers"]
    assert {l["id"] for l in layers} == set(layer_controls.LAYER_ALLOWLIST)
    for layer in layers:
        assert layer["impact"]["stops"], layer["id"]
        for item in layer["impact"]["stops"] + layer["impact"]["breaks"]:
            assert item["process"] and item["data"]
    l5 = next(l for l in layers if l["id"] == "layer_5")
    assert any("Layer 4" in i["process"] for i in l5["impact"]["breaks"])
