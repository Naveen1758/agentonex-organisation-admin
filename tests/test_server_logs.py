import struct

import pytest
from fastapi.testclient import TestClient

from agentonex_platform_api.main import create_app
from agentonex_platform_api.routes import server_logs
from agentonex_platform_api.routes.server_logs import require_log_reader


def frame(stream: int, text: str) -> bytes:
    body = text.encode()
    return bytes([stream, 0, 0, 0]) + struct.pack(">I", len(body)) + body


def test_parse_splits_streams_levels_and_hides_secrets():
    raw = (
        frame(1, "2026-12-15T10:00:00.123456789Z started ok\n")
        + frame(2, "2026-12-15T10:00:01Z ERROR login failed password=hunter2 Authorization: Bearer abcdefghijklmnop\n")
    )
    lines = server_logs.parse_logs(raw)
    assert [(l["stream"], l["level"]) for l in lines] == [("stdout", "info"), ("stderr", "error")]
    assert lines[0]["time"] == "2026-12-15T10:00:00.123456789Z"
    assert "hunter2" not in lines[1]["text"] and "abcdefghijklmnop" not in lines[1]["text"]


def test_tty_output_without_frames_is_still_read():
    assert server_logs.parse_logs(b"2026-12-15T10:00:00Z hello\n")[0]["text"] == "hello"


@pytest.fixture
def client(monkeypatch):
    app = create_app(database_url="", redis_url="")
    app.dependency_overrides[require_log_reader] = lambda: object()
    monkeypatch.setenv("DOCKER_PROXY_URL", "http://proxy")
    monkeypatch.setattr(server_logs, "_containers", lambda: [{"name": "agentonex-db-1", "running": True, "status": "Up"}])
    monkeypatch.setattr(server_logs, "_fetch_logs", lambda name, tail, since: frame(1, "2026-12-15T10:00:00Z hi\n"))
    return TestClient(app)


def test_reads_a_listed_container(client):
    body = client.get("/api/v1/admin/server-logs", params={"container": "agentonex-db-1"}).json()
    assert body["total"] == 1 and body["lines"][0]["text"] == "hi"


def test_unlisted_container_is_refused(client):
    assert client.get("/api/v1/admin/server-logs", params={"container": "other-1"}).status_code == 404
    assert client.get("/api/v1/admin/server-logs", params={"container": "../../etc"}).status_code == 404


def test_anonymous_cannot_read():
    app = create_app(database_url="", redis_url="")
    assert TestClient(app).get("/api/v1/admin/server-logs", params={"container": "agentonex-db-1"}).status_code in (401, 403)


def test_problems_are_explained_in_plain_words_and_routine_lines_are_marked():
    raw = (
        frame(1, '2026-12-15T10:00:00Z 10.0.0.1 "GET /health HTTP/1.1" 200 2\n')
        + frame(1, "2026-12-15T10:00:01Z psycopg.OperationalError: connection refused\n")
        + frame(1, "2026-12-15T10:00:02Z cleanup finished, 0 errors\n")
    )
    health, refused, clean = server_logs.parse_logs(raw)
    assert health["routine"] and health["level"] == "info"
    assert refused["level"] == "error" and refused["plain"] == "It could not reach another service it depends on."
    assert clean["level"] == "info"


def test_friendly_names():
    assert server_logs.friendly("agentonex-db-1")[0] == "Database"
    assert server_logs.friendly("agentonex-business-api-1")[0] == "Layer 2 · Business API"
    assert server_logs.friendly("agentonex-something-new-1")[0] == "Something New"


def test_summary_gives_one_plain_row_per_service(client, monkeypatch):
    monkeypatch.setattr(
        server_logs, "_fetch_logs", lambda n, t, s: frame(1, "2026-12-15T10:00:00Z ERROR connection refused\n")
    )
    row = client.get("/api/v1/admin/server-logs/summary").json()["services"][0]
    assert (row["title"], row["state"], row["errors"]) == ("Database", "problems", 1)
    assert row["last_problem"]["plain"].startswith("It could not reach")


def test_a_stack_trace_counts_as_one_event():
    raw = frame(
        1,
        "2026-12-15T10:00:00Z ERROR failed to send email\n"
        "2026-12-15T10:00:00Z \tat org.keycloak.Mail.send(Mail.java:1)\n"
        "2026-12-15T10:00:00Z Caused by: javax.net.ssl.SSLException: bad\n"
        "2026-12-15T10:00:01Z all good\n",
    )
    lines = server_logs.parse_logs(raw)
    assert len(lines) == 2
    assert lines[0]["plain"] == "It could not send an email (check the email server settings)."
    assert "SSLException" in lines[0]["text"]


def test_all_logs_are_grouped_per_service_newest_first(client, monkeypatch):
    monkeypatch.setattr(
        server_logs,
        "_containers",
        lambda: [
            {"name": "agentonex-db-1", "running": True, "status": "Up"},
            {"name": "agentonex-redis-1", "running": False, "status": "Exited"},
        ],
    )
    feeds = {
        "agentonex-db-1": frame(1, "2026-12-15T10:00:01.5Z db second\n2026-12-15T10:00:00Z db first\n"),
        "agentonex-redis-1": frame(1, "2026-12-15T10:00:00.7Z cache middle\n"),
    }
    monkeypatch.setattr(server_logs, "_fetch_logs", lambda n, t, s: feeds[n])
    body = client.get("/api/v1/admin/server-logs/all").json()
    groups = {g["service"]: g for g in body["containers"]}
    assert [l["text"] for l in groups["Database"]["lines"]] == ["db second", "db first"]
    assert groups["Cache"]["running"] is False
    assert body["stopped"] == ["Cache"]



def test_json_logs_use_their_own_level_and_message():
    raw = frame(
        1,
        '2026-12-15T10:00:00Z {"level":"info","msg":"Handled request","error":null}\n'
        '2026-12-15T10:00:01Z {"level":"error","msg":"Could not save","error":"disk quota"}\n',
    )
    started, failed = server_logs.parse_logs(raw)
    assert (started["level"], started["plain"]) == ("info", "Handled request")
    assert failed["level"] == "error" and "Could not save" in failed["plain"]


def test_layer_filter_and_control_events(client, monkeypatch):
    from datetime import datetime, timezone

    monkeypatch.setattr(
        server_logs,
        "_containers",
        lambda: [
            {"name": "agentonex-db-1", "running": True, "status": "Up"},
            {"name": "agentonex-langfuse-1", "running": False, "status": "Exited"},
        ],
    )
    now = datetime.now(timezone.utc).isoformat()

    class Ledger:
        def list_for_tenant(self, tenant_id, limit=None, action_prefix=None):
            return [
                {"sequence": 2, "action": "layer.container.stop", "actor_id": "u", "created_at": now,
                 "payload": {"email": "a@b.c", "layer_id": "observability", "containers": ["agentonex-langfuse-1"]}},
                {"sequence": 1, "action": "AUTH_SSO_LOGIN", "actor_id": "u", "created_at": now, "payload": {}},
            ]

    client.app.state.audit_ledger = Ledger()
    server_logs_principal = type("P", (), {"tenant_id": "t"})()
    client.app.dependency_overrides[require_log_reader] = lambda: server_logs_principal

    body = client.get("/api/v1/admin/server-logs/all", params={"layer": "observability"}).json()
    assert [g["container"] for g in body["containers"]] == ["agentonex-langfuse-1"]
    assert body["containers"][0]["layer"] == "observability"
    assert [e["action"] for e in body["events"]] == ["layer.container.stop"]
    assert body["events"][0]["actor"] == "a@b.c"
    # Without a filter the shared database appears under shared infrastructure.
    everything = client.get("/api/v1/admin/server-logs/all").json()
    assert {g["layer"] for g in everything["containers"]} == {"infrastructure", "observability"}


def test_logs_never_reach_back_more_than_30_days(client):
    assert client.get("/api/v1/admin/server-logs/all", params={"minutes": 43201}).status_code == 422
    assert client.get("/api/v1/admin/server-logs/all", params={"minutes": 43200}).status_code == 200
