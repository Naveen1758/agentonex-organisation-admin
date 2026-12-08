"""Phase 3 tests: Session lifecycle, fixed layer gate, Traefik ForwardAuth, and Redis EventBus."""
from __future__ import annotations

import os
import uuid
from datetime import datetime, timedelta, timezone

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from agentonex_platform_api.main import create_app
from agentonex_platform_api.security.auth import AuthenticatedPrincipal, require_layer_enabled
from agentonex_platform_api.security.cookies import (
    SUPERADMIN_COOKIE_NAME,
    TENANT_COOKIE_NAME,
)
from agentonex_platform_api.security.redis_events import RedisEventBus


@pytest.fixture(scope="module")
def rsa_keypair():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    pub_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    return priv_pem, pub_pem


def _make_jwt(
    priv_pem: str,
    sub: str,
    jti: str,
    roles: list[str],
    tenant_id: str | None = None,
    allowed_layers: list[str] | None = None,
) -> str:
    now = datetime.now(timezone.utc)
    payload: dict[str, object] = {
        "sub": sub,
        "jti": jti,
        "roles": roles,
        "allowed_layers": allowed_layers or [],
        "iat": now,
        "exp": now + timedelta(minutes=15),
    }
    if tenant_id is not None:
        payload["tenant_id"] = tenant_id
    return jwt.encode(payload, priv_pem, algorithm="RS256")


def test_require_layer_enabled_allows_regular_tenant_user(rsa_keypair) -> None:
    priv_pem, pub_pem = rsa_keypair
    app: FastAPI = create_app(jwt_public_key=pub_pem)

    @app.get("/layer2-probe")
    def probe(_: AuthenticatedPrincipal = Depends(require_layer_enabled("LAYER_2"))) -> dict[str, bool]:
        return {"ok": True}

    client = TestClient(app)
    analyst_tok = _make_jwt(
        priv_pem,
        "analyst-1",
        "jti-l2-1",
        ["BI_ANALYST"],
        tenant_id=str(uuid.uuid4()),
        allowed_layers=["LAYER_1", "LAYER_2"],
    )
    assert client.get("/layer2-probe", headers={"Authorization": f"Bearer {analyst_tok}"}).status_code == 200

    viewer_tok = _make_jwt(
        priv_pem,
        "viewer-1",
        "jti-l2-2",
        ["VIEWER"],
        tenant_id=str(uuid.uuid4()),
        allowed_layers=["LAYER_1"],
    )
    assert client.get("/layer2-probe", headers={"Authorization": f"Bearer {viewer_tok}"}).status_code == 403


def test_auth_session_exchange_me_and_logout_revocation(rsa_keypair) -> None:
    priv_pem, pub_pem = rsa_keypair
    app = create_app(jwt_public_key=pub_pem)
    client = TestClient(app)

    super_tok = _make_jwt(priv_pem, "super-1", "jti-s3", ["SUPER_ADMIN"])
    res_t = client.post(
        "/api/v1/admin/tenants",
        headers={"Authorization": f"Bearer {super_tok}"},
        json={
            "name": "Apex Robotics",
            "slug": "apex-robo",
            "root_admin_name": "Nia",
            "root_admin_email": "nia@apex.ai",
            "layers": {"layer_1_portal": True, "layer_2_bi": True, "layer_3_studio": False},
        },
    )
    assert res_t.status_code == 201
    tid = res_t.json()["tenant"]["id"]

    # User claims LAYER_1 + LAYER_2 + LAYER_3, but org only licensed LAYER_1 + LAYER_2 + OBSERVABILITY
    user_tok = _make_jwt(
        priv_pem,
        "nia-id",
        "jti-nia-1",
        ["TENANT_ADMIN"],
        tenant_id=tid,
        allowed_layers=["LAYER_1", "LAYER_2", "LAYER_3"],
    )
    res_ex = client.post("/api/v1/auth/session", headers={"Authorization": f"Bearer {user_tok}"})
    assert res_ex.status_code == 200
    body = res_ex.json()
    assert body["cookie_scope"] == "tenant"
    assert "LAYER_3" not in body["allowed_layers"]
    assert "LAYER_2" in body["allowed_layers"]
    assert TENANT_COOKIE_NAME in res_ex.headers.get("set-cookie", "")

    res_sup_ex = client.post("/api/v1/auth/session", json={"token": super_tok})
    assert res_sup_ex.status_code == 200
    assert SUPERADMIN_COOKIE_NAME in res_sup_ex.headers.get("set-cookie", "")

    # Introspect and logout -> immediate JTI blacklist
    res_me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {user_tok}"})
    assert res_me.status_code == 200
    assert res_me.json()["user_id"] == "nia-id"

    res_out = client.post("/api/v1/auth/logout", headers={"Authorization": f"Bearer {user_tok}"})
    assert res_out.status_code == 200
    assert res_out.json()["logged_out"] is True

    # Revoked token immediately fails 401
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {user_tok}"}).status_code == 401


def test_traefik_forward_auth_enforces_layers_host_and_freeze(rsa_keypair) -> None:
    priv_pem, pub_pem = rsa_keypair
    app = create_app(jwt_public_key=pub_pem)
    client = TestClient(app)

    super_tok = _make_jwt(priv_pem, "super-2", "jti-s4", ["SUPER_ADMIN"])
    res_t = client.post(
        "/api/v1/admin/tenants",
        headers={"Authorization": f"Bearer {super_tok}"},
        json={
            "name": "Delta Bio",
            "slug": "delta-bio",
            "root_admin_name": "Sam",
            "root_admin_email": "sam@delta.bio",
            "layers": {
                "layer_1_portal": True,
                "layer_2_bi": True,
                "layer_3_studio": False,
                "layer_4_execution": True,
                "layer_5_presentation": False,
                "observability_enabled": True,
            },
        },
    )
    tid = res_t.json()["tenant"]["id"]

    user_tok = _make_jwt(
        priv_pem,
        "sam-id",
        "jti-sam-1",
        ["OPERATOR"],
        tenant_id=tid,
        allowed_layers=["LAYER_1", "LAYER_2", "LAYER_3", "LAYER_4", "OBSERVABILITY"],
    )

    # Licensed & assigned layer passes with trusted X-AgentoNex-* headers
    res_ok = client.get(
        "/api/v1/edge/authorize?layer=LAYER_4",
        headers={"Authorization": f"Bearer {user_tok}"},
    )
    assert res_ok.status_code == 200
    assert res_ok.headers["X-AgentoNex-User-Id"] == "sam-id"
    assert res_ok.headers["X-AgentoNex-Tenant-Id"] == tid
    assert "LAYER_3" not in res_ok.headers["X-AgentoNex-Layers"]

    # Host-inferred checks (bi. -> LAYER_2 passes, studio. -> LAYER_3 blocked, admin. -> SUPER_ADMIN blocked)
    assert (
        client.get(
            "/api/v1/edge/authorize",
            headers={"Authorization": f"Bearer {user_tok}", "X-Forwarded-Host": "bi.delta-bio.agentonex.com"},
        ).status_code
        == 200
    )
    assert (
        client.get(
            "/api/v1/edge/authorize",
            headers={"Authorization": f"Bearer {user_tok}", "X-Forwarded-Host": "studio.delta-bio.agentonex.com"},
        ).status_code
        == 403
    )
    assert (
        client.get(
            "/api/v1/edge/authorize",
            headers={"Authorization": f"Bearer {user_tok}", "X-Forwarded-Host": "admin.agentonex.com"},
        ).status_code
        == 403
    )

    # 1-click freeze blocks edge authorization immediately with 403
    res_freeze = client.post(
        "/api/v1/admin/tenants/delta-bio/freeze",
        headers={"Authorization": f"Bearer {super_tok}"},
    )
    assert res_freeze.status_code == 200
    assert (
        client.get(
            "/api/v1/edge/authorize?layer=LAYER_4",
            headers={"Authorization": f"Bearer {user_tok}"},
        ).status_code
        == 403
    )


@pytest.mark.skipif(
    os.getenv("AGENTONEX_RUN_PG_TESTS") != "1",
    reason="Set AGENTONEX_RUN_PG_TESTS=1 to verify live Redis :6379 Pub/Sub EventBus",
)
def test_live_redis_event_bus_publish() -> None:
    bus = RedisEventBus(os.getenv("PLATFORM_REDIS_URL", "redis://localhost:6379/0"))
    bus.publish("agentonex:authz:events", {"event": "PHASE3_EDGE_PROBE", "ok": True})
