"""Phase 5 security matrix: JWKS key resolver, no-store headers, alg=none rejection, & live HTTP probe."""
from __future__ import annotations

import os
import socket
import subprocess
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import HTTPException
from fastapi.testclient import TestClient

from agentonex_platform_api.main import create_app
from agentonex_platform_api.security.jwks import JwtKeyResolver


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


def _make_jwt(priv_pem: str, sub: str, jti: str, roles: list[str], tenant_id: str | None = None) -> str:
    now = datetime.now(timezone.utc)
    payload: dict[str, object] = {
        "sub": sub,
        "jti": jti,
        "roles": roles,
        "allowed_layers": ["LAYER_1"],
        "iat": now,
        "exp": now + timedelta(minutes=15),
    }
    if tenant_id is not None:
        payload["tenant_id"] = tenant_id
    return jwt.encode(payload, priv_pem, algorithm="RS256", headers={"kid": "kid-1"})


def test_jwks_resolver_static_jwks_and_fail_closed(rsa_keypair) -> None:
    priv_pem, pub_pem = rsa_keypair
    tok = _make_jwt(priv_pem, "user-1", "jti-jwks-1", ["TENANT_ADMIN"], tenant_id=str(uuid.uuid4()))

    # 1. Fail-closed when unconfigured
    empty_resolver = JwtKeyResolver()
    with pytest.raises(HTTPException) as exc:
        empty_resolver.resolve_key(tok)
    assert exc.value.status_code == 401

    # 2. Mocked PyJWKClient lookup verifies RS256 token end-to-end
    mock_client = SimpleNamespace(
        get_signing_key_from_jwt=lambda _tok: SimpleNamespace(key=pub_pem),
    )
    app = create_app()
    app.state.key_resolver = JwtKeyResolver(jwk_client=mock_client)
    client = TestClient(app)

    res_me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {tok}"})
    assert res_me.status_code == 200
    assert res_me.json()["user_id"] == "user-1"
    assert res_me.headers.get("Cache-Control") == "no-store"

    # 3. Default create_app() derives Keycloak JWKS URL automatically
    default_app = create_app()
    assert default_app.state.key_resolver.jwks_url == "http://localhost:8443/realms/Agento/protocol/openid-connect/certs"


def test_keycloak_access_token_with_aud_and_realm_access_roles(rsa_keypair) -> None:
    priv_pem, pub_pem = rsa_keypair
    app = create_app(jwt_public_key=pub_pem)
    client = TestClient(app)

    tid = str(uuid.uuid4())
    now = datetime.now(timezone.utc)
    kc_tok = jwt.encode(
        {
            "sub": "kc-user-1",
            "jti": "jti-kc-aud-1",
            "aud": "account",
            "realm_access": {"roles": ["offline_access", "default-roles-agento", "TENANT_ADMIN"]},
            "organization_id": tid,
            "iat": now,
            "exp": now + timedelta(minutes=15),
        },
        priv_pem,
        algorithm="RS256",
    )
    res_me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {kc_tok}"})
    assert res_me.status_code == 200
    body = res_me.json()
    assert body["tenant_id"] == tid
    assert body["is_org_admin"] is True
    assert "TENANT_ADMIN" in body["roles"]

    # 3. Keycloak-shaped JWT (aud=account, realm_access.roles, organization_id) decodes cleanly
    org_uuid = str(uuid.uuid4())
    now = datetime.now(timezone.utc)
    kc_tok = jwt.encode(
        {
            "sub": "kc-user-99",
            "jti": "jti-kc-99",
            "aud": "account",
            "realm_access": {"roles": ["TENANT_ADMIN"]},
            "organization_id": org_uuid,
            "iat": now,
            "exp": now + timedelta(minutes=15),
        },
        priv_pem,
        algorithm="RS256",
        headers={"kid": "kid-1"},
    )
    res_kc_me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {kc_tok}"})
    assert res_kc_me.status_code == 200
    assert res_kc_me.json()["tenant_id"] == org_uuid
    assert res_kc_me.json()["roles"] == ["TENANT_ADMIN"]


def test_alg_none_forged_jwt_rejected_401(rsa_keypair) -> None:
    _, pub_pem = rsa_keypair
    app = create_app(jwt_public_key=pub_pem)
    client = TestClient(app)

    forged = jwt.encode(
        {"sub": "attacker", "jti": "forged-1", "roles": ["SUPER_ADMIN"]},
        key=None,
        algorithm="none",
    )
    res = client.get("/api/v1/admin/tenants", headers={"Authorization": f"Bearer {forged}"})
    assert res.status_code == 401


def test_no_store_headers_on_org_admin_responses(rsa_keypair) -> None:
    priv_pem, pub_pem = rsa_keypair
    app = create_app(jwt_public_key=pub_pem)
    client = TestClient(app)

    tok = _make_jwt(priv_pem, "admin-1", "jti-ns-1", ["TENANT_ADMIN"], tenant_id=str(uuid.uuid4()))
    res = client.get("/api/v1/org-admin/users", headers={"Authorization": f"Bearer {tok}"})
    assert res.status_code == 200
    assert res.headers.get("Cache-Control") == "no-store"


@pytest.mark.skipif(
    os.getenv("AGENTONEX_RUN_PG_TESTS") != "1",
    reason="Set AGENTONEX_RUN_PG_TESTS=1 to run live Uvicorn HTTP probe against Postgres/Redis",
)
def test_live_uvicorn_http_server_with_postgres_and_redis() -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    env = os.environ.copy()
    env.setdefault(
        "PLATFORM_DATABASE_URL",
        "postgresql+psycopg://agx_app_user:agx_app_secret@localhost:5432/agentonex_platform_admin",
    )
    env.setdefault("PLATFORM_REDIS_URL", "redis://localhost:6379/0")
    env["AGX_COOKIE_SECURE"] = "false"

    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "agentonex_platform_api.main:app",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
        ],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    try:
        health_url = f"http://127.0.0.1:{port}/healthz"
        health = None
        for _ in range(30):
            try:
                r = httpx.get(health_url, timeout=1.0)
                if r.status_code == 200:
                    health = r.json()
                    break
            except Exception:
                time.sleep(0.25)

        assert health is not None, "Uvicorn server failed to respond on /healthz"
        assert health["db_mode"] == "postgresql-rls"
        assert health["blacklist_mode"] == "redis"
        assert health["event_bus"] == "redis"

        oidc = httpx.get(f"http://127.0.0.1:{port}/api/v1/auth/oidc/config", timeout=2.0)
        assert oidc.status_code == 200

        for protected in (
            f"http://127.0.0.1:{port}/api/v1/admin/tenants",
            f"http://127.0.0.1:{port}/api/v1/org-admin/users",
            f"http://127.0.0.1:{port}/api/v1/edge/authorize",
        ):
            r_unauth = httpx.get(protected, timeout=2.0)
            assert r_unauth.status_code == 401
    finally:
        proc.terminate()
        proc.wait(timeout=5)
