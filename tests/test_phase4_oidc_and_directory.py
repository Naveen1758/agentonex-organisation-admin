"""Phase 4 tests: Keycloak OIDC + TOTP login, config metadata, dev cookie fallback, and live ASGI check."""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from agentonex_platform_api.integrations.keycloak_sync import KeycloakUserSync
from agentonex_platform_api.main import create_app
from agentonex_platform_api.security.cookies import DEV_TENANT_COOKIE_NAME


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
        "allowed_layers": ["LAYER_1", "LAYER_2"],
        "iat": now,
        "exp": now + timedelta(minutes=15),
    }
    if tenant_id is not None:
        payload["tenant_id"] = tenant_id
    return jwt.encode(payload, priv_pem, algorithm="RS256")


def test_oidc_config_and_login_with_totp_flow(rsa_keypair, monkeypatch) -> None:
    priv_pem, pub_pem = rsa_keypair
    tid = str(uuid.uuid4())
    oidc_jwt = _make_jwt(priv_pem, "oidc-admin-1", "jti-oidc-1", ["TENANT_ADMIN"], tenant_id=tid)
    seen_forms: list[str] = []

    def kc_handler(request: httpx.Request) -> httpx.Response:
        seen_forms.append(request.content.decode("utf-8"))
        return httpx.Response(200, json={"access_token": oidc_jwt, "token_type": "Bearer"})

    kc = KeycloakUserSync(
        server_url="http://localhost:8443",
        realm="Agento",
        enabled=True,
        transport=httpx.MockTransport(kc_handler),
    )
    app = create_app(jwt_public_key=pub_pem, keycloak_sync=kc)
    app.state.tenant_store["acme"] = {
        "id": tid,
        "slug": "acme",
        "name": "Acme",
        "status": "ACTIVE",
        "allowed_layers": ["LAYER_1", "LAYER_2"],
    }
    client = TestClient(app)

    # 1. Public OIDC config metadata
    res_cfg = client.get("/api/v1/auth/oidc/config")
    assert res_cfg.status_code == 200
    assert res_cfg.json()["realm"] == "Agento"
    assert "OIDC_TOTP" in res_cfg.json()["auth_modes"]

    # 2. Local HTTP dev cookie fallback when AGX_COOKIE_SECURE=false
    monkeypatch.setenv("AGX_COOKIE_SECURE", "false")
    res_login = client.post(
        "/api/v1/auth/oidc/login",
        json={"username": "admin@acme.com", "password": "secret-pw", "totp": "654321"},
    )
    assert res_login.status_code == 200
    assert res_login.json()["cookie_scope"] == "tenant"
    assert "totp=654321" in seen_forms[0]
    assert DEV_TENANT_COOKIE_NAME in res_login.headers.get("set-cookie", "")

    # 3. Verify dev cookie authenticates /api/v1/auth/me without Authorization header
    dev_cookie = client.cookies.get(DEV_TENANT_COOKIE_NAME)
    assert dev_cookie == oidc_jwt
    assert client.get("/api/v1/auth/me").status_code == 200


def test_oidc_bad_credentials_returns_401(rsa_keypair) -> None:
    _, pub_pem = rsa_keypair

    def fail_handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"error": "invalid_grant"})

    kc = KeycloakUserSync(enabled=True, transport=httpx.MockTransport(fail_handler))
    app = create_app(jwt_public_key=pub_pem, keycloak_sync=kc)
    client = TestClient(app)

    res = client.post(
        "/api/v1/auth/oidc/login",
        json={"username": "bad@acme.com", "password": "wrong", "totp": "000000"},
    )
    assert res.status_code == 401


def test_oidc_pkce_callback_exchanges_code_and_binds_session(rsa_keypair, monkeypatch) -> None:
    priv_pem, pub_pem = rsa_keypair
    tid = str(uuid.uuid4())
    oidc_jwt = _make_jwt(priv_pem, "sso-user-1", "jti-sso-1", ["TENANT_ADMIN"], tenant_id=tid)
    seen_forms: list[str] = []

    def kc_handler(request: httpx.Request) -> httpx.Response:
        seen_forms.append(request.content.decode("utf-8"))
        return httpx.Response(200, json={"access_token": oidc_jwt, "token_type": "Bearer"})

    kc = KeycloakUserSync(
        server_url="http://localhost:8443",
        realm="Agento",
        enabled=True,
        transport=httpx.MockTransport(kc_handler),
    )
    app = create_app(jwt_public_key=pub_pem, keycloak_sync=kc)
    app.state.tenant_store["acme"] = {
        "id": tid,
        "slug": "acme",
        "name": "Acme",
        "status": "ACTIVE",
        "allowed_layers": ["LAYER_1", "LAYER_2"],
    }
    monkeypatch.setenv("AGX_COOKIE_SECURE", "false")
    client = TestClient(app)

    res_cfg = client.get("/api/v1/auth/oidc/config").json()
    assert res_cfg["authorization_endpoint"].endswith("/protocol/openid-connect/auth")
    assert not res_cfg["saml_broker_url"].endswith("/protocol/saml")

    res_cb = client.post(
        "/api/v1/auth/oidc/callback",
        json={
            "code": "auth-code-123",
            "redirect_uri": "http://localhost:3200/auth/callback",
            "code_verifier": "pkce-verifier-abc",
        },
    )
    assert res_cb.status_code == 200
    assert res_cb.json()["cookie_scope"] == "tenant"
    assert "grant_type=authorization_code" in seen_forms[0]
    assert "code_verifier=pkce-verifier-abc" in seen_forms[0]
    assert client.cookies.get(DEV_TENANT_COOKIE_NAME) == oidc_jwt
