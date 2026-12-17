"""Phase 7 tests: Google/Microsoft social metadata, default-OFF TOTP toggle, and RFC 6238 enrollment/verify."""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import httpx
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from agentonex_platform_api.integrations.keycloak_sync import KeycloakUserSync
from agentonex_platform_api.main import create_app
from agentonex_platform_api.security.totp import compute_totp_code


def _rsa_pair() -> tuple[str, str]:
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


def test_social_providers_and_totp_off_by_default_then_turn_on(monkeypatch) -> None:
    monkeypatch.setenv("AGX_COOKIE_SECURE", "false")
    priv_pem, pub_pem = _rsa_pair()
    tid = str(uuid.uuid4())
    admin_jwt = _make_jwt(priv_pem, "admin-u1", "jti-t1", ["TENANT_ADMIN"], tenant_id=tid)

    def kc_handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"access_token": admin_jwt, "token_type": "Bearer"})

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
        "name": "Acme Corp",
        "status": "ACTIVE",
        "allowed_layers": ["LAYER_1", "LAYER_2"],
        "layers": {"layer_1_portal": True, "layer_2_bi": True},
        "quotas": {"monthly_token_cap": 1000000, "max_concurrent_workflows": 5, "max_agents": 10, "max_bi_dashboards": 5, "max_storage_gb": 10},
    }
    client = TestClient(app)

    # 1. Social metadata includes Continue with Google & Continue with Microsoft + callback URLs
    cfg = client.get("/api/v1/auth/oidc/config").json()
    aliases = [p["alias"] for p in cfg["social_providers"]]
    assert aliases == ["google", "microsoft"]
    assert cfg["social_providers"][0]["callback_url"].endswith("/broker/google/endpoint")
    assert cfg["social_providers"][1]["callback_url"].endswith("/broker/microsoft/endpoint")

    # 2. TOTP MFA is turned OFF by default
    headers = {"Authorization": f"Bearer {admin_jwt}"}
    sec = client.get("/api/v1/org-admin/settings", headers=headers).json()
    assert sec["enforce_totp_mfa"] is False

    # Login without TOTP succeeds cleanly when turned OFF
    res_login_off = client.post(
        "/api/v1/auth/oidc/login",
        json={"username": "admin@acme.io", "password": "pw"},
    )
    assert res_login_off.status_code == 200

    # 3. Admin turns ON 6-Digit TOTP MFA and enrolls authenticator secret
    res_on = client.patch(
        "/api/v1/org-admin/settings",
        headers=headers,
        json={"enforce_totp_mfa": True, "session_timeout_minutes": 60, "auth_mode": "OIDC_TOTP"},
    )
    assert res_on.status_code == 200
    assert res_on.json()["settings"]["enforce_totp_mfa"] is True

    enroll = client.post("/api/v1/org-admin/mfa/enroll", headers=headers).json()
    assert enroll["otpauth_uri"].startswith("otpauth://totp/")
    secret = enroll["secret"]

    # Invalid code rejected
    res_bad_code = client.post("/api/v1/org-admin/mfa/verify", headers=headers, json={"code": "000000"})
    assert res_bad_code.status_code in (401,) or compute_totp_code(secret) == "000000"

    valid_code = compute_totp_code(secret)
    res_good = client.post("/api/v1/org-admin/mfa/verify", headers=headers, json={"code": valid_code})
    assert res_good.status_code == 200
    assert res_good.json()["enrolled"] is True

    # 4. Login without TOTP now returns 403 TOTP_REQUIRED; login with valid 6-digit code succeeds
    res_need_totp = client.post(
        "/api/v1/auth/oidc/login",
        json={"username": "admin@acme.io", "password": "pw"},
    )
    assert res_need_totp.status_code == 403
    assert res_need_totp.json()["detail"]["code"] == "TOTP_REQUIRED"

    res_wrong_totp = client.post(
        "/api/v1/auth/oidc/login",
        json={"username": "admin@acme.io", "password": "pw", "totp": "999999" if valid_code != "999999" else "111111"},
    )
    assert res_wrong_totp.status_code == 401

    res_ok_totp = client.post(
        "/api/v1/auth/oidc/login",
        json={"username": "admin@acme.io", "password": "pw", "totp": valid_code},
    )
    assert res_ok_totp.status_code == 200

    # 5. Admin can turn OFF TOTP cleanly again
    res_dis = client.post("/api/v1/org-admin/mfa/disable", headers=headers, json={"code": compute_totp_code(secret)})
    assert res_dis.status_code == 200
    assert res_dis.json()["enrolled"] is False


def _org_app(monkeypatch, sub: str = "member-u1"):
    monkeypatch.setenv("AGX_COOKIE_SECURE", "false")
    priv_pem, pub_pem = _rsa_pair()
    tid = str(uuid.uuid4())
    user_jwt = _make_jwt(priv_pem, sub, f"jti-{uuid.uuid4()}", ["TENANT_ADMIN"], tenant_id=tid)

    def kc_handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"access_token": user_jwt, "token_type": "Bearer"})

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
        "name": "Acme Corp",
        "status": "ACTIVE",
        "allowed_layers": ["LAYER_1", "LAYER_2"],
        "layers": {"layer_1_portal": True, "layer_2_bi": True},
        "quotas": {"monthly_token_cap": 1000000, "max_concurrent_workflows": 5, "max_agents": 10, "max_bi_dashboards": 5, "max_storage_gb": 10},
    }
    app.state.org_settings_store[tid] = {"enforce_totp_mfa": True}
    return app, tid, user_jwt


def _wrong(code: str) -> str:
    return "111111" if code != "111111" else "222222"


def test_enforced_totp_without_enrollment_requires_setup_and_rejects_random_codes(monkeypatch) -> None:
    app, tid, _ = _org_app(monkeypatch)
    client = TestClient(app)

    # Random 6 digits must NOT be accepted when the user has no authenticator enrolled
    first = client.post("/api/v1/auth/oidc/login", json={"username": "m@acme.io", "password": "pw"})
    assert first.status_code == 403
    detail = first.json()["detail"]
    assert detail["code"] == "TOTP_SETUP_REQUIRED"
    secret = detail["secret"]
    assert detail["otpauth_uri"].startswith("otpauth://totp/")

    bad = client.post(
        "/api/v1/auth/oidc/login",
        json={"username": "m@acme.io", "password": "pw", "totp": _wrong(compute_totp_code(secret))},
    )
    assert bad.status_code == 401
    assert bad.json()["detail"]["code"] == "TOTP_INVALID"

    # Same pending secret is reused across attempts
    again = client.post("/api/v1/auth/oidc/login", json={"username": "m@acme.io", "password": "pw"})
    assert again.json()["detail"]["secret"] == secret

    ok = client.post(
        "/api/v1/auth/oidc/login",
        json={"username": "m@acme.io", "password": "pw", "totp": compute_totp_code(secret)},
    )
    assert ok.status_code == 200
    assert app.state.org_totp_store[(tid, "member-u1")]["enrolled"] is True

    # Now enrolled: plain TOTP_REQUIRED without re-exposing the secret
    need = client.post("/api/v1/auth/oidc/login", json={"username": "m@acme.io", "password": "pw"})
    assert need.status_code == 403
    assert need.json()["detail"]["code"] == "TOTP_REQUIRED"
    assert "secret" not in need.json()["detail"]


def test_sso_callback_enforces_totp_via_mfa_ticket(monkeypatch) -> None:
    app, tid, _ = _org_app(monkeypatch, sub="sso-u1")
    app.state.org_totp_store[(tid, "sso-u1")] = {"totp_secret": "JBSWY3DPEHPK3PXP", "enrolled": True}
    client = TestClient(app)

    cb = client.post(
        "/api/v1/auth/oidc/callback",
        json={"code": "abc", "redirect_uri": "http://localhost:3200/auth/callback"},
    )
    assert cb.status_code == 403
    detail = cb.json()["detail"]
    assert detail["code"] == "TOTP_REQUIRED"
    ticket = detail["mfa_ticket"]
    assert "agx_tenant_session" not in "".join(cb.headers.get_list("set-cookie"))

    good = compute_totp_code("JBSWY3DPEHPK3PXP")
    bad = client.post("/api/v1/auth/oidc/mfa", json={"mfa_ticket": ticket, "totp": _wrong(good)})
    assert bad.status_code == 401

    ok = client.post("/api/v1/auth/oidc/mfa", json={"mfa_ticket": ticket, "totp": good})
    assert ok.status_code == 200
    assert ok.json()["authenticated"] is True

    # Ticket is single-use
    reuse = client.post("/api/v1/auth/oidc/mfa", json={"mfa_ticket": ticket, "totp": good})
    assert reuse.status_code == 401
    assert reuse.json()["detail"]["code"] == "MFA_TICKET_EXPIRED"


def test_rotate_keeps_active_authenticator_until_verified(monkeypatch) -> None:
    app, tid, admin_jwt = _org_app(monkeypatch, sub="admin-rot")
    app.state.org_totp_store[(tid, "admin-rot")] = {"totp_secret": "JBSWY3DPEHPK3PXP", "enrolled": True}
    headers = {"Authorization": f"Bearer {admin_jwt}"}
    client = TestClient(app)

    rot = client.post("/api/v1/org-admin/mfa/enroll", headers=headers).json()
    new_secret = rot["secret"]
    # Old authenticator still active and required for login
    assert app.state.org_totp_store[(tid, "admin-rot")] == {"totp_secret": "JBSWY3DPEHPK3PXP", "enrolled": True}
    old_ok = client.post(
        "/api/v1/auth/oidc/login",
        json={"username": "a@acme.io", "password": "pw", "totp": compute_totp_code("JBSWY3DPEHPK3PXP")},
    )
    assert old_ok.status_code == 200

    ver = client.post("/api/v1/org-admin/mfa/verify", headers=headers, json={"code": compute_totp_code(new_secret)})
    assert ver.status_code == 200
    assert app.state.org_totp_store[(tid, "admin-rot")] == {"totp_secret": new_secret, "enrolled": True}
