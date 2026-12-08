"""Security and provisioning tests for AgentoNex Platform Admin Control Plane."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import Response
from fastapi.testclient import TestClient

from agentonex_platform_api.main import create_app
from agentonex_platform_api.security.audit import InMemoryAuditLedger
from agentonex_platform_api.security.cookies import (
    SUPERADMIN_COOKIE_NAME,
    set_superadmin_session_cookie,
)
from agentonex_platform_api.security.passwords import (
    check_password_breached,
    hash_password,
    verify_password,
)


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


def _make_jwt(priv_pem: str, sub: str, jti: str, roles: list[str]) -> str:
    now = datetime.now(timezone.utc)
    return jwt.encode(
        {
            "sub": sub,
            "jti": jti,
            "roles": roles,
            "iat": now,
            "exp": now + timedelta(minutes=15),
        },
        priv_pem,
        algorithm="RS256",
    )


def test_argon2id_password_hashing_and_hibp():
    hashed = hash_password("CorrectHorseBatteryStaple2026!")
    assert hashed.startswith("$argon2id$")
    assert verify_password(hashed, "CorrectHorseBatteryStaple2026!")
    assert not verify_password(hashed, "WrongPassword123!")

    # Mock HIBP range response for 'Password123!'
    import hashlib

    sha1 = hashlib.sha1(b"Password123!").hexdigest().upper()
    suffix = sha1[5:]
    assert check_password_breached("Password123!", fetcher=lambda _: f"{suffix}:42\n")
    assert not check_password_breached("UniqueSafePass9988!", fetcher=lambda _: f"{suffix}:42\n")


def test_host_cookie_flags():
    resp = Response()
    set_superadmin_session_cookie(resp, "tok_abc")
    header = resp.headers["set-cookie"]
    assert SUPERADMIN_COOKIE_NAME in header
    assert "HttpOnly" in header
    assert "Secure" in header
    assert "SameSite=strict" in header
    assert "Domain=" not in header


def test_sha256_audit_chain_integrity():
    ledger = InMemoryAuditLedger()
    r1 = ledger.append("sa_1", "TENANT_CREATED", {"slug": "acme"}, tenant_id="t1")
    r2 = ledger.append("sa_1", "TENANT_FROZEN", {"slug": "acme"}, tenant_id="t1")
    assert r2.prev_hash == r1.record_hash
    assert ledger.verify_integrity() is True


def test_tenant_provisioning_security_gates(rsa_keypair):
    priv_pem, pub_pem = rsa_keypair
    app = create_app(jwt_public_key=pub_pem)
    client = TestClient(app)

    super_tok = _make_jwt(priv_pem, "sa_01", "jti_01", ["SUPER_ADMIN"])
    tenant_tok = _make_jwt(priv_pem, "usr_01", "jti_02", ["TENANT_ADMIN"])

    # 1. Unauthenticated request rejected (401)
    res_unauth = client.post("/api/v1/admin/tenants", json={})
    assert res_unauth.status_code == 401

    # 2. Non-SUPER_ADMIN rejected (403)
    res_forbidden = client.post(
        "/api/v1/admin/tenants",
        headers={"Authorization": f"Bearer {tenant_tok}"},
        json={
            "name": "Acme Corp",
            "slug": "acmewidgets",
            "root_admin_name": "John Doe",
            "root_admin_email": "john@acme.com",
        },
    )
    assert res_forbidden.status_code == 403

    # 3. Reserved slug rejected (422)
    res_reserved = client.post(
        "/api/v1/admin/tenants",
        headers={"Authorization": f"Bearer {super_tok}"},
        json={
            "name": "Evil Billing",
            "slug": "billing",
            "root_admin_name": "Evil Admin",
            "root_admin_email": "evil@bad.com",
        },
    )
    assert res_reserved.status_code == 422

    # 4. Valid SuperAdmin creation succeeds (201) and broadcasts 5-layer event
    res_ok = client.post(
        "/api/v1/admin/tenants",
        headers={"Authorization": f"Bearer {super_tok}"},
        json={
            "name": "Acme Widgets",
            "slug": "acmewidgets",
            "root_admin_name": "John Doe",
            "root_admin_email": "john@acme.com",
            "layers": {
                "layer_1_portal": True,
                "layer_2_bi": True,
                "layer_3_studio": False,
                "layer_4_execution": False,
                "layer_5_presentation": True,
                "observability_enabled": True,
            },
        },
    )
    assert res_ok.status_code == 201
    body = res_ok.json()
    assert body["tenant"]["allowed_layers"] == [
        "LAYER_1",
        "LAYER_2",
        "LAYER_5",
        "OBSERVABILITY",
    ]
    assert len(body["tenant"]["seeded_roles"]) == 8
    assert app.state.event_bus.events[-1][0] == "agentonex:authz:events"
    assert app.state.audit_ledger.verify_integrity() is True

    # 5. Revoked JTI rejected (<1ms)
    app.state.blacklist_store.revoke_token("jti_01")
    res_revoked = client.get(
        "/api/v1/admin/tenants",
        headers={"Authorization": f"Bearer {super_tok}"},
    )
    assert res_revoked.status_code == 401
