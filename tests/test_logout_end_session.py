"""Sign-out hands back Keycloak's logout address with the ID token hint (no confirmation page)."""
from __future__ import annotations

from fastapi.testclient import TestClient

from agentonex_platform_api.main import create_app
from tests.test_org_admin import _make_jwt, _provision_two_tenants, rsa_keypair  # noqa: F401


def _client_and_headers(rsa_keypair, jti):  # noqa: F811
    priv_pem, pub_pem = rsa_keypair
    client = TestClient(create_app(jwt_public_key=pub_pem))
    tenant_a, _ = _provision_two_tenants(client, priv_pem)
    token = _make_jwt(priv_pem, "alice-id", jti, ["TENANT_ADMIN"], tenant_id=tenant_a)
    return client, {"Authorization": f"Bearer {token}", "Origin": "http://localhost:3200"}


def test_logout_returns_end_session_url_with_the_hint(rsa_keypair) -> None:  # noqa: F811
    client, headers = _client_and_headers(rsa_keypair, "jti-lo-1")
    client.cookies.set("agx_id_hint", "the-id-token")
    res = client.post("/api/v1/auth/logout", headers=headers, json={"return_to": "/login?next=/"})
    assert res.status_code == 200, res.text
    url = res.json()["end_session_url"]
    assert "/protocol/openid-connect/logout?" in url
    assert "id_token_hint=the-id-token" in url
    assert "post_logout_redirect_uri=http%3A%2F%2Flocalhost%3A3200%2Flogin%3Fnext%3D%2F" in url


def test_logout_without_a_hint_or_with_a_foreign_path_returns_no_url(rsa_keypair) -> None:  # noqa: F811
    client, headers = _client_and_headers(rsa_keypair, "jti-lo-2")
    assert client.post("/api/v1/auth/logout", headers=headers, json={"return_to": "/login"}).json()["end_session_url"] is None

    client, headers = _client_and_headers(rsa_keypair, "jti-lo-3")
    client.cookies.set("agx_id_hint", "the-id-token")
    res = client.post("/api/v1/auth/logout", headers=headers, json={"return_to": "//evil.example"})
    assert res.json()["end_session_url"] is None  # a protocol-relative path is not a local path
