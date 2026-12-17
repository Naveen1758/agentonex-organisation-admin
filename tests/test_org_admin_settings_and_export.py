"""Organisation Admin: partial security-settings updates, SSO validation, and audited audit exports."""
from __future__ import annotations

from fastapi.testclient import TestClient

from test_totp_mfa_and_social import _org_app


def _client(monkeypatch):
    app, tid, tok = _org_app(monkeypatch)
    return TestClient(app), app, tid, {"Authorization": f"Bearer {tok}"}


def test_partial_settings_update_keeps_other_fields(monkeypatch) -> None:
    client, app, tid, headers = _client(monkeypatch)
    full = client.patch(
        "/api/v1/org-admin/settings",
        headers=headers,
        json={"enforce_totp_mfa": True, "session_timeout_minutes": 45, "allowed_email_domains": ["acme.io"]},
    )
    assert full.status_code == 200

    res = client.patch("/api/v1/org-admin/settings", headers=headers, json={"session_timeout_minutes": 30})
    assert res.status_code == 200
    saved = res.json()["settings"]
    assert saved["session_timeout_minutes"] == 30
    assert saved["enforce_totp_mfa"] is True
    assert saved["allowed_email_domains"] == ["acme.io"]


def test_enterprise_sso_needs_provider_details(monkeypatch) -> None:
    client, _, _, headers = _client(monkeypatch)
    res = client.patch("/api/v1/org-admin/settings", headers=headers, json={"auth_mode": "ENTERPRISE_SAML"})
    assert res.status_code == 422
    res = client.patch(
        "/api/v1/org-admin/settings",
        headers=headers,
        json={"auth_mode": "ENTERPRISE_SAML", "saml_idp_entity_id": "idp", "saml_sso_url": "http://idp.example/sso"},
    )
    assert res.status_code == 422
    ok = client.patch(
        "/api/v1/org-admin/settings",
        headers=headers,
        json={"auth_mode": "ENTERPRISE_SAML", "saml_idp_entity_id": "idp", "saml_sso_url": "https://idp.example/sso"},
    )
    assert ok.status_code == 200


def test_audit_export_is_recorded(monkeypatch) -> None:
    client, app, tid, headers = _client(monkeypatch)
    res = client.get("/api/v1/org-admin/audit/export?format=json", headers=headers)
    assert res.status_code == 200
    actions = [r.action for r in app.state.audit_ledger.records if r.tenant_id == tid]
    assert "ORG_AUDIT_EXPORTED" in actions


def _enrol(client, headers) -> str:
    from agentonex_platform_api.security.totp import compute_totp_code

    secret = client.post("/api/v1/org-admin/mfa/enroll", headers=headers).json()["secret"]
    assert client.post("/api/v1/org-admin/mfa/verify", headers=headers, json={"code": compute_totp_code(secret)}).status_code == 200
    return secret


def test_disabling_active_authenticator_needs_a_valid_code(monkeypatch) -> None:
    from agentonex_platform_api.security.totp import compute_totp_code

    client, _, _, headers = _client(monkeypatch)
    secret = _enrol(client, headers)

    assert client.post("/api/v1/org-admin/mfa/disable", headers=headers).status_code == 400
    wrong = "000000" if compute_totp_code(secret) != "000000" else "111111"
    assert client.post("/api/v1/org-admin/mfa/disable", headers=headers, json={"code": wrong}).status_code == 401
    assert client.get("/api/v1/org-admin/mfa/status", headers=headers).json()["enrolled"] is True

    ok = client.post("/api/v1/org-admin/mfa/disable", headers=headers, json={"code": compute_totp_code(secret)})
    assert ok.status_code == 200
    assert client.get("/api/v1/org-admin/mfa/status", headers=headers).json()["enrolled"] is False


def test_pending_setup_can_be_cancelled_without_a_code(monkeypatch) -> None:
    client, _, _, headers = _client(monkeypatch)
    client.post("/api/v1/org-admin/mfa/enroll", headers=headers)
    assert client.post("/api/v1/org-admin/mfa/disable", headers=headers).status_code == 200


def test_too_many_wrong_codes_lock_verification(monkeypatch) -> None:
    from agentonex_platform_api.security.totp import compute_totp_code

    client, app, tid, headers = _client(monkeypatch)
    secret = client.post("/api/v1/org-admin/mfa/enroll", headers=headers).json()["secret"]
    wrong = "000000" if compute_totp_code(secret) != "000000" else "111111"
    for _ in range(5):
        assert client.post("/api/v1/org-admin/mfa/verify", headers=headers, json={"code": wrong}).status_code == 401
    locked = client.post("/api/v1/org-admin/mfa/verify", headers=headers, json={"code": compute_totp_code(secret)})
    assert locked.status_code == 429
    assert int(locked.headers["Retry-After"]) > 0
    failed = [r for r in app.state.audit_ledger.records if r.action == "AUTH_MFA_FAILED" and r.tenant_id == tid]
    assert len(failed) == 5
