"""Phase 7 tests: Email Invitations, Admin Initial Password, Encrypted Org SMTP, & Multi-Org Switcher."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from agentonex_platform_api.integrations.email_sender import EmailSender
from agentonex_platform_api.main import create_app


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


def _make_jwt(
    priv_pem: str,
    sub: str,
    jti: str,
    roles: list[str],
    tenant_id: str | None = None,
    email: str | None = None,
    email_verified: bool = True,
) -> str:
    now = datetime.now(timezone.utc)
    payload: dict[str, object] = {
        "sub": sub,
        "jti": jti,
        "roles": roles,
        "iat": now,
        "exp": now + timedelta(minutes=15),
    }
    if tenant_id is not None:
        payload["tenant_id"] = tenant_id
    if email is not None:
        payload["email"] = email
        payload["email_verified"] = email_verified
    return jwt.encode(payload, priv_pem, algorithm="RS256")


def test_encrypted_smtp_config_and_test_delivery() -> None:
    priv_pem, pub_pem = _rsa_pair()
    app = create_app(jwt_public_key=pub_pem)

    sent_messages: list[Any] = []

    class _FakeSmtp:
        def __init__(self, host: str, port: int, timeout: int = 8) -> None:
            self.host = host
            self.port = port
            self.tls = False
            self.logged_in: tuple[str, str] | None = None

        def starttls(self) -> None:
            self.tls = True

        def login(self, user: str, pw: str) -> None:
            self.logged_in = (user, pw)

        def send_message(self, msg: Any) -> None:
            sent_messages.append({"from": msg["From"], "to": msg["To"], "subject": msg["Subject"], "body": msg.as_string(), "smtp_user": self.logged_in})

        def quit(self) -> None:
            pass

    app.state.email_sender = EmailSender(smtp_factory=_FakeSmtp)
    client = TestClient(app)

    super_tok = _make_jwt(priv_pem, "super-1", "jti-smtp-s", ["SUPER_ADMIN"])
    t1_id = client.post(
        "/api/v1/admin/tenants",
        headers={"Authorization": f"Bearer {super_tok}"},
        json={
            "name": "Acme Robotics",
            "slug": "acme-smtp",
            "root_admin_name": "Naveen",
            "root_admin_email": "naveen@acme.io",
            "layers": {"layer_1_portal": True, "layer_2_bi": True, "observability_enabled": True},
        },
    ).json()["tenant"]["id"]

    t1_headers = {"Authorization": f"Bearer {_make_jwt(priv_pem, 'a-1', 'jti-a1', ['TENANT_ADMIN'], t1_id)}"}

    # Save SMTP with secret password -> encrypted in store, masked on GET
    res_put = client.put(
        "/api/v1/org-admin/smtp",
        headers=t1_headers,
        json={
            "enabled": True,
            "smtp_host": "smtp.acme.io",
            "smtp_port": 587,
            "smtp_username": "mailer@acme.io",
            "smtp_password": "SmtpSuperSecret!99",
            "from_email": "noreply@acme.io",
            "from_name": "Acme AgentoNex",
            "use_tls": True,
        },
    )
    assert res_put.status_code == 200
    assert res_put.json()["smtp"]["has_password"] is True
    assert "smtp_password" not in res_put.json()["smtp"]
    assert "SmtpSuperSecret!99" not in str(app.state.org_smtp_store)

    # Test SMTP dispatches via decrypted password without leaking password in API response
    res_test = client.post(
        "/api/v1/org-admin/smtp/test",
        headers=t1_headers,
        json={"to_email": "naveen@acme.io"},
    )
    assert res_test.status_code == 200
    assert res_test.json()["sent"] is True
    assert res_test.json()["mode"] == "org_smtp"
    assert len(sent_messages) == 1
    assert sent_messages[0]["smtp_user"] == ("mailer@acme.io", "SmtpSuperSecret!99")


def test_admin_initial_password_invite_excludes_password_from_mail_and_multi_org_switch() -> None:
    priv_pem, pub_pem = _rsa_pair()
    app = create_app(jwt_public_key=pub_pem)

    sent_emails: list[dict[str, str]] = []

    class _RecordingSmtp:
        def __init__(self, host: str, port: int, timeout: int = 8) -> None:
            pass

        def starttls(self) -> None:
            pass

        def login(self, user: str, pw: str) -> None:
            pass

        def send_message(self, msg: Any) -> None:
            sent_emails.append({"to": str(msg["To"]), "subject": str(msg["Subject"]), "raw": msg.as_string()})

        def quit(self) -> None:
            pass

    app.state.email_sender = EmailSender(smtp_factory=_RecordingSmtp)
    client = TestClient(app)

    super_tok = _make_jwt(priv_pem, "super-1", "jti-s-inv", ["SUPER_ADMIN"])
    org_a_id = client.post(
        "/api/v1/admin/tenants",
        headers={"Authorization": f"Bearer {super_tok}"},
        json={
            "name": "Acme Robotics",
            "slug": "acme-inv",
            "root_admin_name": "Naveen",
            "root_admin_email": "naveen@acme.io",
            "layers": {"layer_1_portal": True, "layer_2_bi": True, "layer_5_presentation": True},
        },
    ).json()["tenant"]["id"]
    org_b_id = client.post(
        "/api/v1/admin/tenants",
        headers={"Authorization": f"Bearer {super_tok}"},
        json={
            "name": "Beta Labs",
            "slug": "beta-inv",
            "root_admin_name": "Bob",
            "root_admin_email": "bob@beta.io",
            "layers": {"layer_1_portal": True, "layer_3_studio": True, "layer_5_presentation": True},
        },
    ).json()["tenant"]["id"]

    admin_a = {"Authorization": f"Bearer {_make_jwt(priv_pem, 'a-adm', 'jti-aa', ['TENANT_ADMIN'], org_a_id)}"}
    admin_b = {"Authorization": f"Bearer {_make_jwt(priv_pem, 'b-adm', 'jti-bb', ['TENANT_ADMIN'], org_b_id)}"}

    # Configure SMTP on Org A so invite email triggers
    client.put(
        "/api/v1/org-admin/smtp",
        headers=admin_a,
        json={
            "enabled": True,
            "smtp_host": "smtp.acme.io",
            "smtp_port": 587,
            "smtp_username": "noreply@acme.io",
            "smtp_password": "smtp-pw-123",
            "from_email": "noreply@acme.io",
            "from_name": "Acme",
            "use_tls": True,
        },
    )

    # 1. Admin A invites Priya WITH an initial password -> email MUST NOT contain the initial password
    res_inv_a = client.post(
        "/api/v1/org-admin/invitations",
        headers=admin_a,
        json={
            "email": "priya@acmerobotics.com",
            "first_name": "Priya",
            "last_name": "Sharma",
            "roles": ["BI_ANALYST"],
            "allowed_layers": ["LAYER_1", "LAYER_2", "LAYER_5"],
            "initial_password": "AdminInitSecret#2026",
        },
    )
    assert res_inv_a.status_code == 201
    inv_a_body = res_inv_a.json()
    assert inv_a_body["invitation"]["password_mode"] == "ADMIN_INITIAL"
    assert inv_a_body["invitation"]["must_change_password"] is True
    assert inv_a_body["email_delivery"]["sent"] is True
    assert len(sent_emails) == 1
    assert "/invite?token=" in sent_emails[0]["raw"]
    assert "AdminInitSecret#2026" not in sent_emails[0]["raw"]
    assert "AdminInitSecret#2026" not in str(app.state.audit_ledger.records)

    token_a = inv_a_body["invite_url"].split("token=")[-1]
    verify_a = client.get(f"/api/v1/auth/invitations/verify?token={token_a}")
    assert verify_a.status_code == 200
    assert verify_a.json()["valid"] is True
    assert verify_a.json()["password_mode"] == "ADMIN_INITIAL"

    # Priya accepts and sets her new permanent password -> token becomes single-use burned
    accept_a = client.post(
        "/api/v1/auth/invitations/accept",
        json={"token": token_a, "first_name": "Priya", "last_name": "Sharma", "new_password": "PriyaNewPass#2026"},
    )
    assert accept_a.status_code == 200
    assert accept_a.json()["accepted"] is True

    # Replay attempt fails (400)
    replay = client.post(
        "/api/v1/auth/invitations/accept",
        json={"token": token_a, "new_password": "AnotherPass#2026"},
    )
    assert replay.status_code == 400

    # 2. Scenario 2: Re-inviting Priya in SAME Org A fails cleanly (409)
    dup_a = client.post(
        "/api/v1/org-admin/invitations",
        headers=admin_a,
        json={"email": "priya@acmerobotics.com", "roles": ["VIEWER"], "allowed_layers": ["LAYER_1"]},
    )
    assert dup_a.status_code == 409

    # 3. Scenario 3: Admin B invites the SAME Priya to Beta Labs -> SSO acceptance & Multi-Org switching
    res_inv_b = client.post(
        "/api/v1/org-admin/invitations",
        headers=admin_b,
        json={
            "email": "priya@acmerobotics.com",
            "roles": ["VIEWER"],
            "allowed_layers": ["LAYER_1", "LAYER_5"],
            "send_email": False,
        },
    )
    assert res_inv_b.status_code == 201
    token_b = res_inv_b.json()["invite_url"].split("token=")[-1]

    # Wrong email SSO attempt is rejected (403)
    wrong_sso_tok = _make_jwt(priv_pem, "kc-other", "jti-oth", [], email="other@evil.com", email_verified=True)
    res_wrong_sso = client.post(
        "/api/v1/auth/invitations/accept-sso",
        headers={"Authorization": f"Bearer {wrong_sso_tok}"},
        json={"token": token_b},
    )
    assert res_wrong_sso.status_code == 403

    # Verified Priya SSO account accepts Org B invite cleanly
    priya_sso_tok = _make_jwt(priv_pem, "kc-priya", "jti-priya", [], email="priya@acmerobotics.com", email_verified=True)
    priya_headers = {"Authorization": f"Bearer {priya_sso_tok}"}
    res_ok_sso = client.post("/api/v1/auth/invitations/accept-sso", headers=priya_headers, json={"token": token_b})
    assert res_ok_sso.status_code == 200
    assert res_ok_sso.json()["tenant_id"] == org_b_id
    assert len(res_ok_sso.json()["memberships"]) == 2

    # Switch between Org A (BI_ANALYST) and Org B (VIEWER) cleanly
    sw_a = client.post("/api/v1/auth/switch-tenant", headers=priya_headers, json={"tenant_id": org_a_id})
    assert sw_a.status_code == 200
    assert sw_a.json()["tenant_id"] == org_a_id
    assert sw_a.json()["roles"] == ["BI_ANALYST"]
    assert "business_case:*" in sw_a.json()["permissions"]

    sw_b = client.post("/api/v1/auth/switch-tenant", headers=priya_headers, json={"tenant_id": org_b_id})
    assert sw_b.status_code == 200
    assert sw_b.json()["tenant_id"] == org_b_id
    assert sw_b.json()["roles"] == ["VIEWER"]
    assert "business_case:*" not in sw_b.json()["permissions"]


def _org_with_admin(client: TestClient, priv_pem: str, slug: str) -> tuple[str, dict[str, str]]:
    super_tok = _make_jwt(priv_pem, "super-1", f"jti-s-{slug}", ["SUPER_ADMIN"])
    org_id = client.post(
        "/api/v1/admin/tenants",
        headers={"Authorization": f"Bearer {super_tok}"},
        json={
            "name": f"Org {slug}",
            "slug": slug,
            "root_admin_name": "Root Admin",
            "root_admin_email": f"root@{slug}.io",
            "layers": {"layer_1_portal": True, "layer_2_bi": True, "layer_5_presentation": True},
        },
    ).json()["tenant"]["id"]
    admin = {"Authorization": f"Bearer {_make_jwt(priv_pem, f'{slug}-adm', f'jti-a-{slug}', ['TENANT_ADMIN'], org_id)}"}
    return org_id, admin


def _invite(client: TestClient, admin: dict[str, str], email: str) -> str:
    res = client.post(
        "/api/v1/org-admin/invitations",
        headers=admin,
        json={"email": email, "roles": ["VIEWER"], "allowed_layers": ["LAYER_1"], "send_email": False},
    )
    assert res.status_code == 201
    return res.json()["invite_url"].split("token=")[-1]


def test_failed_account_setup_does_not_burn_the_invitation() -> None:
    priv_pem, pub_pem = _rsa_pair()
    app = create_app(jwt_public_key=pub_pem)
    client = TestClient(app)
    _, admin = _org_with_admin(client, priv_pem, "retry-org")
    token = _invite(client, admin, "retry@retry-org.io")

    real = app.state.keycloak_sync.set_user_password

    def _boom(*_a: Any, **_k: Any) -> dict[str, Any]:
        raise RuntimeError("identity provider down")

    app.state.keycloak_sync.set_user_password = _boom
    body = {"token": token, "first_name": "Re", "last_name": "Try", "new_password": "RetryPass#2026"}
    assert client.post("/api/v1/auth/invitations/accept", json=body).status_code == 502
    assert client.get(f"/api/v1/auth/invitations/verify?token={token}").json()["valid"] is True

    app.state.keycloak_sync.set_user_password = real
    assert client.post("/api/v1/auth/invitations/accept", json=body).status_code == 200


def test_accepting_an_invitation_never_skips_the_organisation_mfa_step() -> None:
    priv_pem, pub_pem = _rsa_pair()
    app = create_app(jwt_public_key=pub_pem)
    client = TestClient(app)
    org_id, admin = _org_with_admin(client, priv_pem, "mfa-org")
    sync = app.state.keycloak_sync
    sync.enabled = True
    sync.set_user_password = lambda **_k: {"status": "ok", "keycloak_user_id": "kc-new"}
    sync.find_user = lambda _email: None
    sync.authenticate_oidc = lambda **_k: {
        "access_token": _make_jwt(priv_pem, "kc-new", "jti-new", ["VIEWER"], org_id)
    }

    plain = _invite(client, admin, "plain@mfa-org.io")
    ok = client.post("/api/v1/auth/invitations/accept", json={"token": plain, "new_password": "PlainPass#2026"})
    assert ok.status_code == 200 and ok.json()["signed_in"] is True

    assert client.patch("/api/v1/org-admin/settings", headers=admin, json={"enforce_totp_mfa": True}).status_code == 200
    strict = _invite(client, admin, "strict@mfa-org.io")
    res = client.post("/api/v1/auth/invitations/accept", json={"token": strict, "new_password": "StrictPass#2026"})
    assert res.status_code == 200
    assert res.json()["accepted"] is True
    assert res.json()["signed_in"] is False
    assert res.json()["mfa_required"] is True
