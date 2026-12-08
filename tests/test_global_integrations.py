"""Phase 8 tests: Global Integrations Hub (AI, SMTP, Identity, Observability, Storage, Webhooks)."""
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
    return jwt.encode(payload, priv_pem, algorithm="RS256")


def test_global_integrations_crud_secret_masking_and_rbac() -> None:
    priv, pub = _rsa_pair()
    app = create_app(jwt_public_key=pub, database_url="", redis_url="")
    tenant_uuid = "11111111-1111-1111-1111-111111111111"
    app.state.tenant_store["acme"] = {
        "id": tenant_uuid,
        "name": "Acme Corp",
        "slug": "acme",
        "status": "ACTIVE",
        "allowed_layers": ["LAYER_1"],
    }
    client = TestClient(app)

    super_tok = _make_jwt(priv, "super-1", "jti-s1", ["SUPER_ADMIN"], email="root@agentonex.ai")
    tenant_tok = _make_jwt(priv, "org-1", "jti-t1", ["TENANT_ADMIN"], tenant_id=tenant_uuid, email="admin@acme.com")
    viewer_tok = _make_jwt(priv, "usr-1", "jti-v1", ["VIEWER"], tenant_id=tenant_uuid, email="viewer@acme.com")

    # Non-admin VIEWER cannot read or write global integrations
    assert client.get("/api/v1/admin/integrations", headers={"Authorization": f"Bearer {viewer_tok}"}).status_code == 403
    assert (
        client.put(
            "/api/v1/admin/integrations/AI/openai",
            headers={"Authorization": f"Bearer {viewer_tok}"},
            json={"display_name": "OpenAI", "enabled": True, "config": {}, "secrets": {"api_key": "sk-bad"}},
        ).status_code
        == 403
    )

    # TENANT_ADMIN also has full access to manage global integrations
    tenant_h = {"Authorization": f"Bearer {tenant_tok}"}
    assert client.get("/api/v1/admin/integrations", headers=tenant_h).status_code == 200

    # SUPER_ADMIN lists catalog across all 6 categories
    res_list = client.get("/api/v1/admin/integrations", headers={"Authorization": f"Bearer {super_tok}"})
    assert res_list.status_code == 200
    body_list = res_list.json()
    assert set(body_list["categories"]) == {"AI", "SMTP", "IDENTITY", "OBSERVABILITY", "STORAGE", "WEBHOOK"}
    assert len(body_list["catalog"]) >= 8

    # SUPER_ADMIN saves Global AI (OpenAI) with secret
    res_ai = client.put(
        "/api/v1/admin/integrations/AI/openai",
        headers={"Authorization": f"Bearer {super_tok}"},
        json={
            "display_name": "OpenAI (Global LLM)",
            "enabled": True,
            "is_default": True,
            "config": {"base_url": "https://api.openai.com/v1", "default_model": "gpt-4o"},
            "secrets": {"api_key": "sk-super-secret-value"},
        },
    )
    assert res_ai.status_code == 200
    saved_ai = res_ai.json()["integration"]
    assert saved_ai["has_secrets"] is True
    assert saved_ai["configured_secret_keys"] == ["api_key"]
    assert "secrets" not in saved_ai
    assert "sk-super-secret-value" not in res_ai.text

    # Re-save config without re-entering secret -> existing secret is preserved
    res_ai_update = client.put(
        "/api/v1/admin/integrations/AI/openai",
        headers={"Authorization": f"Bearer {super_tok}"},
        json={
            "display_name": "OpenAI (Global LLM)",
            "enabled": True,
            "is_default": True,
            "config": {"base_url": "https://api.openai.com/v1", "default_model": "gpt-4.1"},
            "secrets": {},
        },
    )
    assert res_ai_update.status_code == 200
    assert res_ai_update.json()["integration"]["configured_secret_keys"] == ["api_key"]

    # Dry-run test updates last_test_status -> OK
    res_test = client.post(
        "/api/v1/admin/integrations/AI/openai/test",
        headers={"Authorization": f"Bearer {super_tok}"},
        json={"dry_run": True},
    )
    assert res_test.status_code == 200
    assert res_test.json()["status"] == "OK"

    # TENANT_ADMIN can view read-only inherited summary with zero secrets
    res_inherited = client.get(
        "/api/v1/org/integrations/inherited",
        headers={"Authorization": f"Bearer {tenant_tok}"},
    )
    assert res_inherited.status_code == 200
    inherited = res_inherited.json()["inherited"]
    assert len(inherited) == 1
    assert inherited[0]["provider_key"] == "openai"
    assert inherited[0]["last_test_status"] == "OK"
    assert "sk-super-secret-value" not in res_inherited.text

    # Audit ledger recorded GLOBAL_INTEGRATION_UPDATED
    actions = [e.action for e in app.state.audit_ledger.records]
    assert "GLOBAL_INTEGRATION_UPDATED" in actions

    # Delete removes entry and logs GLOBAL_INTEGRATION_DELETED
    res_del = client.delete(
        "/api/v1/admin/integrations/AI/openai",
        headers={"Authorization": f"Bearer {super_tok}"},
    )
    assert res_del.status_code == 200
    assert "GLOBAL_INTEGRATION_DELETED" in [e.action for e in app.state.audit_ledger.records]


def test_global_smtp_fallback_priority(monkeypatch: Any) -> None:
    monkeypatch.setenv("SMTP_HOST", "env.smtp.local")
    sender = EmailSender()

    org_smtp = {"enabled": True, "smtp_host": "org.smtp.local", "smtp_port": 587, "from_email": "org@acme.com"}
    global_smtp = {"enabled": True, "smtp_host": "global.smtp.local", "smtp_port": 587, "from_email": "global@agentonex.ai"}

    # 1. Org SMTP wins when enabled
    mode1, cfg1 = sender.resolve_effective_smtp(org_smtp, global_smtp=global_smtp)
    assert mode1 == "org_smtp"
    assert cfg1["host"] == "org.smtp.local"

    # 2. DB-backed Global SMTP wins over .env when Org SMTP is disabled
    mode2, cfg2 = sender.resolve_effective_smtp({"enabled": False}, global_smtp=global_smtp)
    assert mode2 == "global_smtp"
    assert cfg2["host"] == "global.smtp.local"

    # 3. .env fallback when neither Org nor Global SMTP is enabled
    mode3, cfg3 = sender.resolve_effective_smtp(None, global_smtp=None)
    assert mode3 == "global_smtp"
    assert cfg3["host"] == "env.smtp.local"


def test_edge_user_permissions_resolves_role_builder() -> None:
    priv, pub = _rsa_pair()
    app = create_app(jwt_public_key=pub, database_url="", redis_url="", internal_service_token="svc-secret")
    tenant_uuid = "11111111-1111-1111-1111-111111111111"
    app.state.tenant_store["acme"] = {
        "id": tenant_uuid,
        "name": "Acme Corp",
        "slug": "acme",
        "status": "ACTIVE",
        "allowed_layers": ["LAYER_1", "LAYER_2", "LAYER_3"],
    }
    app.state.org_custom_role_store[tenant_uuid] = {
        "r1": {"id": "r1", "name": "CUSTOM_BI_VIEWER", "permissions": ["discovery:read", "knowledge:read"]}
    }
    app.state.org_user_store[tenant_uuid] = {
        "u1": {
            "id": "u1",
            "email": "bi.custom@acme.com",
            "roles": ["CUSTOM_BI_VIEWER"],
            "allowed_layers": ["LAYER_1", "LAYER_2"],
            "status": "ACTIVE",
        }
    }
    client = TestClient(app, headers={"X-Internal-Token": "svc-secret"})

    res = client.get("/api/v1/edge/user-permissions", params={"email": "bi.custom@acme.com"})
    assert res.status_code == 200
    body = res.json()
    assert body["found"] is True
    assert body["roles"] == ["CUSTOM_BI_VIEWER"]
    assert body["allowed_layers"] == ["LAYER_1", "LAYER_2"]
    assert body["permissions"] == ["discovery:read", "knowledge:read"]

    res_missing = client.get("/api/v1/edge/user-permissions", params={"email": "unknown@acme.com"})
    assert res_missing.status_code == 200
    assert res_missing.json()["found"] is False


def test_edge_user_permissions_requires_internal_token() -> None:
    _, pub = _rsa_pair()
    params = {"email": "anyone@acme.com"}

    secured = TestClient(create_app(jwt_public_key=pub, database_url="", redis_url="", internal_service_token="svc-secret"))
    assert secured.get("/api/v1/edge/user-permissions", params=params).status_code == 401
    wrong = secured.get("/api/v1/edge/user-permissions", params=params, headers={"X-Internal-Token": "nope"})
    assert wrong.status_code == 401

    # No token configured -> endpoint is closed, never open.
    unconfigured = TestClient(create_app(jwt_public_key=pub, database_url="", redis_url="", internal_service_token=""))
    res = unconfigured.get("/api/v1/edge/user-permissions", params=params, headers={"X-Internal-Token": ""})
    assert res.status_code == 503


def test_edge_user_permissions_includes_api_created_custom_role() -> None:
    """Custom roles created through the API (keyed by "role") must contribute their permissions."""
    _, pub = _rsa_pair()
    app = create_app(jwt_public_key=pub, database_url="", redis_url="", internal_service_token="svc-secret")
    tid = "22222222-2222-2222-2222-222222222222"
    app.state.tenant_store["t"] = {"id": tid, "allowed_layers": ["LAYER_1", "LAYER_2"]}
    app.state.org_custom_role_store[tid] = {
        "kb reader": {"role": "KB Reader", "permissions": ["knowledge:read", "platform:write"]}
    }
    app.state.org_user_store[tid] = {
        "u": {"id": "u", "email": "kb@t.io", "roles": ["KB Reader"], "allowed_layers": ["LAYER_2"]}
    }
    body = TestClient(app).get(
        "/api/v1/edge/user-permissions", params={"email": "kb@t.io"}, headers={"X-Internal-Token": "svc-secret"}
    ).json()
    assert body["permissions"] == ["knowledge:read"]
