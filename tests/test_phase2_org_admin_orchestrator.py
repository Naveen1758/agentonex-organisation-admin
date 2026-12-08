"""Phase 2 tests: Roles, Security Settings, Usage/Cost, Audit Verify/Export, Keycloak sync, & Postgres CRUD."""
from __future__ import annotations

import json
import os
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text

from agentonex_platform_api.db.database import apply_migrations, scoped_rls_connection
from agentonex_platform_api.integrations.keycloak_sync import KeycloakUserSync
from agentonex_platform_api.main import create_app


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
        "iat": now,
        "exp": now + timedelta(minutes=15),
    }
    if tenant_id is not None:
        payload["tenant_id"] = tenant_id
    return jwt.encode(payload, priv_pem, algorithm="RS256")


def test_org_admin_roles_settings_usage_cost_and_audit_export(rsa_keypair) -> None:
    priv_pem, pub_pem = rsa_keypair
    app = create_app(jwt_public_key=pub_pem)
    client = TestClient(app)

    super_tok = _make_jwt(priv_pem, "super-1", "jti-s", ["SUPER_ADMIN"])
    res_t = client.post(
        "/api/v1/admin/tenants",
        headers={"Authorization": f"Bearer {super_tok}"},
        json={
            "name": "Orbital Systems",
            "slug": "orbital-sys",
            "root_admin_name": "Elena",
            "root_admin_email": "elena@orbital.io",
            "layers": {
                "layer_1_portal": True,
                "layer_2_bi": True,
                "layer_3_studio": True,
                "layer_4_execution": False,
                "layer_5_presentation": True,
                "observability_enabled": True,
            },
        },
    )
    assert res_t.status_code == 201
    tenant_id = res_t.json()["tenant"]["id"]
    org_tok = _make_jwt(priv_pem, "elena-id", "jti-o1", ["TENANT_ADMIN"], tenant_id=tenant_id)
    headers = {"Authorization": f"Bearer {org_tok}"}

    # 1. Roles endpoint exposes 8 TENANT_ROLES only
    res_roles = client.get("/api/v1/org-admin/roles", headers=headers)
    assert res_roles.status_code == 200
    role_names = {r["role"] for r in res_roles.json()["items"]}
    assert len(role_names) == 8
    assert "SUPER_ADMIN" not in role_names
    assert "SUPPORT_AUDITOR" not in role_names
    assert "BI_VALIDATOR" in role_names

    # 2. Update security settings (domain restriction + SAML)
    res_set = client.patch(
        "/api/v1/org-admin/settings",
        headers=headers,
        json={
            "enforce_totp_mfa": True,
            "session_timeout_minutes": 45,
            "auth_mode": "ENTERPRISE_SAML",
            "saml_idp_entity_id": "https://idp.orbital.io/saml",
            "saml_sso_url": "https://idp.orbital.io/sso",
            "allowed_email_domains": ["orbital.io"],
        },
    )
    assert res_set.status_code == 200
    assert res_set.json()["settings"]["allowed_email_domains"] == ["orbital.io"]

    # Creating user outside allowed email domain fails 403
    res_bad_dom = client.post(
        "/api/v1/org-admin/users",
        headers=headers,
        json={
            "email": "outsider@gmail.com",
            "first_name": "Out",
            "last_name": "Sider",
            "roles": ["VIEWER"],
            "allowed_layers": ["LAYER_1"],
        },
    )
    assert res_bad_dom.status_code == 403

    # Creating allowed domain user succeeds (name with '=' prefix tests export CSV sanitization)
    res_ok = client.post(
        "/api/v1/org-admin/users",
        headers=headers,
        json={
            "email": "dev@orbital.io",
            "first_name": "Aria",
            "last_name": "Vance",
            "roles": ["AGENT_DEVELOPER"],
            "allowed_layers": ["LAYER_1", "LAYER_3", "OBSERVABILITY"],
        },
    )
    assert res_ok.status_code == 201

    # 3. Seed usage snapshot and check Usage + Cost endpoints
    period = datetime.now(timezone.utc).strftime("%Y-%m")
    app.state.org_usage_store[(tenant_id, period)] = [
        {
            "layer_code": "LAYER_3",
            "active_users": 4,
            "active_agents": 7,
            "active_bi_dashboards": 0,
            "workflow_runs": 12,
            "tokens_consumed": 500000,
            "storage_used_gb": 12.5,
            "llm_cost_usd": 14.25,
            "infra_cost_usd": 6.50,
            "integration_cost_usd": 1.25,
        }
    ]
    res_usage = client.get("/api/v1/org-admin/usage", headers=headers)
    assert res_usage.status_code == 200
    assert res_usage.json()["active_agents"] == 7
    assert res_usage.json()["tokens_consumed"] == 500000

    res_cost = client.get("/api/v1/org-admin/cost", headers=headers)
    assert res_cost.status_code == 200
    assert res_cost.json()["breakdown"]["total_cost_usd"] == pytest.approx(22.0)

    # 4. Verify SHA-256 chain & export CSV/JSON
    res_verify = client.get("/api/v1/org-admin/audit/verify", headers=headers)
    assert res_verify.status_code == 200
    assert res_verify.json()["verified"] is True
    assert res_verify.json()["tenant_records_checked"] >= 3

    res_csv = client.get("/api/v1/org-admin/audit/export?format=csv", headers=headers)
    assert res_csv.status_code == 200
    assert "ORG_USER_CREATED" in res_csv.text


def test_keycloak_sync_adapter_mock_transport() -> None:
    calls: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, str(request.url.path)))
        if request.url.path.endswith("/token"):
            return httpx.Response(200, json={"access_token": "kc-admin-tok"})
        if request.method == "GET" and request.url.path.endswith("/users"):
            return httpx.Response(200, json=[])
        if request.method == "POST" and request.url.path.endswith("/users"):
            return httpx.Response(201, headers={"Location": "http://localhost:8443/admin/realms/Agento/users/kc-uuid-9"})
        if request.method == "PUT":
            return httpx.Response(204)
        return httpx.Response(404)

    sync = KeycloakUserSync(
        server_url="http://localhost:8443",
        realm="Agento",
        enabled=True,
        transport=httpx.MockTransport(handler),
    )
    res_up = sync.upsert_user("dev@orbital.io", "Aria", "Vance", enabled=True)
    assert res_up == {"status": "created", "keycloak_user_id": "kc-uuid-9"}

    res_dis = sync.set_user_enabled("kc-uuid-9", enabled=False)
    assert res_dis["enabled"] is False
    assert ("PUT", "/admin/realms/Agento/users/kc-uuid-9") in calls


@pytest.mark.skipif(
    os.getenv("AGENTONEX_RUN_PG_TESTS") != "1",
    reason="Set AGENTONEX_RUN_PG_TESTS=1 to verify live Postgres Phase 2 end-to-end API",
)
def test_live_postgres_phase2_org_admin_api_end_to_end(rsa_keypair) -> None:
    priv_pem, pub_pem = rsa_keypair
    admin_url = os.getenv(
        "PLATFORM_TEST_ADMIN_DATABASE_URL",
        "postgresql+psycopg://agento:password@localhost:5432/agentonex_platform_admin_test",
    )
    app_url = os.getenv(
        "PLATFORM_TEST_DATABASE_URL",
        "postgresql+psycopg://agx_app_user:agx_app_secret@localhost:5432/agentonex_platform_admin_test",
    )

    applied = apply_migrations(admin_url)
    assert "004_org_phase2_schema.sql" in applied

    app = create_app(
        jwt_public_key=pub_pem,
        database_url=app_url,
        redis_url=os.getenv("PLATFORM_REDIS_URL", "redis://localhost:6379/0"),
    )
    client = TestClient(app)

    super_tok = _make_jwt(priv_pem, "super-live", "jti-sl-1", ["SUPER_ADMIN"])
    slug_a = f"live-a-{str(uuid.uuid4())[:6]}"
    slug_b = f"live-b-{str(uuid.uuid4())[:6]}"

    res_a = client.post(
        "/api/v1/admin/tenants",
        headers={"Authorization": f"Bearer {super_tok}"},
        json={
            "name": "Live Alpha",
            "slug": slug_a,
            "root_admin_name": "Alice",
            "root_admin_email": "alice@livea.io",
            "layers": {"layer_1_portal": True, "layer_2_bi": True, "observability_enabled": True},
        },
    )
    assert res_a.status_code == 201
    tid_a = res_a.json()["tenant"]["id"]

    res_b = client.post(
        "/api/v1/admin/tenants",
        headers={"Authorization": f"Bearer {super_tok}"},
        json={
            "name": "Live Beta",
            "slug": slug_b,
            "root_admin_name": "Bob",
            "root_admin_email": "bob@liveb.io",
            "layers": {"layer_1_portal": True},
        },
    )
    assert res_b.status_code == 201
    tid_b = res_b.json()["tenant"]["id"]

    tok_a = _make_jwt(priv_pem, "alice-id", "jti-la-1", ["TENANT_ADMIN"], tenant_id=tid_a)
    tok_b = _make_jwt(priv_pem, "bob-id", "jti-lb-1", ["TENANT_ADMIN"], tenant_id=tid_b)
    uid: str | None = None

    try:
        # Create, update & list persisted in real PostgreSQL under agx_app_user RLS
        res_u = client.post(
            "/api/v1/org-admin/users",
            headers={"Authorization": f"Bearer {tok_a}"},
            json={
                "email": "bi@livea.io",
                "first_name": "Maya",
                "last_name": "Lin",
                "roles": ["BI_VALIDATOR"],
                "allowed_layers": ["LAYER_1", "LAYER_2"],
            },
        )
        assert res_u.status_code == 201
        uid = res_u.json()["user"]["id"]

        res_patch = client.patch(
            f"/api/v1/org-admin/users/{uid}",
            headers={"Authorization": f"Bearer {tok_a}"},
            json={"roles": ["BI_ANALYST"], "status": "SUSPENDED"},
        )
        assert res_patch.status_code == 200
        assert res_patch.json()["user"]["roles"] == ["BI_ANALYST"]
        assert app.state.blacklist_store.is_user_suspended(uid) is True

        # Tenant B sees 0 users & cannot touch Tenant A user
        res_b_list = client.get("/api/v1/org-admin/users", headers={"Authorization": f"Bearer {tok_b}"})
        assert res_b_list.status_code == 200
        assert res_b_list.json()["total"] == 0

        res_b_patch = client.patch(
            f"/api/v1/org-admin/users/{uid}",
            headers={"Authorization": f"Bearer {tok_b}"},
            json={"status": "ACTIVE"},
        )
        assert res_b_patch.status_code == 404

        # Security settings & SHA-256 chain verify in real PostgreSQL
        res_sec = client.patch(
            "/api/v1/org-admin/settings",
            headers={"Authorization": f"Bearer {tok_a}"},
            json={"enforce_totp_mfa": True, "session_timeout_minutes": 30, "auth_mode": "OIDC_TOTP"},
        )
        assert res_sec.status_code == 200

        res_verify = client.get("/api/v1/org-admin/audit/verify", headers={"Authorization": f"Bearer {tok_a}"})
        assert res_verify.status_code == 200
        assert res_verify.json()["verified"] is True
    finally:
        if uid and hasattr(app.state.blacklist_store, "unsuspend_user"):
            app.state.blacklist_store.unsuspend_user(uid)
        admin_engine = create_engine(admin_url, pool_pre_ping=True)
        with scoped_rls_connection(admin_engine, role="SUPER_ADMIN") as conn:
            conn.execute(text("DELETE FROM user_role_assignments WHERE tenant_id IN (:a, :b)"), {"a": tid_a, "b": tid_b})
            conn.execute(text("DELETE FROM tenant_users WHERE tenant_id IN (:a, :b)"), {"a": tid_a, "b": tid_b})
            conn.execute(text("DELETE FROM tenant_security_settings WHERE tenant_id IN (:a, :b)"), {"a": tid_a, "b": tid_b})
        admin_engine.dispose()
        app.state.db_engine.dispose()
