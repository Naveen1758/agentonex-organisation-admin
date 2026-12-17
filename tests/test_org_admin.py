"""Security, isolation, and 5-layer + Observability tests for Organisation Admin (TENANT_ADMIN)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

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


def _make_jwt(
    priv_pem: str,
    sub: str,
    jti: str,
    roles: list[str],
    tenant_id: str | None = None,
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
    return jwt.encode(payload, priv_pem, algorithm="RS256")


def _provision_two_tenants(client: TestClient, priv_pem: str) -> tuple[str, str]:
    super_tok = _make_jwt(priv_pem, "super-1", "jti-super-1", ["SUPER_ADMIN"])
    headers = {"Authorization": f"Bearer {super_tok}"}

    res_a = client.post(
        "/api/v1/admin/tenants",
        headers=headers,
        json={
            "name": "Alpha Corp",
            "slug": "alpha-corp",
            "root_admin_name": "Alice Alpha",
            "root_admin_email": "alice@alpha.com",
            "layers": {
                "layer_1_portal": True,
                "layer_2_bi": True,
                "layer_3_studio": False,
                "layer_4_execution": False,
                "layer_5_presentation": False,
                "observability_enabled": True,
            },
        },
    )
    assert res_a.status_code == 201

    res_b = client.post(
        "/api/v1/admin/tenants",
        headers=headers,
        json={
            "name": "Beta Corp",
            "slug": "beta-corp",
            "root_admin_name": "Bob Beta",
            "root_admin_email": "bob@beta.com",
            "layers": {
                "layer_1_portal": True,
                "layer_2_bi": True,
                "layer_3_studio": True,
                "layer_4_execution": True,
                "layer_5_presentation": True,
                "observability_enabled": True,
            },
        },
    )
    assert res_b.status_code == 201
    return res_a.json()["tenant"]["id"], res_b.json()["tenant"]["id"]


def test_org_admin_requires_tenant_admin_and_tenant_scope(rsa_keypair) -> None:
    priv_pem, pub_pem = rsa_keypair
    app = create_app(jwt_public_key=pub_pem)
    client = TestClient(app)

    # VIEWER cannot access /org-admin
    viewer_tok = _make_jwt(priv_pem, "user-1", "jti-v1", ["VIEWER"], tenant_id="t-1")
    res = client.get("/api/v1/org-admin/users", headers={"Authorization": f"Bearer {viewer_tok}"})
    assert res.status_code == 403

    # TENANT_ADMIN without tenant_id is rejected
    no_tenant_tok = _make_jwt(priv_pem, "admin-no-t", "jti-nt", ["TENANT_ADMIN"])
    res2 = client.get("/api/v1/org-admin/users", headers={"Authorization": f"Bearer {no_tenant_tok}"})
    assert res2.status_code == 403


def test_org_admin_cross_tenant_isolation_and_layer_gate(rsa_keypair) -> None:
    priv_pem, pub_pem = rsa_keypair
    app = create_app(jwt_public_key=pub_pem)
    client = TestClient(app)
    tenant_a, tenant_b = _provision_two_tenants(client, priv_pem)

    tok_a = _make_jwt(priv_pem, "alice-id", "jti-a1", ["TENANT_ADMIN"], tenant_id=tenant_a)
    tok_b = _make_jwt(priv_pem, "bob-id", "jti-b1", ["TENANT_ADMIN"], tenant_id=tenant_b)

    # Alpha Corp has LAYER_1, LAYER_2, OBSERVABILITY enabled, but NOT LAYER_3
    res_profile = client.get("/api/v1/org-admin/profile", headers={"Authorization": f"Bearer {tok_a}"})
    assert res_profile.status_code == 200
    assert res_profile.json()["slug"] == "alpha-corp"
    assert "LAYER_3" not in res_profile.json()["allowed_layers"]

    # Attempting to grant unlicensed LAYER_3 fails with 403
    res_bad_layer = client.post(
        "/api/v1/org-admin/users",
        headers={"Authorization": f"Bearer {tok_a}"},
        json={
            "email": "dev@alpha.com",
            "first_name": "Dev",
            "last_name": "User",
            "roles": ["AGENT_DEVELOPER"],
            "allowed_layers": ["LAYER_1", "LAYER_3"],
        },
    )
    assert res_bad_layer.status_code == 403

    # Granting licensed LAYER_1 + LAYER_2 + OBSERVABILITY succeeds
    res_ok = client.post(
        "/api/v1/org-admin/users",
        headers={"Authorization": f"Bearer {tok_a}"},
        json={
            "email": "analyst@alpha.com",
            "first_name": "Ana",
            "last_name": "Lyst",
            "roles": ["BI_ANALYST"],
            "allowed_layers": ["LAYER_1", "LAYER_2", "OBSERVABILITY"],
        },
    )
    assert res_ok.status_code == 201
    alpha_user_id = res_ok.json()["user"]["id"]

    # Beta Corp admin cannot see or modify Alpha Corp users (404 / empty list)
    res_list_b = client.get("/api/v1/org-admin/users", headers={"Authorization": f"Bearer {tok_b}"})
    assert res_list_b.status_code == 200
    assert res_list_b.json()["total"] == 0

    res_patch_cross = client.patch(
        f"/api/v1/org-admin/users/{alpha_user_id}",
        headers={"Authorization": f"Bearer {tok_b}"},
        json={"status": "SUSPENDED"},
    )
    assert res_patch_cross.status_code == 404

    # Beta Corp audit log does not contain Alpha Corp events
    res_audit_b = client.get("/api/v1/org-admin/audit", headers={"Authorization": f"Bearer {tok_b}"})
    assert res_audit_b.status_code == 200
    assert all(e["tenant_id"] == tenant_b for e in res_audit_b.json()["items"])


def test_role_escalation_blocked_and_suspension_blacklists_user(rsa_keypair) -> None:
    priv_pem, pub_pem = rsa_keypair
    app = create_app(jwt_public_key=pub_pem)
    client = TestClient(app)
    tenant_a, _ = _provision_two_tenants(client, priv_pem)
    tok_a = _make_jwt(priv_pem, "alice-id", "jti-a2", ["TENANT_ADMIN"], tenant_id=tenant_a)

    # Assigning SUPER_ADMIN or SUPPORT_AUDITOR is rejected (422 validation error)
    for forbidden_role in ("SUPER_ADMIN", "SUPPORT_AUDITOR"):
        res_esc = client.post(
            "/api/v1/org-admin/users",
            headers={"Authorization": f"Bearer {tok_a}"},
            json={
                "email": "hacker@alpha.com",
                "first_name": "Bad",
                "last_name": "Actor",
                "roles": [forbidden_role],
                "allowed_layers": ["LAYER_1"],
            },
        )
        assert res_esc.status_code == 422

    # Create and suspend a user -> immediately blacklisted in Redis/InMemoryBlacklistStore
    res_create = client.post(
        "/api/v1/org-admin/users",
        headers={"Authorization": f"Bearer {tok_a}"},
        json={
            "email": "temp@alpha.com",
            "first_name": "Temp",
            "last_name": "Staff",
            "roles": ["VIEWER"],
            "allowed_layers": ["LAYER_1"],
        },
    )
    assert res_create.status_code == 201
    uid = res_create.json()["user"]["id"]

    res_susp = client.patch(
        f"/api/v1/org-admin/users/{uid}",
        headers={"Authorization": f"Bearer {tok_a}"},
        json={"status": "SUSPENDED"},
    )
    assert res_susp.status_code == 200
    assert res_susp.json()["user"]["status"] == "SUSPENDED"
    assert app.state.blacklist_store.is_user_suspended(uid) is True


def test_bulk_upload_sanitizes_csv_formula_injection(rsa_keypair) -> None:
    priv_pem, pub_pem = rsa_keypair
    app = create_app(jwt_public_key=pub_pem)
    client = TestClient(app)
    tenant_a, _ = _provision_two_tenants(client, priv_pem)
    tok_a = _make_jwt(priv_pem, "alice-id", "jti-a3", ["TENANT_ADMIN"], tenant_id=tenant_a)

    csv_data = (
        "email,first_name,last_name,roles,allowed_layers\n"
        "safe@alpha.com,=cmd|'/C calc'!A0,+Doe,BI_VALIDATOR,LAYER_1|LAYER_2\n"
        "bad@alpha.com,Bad,Role,SUPER_ADMIN,LAYER_1\n"
    )
    res = client.post(
        "/api/v1/org-admin/users/bulk-upload",
        headers={"Authorization": f"Bearer {tok_a}"},
        json={"csv_text": csv_data},
    )
    assert res.status_code == 201
    body = res.json()
    assert body["created_count"] == 1
    assert body["error_count"] == 1
    assert body["created"][0]["first_name"].startswith("'")
    assert body["created"][0]["last_name"].startswith("'")


def test_only_explicit_tenant_admin_can_access_org_admin_and_frozen_blocked(rsa_keypair) -> None:
    priv_pem, pub_pem = rsa_keypair
    app = create_app(jwt_public_key=pub_pem)
    client = TestClient(app)
    tenant_a, _ = _provision_two_tenants(client, priv_pem)

    # Every non-TENANT_ADMIN role (including legacy escalation aliases, platform roles, and custom roles) is denied (403)
    non_org_admin_roles = [
        "SUPER_ADMIN",
        "SUPPORT_AUDITOR",
        "BI_ANALYST",
        "BI_VALIDATOR",
        "AGENT_DEVELOPER",
        "PUBLISHER",
        "OPERATOR",
        "APPROVER",
        "VIEWER",
        "WORKSPACE_ADMIN",
        "BILLING_ADMIN",
        "ORG_ADMIN",
        "ORG_OWNER",
        "admin",
        "Agent Specialist",
    ]
    endpoints = [
        ("GET", "/api/v1/org-admin/profile"),
        ("GET", "/api/v1/org-admin/dashboard"),
        ("GET", "/api/v1/org-admin/roles"),
        ("POST", "/api/v1/org-admin/roles"),
        ("PATCH", "/api/v1/org-admin/roles/CustomRole"),
        ("DELETE", "/api/v1/org-admin/roles/CustomRole"),
        ("GET", "/api/v1/org-admin/users"),
        ("POST", "/api/v1/org-admin/users"),
        ("PATCH", "/api/v1/org-admin/users/some-user"),
        ("POST", "/api/v1/org-admin/users/bulk-upload"),
        ("GET", "/api/v1/org-admin/settings"),
        ("PATCH", "/api/v1/org-admin/settings"),
        ("GET", "/api/v1/org-admin/mfa/status"),
        ("POST", "/api/v1/org-admin/mfa/enroll"),
        ("POST", "/api/v1/org-admin/mfa/verify"),
        ("POST", "/api/v1/org-admin/mfa/disable"),
        ("GET", "/api/v1/org-admin/usage"),
        ("GET", "/api/v1/org-admin/cost"),
        ("GET", "/api/v1/org-admin/audit"),
        ("GET", "/api/v1/org-admin/audit/verify"),
        ("GET", "/api/v1/org-admin/audit/export"),
    ]

    for idx, role in enumerate(non_org_admin_roles):
        tok = _make_jwt(priv_pem, f"actor-{idx}", f"jti-deny-{idx}", [role], tenant_id=tenant_a)
        headers = {"Authorization": f"Bearer {tok}"}
        me_res = client.get("/api/v1/auth/me", headers=headers)
        assert me_res.status_code == 200
        assert me_res.json()["is_org_admin"] is False
        for method, path in endpoints:
            res = client.request(method, path, headers=headers, json={})
            assert res.status_code == 403, f"Expected 403 for role={role} on {method} {path}, got {res.status_code}"

    # Explicit TENANT_ADMIN succeeds and cannot suspend themselves (409)
    admin_tok = _make_jwt(priv_pem, "alice-id", "jti-alice-ok", ["TENANT_ADMIN"], tenant_id=tenant_a)
    admin_headers = {"Authorization": f"Bearer {admin_tok}"}
    assert client.get("/api/v1/auth/me", headers=admin_headers).json()["is_org_admin"] is True
    assert client.get("/api/v1/org-admin/profile", headers=admin_headers).status_code == 200

    res_self_suspend = client.patch(
        "/api/v1/org-admin/users/alice-id",
        headers=admin_headers,
        json={"status": "SUSPENDED"},
    )
    assert res_self_suspend.status_code == 409

    # Freezing the tenant immediately blocks TENANT_ADMIN access to /api/v1/org-admin/*
    super_tok = _make_jwt(priv_pem, "super-1", "jti-super-freeze", ["SUPER_ADMIN"])
    assert (
        client.post(
            "/api/v1/admin/tenants/alpha-corp/freeze",
            headers={"Authorization": f"Bearer {super_tok}"},
        ).status_code
        == 200
    )
    assert client.get("/api/v1/org-admin/profile", headers=admin_headers).status_code == 403


def test_keycloak_sub_enrichment_with_unverified_email_and_boilerplate_roles(rsa_keypair) -> None:
    priv_pem, pub_pem = rsa_keypair
    app = create_app(jwt_public_key=pub_pem)
    client = TestClient(app)
    tenant_a, _ = _provision_two_tenants(client, priv_pem)

    # Seed user in org_user_store linked by keycloak_user_id
    kc_sub = "de169f87-4b17-4d97-9f28-3ed5b7385693"
    app.state.org_user_store.setdefault(tenant_a, {})["db-user-1"] = {
        "id": "db-user-1",
        "tenant_id": tenant_a,
        "keycloak_user_id": kc_sub,
        "email": "naveen@alpha.com",
        "first_name": "Naveen",
        "last_name": "PV",
        "roles": ["TENANT_ADMIN"],
        "allowed_layers": ["LAYER_1", "LAYER_2"],
        "status": "ACTIVE",
    }

    now = datetime.now(timezone.utc)
    # Token with email_verified=False and only Keycloak default realm roles
    kc_tok = jwt.encode(
        {
            "sub": kc_sub,
            "jti": "jti-kc-unverified",
            "email": "naveen@alpha.com",
            "email_verified": False,
            "realm_access": {"roles": ["default-roles-agento", "offline_access", "uma_authorization"]},
            "iat": now,
            "exp": now + timedelta(minutes=15),
        },
        priv_pem,
        algorithm="RS256",
    )
    headers = {"Authorization": f"Bearer {kc_tok}"}
    res_me = client.get("/api/v1/auth/me", headers=headers)
    assert res_me.status_code == 200
    assert res_me.json()["is_org_admin"] is True
    assert res_me.json()["tenant_id"] == tenant_a
    assert "default-roles-agento" not in res_me.json()["raw_roles"]
    assert client.get("/api/v1/org-admin/profile", headers=headers).status_code == 200

    # Unmatched sub with email_verified=False cannot spoof via email
    spoof_tok = jwt.encode(
        {
            "sub": "other-sub-999",
            "jti": "jti-kc-spoof",
            "email": "naveen@alpha.com",
            "email_verified": False,
            "realm_access": {"roles": ["default-roles-agento"]},
            "iat": now,
            "exp": now + timedelta(minutes=15),
        },
        priv_pem,
        algorithm="RS256",
    )
    assert client.get("/api/v1/org-admin/profile", headers={"Authorization": f"Bearer {spoof_tok}"}).status_code == 403


def test_bulk_template_xlsx_role_dropdown_and_auto_upload(rsa_keypair) -> None:
    import io
    from openpyxl import load_workbook

    priv_pem, pub_pem = rsa_keypair
    app = create_app(jwt_public_key=pub_pem)
    client = TestClient(app)
    tenant_a, tenant_b = _provision_two_tenants(client, priv_pem)

    tok_a = _make_jwt(priv_pem, "alice-id", "jti-tpl-a", ["TENANT_ADMIN"], tenant_id=tenant_a)
    tok_b = _make_jwt(priv_pem, "bob-id", "jti-tpl-b", ["TENANT_ADMIN"], tenant_id=tenant_b)
    viewer_tok = _make_jwt(priv_pem, "viewer-id", "jti-tpl-v", ["VIEWER"], tenant_id=tenant_a)

    headers_a = {"Authorization": f"Bearer {tok_a}"}
    headers_b = {"Authorization": f"Bearer {tok_b}"}

    # Non-TENANT_ADMIN cannot download template or upload file
    assert client.get("/api/v1/org-admin/users/bulk-template", headers={"Authorization": f"Bearer {viewer_tok}"}).status_code == 403
    assert (
        client.post(
            "/api/v1/org-admin/users/bulk-upload-file",
            headers={"Authorization": f"Bearer {viewer_tok}"},
            files={"file": ("members.csv", b"email,first_name,last_name,roles\nx@alpha.com,A,B,VIEWER", "text/csv")},
        ).status_code
        == 403
    )

    # Create org-specific custom roles in Tenant A and Tenant B
    assert (
        client.post(
            "/api/v1/org-admin/roles",
            headers=headers_a,
            json={
                "name": "Finance Approver",
                "description": "Approves finance runs",
                "permissions": ["execution:read", "bi:validate"],
                "allowed_layers": ["LAYER_1", "LAYER_2"],
            },
        ).status_code
        == 201
    )
    assert (
        client.post(
            "/api/v1/org-admin/roles",
            headers=headers_b,
            json={
                "name": "Other Org Role",
                "description": "Beta only",
                "permissions": ["agent:read"],
                "allowed_layers": ["LAYER_1"],
            },
        ).status_code
        == 201
    )

    # 1. Download Tenant A .xlsx template
    res_tpl = client.get("/api/v1/org-admin/users/bulk-template", headers=headers_a)
    assert res_tpl.status_code == 200
    assert "spreadsheetml.sheet" in res_tpl.headers["content-type"]

    wb = load_workbook(io.BytesIO(res_tpl.content))
    ws_members = wb["Members"]
    ws_ref = wb["Roles_Reference"]
    assert [ws_members.cell(3, c).value for c in range(1, 5)] == [
        "email",
        "first_name",
        "last_name",
        "roles",
    ]
    ref_roles = [ws_ref.cell(r, 1).value for r in range(4, ws_ref.max_row + 1) if ws_ref.cell(r, 1).value]
    assert "Finance Approver" in ref_roles
    assert "VIEWER" in ref_roles
    assert "Other Org Role" not in ref_roles

    # The reference shows what each role allows and whether this admin may assign it.
    assert [ws_ref.cell(3, c).value for c in (7, 8)] == ["Permissions", "You can assign"]
    finance_row = next(r for r in range(4, ws_ref.max_row + 1) if ws_ref.cell(r, 1).value == "Finance Approver")
    assert ws_ref.cell(finance_row, 7).value > 0 and ws_ref.cell(finance_row, 8).value == "Yes"
    ws_perm = wb["Role_Permissions"]
    perm_pairs = {(ws_perm.cell(r, 1).value, ws_perm.cell(r, 3).value) for r in range(4, ws_perm.max_row + 1)}
    assert any(role == "Finance Approver" for role, _ in perm_pairs)
    assert not any(role == "Other Org Role" for role, _ in perm_pairs)

    dvs = list(ws_members.data_validations.dataValidation)
    assert any(
        dv.type == "list" and "Roles_Reference!$A$4:$A$" in (dv.formula1 or "") and "D4:D500" in str(dv.sqref)
        for dv in dvs
    )

    # 2. Fill downloaded .xlsx template (leave allowed_layers blank on row 2 to test auto-inference)
    ws_members.append(["fin@alpha.com", "Fin", "User", "Finance Approver", ""])
    ws_members.append(["safe@alpha.com", "=cmd|calc", "+Smith", "BI_ANALYST", "LAYER_1|LAYER_2"])
    ws_members.append(["badrole@alpha.com", "Bad", "Role", "Other Org Role", "LAYER_1"])
    filled_buf = io.BytesIO()
    wb.save(filled_buf)
    wb.close()

    res_up = client.post(
        "/api/v1/org-admin/users/bulk-upload-file",
        headers=headers_a,
        files={
            "file": (
                "org-members-template-alpha-corp.xlsx",
                filled_buf.getvalue(),
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            )
        },
    )
    assert res_up.status_code == 201
    up_body = res_up.json()
    assert up_body["created_count"] == 2
    assert up_body["error_count"] == 1
    assert up_body["created"][0]["roles"] == ["Finance Approver"]
    assert up_body["created"][0]["allowed_layers"] == ["LAYER_1", "LAYER_2"]
    assert up_body["created"][1]["first_name"].startswith("'")
    assert up_body["created"][1]["last_name"].startswith("'")
    assert "Other Org Role" in up_body["errors"][0]["error"]

    # 3. Uploading a .csv file also works and auto-infers layers
    csv_bytes = b"email,first_name,last_name,roles\ncsvuser@alpha.com,Csv,Staff,BI_VALIDATOR\n"
    res_csv = client.post(
        "/api/v1/org-admin/users/bulk-upload-file",
        headers=headers_a,
        files={"file": ("members.csv", csv_bytes, "text/csv")},
    )
    assert res_csv.status_code == 201
    assert res_csv.json()["created_count"] == 1
    assert res_csv.json()["created"][0]["roles"] == ["BI_VALIDATOR"]
    assert res_csv.json()["created"][0]["allowed_layers"] == ["LAYER_1", "LAYER_2", "OBSERVABILITY"]


def test_org_admin_dashboard_aggregation_and_isolation(rsa_keypair) -> None:
    priv_pem, pub_pem = rsa_keypair
    app = create_app(jwt_public_key=pub_pem)
    client = TestClient(app)
    tenant_a, tenant_b = _provision_two_tenants(client, priv_pem)

    tok_a = _make_jwt(priv_pem, "alice-id", "jti-dash-a", ["TENANT_ADMIN"], tenant_id=tenant_a)
    tok_b = _make_jwt(priv_pem, "bob-id", "jti-dash-b", ["TENANT_ADMIN"], tenant_id=tenant_b)
    headers_a = {"Authorization": f"Bearer {tok_a}"}
    headers_b = {"Authorization": f"Bearer {tok_b}"}

    # Seed members, custom role, and multi-month usage snapshots for tenant A
    assert client.post(
        "/api/v1/org-admin/users",
        headers=headers_a,
        json={
            "email": "analyst@alpha.com",
            "first_name": "Ana",
            "last_name": "Lyst",
            "roles": ["BI_ANALYST"],
            "allowed_layers": ["LAYER_1", "LAYER_2"],
        },
    ).status_code == 201

    assert client.post(
        "/api/v1/org-admin/roles",
        headers=headers_a,
        json={
            "name": "Ops Lead",
            "description": "Custom ops role",
            "permissions": ["bi:read"],
        },
    ).status_code == 201

    app.state.org_usage_store[(tenant_a, "2026-11")] = [
        {
            "layer_code": "LAYER_2",
            "active_users": 1,
            "active_agents": 2,
            "active_bi_dashboards": 0,
            "workflow_runs": 15,
            "tokens_consumed": 50000,
            "storage_used_gb": 1.5,
            "llm_cost_usd": 1.25,
            "infra_cost_usd": 0.5,
            "integration_cost_usd": 0.1,
        }
    ]
    app.state.org_usage_store[(tenant_a, "2026-12")] = [
        {
            "layer_code": "LAYER_2",
            "active_users": 2,
            "active_agents": 3,
            "active_bi_dashboards": 1,
            "workflow_runs": 24,
            "tokens_consumed": 120000,
            "storage_used_gb": 2.25,
            "llm_cost_usd": 3.5,
            "infra_cost_usd": 1.0,
            "integration_cost_usd": 0.25,
        }
    ]

    res_a = client.get("/api/v1/org-admin/dashboard?period_month=2026-12", headers=headers_a)
    assert res_a.status_code == 200
    body_a = res_a.json()

    assert body_a["tenant_id"] == tenant_a
    assert body_a["period_month"] == "2026-12"
    assert body_a["workforce"]["total_members"] == 1
    assert body_a["workforce"]["active_members"] == 1
    assert body_a["workforce"]["custom_roles_count"] == 1
    assert body_a["workforce"]["layer_member_counts"]["LAYER_2"] == 1
    assert body_a["usage"]["tokens_consumed"] == 120000
    assert body_a["usage"]["active_agents"] == 3
    assert body_a["cost"]["total_cost_usd"] == 4.75
    assert [h["period_month"] for h in body_a["history"]] == ["2026-11", "2026-12"]
    assert body_a["security_posture"]["audit_chain_verified"] is True
    assert len(body_a["recent_audit"]) >= 2

    # Viewing a past month must not leak later months into the trend window
    res_past = client.get("/api/v1/org-admin/dashboard?period_month=2026-11", headers=headers_a)
    assert res_past.status_code == 200
    body_past = res_past.json()
    assert [h["period_month"] for h in body_past["history"]] == ["2026-11"]
    assert body_past["usage"]["tokens_consumed"] == 50000

    # Tenant B remains strictly isolated
    res_b = client.get("/api/v1/org-admin/dashboard?period_month=2026-12", headers=headers_b)
    assert res_b.status_code == 200
    body_b = res_b.json()
    assert body_b["workforce"]["total_members"] == 0
    assert body_b["usage"]["tokens_consumed"] == 0
    assert body_b["cost"]["total_cost_usd"] == 0.0


def test_delete_org_user_prevents_self_delete_and_cleans_up(rsa_keypair) -> None:
    priv, pub = rsa_keypair
    app = create_app(jwt_public_key=pub, database_url="", redis_url="")
    client = TestClient(app)

    tenant_id = "22222222-2222-2222-2222-222222222222"
    app.state.tenant_store["acme"] = {
        "id": tenant_id,
        "name": "Acme Corp",
        "slug": "acme",
        "status": "ACTIVE",
        "allowed_layers": ["LAYER_1", "LAYER_2"],
    }
    admin_uid = "33333333-3333-3333-3333-333333333333"
    admin_tok = _make_jwt(priv, admin_uid, "jti-adm", ["TENANT_ADMIN"], tenant_id=tenant_id)
    headers = {"Authorization": f"Bearer {admin_tok}"}

    # Create a member to delete
    res_create = client.post(
        "/api/v1/org-admin/users",
        headers=headers,
        json={
            "email": "temp.member@acme.com",
            "first_name": "Temp",
            "last_name": "Member",
            "roles": ["BI_ANALYST"],
            "allowed_layers": ["LAYER_1", "LAYER_2"],
        },
    )
    assert res_create.status_code == 201
    member_id = res_create.json()["user"]["id"]

    # Self-delete is blocked with 409
    res_self = client.delete(f"/api/v1/org-admin/users/{admin_uid}", headers=headers)
    assert res_self.status_code == 409

    # Deleting another member succeeds
    res_del = client.delete(f"/api/v1/org-admin/users/{member_id}", headers=headers)
    assert res_del.status_code == 200
    assert res_del.json()["deleted"] is True
    assert res_del.json()["email"] == "temp.member@acme.com"
    assert app.state.blacklist_store.is_user_suspended(member_id) is True

    # Member is gone from directory and second delete returns 404
    res_list = client.get("/api/v1/org-admin/users", headers=headers)
    assert all(u["id"] != member_id for u in res_list.json()["items"])
    assert client.delete(f"/api/v1/org-admin/users/{member_id}", headers=headers).status_code == 404
    assert any(r.action == "ORG_USER_DELETED" for r in app.state.audit_ledger.records)


def test_create_user_with_password_and_keycloak_502_handling(rsa_keypair) -> None:
    priv_pem, pub_pem = rsa_keypair
    app = create_app(jwt_public_key=pub_pem, database_url="", redis_url="")
    client = TestClient(app)
    tenant_a, _ = _provision_two_tenants(client, priv_pem)
    tok = _make_jwt(priv_pem, "alice-id", "jti-pw-1", ["TENANT_ADMIN"], tenant_id=tenant_a)
    headers = {"Authorization": f"Bearer {tok}"}

    captured: list[dict[str, object]] = []

    class FakeSync:
        def upsert_user(self, **kwargs):
            captured.append(kwargs)
            return {"status": "created", "keycloak_user_id": "kc-123"}

    app.state.keycloak_sync = FakeSync()
    res = client.post(
        "/api/v1/org-admin/users",
        headers=headers,
        json={
            "email": "direct.pw@alpha.com",
            "first_name": "Direct",
            "last_name": "User",
            "roles": ["BI_ANALYST"],
            "allowed_layers": ["LAYER_1", "LAYER_2"],
            "password": "StrongPassword123!",
            "must_change_password": True,
        },
    )
    assert res.status_code == 201
    assert res.json()["user"]["must_change_password"] is True
    assert captured[0]["password"] == "StrongPassword123!"
    assert captured[0]["temporary_password"] is True

    # If Keycloak admin sync raises, endpoints return 502 instead of unhandled 500
    class BrokenSync:
        def upsert_user(self, **kwargs):
            raise RuntimeError("401 Unauthorized from Keycloak")

    app.state.keycloak_sync = BrokenSync()
    res_inv = client.post(
        "/api/v1/org-admin/invitations",
        headers=headers,
        json={
            "email": "broken.kc@alpha.com",
            "roles": ["BI_ANALYST"],
            "allowed_layers": ["LAYER_1", "LAYER_2"],
            "initial_password": "TempPassword123!",
            "send_email": False,
        },
    )
    assert res_inv.status_code == 502
    assert "Identity provider user sync failed" in res_inv.json()["detail"]


def test_failed_sign_in_is_audited_without_the_password(monkeypatch):
    from agentonex_platform_api.main import create_app

    app = create_app()
    app.state.org_user_store = {"tenant-a": {"u1": {"email": "ann@example.com"}}}

    def reject(**_):
        raise PermissionError("Invalid username or password.")

    monkeypatch.setattr(app.state.keycloak_sync, "authenticate_oidc", reject)
    res = TestClient(app).post("/api/v1/auth/oidc/login", json={"username": "ann@example.com", "password": "hunter2-wrong"})
    assert res.status_code == 401
    record = app.state.audit_ledger.records[-1]
    assert (record.action, record.tenant_id) == ("AUTH_LOGIN_FAILED", "tenant-a")
    assert "hunter2-wrong" not in str(record.payload)


def test_wrong_mfa_code_is_audited():
    from types import SimpleNamespace

    from agentonex_platform_api.main import create_app
    from agentonex_platform_api.routes.auth_session import _check_tenant_totp_policy
    from fastapi import HTTPException

    app = create_app()
    app.state.org_totp_store[("tenant-a", "u1")] = {"totp_secret": "JBSWY3DPEHPK3PXP", "enrolled": True}
    with pytest.raises(HTTPException):
        _check_tenant_totp_policy(SimpleNamespace(app=app), "tenant-a", "u1", "abcdef", "ann@example.com")
    record = app.state.audit_ledger.records[-1]
    assert (record.action, record.tenant_id, record.actor_id) == ("AUTH_MFA_FAILED", "tenant-a", "u1")
