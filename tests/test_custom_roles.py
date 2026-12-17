"""Phase 6 tests: Studio-style Custom Role creation, permission inference, user assignment, & anti-escalation."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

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


def test_create_assign_update_and_delete_custom_role() -> None:
    priv_pem, pub_pem = _rsa_pair()
    app = create_app(jwt_public_key=pub_pem)
    client = TestClient(app)

    super_tok = _make_jwt(priv_pem, "super-1", "jti-s1", ["SUPER_ADMIN"])
    res_t1 = client.post(
        "/api/v1/admin/tenants",
        headers={"Authorization": f"Bearer {super_tok}"},
        json={
            "name": "Alpha Org",
            "slug": "alpha-org-roles",
            "root_admin_name": "Alice",
            "root_admin_email": "alice@alpha.io",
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
    assert res_t1.status_code == 201
    t1_id = res_t1.json()["tenant"]["id"]

    res_t2 = client.post(
        "/api/v1/admin/tenants",
        headers={"Authorization": f"Bearer {super_tok}"},
        json={
            "name": "Beta Org",
            "slug": "beta-org-roles",
            "root_admin_name": "Bob",
            "root_admin_email": "bob@beta.io",
            "layers": {"layer_1_portal": True},
        },
    )
    assert res_t2.status_code == 201
    t2_id = res_t2.json()["tenant"]["id"]

    t1_headers = {"Authorization": f"Bearer {_make_jwt(priv_pem, 'a-1', 'jti-a1', ['TENANT_ADMIN'], t1_id)}"}
    t2_headers = {"Authorization": f"Bearer {_make_jwt(priv_pem, 'b-1', 'jti-b1', ['TENANT_ADMIN'], t2_id)}"}

    # 1. Reserved platform role names & platform:* permissions are blocked (422)
    res_bad_name = client.post(
        "/api/v1/org-admin/roles",
        headers=t1_headers,
        json={"name": "SUPER_ADMIN", "permissions": ["agent:create"]},
    )
    assert res_bad_name.status_code == 422

    res_bad_perm = client.post(
        "/api/v1/org-admin/roles",
        headers=t1_headers,
        json={"name": "Rogue Role", "permissions": ["platform:write"]},
    )
    assert res_bad_perm.status_code == 422

    # 2. Create custom role with Studio permission modules -> infers layers automatically
    res_create = client.post(
        "/api/v1/org-admin/roles",
        headers=t1_headers,
        json={
            "name": "Agent Specialist",
            "description": "Authors Studio agents and reviews execution traces.",
            "permissions": ["agent:read", "agent:create", "agent:update", "knowledge:read", "audit:read"],
        },
    )
    assert res_create.status_code == 201
    role_obj = res_create.json()["role"]
    assert role_obj["role"] == "Agent Specialist"
    assert role_obj["is_system"] is False
    assert set(role_obj["layers"]) == {"LAYER_1", "LAYER_2", "LAYER_3", "OBSERVABILITY"}

    # 3. Tenant B cannot see Tenant A's custom role
    t2_roles = client.get("/api/v1/org-admin/roles", headers=t2_headers).json()["items"]
    assert all(r["role"] != "Agent Specialist" for r in t2_roles)

    # 4. Assign custom role to a newly created employee in Tenant A
    res_user = client.post(
        "/api/v1/org-admin/users",
        headers=t1_headers,
        json={
            "email": "spec@alpha.io",
            "first_name": "Alex",
            "last_name": "Chen",
            "roles": ["Agent Specialist"],
            "allowed_layers": ["LAYER_1", "LAYER_3", "OBSERVABILITY"],
        },
    )
    assert res_user.status_code == 201
    user_id = res_user.json()["user"]["id"]
    assert res_user.json()["user"]["roles"] == ["Agent Specialist"]

    # Unknown custom role rejected (422)
    res_unknown_role = client.post(
        "/api/v1/org-admin/users",
        headers=t1_headers,
        json={
            "email": "nobody@alpha.io",
            "first_name": "No",
            "last_name": "Body",
            "roles": ["NonExistentCustomRole"],
            "allowed_layers": ["LAYER_1"],
        },
    )
    assert res_unknown_role.status_code == 422

    # 5. Deleting a role while assigned to an employee returns 409 Conflict
    res_del_in_use = client.delete("/api/v1/org-admin/roles/Agent%20Specialist", headers=t1_headers)
    assert res_del_in_use.status_code == 409

    # 6. Reassign employee to VIEWER, then delete custom role succeeds
    res_patch_u = client.patch(
        f"/api/v1/org-admin/users/{user_id}",
        headers=t1_headers,
        json={"roles": ["VIEWER"]},
    )
    assert res_patch_u.status_code == 200
    res_del_ok = client.delete("/api/v1/org-admin/roles/Agent%20Specialist", headers=t1_headers)
    assert res_del_ok.status_code == 200
    assert res_del_ok.json()["deleted"] is True


def test_five_layer_crudx_catalog_and_runtime_permission_resolution() -> None:
    priv_pem, pub_pem = _rsa_pair()
    app = create_app(jwt_public_key=pub_pem)
    client = TestClient(app)

    super_tok = _make_jwt(priv_pem, "super-1", "jti-s2", ["SUPER_ADMIN"])
    res_t = client.post(
        "/api/v1/admin/tenants",
        headers={"Authorization": f"Bearer {super_tok}"},
        json={
            "name": "Gamma Org",
            "slug": "gamma-crudx",
            "root_admin_name": "Gina",
            "root_admin_email": "gina@gamma.io",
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
    assert res_t.status_code == 201
    tenant_id = res_t.json()["tenant"]["id"]
    admin_headers = {"Authorization": f"Bearer {_make_jwt(priv_pem, 'admin-g', 'jti-ag', ['TENANT_ADMIN'], tenant_id)}"}

    # 1. Verify /permissions-catalog returns all 5 layers + Observability with CRUDX structure
    cat_res = client.get("/api/v1/org-admin/permissions-catalog", headers=admin_headers)
    assert cat_res.status_code == 200
    layers_meta = cat_res.json()["layers"]
    assert [l["layer_code"] for l in layers_meta] == [
        "LAYER_1",
        "LAYER_2",
        "LAYER_3",
        "LAYER_4",
        "LAYER_5",
        "OBSERVABILITY",
    ]
    assert all(l["licensed"] is True for l in layers_meta)
    assert any(m["id"] == "l1_portal" for m in layers_meta[0]["modules"])

    # 2. Create a cross-layer CRUDX custom role across L1, L2, L4, L5
    role_res = client.post(
        "/api/v1/org-admin/roles",
        headers=admin_headers,
        json={
            "name": "BI Exec Approver",
            "description": "Reads L1 Launchpad, runs L2 Discovery, starts L4 runs, approves L5 tasks.",
            "permissions": [
                "portal:read",
                "portal:execute",
                "knowledge:read",
                "discovery:execute",
                "execution:start",
                "execution:approve",
                "presentation:dashboards:read",
            ],
        },
    )
    assert role_res.status_code == 201
    role_obj = role_res.json()["role"]
    assert set(role_obj["layers"]) == {"LAYER_1", "LAYER_2", "LAYER_4", "LAYER_5"}

    # 3. Provision employee with this custom role and verify /auth/me + /edge/authorize emit resolved permissions
    member_tok = _make_jwt(
        priv_pem,
        "emp-1",
        "jti-emp1",
        ["BI Exec Approver"],
        tenant_id=tenant_id,
    )
    # Include allowed_layers claim by signing JWT with allowed_layers via helper payload
    now = datetime.now(timezone.utc)
    member_tok = jwt.encode(
        {
            "sub": "emp-1",
            "jti": "jti-emp1",
            "roles": ["BI Exec Approver"],
            "tenant_id": tenant_id,
            "allowed_layers": ["LAYER_1", "LAYER_2", "LAYER_4", "LAYER_5"],
            "iat": now,
            "exp": now + timedelta(minutes=15),
        },
        priv_pem,
        algorithm="RS256",
    )
    member_headers = {"Authorization": f"Bearer {member_tok}"}

    me_res = client.get("/api/v1/auth/me", headers=member_headers)
    assert me_res.status_code == 200
    me_body = me_res.json()
    assert "discovery:execute" in me_body["permissions"]
    assert "execution:approve" in me_body["permissions"]
    assert "portal:execute" in me_body["permissions"]

    edge_res = client.get("/api/v1/edge/authorize?layer=LAYER_2", headers=member_headers)
    assert edge_res.status_code == 200
    assert "discovery:execute" in edge_res.json()["permissions"]
    assert "discovery:execute" in edge_res.headers.get("X-AgentoNex-Permissions", "")
    assert "execution:approve" in edge_res.headers.get("X-AgentoNex-Permissions", "")


def test_role_wizard_resource_scopes_and_catalog() -> None:
    """Verify /resources-catalog, base_role inheritance, and resource_scopes propagation to /me & /edge."""
    priv_pem, pub_pem = _rsa_pair()
    app = create_app(jwt_public_key=pub_pem, database_url="", redis_url="")
    client = TestClient(app)

    super_tok = _make_jwt(priv_pem, "sa-scope", "jti-sa-scope", ["SUPER_ADMIN"])
    t_res = client.post(
        "/api/v1/admin/tenants",
        headers={"Authorization": f"Bearer {super_tok}"},
        json={
            "name": "Scoped Org",
            "slug": "scoped-org",
            "root_admin_name": "Admin",
            "root_admin_email": "admin@scoped.io",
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
    assert t_res.status_code == 201
    tenant_id = t_res.json()["tenant"]["id"]
    admin_headers = {"Authorization": f"Bearer {_make_jwt(priv_pem, 'ta-1', 'jti-ta1', ['TENANT_ADMIN'], tenant_id)}"}

    # 1. Resource catalog returns Layer 2-5 structure safely even when BI/Studio are offline
    cat_res = client.get("/api/v1/org-admin/resources-catalog", headers=admin_headers)
    assert cat_res.status_code == 200
    cat_body = cat_res.json()
    assert "LAYER_2" in cat_body["resources"]
    assert "LAYER_3" in cat_body["resources"]
    assert len(cat_body["resources"]["LAYER_3"]["modules"]) >= 4
    assert len(cat_body["resources"]["LAYER_4"]["environments"]) == 3

    # 2. Create custom role with base_role + scoped workflows, projects, KBs, tools & use cases
    create_res = client.post(
        "/api/v1/org-admin/roles",
        headers=admin_headers,
        json={
            "name": "Finance Flow Builder",
            "description": "Scoped to Finance KB, Invoice Use Case, and AP Workflow.",
            "base_role": "AGENT_DEVELOPER",
            "permissions": ["knowledge:read", "opportunity:read", "project:read", "workflow:create", "workflow:execute", "tool:read"],
            "allowed_layers": ["LAYER_1", "LAYER_2", "LAYER_3", "LAYER_4"],
            "resource_scopes": {
                "LAYER_2": {
                    "knowledge_bases": {"mode": "SELECTED", "ids": ["kb_finance_sops"]},
                    "use_cases": {"mode": "SELECTED", "ids": ["uc_invoice_ocr"]},
                },
                "LAYER_3": {
                    "projects": {"mode": "SELECTED", "ids": ["proj_finance"]},
                    "workflows": {"mode": "SELECTED", "ids": ["wf_ap_approval"]},
                    "tools": {"mode": "SELECTED", "ids": ["tool_sap_rfc"]},
                    "modules": {"mode": "SELECTED", "ids": ["l3_agents", "l3_workflows"]},
                },
                "LAYER_4": {
                    "workflows": {"mode": "SELECTED", "ids": ["wf_ap_approval"]},
                    "environments": {"mode": "SELECTED", "ids": ["staging"]},
                },
            },
        },
    )
    assert create_res.status_code == 201
    created_role = create_res.json()["role"]
    assert created_role["base_role"] == "AGENT_DEVELOPER"
    assert created_role["resource_scopes"]["LAYER_3"]["workflows"]["ids"] == ["wf_ap_approval"]

    # 3. Update existing custom role scopes
    patch_res = client.patch(
        "/api/v1/org-admin/roles/Finance Flow Builder",
        headers=admin_headers,
        json={
            "resource_scopes": {
                "LAYER_3": {
                    "projects": {"mode": "SELECTED", "ids": ["proj_finance"]},
                    "workflows": {"mode": "SELECTED", "ids": ["wf_ap_approval", "wf_gl_recon"]},
                },
            }
        },
    )
    assert patch_res.status_code == 200
    assert patch_res.json()["role"]["resource_scopes"]["LAYER_3"]["workflows"]["ids"] == ["wf_ap_approval", "wf_gl_recon"]

    # 4. Member assigned this role receives resource_scopes in /auth/me & /edge/authorize
    now = datetime.now(timezone.utc)
    member_tok = jwt.encode(
        {
            "sub": "emp-scoped",
            "jti": "jti-emp-scoped",
            "roles": ["Finance Flow Builder"],
            "tenant_id": tenant_id,
            "allowed_layers": ["LAYER_1", "LAYER_2", "LAYER_3", "LAYER_4"],
            "iat": now,
            "exp": now + timedelta(minutes=15),
        },
        priv_pem,
        algorithm="RS256",
    )
    member_headers = {"Authorization": f"Bearer {member_tok}"}

    me_res = client.get("/api/v1/auth/me", headers=member_headers)
    assert me_res.status_code == 200
    assert me_res.json()["resource_scopes"]["LAYER_3"]["workflows"]["ids"] == ["wf_ap_approval", "wf_gl_recon"]

    edge_res = client.get("/api/v1/edge/authorize?layer=LAYER_3", headers=member_headers)
    assert edge_res.status_code == 200
    assert edge_res.json()["resource_scopes"]["LAYER_3"]["projects"]["ids"] == ["proj_finance"]
    assert "wf_gl_recon" in edge_res.headers.get("X-AgentoNex-Resource-Scopes", "")


def test_cross_org_isolation_for_roles_scopes_and_catalog() -> None:
    """Verify Org A's roles, resource_scopes, and catalog never leak into Org B on switch-tenant."""
    priv_pem, pub_pem = _rsa_pair()
    app = create_app(jwt_public_key=pub_pem, database_url="", redis_url="")
    client = TestClient(app)

    super_tok = _make_jwt(priv_pem, "sa-iso", "jti-sa-iso", ["SUPER_ADMIN"])
    res_a = client.post(
        "/api/v1/admin/tenants",
        headers={"Authorization": f"Bearer {super_tok}"},
        json={
            "name": "Org Alpha",
            "slug": "org-alpha-iso",
            "root_admin_name": "Alice",
            "root_admin_email": "alice@alpha.io",
            "layers": {"layer_1_portal": True, "layer_2_bi": True, "layer_3_studio": True},
        },
    )
    res_b = client.post(
        "/api/v1/admin/tenants",
        headers={"Authorization": f"Bearer {super_tok}"},
        json={
            "name": "Org Beta",
            "slug": "org-beta-iso",
            "root_admin_name": "Bob",
            "root_admin_email": "bob@beta.io",
            "layers": {"layer_1_portal": True},
        },
    )
    assert res_a.status_code == 201 and res_b.status_code == 201
    tid_a = res_a.json()["tenant"]["id"]
    tid_b = res_b.json()["tenant"]["id"]

    headers_a = {"Authorization": f"Bearer {_make_jwt(priv_pem, 'ta-a', 'jti-ta-a', ['TENANT_ADMIN'], tid_a)}"}
    headers_b = {"Authorization": f"Bearer {_make_jwt(priv_pem, 'ta-b', 'jti-ta-b', ['TENANT_ADMIN'], tid_b)}"}

    # Create scoped role in Org A only
    r_role = client.post(
        "/api/v1/org-admin/roles",
        headers=headers_a,
        json={
            "name": "Alpha Scoped Role",
            "permissions": ["knowledge:read", "workflow:execute"],
            "allowed_layers": ["LAYER_1", "LAYER_2", "LAYER_3"],
            "resource_scopes": {
                "LAYER_2": {"knowledge_bases": {"mode": "SELECTED", "ids": ["kb_alpha_only"]}},
                "LAYER_3": {"workflows": {"mode": "SELECTED", "ids": ["wf_alpha_only"]}},
            },
        },
    )
    assert r_role.status_code == 201

    # Provision the SAME email in Org A (with Alpha Scoped Role) and Org B (with VIEWER)
    assert client.post(
        "/api/v1/org-admin/users",
        headers=headers_a,
        json={
            "email": "priya@shared.io",
            "first_name": "Priya",
            "last_name": "V",
            "roles": ["Alpha Scoped Role"],
            "allowed_layers": ["LAYER_1", "LAYER_2", "LAYER_3"],
        },
    ).status_code == 201
    assert client.post(
        "/api/v1/org-admin/users",
        headers=headers_b,
        json={
            "email": "priya@shared.io",
            "first_name": "Priya",
            "last_name": "V",
            "roles": ["VIEWER"],
            "allowed_layers": ["LAYER_1"],
        },
    ).status_code == 201

    now = datetime.now(timezone.utc)
    priya_tok = jwt.encode(
        {
            "sub": "priya-sub",
            "email": "priya@shared.io",
            "email_verified": True,
            "jti": "jti-priya-iso",
            "roles": ["Alpha Scoped Role"],
            "tenant_id": tid_a,
            "allowed_layers": ["LAYER_1", "LAYER_2", "LAYER_3"],
            "iat": now,
            "exp": now + timedelta(minutes=15),
        },
        priv_pem,
        algorithm="RS256",
    )
    priya_headers = {"Authorization": f"Bearer {priya_tok}"}

    # 1. On Org A: sees Alpha Scoped Role + kb_alpha_only + wf_alpha_only
    me_a = client.get("/api/v1/auth/me", headers=priya_headers)
    assert me_a.status_code == 200
    assert me_a.json()["tenant_id"] == tid_a
    assert me_a.json()["resource_scopes"]["LAYER_2"]["knowledge_bases"]["ids"] == ["kb_alpha_only"]

    # 2. Switch to Org B: ZERO Org A permissions or resource_scopes leak
    sw_b = client.post("/api/v1/auth/switch-tenant", headers=priya_headers, json={"tenant_id": tid_b})
    assert sw_b.status_code == 200
    sw_body = sw_b.json()
    assert sw_body["tenant_id"] == tid_b
    assert sw_body["raw_roles"] == ["VIEWER"]
    assert sw_body["allowed_layers"] == ["LAYER_1"]
    assert sw_body["resource_scopes"] == {}
    assert "workflow:execute" not in sw_body["permissions"]

    # 3. Org B's role list does not contain Org A's role
    roles_b = client.get("/api/v1/org-admin/roles", headers=headers_b).json()["items"]
    assert all(r["role"] != "Alpha Scoped Role" for r in roles_b)


def test_duplicate_role_assigned_users_and_item_crudx() -> None:
    priv_pem, pub_pem = _rsa_pair()
    app = create_app(jwt_public_key=pub_pem, database_url="", redis_url="")
    client = TestClient(app)

    super_tok = _make_jwt(priv_pem, "sa-dup", "jti-sa-dup", ["SUPER_ADMIN"])
    res_org = client.post(
        "/api/v1/admin/tenants",
        headers={"Authorization": f"Bearer {super_tok}"},
        json={
            "name": "Delta Org",
            "slug": "delta-org",
            "root_admin_name": "Delta Admin",
            "root_admin_email": "admin@delta.io",
            "layers": {"layer_1_portal": True, "layer_2_bi": True, "layer_3_studio": True},
        },
    )
    assert res_org.status_code == 201
    tid = res_org.json()["tenant"]["id"]
    headers = {"Authorization": f"Bearer {_make_jwt(priv_pem, 'ta-delta', 'jti-ta-delta', ['TENANT_ADMIN'], tid)}"}

    # 1. Create a role with per-resource item_crudx
    r_create = client.post(
        "/api/v1/org-admin/roles",
        headers=headers,
        json={
            "name": "KB Scoped Editor",
            "description": "Per-resource CRUDX test",
            "permissions": ["knowledge:read", "knowledge:update"],
            "allowed_layers": ["LAYER_1", "LAYER_2"],
            "resource_scopes": {
                "LAYER_2": {
                    "knowledge_bases": {
                        "mode": "SELECTED",
                        "ids": ["kb-1", "kb-2"],
                        "item_crudx": {"kb-1": ["R", "U"], "kb-2": ["R"]},
                    }
                }
            },
        },
    )
    assert r_create.status_code == 201
    role_data = r_create.json()["role"]
    assert role_data["resource_scopes"]["LAYER_2"]["knowledge_bases"]["item_crudx"] == {
        "kb-1": ["R", "U"],
        "kb-2": ["R"],
    }

    # 2. Duplicate the role
    r_dup = client.post(
        "/api/v1/org-admin/roles/KB Scoped Editor/duplicate",
        headers=headers,
        json={"new_name": "KB Scoped Editor Copy"},
    )
    assert r_dup.status_code == 201
    dup_role = r_dup.json()["role"]
    assert dup_role["role"] == "KB Scoped Editor Copy"
    assert dup_role["permissions"] == ["knowledge:read", "knowledge:update"]
    assert dup_role["resource_scopes"]["LAYER_2"]["knowledge_bases"]["item_crudx"]["kb-1"] == ["R", "U"]

    # 3. Assign the duplicated role to a user and verify /roles/{name}/users & delete dependency check
    r_user = client.post(
        "/api/v1/org-admin/users",
        headers=headers,
        json={
            "email": "kb.editor@delta.io",
            "first_name": "KB",
            "last_name": "Editor",
            "roles": ["KB Scoped Editor Copy"],
            "allowed_layers": ["LAYER_1", "LAYER_2"],
        },
    )
    assert r_user.status_code == 201

    r_users = client.get("/api/v1/org-admin/roles/KB Scoped Editor Copy/users", headers=headers)
    assert r_users.status_code == 200
    assert r_users.json()["total"] == 1
    assert r_users.json()["items"][0]["email"] == "kb.editor@delta.io"

    # 4. Deleting a role while assigned must return 409 Conflict
    r_del_blocked = client.delete("/api/v1/org-admin/roles/KB Scoped Editor Copy", headers=headers)
    assert r_del_blocked.status_code == 409


def test_custom_role_rejects_wildcards_and_duplicate_expands_them() -> None:
    """Anti-escalation: custom roles hold only concrete codes; copying a built-in expands its wildcards."""
    priv_pem, pub_pem = _rsa_pair()
    client = TestClient(create_app(jwt_public_key=pub_pem))
    super_tok = _make_jwt(priv_pem, "super-w", "jti-sw", ["SUPER_ADMIN"])
    tid = client.post(
        "/api/v1/admin/tenants",
        headers={"Authorization": f"Bearer {super_tok}"},
        json={
            "name": "Wild Org",
            "slug": "wild-org-roles",
            "root_admin_name": "Wanda",
            "root_admin_email": "wanda@wild.io",
            "layers": {"layer_1_portal": True, "layer_2_bi": True, "layer_3_studio": True},
        },
    ).json()["tenant"]["id"]
    headers = {"Authorization": f"Bearer {_make_jwt(priv_pem, 'w-1', 'jti-w1', ['TENANT_ADMIN'], tid)}"}

    for bad in (["*:delete"], ["knowledge:*"], ["*:*"], ["knowledge:read", "agent:*"]):
        res = client.post("/api/v1/org-admin/roles", headers=headers, json={"name": "Wild Role", "permissions": bad})
        assert res.status_code == 422, bad

    ok = client.post("/api/v1/org-admin/roles", headers=headers, json={"name": "Reader", "permissions": ["knowledge:read"]})
    assert ok.status_code == 201
    res_patch = client.patch("/api/v1/org-admin/roles/Reader", headers=headers, json={"permissions": ["knowledge:*"]})
    assert res_patch.status_code == 422

    res_dup = client.post(
        "/api/v1/org-admin/roles/AGENT_DEVELOPER/duplicate", headers=headers, json={"new_name": "Dev Copy"}
    )
    assert res_dup.status_code == 201, res_dup.text
    perms = res_dup.json()["role"]["permissions"]
    assert perms and all("*" not in p and not p.startswith("platform:") for p in perms)


def test_duplicating_a_role_under_a_reserved_name_is_a_clean_422_not_a_server_error() -> None:
    from test_effective_permissions import _setup
    _, client, _, _, admin_a, _ = _setup()
    assert client.post("/api/v1/org-admin/roles", headers=admin_a, json={"name": "Source Role", "permissions": ["project:read"], "allowed_layers": ["LAYER_2"]}).status_code == 201
    res = client.post("/api/v1/org-admin/roles/Source Role/duplicate", headers=admin_a, json={"new_name": "TENANT_ADMIN"})
    assert res.status_code == 422 and "reserved" in str(res.json()["detail"]).lower()


def test_a_selected_scope_with_no_items_and_unknown_codes_are_refused() -> None:
    from test_effective_permissions import _setup
    _, client, _, _, admin_a, _ = _setup()
    post = lambda **kw: client.post("/api/v1/org-admin/roles", headers=admin_a, json={"permissions": ["project:read"], "allowed_layers": ["LAYER_2"], **kw})
    empty = post(name="Empty Sel", resource_scopes={"LAYER_2": {"projects": {"mode": "SELECTED", "ids": []}}})
    assert empty.status_code == 422 and "at least one item" in str(empty.json()["detail"])
    assert post(name="Some Sel", resource_scopes={"LAYER_2": {"projects": {"mode": "SELECTED", "ids": ["p1"]}}}).status_code == 201
    typo = post(name="Typo Role", permissions=["porject:update"])
    assert typo.status_code == 422 and "porject:update" in str(typo.json()["detail"])


def test_split_role_by_layer_keeps_original_and_makes_one_role_per_layer(monkeypatch) -> None:
    monkeypatch.delenv("ALLOW_MULTI_LAYER_CUSTOM_ROLES", raising=False)
    priv_pem, pub_pem = _rsa_pair()
    client = TestClient(create_app(jwt_public_key=pub_pem))
    super_tok = _make_jwt(priv_pem, "super-1", "jti-s9", ["SUPER_ADMIN"])
    res = client.post(
        "/api/v1/admin/tenants",
        headers={"Authorization": f"Bearer {super_tok}"},
        json={
            "name": "Split Org", "slug": "split-org-roles", "root_admin_name": "Sam", "root_admin_email": "sam@split.io",
            "layers": {"layer_1_portal": True, "layer_2_bi": True, "layer_3_studio": True, "layer_4_execution": True,
                       "layer_5_presentation": True, "observability_enabled": True},
        },
    )
    assert res.status_code == 201
    tid = res.json()["tenant"]["id"]
    h = {"Authorization": f"Bearer {_make_jwt(priv_pem, 's-1', 'jti-s91', ['TENANT_ADMIN'], tid)}"}

    split = client.post("/api/v1/org-admin/roles/AGENT_DEVELOPER/split-by-layer", headers=h)
    assert split.status_code == 201, split.text
    body = split.json()
    assert body["source"] == "AGENT_DEVELOPER"
    assert body["created"], body
    roles = {r["role"]: r for r in client.get("/api/v1/org-admin/roles", headers=h).json()["items"]}
    assert "AGENT_DEVELOPER" in roles and roles["AGENT_DEVELOPER"]["is_system"] is True  # the original stays
    original_perms = set(roles["AGENT_DEVELOPER"]["editable_permissions"])
    union: set[str] = set()
    for made in body["created"]:
        r = roles[made["role"]]
        assert r["is_system"] is False
        assert r["layers"] == [made["layer"]]  # exactly one layer each
        assert set(r["permissions"]) <= original_perms  # never more than the original
        union |= set(r["permissions"])
    assert union  # something was carried over

    again = client.post("/api/v1/org-admin/roles/AGENT_DEVELOPER/split-by-layer", headers=h).json()
    assert again["created"] == [] and again["skipped"]  # nothing is created twice

    assert client.post("/api/v1/org-admin/roles/NO_SUCH_ROLE/split-by-layer", headers=h).status_code == 404
    single = body["created"][0]["role"]
    assert client.post(f"/api/v1/org-admin/roles/{single}/split-by-layer", headers=h).status_code == 409
    member = {"Authorization": f"Bearer {_make_jwt(priv_pem, 'v-1', 'jti-s92', ['VIEWER'], tid)}"}
    assert client.post("/api/v1/org-admin/roles/AGENT_DEVELOPER/split-by-layer", headers=member).status_code == 403
