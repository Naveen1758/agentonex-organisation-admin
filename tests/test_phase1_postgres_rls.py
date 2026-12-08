"""Phase 1 tests: PostgreSQL 15/16 schema, non-superuser NOBYPASSRLS enforcement, and Redis blacklist."""
from __future__ import annotations

import os
import uuid
from datetime import datetime, timedelta, timezone

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.exc import IntegrityError, ProgrammingError

from agentonex_platform_api.db.database import (
    DEFAULT_ADMIN_DB_URL,
    DEFAULT_APP_DB_URL,
    MIGRATIONS_DIR,
    apply_migrations,
    create_app_engine,
    scoped_rls_connection,
    split_sql_statements,
)
from agentonex_platform_api.db.repositories import PostgresAuditLedger
from agentonex_platform_api.main import create_app
from agentonex_platform_api.security.redis_blacklist import RedisBlacklistStore


def test_split_sql_statements_handles_all_phase1_migrations() -> None:
    for sql_name in ("001_base_schema.sql", "002_org_admin_schema.sql", "003_rls_app_role.sql"):
        sql_path = MIGRATIONS_DIR / sql_name
        assert sql_path.exists(), f"Missing migration {sql_name}"
        stmts = split_sql_statements(sql_path.read_text(encoding="utf-8"))
        assert len(stmts) >= 2


def test_malformed_tenant_id_rejected_403() -> None:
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

    app = create_app(jwt_public_key=pub_pem)
    client = TestClient(app)
    now = datetime.now(timezone.utc)
    bad_tok = jwt.encode(
        {
            "sub": "admin-bad",
            "jti": "jti-bad-uuid",
            "roles": ["TENANT_ADMIN"],
            "tenant_id": "not-a-valid-uuid",
            "iat": now,
            "exp": now + timedelta(minutes=15),
        },
        priv_pem,
        algorithm="RS256",
    )
    res = client.get("/api/v1/org-admin/users", headers={"Authorization": f"Bearer {bad_tok}"})
    assert res.status_code == 403
    assert "malformed" in res.json()["detail"].lower()


@pytest.mark.skipif(
    os.getenv("AGENTONEX_RUN_PG_TESTS") != "1",
    reason="Set AGENTONEX_RUN_PG_TESTS=1 to verify live Postgres :5432 RLS & Redis :6379",
)
def test_live_postgres_rls_isolation_and_constraints() -> None:
    admin_url = os.getenv(
        "PLATFORM_TEST_ADMIN_DATABASE_URL",
        "postgresql+psycopg://agento:password@localhost:5432/agentonex_platform_admin_test",
    )
    app_url = os.getenv(
        "PLATFORM_TEST_DATABASE_URL",
        "postgresql+psycopg://agx_app_user:agx_app_secret@localhost:5432/agentonex_platform_admin_test",
    )

    # 1. Verify migrations apply idempotently
    first_run = apply_migrations(admin_url)
    second_run = apply_migrations(admin_url)
    assert {"001_base_schema.sql", "002_org_admin_schema.sql", "003_rls_app_role.sql"}.issubset(set(first_run))
    assert second_run == first_run

    app_engine = create_app_engine(app_url)
    admin_engine = create_engine(admin_url, pool_pre_ping=True)

    t_a = str(uuid.uuid4())
    t_b = str(uuid.uuid4())
    u_a = str(uuid.uuid4())

    try:
        # 2. Verify agx_app_user is non-superuser and NOBYPASSRLS
        with app_engine.connect() as conn:
            role_row = conn.execute(
                text("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = 'agx_app_user'")
            ).one()
            assert role_row[0] is False
            assert role_row[1] is False

        # 3. Seed two test organisations as admin
        with scoped_rls_connection(admin_engine, role="SUPER_ADMIN") as conn:
            conn.execute(
                text("INSERT INTO tenants (id, name, slug) VALUES (:id, :name, :slug)"),
                [
                    {"id": t_a, "name": "Test Tenant A", "slug": f"rls-a-{t_a[:8]}"},
                    {"id": t_b, "name": "Test Tenant B", "slug": f"rls-b-{t_b[:8]}"},
                ],
            )
            conn.execute(
                text(
                    "INSERT INTO tenant_layer_permissions (tenant_id, layer_1_portal, layer_2_bi) "
                    "VALUES (:t_a, true, true), (:t_b, true, false)"
                ),
                {"t_a": t_a, "t_b": t_b},
            )

        # 4. Under tenant A scope (agx_app_user), writing Tenant A succeeds
        with scoped_rls_connection(app_engine, role="TENANT_ADMIN", tenant_id=t_a) as conn:
            conn.execute(
                text(
                    "INSERT INTO tenant_users (id, tenant_id, email, first_name, last_name) "
                    "VALUES (:id, :tid, 'alice@a.test', 'Alice', 'A')"
                ),
                {"id": u_a, "tid": t_a},
            )
            conn.execute(
                text(
                    "INSERT INTO user_role_assignments (tenant_id, user_id, role_name) "
                    "VALUES (:tid, :uid, 'BI_VALIDATOR')"
                ),
                {"tid": t_a, "uid": u_a},
            )

        # 5. Cross-tenant INSERT blocked by PostgreSQL WITH CHECK RLS policy
        with pytest.raises(ProgrammingError):
            with scoped_rls_connection(app_engine, role="TENANT_ADMIN", tenant_id=t_a) as conn:
                conn.execute(
                    text(
                        "INSERT INTO tenant_users (id, tenant_id, email, first_name, last_name) "
                        "VALUES (:id, :tid, 'hacker@b.test', 'Bad', 'Write')"
                    ),
                    {"id": str(uuid.uuid4()), "tid": t_b},
                )

        # 6. Escalating to SUPER_ADMIN in user_role_assignments blocked by DB CHECK constraint
        with pytest.raises(IntegrityError):
            with scoped_rls_connection(app_engine, role="TENANT_ADMIN", tenant_id=t_a) as conn:
                conn.execute(
                    text(
                        "INSERT INTO user_role_assignments (tenant_id, user_id, role_name) "
                        "VALUES (:tid, :uid, 'SUPER_ADMIN')"
                    ),
                    {"tid": t_a, "uid": u_a},
                )

        # 7. Under tenant B scope, Tenant A users/roles/layers are completely invisible (0 rows)
        with scoped_rls_connection(app_engine, role="TENANT_ADMIN", tenant_id=t_b) as conn:
            seen_users = conn.execute(text("SELECT count(*) FROM tenant_users")).scalar()
            seen_roles = conn.execute(text("SELECT count(*) FROM user_role_assignments")).scalar()
            assert seen_users == 0
            assert seen_roles == 0

        # 8. Test PostgresAuditLedger append + healthz in postgres mode
        ledger = PostgresAuditLedger(app_engine)
        rec = ledger.append(
            actor_id="phase1-verifier",
            action="PHASE1_RLS_VERIFIED",
            payload={"tenant": t_a},
            tenant_id=t_a,
        )
        assert len(rec.record_hash) == 64
        tenant_logs = ledger.list_for_tenant(t_a)
        assert any(row["action"] == "PHASE1_RLS_VERIFIED" for row in tenant_logs)

        app = create_app(database_url=app_url, redis_url="redis://localhost:6379/0")
        health = TestClient(app).get("/healthz").json()
        assert health["db_mode"] == "postgresql-rls"
        assert health["blacklist_mode"] == "redis"

    finally:
        # Clean up test records using admin session (note: audit_ledger rows are immutable trigger-protected,
        # so delete only child user/role tables and leave/avoid FK restriction on tenant if audit rows exist)
        with scoped_rls_connection(admin_engine, role="SUPER_ADMIN") as conn:
            conn.execute(text("DELETE FROM user_role_assignments WHERE tenant_id IN (:a, :b)"), {"a": t_a, "b": t_b})
            conn.execute(text("DELETE FROM tenant_users WHERE tenant_id IN (:a, :b)"), {"a": t_a, "b": t_b})
            conn.execute(text("DELETE FROM tenant_layer_permissions WHERE tenant_id IN (:a, :b)"), {"a": t_a, "b": t_b})
            conn.execute(text("DELETE FROM tenants WHERE id = :b"), {"b": t_b})
        app_engine.dispose()
        admin_engine.dispose()


@pytest.mark.skipif(
    os.getenv("AGENTONEX_RUN_PG_TESTS") != "1",
    reason="Set AGENTONEX_RUN_PG_TESTS=1 to verify live Redis :6379 blacklist",
)
def test_live_redis_blacklist_store() -> None:
    store = RedisBlacklistStore(os.getenv("PLATFORM_REDIS_URL", "redis://localhost:6379/0"))
    jti = f"test-jti-{uuid.uuid4()}"
    uid = f"test-uid-{uuid.uuid4()}"

    assert store.is_token_revoked(jti) is False
    store.revoke_token(jti, ttl_seconds=30)
    assert store.is_token_revoked(jti) is True

    assert store.is_user_suspended(uid) is False
    store.suspend_user(uid)
    assert store.is_user_suspended(uid) is True
    store.unsuspend_user(uid)
    assert store.is_user_suspended(uid) is False
