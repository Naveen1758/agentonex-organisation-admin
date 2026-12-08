"""Automatic Langfuse organisation, project, API key, and Keycloak user sync."""
from __future__ import annotations

import hashlib
import os
import secrets
import uuid
from pathlib import Path
from typing import Any

import bcrypt
import httpx
import psycopg


def _load_platform_env_var(key: str) -> str:
    """Read a variable from process env, falling back to AgentoNex_Infra/platform/.env."""
    val = os.getenv(key, "").strip()
    if val:
        return val
    # Walk up from src/agentonex_platform_api/integrations/langfuse_sync.py -> workspace root
    here = Path(__file__).resolve()
    for parent in here.parents:
        candidate = parent / "AgentoNex_Infra" / "platform" / ".env"
        if candidate.is_file():
            for line in candidate.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                if k.strip() == key:
                    return v.strip().strip('"').strip("'")
            break
    return ""


def _langfuse_base_url() -> str:
    raw = os.getenv("OBSERVABILITY_BASE_URL") or os.getenv("LANGFUSE_BASE_URL") or "http://localhost:3030"
    return raw.strip().rstrip("/")


def _langfuse_db_dsn() -> str:
    return (
        os.getenv("LANGFUSE_DATABASE_URL")
        or os.getenv("LANGFUSE_SERVER_DATABASE_URL")
        or "postgresql://agento:password@localhost:5432/langfuse"
    ).strip()


def _agento_db_dsn() -> str:
    raw = (
        os.getenv("AGENTO_DATABASE_URL")
        or "postgresql://agento:password@localhost:5432/agento"
    ).strip()
    return raw.replace("postgresql+asyncpg://", "postgresql://").replace("postgresql+psycopg://", "postgresql://")


def _langfuse_salt() -> str:
    return _load_platform_env_var("LANGFUSE_SALT") or "local-langfuse-salt-change-me"


def _fast_hash_secret_key(secret_key: str, salt: str) -> str:
    salt_sha = hashlib.sha256(salt.encode("utf-8")).hexdigest()
    return hashlib.sha256((secret_key + salt_sha).encode("utf-8")).hexdigest()


def _display_secret_key(secret_key: str) -> str:
    return f"sk-lf-...{secret_key[-4:]}"


def _map_org_role(roles: list[str] | tuple[str, ...]) -> str:
    upper = {str(r).upper() for r in roles}
    if "TENANT_ADMIN" in upper or "OWNER" in upper or "SUPER_ADMIN" in upper:
        return "OWNER"
    if upper & {"AGENT_DEVELOPER", "OPERATOR", "PUBLISHER", "BI_VALIDATOR"}:
        return "ADMIN"
    return "MEMBER"


def _check_langfuse_health(base_url: str) -> tuple[bool, str | None]:
    try:
        with httpx.Client(timeout=2.0) as client:
            resp = client.get(f"{base_url}/api/public/health")
            if resp.status_code == 200:
                data = resp.json()
                return True, str(data.get("version") or "2.x")
    except Exception:
        pass
    return False, None


def _fetch_agento_projects(tenant_id: str) -> list[dict[str, str]]:
    try:
        with psycopg.connect(_agento_db_dsn(), connect_timeout=2) as conn:
            rows = conn.execute(
                "SELECT id::text, name FROM projects "
                "WHERE tenant_id = %s AND deleted_at IS NULL "
                "ORDER BY created_at ASC LIMIT 100",
                (tenant_id,),
            ).fetchall()
            return [{"id": str(r[0]), "name": str(r[1])} for r in rows]
    except Exception:
        return []


def sync_tenant_to_langfuse(
    *,
    tenant_id: str,
    tenant_name: str,
    members: list[dict[str, Any]] | None = None,
    user_passwords: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Ensure the tenant's organisation, projects, API keys, and users exist in Langfuse."""
    base_url = _langfuse_base_url()
    healthy, version = _check_langfuse_health(base_url)
    passwords_by_email = {k.strip().lower(): v for k, v in (user_passwords or {}).items() if v}

    agento_projects = _fetch_agento_projects(tenant_id)
    if not agento_projects:
        agento_projects = [{"id": f"{tenant_id}-default", "name": f"{tenant_name} Default"}]

    synced_projects: list[dict[str, Any]] = []
    synced_members: list[dict[str, Any]] = []
    db_error: str | None = None

    try:
        salt = _langfuse_salt()
        with psycopg.connect(_langfuse_db_dsn(), connect_timeout=3) as conn:
            # 1. Upsert Organisation
            conn.execute(
                """
                INSERT INTO organizations (id, name, created_at, updated_at)
                VALUES (%s, %s, NOW(), NOW())
                ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name, updated_at = NOW()
                """,
                (tenant_id, tenant_name),
            )

            # 2. Upsert Projects + ensure an API key per project
            for proj in agento_projects:
                pid = proj["id"]
                pname = proj["name"]
                conn.execute(
                    """
                    INSERT INTO projects (id, org_id, name, created_at, updated_at)
                    VALUES (%s, %s, %s, NOW(), NOW())
                    ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name, org_id = EXCLUDED.org_id, updated_at = NOW()
                    """,
                    (pid, tenant_id, pname),
                )

                key_row = conn.execute(
                    "SELECT public_key, display_secret_key FROM api_keys WHERE project_id = %s ORDER BY created_at ASC LIMIT 1",
                    (pid,),
                ).fetchone()
                if key_row is None:
                    pk = f"pk-lf-{uuid.uuid4()}"
                    sk = f"sk-lf-{uuid.uuid4()}"
                    hashed_sk = bcrypt.hashpw(sk.encode("utf-8"), bcrypt.gensalt(rounds=10)).decode("utf-8")
                    fast_sk = _fast_hash_secret_key(sk, salt)
                    disp_sk = _display_secret_key(sk)
                    conn.execute(
                        """
                        INSERT INTO api_keys (id, created_at, note, public_key, hashed_secret_key, fast_hashed_secret_key, display_secret_key, project_id)
                        VALUES (%s, NOW(), %s, %s, %s, %s, %s, %s)
                        """,
                        (
                            f"agx_{secrets.token_hex(10)}",
                            "Auto-provisioned by AgentoNex",
                            pk,
                            hashed_sk,
                            fast_sk,
                            disp_sk,
                            pid,
                        ),
                    )
                else:
                    pk, disp_sk = str(key_row[0]), str(key_row[1])

                synced_projects.append(
                    {
                        "id": pid,
                        "name": pname,
                        "public_key": pk,
                        "secret_key_preview": disp_sk,
                        "langfuse_url": f"{base_url}/project/{pid}",
                    }
                )

            # 3. Upsert Users, OrganizationMemberships & ProjectMemberships
            for m in members or []:
                email = str(m.get("email") or "").strip().lower()
                if not email:
                    continue
                display_name = str(m.get("name") or email.split("@")[0]).strip()
                role = _map_org_role(m.get("roles") or [])
                plain_pw = passwords_by_email.get(email)
                pw_hash = (
                    bcrypt.hashpw(plain_pw.encode("utf-8"), bcrypt.gensalt(rounds=10)).decode("utf-8")
                    if plain_pw
                    else None
                )

                user_row = conn.execute(
                    "SELECT id, password FROM users WHERE LOWER(email) = LOWER(%s) LIMIT 1",
                    (email,),
                ).fetchone()
                if user_row is None:
                    uid = f"agx_u_{uuid.uuid4().hex[:16]}"
                    conn.execute(
                        """
                        INSERT INTO users (id, name, email, email_verified, password, admin, created_at, updated_at)
                        VALUES (%s, %s, %s, NOW(), %s, %s, NOW(), NOW())
                        """,
                        (uid, display_name, email, pw_hash, role == "OWNER"),
                    )
                    has_pw = pw_hash is not None
                else:
                    uid = str(user_row[0])
                    has_pw = bool(user_row[1])
                    if pw_hash is not None:
                        conn.execute(
                            "UPDATE users SET name = %s, password = %s, email_verified = COALESCE(email_verified, NOW()), updated_at = NOW() WHERE id = %s",
                            (display_name, pw_hash, uid),
                        )
                        has_pw = True

                org_mem = conn.execute(
                    "SELECT id FROM organization_memberships WHERE org_id = %s AND user_id = %s LIMIT 1",
                    (tenant_id, uid),
                ).fetchone()
                if org_mem is None:
                    org_mem_id = f"agx_om_{uuid.uuid4().hex[:14]}"
                    conn.execute(
                        """
                        INSERT INTO organization_memberships (id, org_id, user_id, role, created_at, updated_at)
                        VALUES (%s, %s, %s, CAST(%s AS "Role"), NOW(), NOW())
                        """,
                        (org_mem_id, tenant_id, uid, role),
                    )
                else:
                    org_mem_id = str(org_mem[0])
                    conn.execute(
                        'UPDATE organization_memberships SET role = CAST(%s AS "Role"), updated_at = NOW() WHERE id = %s',
                        (role, org_mem_id),
                    )

                for proj in synced_projects:
                    conn.execute(
                        """
                        INSERT INTO project_memberships (org_membership_id, project_id, user_id, role, created_at, updated_at)
                        VALUES (%s, %s, %s, CAST(%s AS "Role"), NOW(), NOW())
                        ON CONFLICT (project_id, user_id) DO UPDATE SET role = CAST(%s AS "Role"), updated_at = NOW()
                        """,
                        (org_mem_id, proj["id"], uid, role, role),
                    )

                acct_linked = conn.execute(
                    'SELECT 1 FROM "Account" WHERE user_id = %s AND provider = %s LIMIT 1',
                    (uid, "keycloak"),
                ).fetchone() is not None

                synced_members.append(
                    {
                        "email": email,
                        "name": display_name,
                        "role": role,
                        "has_password": has_pw,
                        "keycloak_linked": acct_linked,
                    }
                )

            conn.commit()
    except Exception as exc:  # noqa: BLE001
        db_error = str(exc)

    default_project_url = (
        synced_projects[0]["langfuse_url"] if synced_projects else f"{base_url}/organization/{tenant_id}"
    )

    return {
        "connected": healthy and db_error is None,
        "langfuse_healthy": healthy,
        "langfuse_version": version,
        "langfuse_url": base_url,
        "sso_login_url": f"{base_url}/api/auth/signin/keycloak",
        "keycloak_issuer": os.getenv("LANGFUSE_KEYCLOAK_ISSUER", "http://localhost:8443/realms/Agento"),
        "organization": {
            "id": tenant_id,
            "name": tenant_name,
            "langfuse_url": f"{base_url}/organization/{tenant_id}",
            "default_project_url": default_project_url,
        },
        "projects": synced_projects,
        "members": synced_members,
        "error": db_error,
    }
