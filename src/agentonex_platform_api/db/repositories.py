"""PostgreSQL repositories operating strictly inside transaction-local RLS scope."""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import Engine, text

from agentonex_authz.effective import effective_access, merge_resource_scopes
from agentonex_platform_api.db.database import scoped_rls_connection
from agentonex_platform_api.security.audit import (
    GENESIS_HASH,
    AuditRecord,
    compute_record_hash,
)
from agentonex_platform_api.security.secrets import decrypt_secret, encrypt_secret


def _layer_codes_from_flags(row: dict[str, Any]) -> list[str]:
    codes: list[str] = []
    if row.get("layer_1_portal"):
        codes.append("LAYER_1")
    if row.get("layer_2_bi"):
        codes.append("LAYER_2")
    if row.get("layer_3_studio"):
        codes.append("LAYER_3")
    if row.get("layer_4_execution"):
        codes.append("LAYER_4")
    if row.get("layer_5_presentation"):
        codes.append("LAYER_5")
    if row.get("observability_enabled"):
        codes.append("OBSERVABILITY")
    return codes


class PostgresAuditLedger:
    """PostgreSQL-backed immutable SHA-256 hash-chained audit ledger."""

    def __init__(self, engine: Engine) -> None:
        self._engine = engine

    def append(
        self,
        actor_id: str,
        action: str,
        payload: dict[str, Any],
        tenant_id: str | None = None,
    ) -> AuditRecord:
        role = "SUPER_ADMIN" if tenant_id is None else "TENANT_ADMIN"
        with scoped_rls_connection(self._engine, role=role, tenant_id=tenant_id) as conn:
            # Serialise writers until commit, so two events can never share a prev_hash.
            conn.execute(text("SELECT pg_advisory_xact_lock(hashtext('audit_ledger'))"))
            prev_row = conn.execute(
                text("SELECT record_hash FROM audit_ledger ORDER BY id DESC LIMIT 1")
            ).fetchone()
            prev_hash = str(prev_row[0]) if prev_row else GENESIS_HASH
            created_at = datetime.now(timezone.utc).isoformat()
            rec_hash = compute_record_hash(
                tenant_id=tenant_id,
                actor_id=actor_id,
                action=action,
                payload=payload,
                prev_hash=prev_hash,
                created_at=created_at,
            )
            conn.execute(
                text(
                    "INSERT INTO audit_ledger "
                    "(tenant_id, actor_id, action, payload_json, prev_hash, record_hash, created_at) "
                    "VALUES (CAST(:tenant_id AS uuid), :actor_id, :action, CAST(:payload_json AS jsonb), "
                    ":prev_hash, :record_hash, CAST(:created_at AS timestamptz))"
                ),
                {
                    "tenant_id": tenant_id,
                    "actor_id": actor_id,
                    "action": action,
                    "payload_json": json.dumps(payload, sort_keys=True),
                    "prev_hash": prev_hash,
                    "record_hash": rec_hash,
                    "created_at": created_at,
                },
            )
        return AuditRecord(
            tenant_id=tenant_id,
            actor_id=actor_id,
            action=action,
            payload=payload,
            prev_hash=prev_hash,
            record_hash=rec_hash,
            created_at=created_at,
        )

    def list_for_tenant(
        self, tenant_id: str, action: str | None = None, limit: int | None = None, action_prefix: str | None = None
    ) -> list[dict[str, Any]]:
        with scoped_rls_connection(self._engine, role="TENANT_ADMIN", tenant_id=tenant_id) as conn:
            query = (
                "SELECT id, tenant_id::text, actor_id, action, payload_json, prev_hash, record_hash, created_at "
                "FROM audit_ledger WHERE tenant_id = CAST(:tenant_id AS uuid) "
            )
            params: dict[str, Any] = {"tenant_id": tenant_id}
            if action:
                query += "AND action = :action "
                params["action"] = action
            if action_prefix:
                query += "AND action LIKE :prefix "
                params["prefix"] = action_prefix.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            query += "ORDER BY id DESC"
            if limit:
                query += " LIMIT :limit"
                params["limit"] = int(limit)
            rows = conn.execute(text(query), params).mappings()
            return [
                {
                    "sequence": row["id"],
                    "tenant_id": row["tenant_id"],
                    "actor_id": row["actor_id"],
                    "action": row["action"],
                    "payload": row["payload_json"],
                    "prev_hash": row["prev_hash"],
                    "record_hash": row["record_hash"],
                    "created_at": row["created_at"].astimezone(timezone.utc).isoformat(),
                }
                for row in rows
            ]

    def verify_chain(self, tenant_id: str) -> dict[str, Any]:
        """Verify SHA-256 link integrity across the ledger up to and including tenant events."""
        with scoped_rls_connection(self._engine, role="TENANT_ADMIN", tenant_id=tenant_id) as conn:
            rows = conn.execute(
                text(
                    "SELECT id, tenant_id::text, actor_id, action, payload_json, prev_hash, record_hash, created_at "
                    "FROM audit_ledger ORDER BY id ASC"
                )
            ).mappings()
            expected_prev = GENESIS_HASH
            total_checked = 0
            tenant_checked = 0
            for row in rows:
                total_checked += 1
                if row["tenant_id"] == tenant_id:
                    tenant_checked += 1
                created_iso = row["created_at"].astimezone(timezone.utc).isoformat()
                recomputed = compute_record_hash(
                    tenant_id=row["tenant_id"],
                    actor_id=row["actor_id"],
                    action=row["action"],
                    payload=row["payload_json"],
                    prev_hash=row["prev_hash"],
                    created_at=created_iso,
                )
                if row["prev_hash"] != expected_prev or row["record_hash"] != recomputed:
                    return {
                        "verified": False,
                        "records_checked": total_checked,
                        "tenant_records_checked": tenant_checked,
                        "broken_sequence": row["id"],
                    }
                expected_prev = row["record_hash"]
            return {
                "verified": True,
                "records_checked": total_checked,
                "tenant_records_checked": tenant_checked,
                "broken_sequence": None,
            }


class PostgresOrgAdminRepository:
    """RLS-enforced PostgreSQL persistence for tenants, users, roles, security settings, and usage."""

    def __init__(self, engine: Engine) -> None:
        self._engine = engine

    def create_tenant(self, tenant_record: dict[str, Any]) -> None:
        """Persist newly provisioned organisation, layers, quotas, and default security policy."""
        tid = tenant_record["id"]
        layers = tenant_record["layers"]
        quotas = tenant_record["quotas"]
        auth_mode = tenant_record["root_admin"].get("auth_mode", "OIDC_TOTP")

        with scoped_rls_connection(self._engine, role="SUPER_ADMIN") as conn:
            conn.execute(
                text(
                    "INSERT INTO tenants (id, name, slug, industry, region, status) "
                    "VALUES (CAST(:id AS uuid), :name, :slug, :industry, :region, :status)"
                ),
                {
                    "id": tid,
                    "name": tenant_record["name"],
                    "slug": tenant_record["slug"],
                    "industry": tenant_record["industry"],
                    "region": tenant_record["region"],
                    "status": tenant_record["status"],
                },
            )
            conn.execute(
                text(
                    "INSERT INTO tenant_layer_permissions "
                    "(tenant_id, layer_1_portal, layer_2_bi, layer_3_studio, layer_4_execution, "
                    "layer_5_presentation, observability_enabled) "
                    "VALUES (CAST(:tid AS uuid), :l1, :l2, :l3, :l4, :l5, :obs)"
                ),
                {
                    "tid": tid,
                    "l1": layers["layer_1_portal"],
                    "l2": layers["layer_2_bi"],
                    "l3": layers["layer_3_studio"],
                    "l4": layers["layer_4_execution"],
                    "l5": layers["layer_5_presentation"],
                    "obs": layers["observability_enabled"],
                },
            )
            conn.execute(
                text(
                    "INSERT INTO tenant_quotas "
                    "(tenant_id, monthly_token_cap, max_concurrent_workflows, max_agents, max_bi_dashboards, max_storage_gb) "
                    "VALUES (CAST(:tid AS uuid), :tok, :wf, :ag, :bi, :st)"
                ),
                {
                    "tid": tid,
                    "tok": quotas["monthly_token_cap"],
                    "wf": quotas["max_concurrent_workflows"],
                    "ag": quotas["max_agents"],
                    "bi": quotas["max_bi_dashboards"],
                    "st": quotas["max_storage_gb"],
                },
            )
            conn.execute(
                text(
                    "INSERT INTO tenant_security_settings (tenant_id, auth_mode) "
                    "VALUES (CAST(:tid AS uuid), :auth_mode)"
                ),
                {"tid": tid, "auth_mode": auth_mode},
            )

    def tenant_slug_exists(self, slug: str) -> bool:
        with scoped_rls_connection(self._engine, role="SUPER_ADMIN") as conn:
            row = conn.execute(text("SELECT 1 FROM tenants WHERE slug = :slug"), {"slug": slug}).fetchone()
            return row is not None

    def list_tenants(self) -> list[dict[str, Any]]:
        with scoped_rls_connection(self._engine, role="SUPER_ADMIN") as conn:
            rows = conn.execute(
                text(
                    "SELECT t.id::text, t.name, t.slug, t.industry, t.region, t.status, "
                    "lp.layer_1_portal, lp.layer_2_bi, lp.layer_3_studio, lp.layer_4_execution, "
                    "lp.layer_5_presentation, lp.observability_enabled, "
                    "q.monthly_token_cap, q.max_concurrent_workflows, q.max_agents, q.max_bi_dashboards, q.max_storage_gb "
                    "FROM tenants t "
                    "LEFT JOIN tenant_layer_permissions lp ON lp.tenant_id = t.id "
                    "LEFT JOIN tenant_quotas q ON q.tenant_id = t.id "
                    "ORDER BY t.created_at DESC"
                )
            ).mappings()
            return [
                {
                    "id": r["id"],
                    "name": r["name"],
                    "slug": r["slug"],
                    "industry": r["industry"],
                    "region": r["region"],
                    "status": r["status"],
                    "allowed_layers": _layer_codes_from_flags(dict(r)),
                    "quotas": {
                        "monthly_token_cap": r["monthly_token_cap"],
                        "max_concurrent_workflows": r["max_concurrent_workflows"],
                        "max_agents": r["max_agents"],
                        "max_bi_dashboards": r["max_bi_dashboards"],
                        "max_storage_gb": r["max_storage_gb"],
                    },
                }
                for r in rows
            ]

    def freeze_tenant(self, slug: str) -> str | None:
        with scoped_rls_connection(self._engine, role="SUPER_ADMIN") as conn:
            row = conn.execute(
                text("UPDATE tenants SET status = 'FROZEN', updated_at = NOW() WHERE slug = :slug RETURNING id::text"),
                {"slug": slug},
            ).fetchone()
            return str(row[0]) if row else None

    def get_tenant_profile(self, tenant_id: str) -> dict[str, Any] | None:
        with scoped_rls_connection(self._engine, role="TENANT_ADMIN", tenant_id=tenant_id) as conn:
            row = conn.execute(
                text(
                    "SELECT t.id::text, t.name, t.slug, t.industry, t.region, t.status, "
                    "lp.layer_1_portal, lp.layer_2_bi, lp.layer_3_studio, lp.layer_4_execution, "
                    "lp.layer_5_presentation, lp.observability_enabled, "
                    "q.monthly_token_cap, q.max_concurrent_workflows, q.max_agents, q.max_bi_dashboards, q.max_storage_gb "
                    "FROM tenants t "
                    "JOIN tenant_layer_permissions lp ON lp.tenant_id = t.id "
                    "JOIN tenant_quotas q ON q.tenant_id = t.id "
                    "WHERE t.id = CAST(:tid AS uuid)"
                ),
                {"tid": tenant_id},
            ).mappings().fetchone()
            if row is None:
                return None
            user_count = conn.execute(text("SELECT COUNT(*) FROM tenant_users")).scalar() or 0
            layers_dict = {
                "layer_1_portal": bool(row["layer_1_portal"]),
                "layer_2_bi": bool(row["layer_2_bi"]),
                "layer_3_studio": bool(row["layer_3_studio"]),
                "layer_4_execution": bool(row["layer_4_execution"]),
                "layer_5_presentation": bool(row["layer_5_presentation"]),
                "observability_enabled": bool(row["observability_enabled"]),
            }
            return {
                "id": row["id"],
                "tenant_id": row["id"],
                "name": row["name"],
                "slug": row["slug"],
                "industry": row["industry"],
                "region": row["region"],
                "status": row["status"],
                "layers": layers_dict,
                "allowed_layers": _layer_codes_from_flags(layers_dict),
                "quotas": {
                    "monthly_token_cap": int(row["monthly_token_cap"]),
                    "max_concurrent_workflows": int(row["max_concurrent_workflows"]),
                    "max_agents": int(row["max_agents"]),
                    "max_bi_dashboards": int(row["max_bi_dashboards"]),
                    "max_storage_gb": int(row["max_storage_gb"]),
                },
                "user_count": int(user_count),
            }

    def list_users(self, tenant_id: str, search: str | None = None) -> list[dict[str, Any]]:
        with scoped_rls_connection(self._engine, role="TENANT_ADMIN", tenant_id=tenant_id) as conn:
            query = (
                "SELECT u.id::text, u.tenant_id::text, u.keycloak_user_id, u.email, u.first_name, "
                "u.last_name, u.allowed_layers, u.status, u.mfa_enabled, u.mfa_required, "
                "u.created_at, u.updated_at, "
                "COALESCE(array_agg(r.role_name ORDER BY r.role_name) FILTER (WHERE r.role_name IS NOT NULL), '{}') AS roles "
                "FROM tenant_users u "
                "LEFT JOIN user_role_assignments r ON r.user_id = u.id "
            )
            params: dict[str, Any] = {}
            if search:
                query += "WHERE u.email ILIKE :q OR u.first_name ILIKE :q OR u.last_name ILIKE :q "
                params["q"] = f"%{search.strip()}%"
            query += "GROUP BY u.id ORDER BY u.created_at DESC"
            rows = conn.execute(text(query), params).mappings()
            return [
                {
                    "id": r["id"],
                    "tenant_id": r["tenant_id"],
                    "keycloak_user_id": r["keycloak_user_id"],
                    "email": r["email"],
                    "first_name": r["first_name"],
                    "last_name": r["last_name"],
                    "roles": list(r["roles"]),
                    "allowed_layers": list(r["allowed_layers"]),
                    "mfa_required": bool(r["mfa_required"]),
                    "mfa_enabled": bool(r["mfa_enabled"]),
                    "status": r["status"],
                    "created_at": r["created_at"].astimezone(timezone.utc).isoformat(),
                    "updated_at": r["updated_at"].astimezone(timezone.utc).isoformat(),
                }
                for r in rows
            ]

    def create_user(
        self,
        tenant_id: str,
        actor_id: str,
        email: str,
        first_name: str,
        last_name: str,
        roles: list[str],
        allowed_layers: list[str],
        mfa_required: bool,
        keycloak_user_id: str | None = None,
        must_change_password: bool = False,
    ) -> dict[str, Any]:
        uid = str(uuid.uuid4())
        with scoped_rls_connection(self._engine, role="TENANT_ADMIN", tenant_id=tenant_id) as conn:
            existing = conn.execute(
                text("SELECT 1 FROM tenant_users WHERE LOWER(email) = LOWER(:email)"),
                {"email": email},
            ).fetchone()
            if existing is not None:
                raise FileExistsError(f"User '{email}' already exists in this organisation.")

            row = conn.execute(
                text(
                    "INSERT INTO tenant_users "
                    "(id, tenant_id, keycloak_user_id, email, first_name, last_name, allowed_layers, status, mfa_required, must_change_password) "
                    "VALUES (CAST(:uid AS uuid), CAST(:tid AS uuid), :kc_id, :email, :fn, :ln, :layers, 'ACTIVE', :mfa, :mcp) "
                    "RETURNING created_at, updated_at"
                ),
                {
                    "uid": uid,
                    "tid": tenant_id,
                    "kc_id": keycloak_user_id,
                    "email": email,
                    "fn": first_name,
                    "ln": last_name,
                    "layers": allowed_layers,
                    "mfa": mfa_required,
                    "mcp": must_change_password,
                },
            ).one()

            for role_name in roles:
                conn.execute(
                    text(
                        "INSERT INTO user_role_assignments (tenant_id, user_id, role_name, assigned_by) "
                        "VALUES (CAST(:tid AS uuid), CAST(:uid AS uuid), :role, :actor)"
                    ),
                    {"tid": tenant_id, "uid": uid, "role": role_name, "actor": actor_id},
                )

            return {
                "id": uid,
                "tenant_id": tenant_id,
                "keycloak_user_id": keycloak_user_id,
                "email": email,
                "first_name": first_name,
                "last_name": last_name,
                "roles": list(roles),
                "allowed_layers": list(allowed_layers),
                "mfa_required": mfa_required,
                "mfa_enabled": False,
                "must_change_password": must_change_password,
                "status": "ACTIVE",
                "created_at": row[0].astimezone(timezone.utc).isoformat(),
                "updated_at": row[1].astimezone(timezone.utc).isoformat(),
            }

    def update_user(
        self,
        tenant_id: str,
        user_id: str,
        actor_id: str,
        first_name: str | None = None,
        last_name: str | None = None,
        roles: list[str] | None = None,
        allowed_layers: list[str] | None = None,
        status_value: str | None = None,
        mfa_required: bool | None = None,
    ) -> dict[str, Any] | None:
        with scoped_rls_connection(self._engine, role="TENANT_ADMIN", tenant_id=tenant_id) as conn:
            existing = conn.execute(
                text(
                    "SELECT id::text, keycloak_user_id, email, first_name, last_name, allowed_layers, "
                    "status, mfa_required, mfa_enabled, created_at "
                    "FROM tenant_users WHERE id = CAST(:uid AS uuid)"
                ),
                {"uid": user_id},
            ).mappings().fetchone()
            if existing is None:
                return None

            next_fn = first_name if first_name is not None else existing["first_name"]
            next_ln = last_name if last_name is not None else existing["last_name"]
            next_layers = allowed_layers if allowed_layers is not None else list(existing["allowed_layers"])
            next_status = status_value if status_value is not None else existing["status"]
            next_mfa = mfa_required if mfa_required is not None else bool(existing["mfa_required"])

            updated_at = conn.execute(
                text(
                    "UPDATE tenant_users "
                    "SET first_name = :fn, last_name = :ln, allowed_layers = :layers, "
                    "status = :st, mfa_required = :mfa, updated_at = NOW() "
                    "WHERE id = CAST(:uid AS uuid) RETURNING updated_at"
                ),
                {
                    "fn": next_fn,
                    "ln": next_ln,
                    "layers": next_layers,
                    "st": next_status,
                    "mfa": next_mfa,
                    "uid": user_id,
                },
            ).scalar_one()

            if roles is not None:
                conn.execute(
                    text("DELETE FROM user_role_assignments WHERE user_id = CAST(:uid AS uuid)"),
                    {"uid": user_id},
                )
                for role_name in roles:
                    conn.execute(
                        text(
                            "INSERT INTO user_role_assignments (tenant_id, user_id, role_name, assigned_by) "
                            "VALUES (CAST(:tid AS uuid), CAST(:uid AS uuid), :role, :actor)"
                        ),
                        {"tid": tenant_id, "uid": user_id, "role": role_name, "actor": actor_id},
                    )
                final_roles = list(roles)
            else:
                role_rows = conn.execute(
                    text("SELECT role_name FROM user_role_assignments WHERE user_id = CAST(:uid AS uuid) ORDER BY role_name"),
                    {"uid": user_id},
                ).fetchall()
                final_roles = [str(r[0]) for r in role_rows]

            return {
                "id": user_id,
                "tenant_id": tenant_id,
                "keycloak_user_id": existing["keycloak_user_id"],
                "email": existing["email"],
                "first_name": next_fn,
                "last_name": next_ln,
                "roles": final_roles,
                "allowed_layers": next_layers,
                "mfa_required": next_mfa,
                "mfa_enabled": bool(existing["mfa_enabled"]),
                "status": next_status,
                "created_at": existing["created_at"].astimezone(timezone.utc).isoformat(),
                "updated_at": updated_at.astimezone(timezone.utc).isoformat(),
            }

    def get_security_settings(self, tenant_id: str) -> dict[str, Any]:
        with scoped_rls_connection(self._engine, role="TENANT_ADMIN", tenant_id=tenant_id) as conn:
            row = conn.execute(
                text(
                    "SELECT enforce_totp_mfa, session_timeout_minutes, auth_mode, "
                    "saml_idp_entity_id, saml_sso_url, allowed_email_domains "
                    "FROM tenant_security_settings WHERE tenant_id = CAST(:tid AS uuid)"
                ),
                {"tid": tenant_id},
            ).mappings().fetchone()
            if row is None:
                return {
                    "tenant_id": tenant_id,
                    "enforce_totp_mfa": False,
                    "session_timeout_minutes": 60,
                    "auth_mode": "OIDC_TOTP",
                    "saml_idp_entity_id": None,
                    "saml_sso_url": None,
                    "allowed_email_domains": [],
                }
            return {
                "tenant_id": tenant_id,
                "enforce_totp_mfa": bool(row["enforce_totp_mfa"]),
                "session_timeout_minutes": int(row["session_timeout_minutes"]),
                "auth_mode": row["auth_mode"],
                "saml_idp_entity_id": row["saml_idp_entity_id"],
                "saml_sso_url": row["saml_sso_url"],
                "allowed_email_domains": list(row["allowed_email_domains"]),
            }

    def upsert_security_settings(self, tenant_id: str, data: dict[str, Any]) -> dict[str, Any]:
        with scoped_rls_connection(self._engine, role="TENANT_ADMIN", tenant_id=tenant_id) as conn:
            conn.execute(
                text(
                    "INSERT INTO tenant_security_settings "
                    "(tenant_id, enforce_totp_mfa, session_timeout_minutes, auth_mode, "
                    "saml_idp_entity_id, saml_sso_url, allowed_email_domains, updated_at) "
                    "VALUES (CAST(:tid AS uuid), :mfa, :ttl, :mode, :eid, :sso, :domains, NOW()) "
                    "ON CONFLICT (tenant_id) DO UPDATE SET "
                    "enforce_totp_mfa = EXCLUDED.enforce_totp_mfa, "
                    "session_timeout_minutes = EXCLUDED.session_timeout_minutes, "
                    "auth_mode = EXCLUDED.auth_mode, "
                    "saml_idp_entity_id = EXCLUDED.saml_idp_entity_id, "
                    "saml_sso_url = EXCLUDED.saml_sso_url, "
                    "allowed_email_domains = EXCLUDED.allowed_email_domains, "
                    "updated_at = NOW()"
                ),
                {
                    "tid": tenant_id,
                    "mfa": data["enforce_totp_mfa"],
                    "ttl": data["session_timeout_minutes"],
                    "mode": data["auth_mode"],
                    "eid": data.get("saml_idp_entity_id"),
                    "sso": data.get("saml_sso_url"),
                    "domains": data.get("allowed_email_domains", []),
                },
            )
        return {"tenant_id": tenant_id, **data}

    def get_usage_snapshots(self, tenant_id: str, period_month: str) -> list[dict[str, Any]]:
        with scoped_rls_connection(self._engine, role="TENANT_ADMIN", tenant_id=tenant_id) as conn:
            rows = conn.execute(
                text(
                    "SELECT layer_code, active_users, active_agents, active_bi_dashboards, "
                    "workflow_runs, tokens_consumed, storage_used_gb, llm_cost_usd, infra_cost_usd, integration_cost_usd "
                    "FROM tenant_usage_snapshots "
                    "WHERE period_month = :pm ORDER BY layer_code ASC"
                ),
                {"pm": period_month},
            ).mappings()
            return [
                {
                    "layer_code": r["layer_code"],
                    "active_users": int(r["active_users"]),
                    "active_agents": int(r["active_agents"]),
                    "active_bi_dashboards": int(r["active_bi_dashboards"]),
                    "workflow_runs": int(r["workflow_runs"]),
                    "tokens_consumed": int(r["tokens_consumed"]),
                    "storage_used_gb": float(r["storage_used_gb"]),
                    "llm_cost_usd": float(r["llm_cost_usd"]),
                    "infra_cost_usd": float(r["infra_cost_usd"]),
                    "integration_cost_usd": float(r["integration_cost_usd"]),
                }
                for r in rows
            ]

    def get_usage_history(
        self, tenant_id: str, months: int = 6, up_to_month: str | None = None
    ) -> list[dict[str, Any]]:
        """Aggregate monthly usage and operational COGS across the N months ending at ``up_to_month``."""
        with scoped_rls_connection(self._engine, role="TENANT_ADMIN", tenant_id=tenant_id) as conn:
            rows = conn.execute(
                text(
                    "SELECT period_month, "
                    "COALESCE(SUM(tokens_consumed), 0) AS tokens_consumed, "
                    "COALESCE(SUM(workflow_runs), 0) AS workflow_runs, "
                    "COALESCE(SUM(llm_cost_usd), 0) AS llm_cost_usd, "
                    "COALESCE(SUM(infra_cost_usd), 0) AS infra_cost_usd, "
                    "COALESCE(SUM(integration_cost_usd), 0) AS integration_cost_usd "
                    "FROM tenant_usage_snapshots "
                    "WHERE (CAST(:up_to AS TEXT) IS NULL OR period_month <= CAST(:up_to AS TEXT)) "
                    "GROUP BY period_month "
                    "ORDER BY period_month DESC "
                    "LIMIT :lim"
                ),
                {"lim": max(1, min(months, 24)), "up_to": up_to_month},
            ).mappings()
            history = [
                {
                    "period_month": r["period_month"],
                    "tokens_consumed": int(r["tokens_consumed"]),
                    "workflow_runs": int(r["workflow_runs"]),
                    "llm_cost_usd": round(float(r["llm_cost_usd"]), 4),
                    "infra_cost_usd": round(float(r["infra_cost_usd"]), 4),
                    "integration_cost_usd": round(float(r["integration_cost_usd"]), 4),
                    "total_cost_usd": round(
                        float(r["llm_cost_usd"]) + float(r["infra_cost_usd"]) + float(r["integration_cost_usd"]),
                        4,
                    ),
                }
                for r in rows
            ]
            history.reverse()
            return history

    def list_custom_roles(self, tenant_id: str) -> list[dict[str, Any]]:
        """List custom Studio-style roles defined inside the caller's tenant."""
        with scoped_rls_connection(self._engine, role="TENANT_ADMIN", tenant_id=tenant_id) as conn:
            rows = conn.execute(
                text(
                    "SELECT id::text, tenant_id::text, name, description, base_role, permissions, "
                    "allowed_layers, resource_scopes, created_at, updated_at, is_override, is_hidden "
                    "FROM tenant_custom_roles ORDER BY created_at DESC"
                )
            ).mappings()
            return [
                {
                    "id": r["id"],
                    "role": r["name"],
                    "description": r["description"],
                    "base_role": r["base_role"],
                    "permissions": list(r["permissions"]),
                    "layers": list(r["allowed_layers"]),
                    "resource_scopes": dict(r["resource_scopes"] or {}),
                    "is_system": False,
                    "is_override": bool(r["is_override"]),
                    "is_hidden": bool(r["is_hidden"]),
                    "created_at": r["created_at"].astimezone(timezone.utc).isoformat(),
                    "updated_at": r["updated_at"].astimezone(timezone.utc).isoformat(),
                }
                for r in rows
            ]

    def create_custom_role(
        self,
        tenant_id: str,
        name: str,
        description: str,
        permissions: list[str],
        allowed_layers: list[str],
        base_role: str | None = None,
        resource_scopes: dict[str, Any] | None = None,
        is_override: bool = False,
        is_hidden: bool = False,
    ) -> dict[str, Any]:
        """Persist a new custom role under tenant RLS isolation.

        ``is_override`` marks a row that edits a built-in role for this organisation only; ``is_hidden`` removes
        that built-in role from the organisation (the row then carries no permissions).
        """
        rid = str(uuid.uuid4())
        scopes_payload = dict(resource_scopes or {})
        with scoped_rls_connection(self._engine, role="TENANT_ADMIN", tenant_id=tenant_id) as conn:
            dup = conn.execute(
                text("SELECT 1 FROM tenant_custom_roles WHERE LOWER(name) = LOWER(:name)"),
                {"name": name},
            ).fetchone()
            if dup is not None:
                raise FileExistsError(f"Custom role '{name}' already exists in this organisation.")

            row = conn.execute(
                text(
                    "INSERT INTO tenant_custom_roles "
                    "(id, tenant_id, name, description, base_role, permissions, allowed_layers, resource_scopes, is_override, is_hidden) "
                    "VALUES (CAST(:rid AS uuid), CAST(:tid AS uuid), :name, :desc, :base_role, :perms, :layers, CAST(:scopes AS jsonb), :ovr, :hid) "
                    "RETURNING created_at, updated_at"
                ),
                {
                    "rid": rid,
                    "tid": tenant_id,
                    "name": name,
                    "desc": description,
                    "base_role": base_role,
                    "perms": permissions,
                    "layers": allowed_layers,
                    "scopes": json.dumps(scopes_payload),
                    "ovr": is_override,
                    "hid": is_hidden,
                },
            ).one()
            return {
                "id": rid,
                "role": name,
                "description": description,
                "base_role": base_role,
                "permissions": list(permissions),
                "layers": list(allowed_layers),
                "resource_scopes": scopes_payload,
                "is_system": False,
                "is_override": is_override,
                "is_hidden": is_hidden,
                "created_at": row[0].astimezone(timezone.utc).isoformat(),
                "updated_at": row[1].astimezone(timezone.utc).isoformat(),
            }

    def update_custom_role(
        self,
        tenant_id: str,
        role_name: str,
        description: str | None = None,
        permissions: list[str] | None = None,
        allowed_layers: list[str] | None = None,
        base_role: str | None = None,
        resource_scopes: dict[str, Any] | None = None,
        is_hidden: bool | None = None,
    ) -> dict[str, Any] | None:
        """Update an existing custom role inside the caller's tenant."""
        with scoped_rls_connection(self._engine, role="TENANT_ADMIN", tenant_id=tenant_id) as conn:
            existing = conn.execute(
                text(
                    "SELECT id::text, name, description, base_role, permissions, allowed_layers, resource_scopes, created_at, "
                    "is_override, is_hidden FROM tenant_custom_roles WHERE LOWER(name) = LOWER(:name)"
                ),
                {"name": role_name},
            ).mappings().fetchone()
            if existing is None:
                return None

            next_desc = description if description is not None else existing["description"]
            next_base = (base_role or None) if base_role is not None else existing["base_role"]
            next_perms = permissions if permissions is not None else list(existing["permissions"])
            next_layers = allowed_layers if allowed_layers is not None else list(existing["allowed_layers"])
            next_scopes = dict(resource_scopes) if resource_scopes is not None else dict(existing["resource_scopes"] or {})
            next_hidden = bool(existing["is_hidden"]) if is_hidden is None else is_hidden

            updated_at = conn.execute(
                text(
                    "UPDATE tenant_custom_roles "
                    "SET description = :desc, base_role = :base_role, permissions = :perms, "
                    "allowed_layers = :layers, resource_scopes = CAST(:scopes AS jsonb), is_hidden = :hid, updated_at = NOW() "
                    "WHERE id = CAST(:rid AS uuid) RETURNING updated_at"
                ),
                {
                    "desc": next_desc,
                    "base_role": next_base,
                    "perms": next_perms,
                    "layers": next_layers,
                    "scopes": json.dumps(next_scopes),
                    "hid": next_hidden,
                    "rid": existing["id"],
                },
            ).scalar_one()
            return {
                "id": existing["id"],
                "role": existing["name"],
                "description": next_desc,
                "base_role": next_base,
                "permissions": next_perms,
                "layers": next_layers,
                "resource_scopes": next_scopes,
                "is_system": False,
                "is_override": bool(existing["is_override"]),
                "is_hidden": next_hidden,
                "created_at": existing["created_at"].astimezone(timezone.utc).isoformat(),
                "updated_at": updated_at.astimezone(timezone.utc).isoformat(),
            }

    def get_resource_scopes_for_roles(self, tenant_id: str, role_names: list[str]) -> dict[str, dict[str, dict[str, Any]]]:
        """Merge resource_scopes across all custom roles assigned to a principal."""
        if not role_names:
            return {}
        lowered = [r.strip().lower() for r in role_names if r.strip()]
        with scoped_rls_connection(self._engine, role="TENANT_ADMIN", tenant_id=tenant_id) as conn:
            rows = conn.execute(
                text(
                    "SELECT resource_scopes FROM tenant_custom_roles "
                    "WHERE LOWER(name) = ANY(:names)"
                ),
                {"names": lowered},
            ).fetchall()
        merged = merge_resource_scopes(raw_scopes for (raw_scopes,) in rows)
        return merged

    def count_role_assignments(self, tenant_id: str, role_name: str) -> int:
        """How many members of this organisation hold the role."""
        with scoped_rls_connection(self._engine, role="TENANT_ADMIN", tenant_id=tenant_id) as conn:
            return int(
                conn.execute(
                    text("SELECT COUNT(*) FROM user_role_assignments WHERE LOWER(role_name) = LOWER(:name)"),
                    {"name": role_name},
                ).scalar()
                or 0
            )

    def delete_custom_role(self, tenant_id: str, role_name: str, *, ignore_in_use: bool = False) -> str:
        """Delete a custom role if no users are currently assigned to it (``ignore_in_use`` for resetting a built-in)."""
        with scoped_rls_connection(self._engine, role="TENANT_ADMIN", tenant_id=tenant_id) as conn:
            existing = conn.execute(
                text("SELECT id::text, name FROM tenant_custom_roles WHERE LOWER(name) = LOWER(:name)"),
                {"name": role_name},
            ).mappings().fetchone()
            if existing is None:
                return "not_found"
            in_use = conn.execute(
                text("SELECT COUNT(*) FROM user_role_assignments WHERE LOWER(role_name) = LOWER(:name)"),
                {"name": existing["name"]},
            ).scalar() or 0
            if int(in_use) > 0 and not ignore_in_use:
                return "in_use"
            conn.execute(
                text("DELETE FROM tenant_custom_roles WHERE id = CAST(:rid AS uuid)"),
                {"rid": existing["id"]},
            )
            return "deleted"

    def get_mfa_enrollment(self, tenant_id: str, actor_id: str) -> dict[str, Any] | None:
        with scoped_rls_connection(self._engine, role="TENANT_ADMIN", tenant_id=tenant_id) as conn:
            row = conn.execute(
                text(
                    "SELECT totp_secret, enrolled, updated_at FROM org_mfa_enrollments "
                    "WHERE tenant_id = CAST(:tid AS uuid) AND actor_id = :aid"
                ),
                {"tid": tenant_id, "aid": actor_id},
            ).mappings().fetchone()
            if row is None:
                return None
            return {
                "totp_secret": row["totp_secret"],
                "enrolled": bool(row["enrolled"]),
                "updated_at": row["updated_at"].astimezone(timezone.utc).isoformat(),
            }

    def upsert_mfa_enrollment(self, tenant_id: str, actor_id: str, totp_secret: str, enrolled: bool) -> dict[str, Any]:
        with scoped_rls_connection(self._engine, role="TENANT_ADMIN", tenant_id=tenant_id) as conn:
            row = conn.execute(
                text(
                    "INSERT INTO org_mfa_enrollments (tenant_id, actor_id, totp_secret, enrolled, updated_at) "
                    "VALUES (CAST(:tid AS uuid), :aid, :sec, :enr, NOW()) "
                    "ON CONFLICT (tenant_id, actor_id) DO UPDATE SET "
                    "totp_secret = EXCLUDED.totp_secret, enrolled = EXCLUDED.enrolled, updated_at = NOW() "
                    "RETURNING updated_at"
                ),
                {"tid": tenant_id, "aid": actor_id, "sec": totp_secret, "enr": enrolled},
            ).one()
            # Keep the member directory's MFA flag in sync with the authenticator enrollment
            conn.execute(
                text(
                    "UPDATE tenant_users SET mfa_enabled = :enr, totp_enrolled = :enr, updated_at = NOW() "
                    "WHERE tenant_id = CAST(:tid AS uuid) AND keycloak_user_id = :aid"
                ),
                {"tid": tenant_id, "aid": actor_id, "enr": enrolled},
            )
            return {
                "totp_secret": totp_secret,
                "enrolled": enrolled,
                "updated_at": row[0].astimezone(timezone.utc).isoformat(),
            }

    def delete_mfa_enrollment(self, tenant_id: str, actor_id: str) -> None:
        with scoped_rls_connection(self._engine, role="TENANT_ADMIN", tenant_id=tenant_id) as conn:
            conn.execute(
                text("DELETE FROM org_mfa_enrollments WHERE tenant_id = CAST(:tid AS uuid) AND actor_id = :aid"),
                {"tid": tenant_id, "aid": actor_id},
            )
            conn.execute(
                text(
                    "UPDATE tenant_users SET mfa_enabled = FALSE, totp_enrolled = FALSE, updated_at = NOW() "
                    "WHERE tenant_id = CAST(:tid AS uuid) AND keycloak_user_id = :aid"
                ),
                {"tid": tenant_id, "aid": actor_id},
            )

    def resolve_active_memberships_by_identity(
        self,
        keycloak_user_id: str,
        email: str | None = None,
        email_verified: bool = False,
    ) -> list[dict[str, Any]]:
        """Resolve all active organisation memberships for a verified Keycloak sub or verified email."""
        with scoped_rls_connection(self._engine, role="SUPER_ADMIN") as conn:
            rows = conn.execute(
                text(
                    "SELECT u.id::text AS user_id, u.tenant_id::text AS tenant_id, u.email AS email, "
                    "t.name AS tenant_name, t.slug AS tenant_slug, t.status AS tenant_status, "
                    "u.first_name, u.last_name, u.allowed_layers, u.status AS user_status, "
                    "u.mfa_required, COALESCE(u.must_change_password, FALSE) AS must_change_password, "
                    "COALESCE(array_agg(r.role_name ORDER BY r.role_name) FILTER (WHERE r.role_name IS NOT NULL), '{}') AS roles "
                    "FROM tenant_users u "
                    "JOIN tenants t ON t.id = u.tenant_id "
                    "LEFT JOIN user_role_assignments r ON r.user_id = u.id "
                    "WHERE u.status = 'ACTIVE' AND t.status <> 'FROZEN' AND ("
                    "  (u.keycloak_user_id IS NOT NULL AND u.keycloak_user_id = :kc_id) "
                    "  OR (:email_verified AND :email <> '' AND LOWER(u.email) = LOWER(:email))"
                    ") "
                    "GROUP BY u.id, t.id ORDER BY t.created_at ASC, u.created_at ASC"
                ),
                {
                    "kc_id": keycloak_user_id.strip(),
                    "email": (email or "").strip(),
                    "email_verified": bool(email_verified),
                },
            ).mappings()
            return [
                {
                    "user_id": r["user_id"],
                    "tenant_id": r["tenant_id"],
                    "tenant_name": r["tenant_name"],
                    "tenant_slug": r["tenant_slug"],
                    "email": r["email"],
                    "first_name": r["first_name"],
                    "last_name": r["last_name"],
                    "roles": list(r["roles"]),
                    "allowed_layers": list(r["allowed_layers"]),
                    "mfa_required": bool(r["mfa_required"]),
                    "must_change_password": bool(r["must_change_password"]),
                }
                for r in rows
            ]

    def resolve_active_user_by_identity(
        self,
        keycloak_user_id: str,
        email: str | None = None,
        email_verified: bool = False,
        preferred_tenant_id: str | None = None,
    ) -> dict[str, Any] | None:
        """Resolve an active tenant user (respecting preferred_tenant_id when multi-org)."""
        memberships = self.resolve_active_memberships_by_identity(
            keycloak_user_id=keycloak_user_id,
            email=email,
            email_verified=email_verified,
        )
        if not memberships:
            return None
        if preferred_tenant_id:
            for item in memberships:
                if item["tenant_id"] == preferred_tenant_id:
                    return item
        return memberships[0]

    def resolve_active_user_by_email(self, email: str) -> dict[str, Any] | None:
        """Resolve an active tenant user's organisation & roles by verified email."""
        return self.resolve_active_user_by_identity(
            keycloak_user_id="",
            email=email,
            email_verified=True,
        )

    def mark_password_changed(self, email: str, keycloak_user_id: str | None = None) -> None:
        """Clear must_change_password flag and bind keycloak_user_id across memberships for verified email."""
        with scoped_rls_connection(self._engine, role="SUPER_ADMIN") as conn:
            conn.execute(
                text(
                    "UPDATE tenant_users SET must_change_password = FALSE, "
                    "keycloak_user_id = COALESCE(NULLIF(:kc_id, ''), keycloak_user_id), "
                    "updated_at = NOW() WHERE LOWER(email) = LOWER(:email)"
                ),
                {"email": email.strip(), "kc_id": (keycloak_user_id or "").strip()},
            )

    def get_smtp_settings(self, tenant_id: str, include_secret: bool = False) -> dict[str, Any]:
        with scoped_rls_connection(self._engine, role="TENANT_ADMIN", tenant_id=tenant_id) as conn:
            row = conn.execute(
                text(
                    "SELECT enabled, smtp_host, smtp_port, smtp_username, smtp_password_enc, "
                    "from_email, from_name, use_tls, updated_at "
                    "FROM tenant_smtp_settings WHERE tenant_id = CAST(:tid AS uuid)"
                ),
                {"tid": tenant_id},
            ).mappings().fetchone()
            if row is None:
                base: dict[str, Any] = {
                    "tenant_id": tenant_id,
                    "enabled": False,
                    "smtp_host": "",
                    "smtp_port": 587,
                    "smtp_username": "",
                    "has_password": False,
                    "from_email": "",
                    "from_name": "AgentoNex",
                    "use_tls": True,
                }
                if include_secret:
                    base["smtp_password"] = ""
                return base
            decrypted = decrypt_secret(str(row["smtp_password_enc"] or ""))
            res: dict[str, Any] = {
                "tenant_id": tenant_id,
                "enabled": bool(row["enabled"]),
                "smtp_host": str(row["smtp_host"] or ""),
                "smtp_port": int(row["smtp_port"]),
                "smtp_username": str(row["smtp_username"] or ""),
                "has_password": bool(row["smtp_password_enc"]),
                "from_email": str(row["from_email"] or ""),
                "from_name": str(row["from_name"] or "AgentoNex"),
                "use_tls": bool(row["use_tls"]),
                "updated_at": row["updated_at"].astimezone(timezone.utc).isoformat(),
            }
            if include_secret:
                res["smtp_password"] = decrypted
            return res

    def get_vault_config(self, scope_key: str, tenant_id: str | None) -> dict[str, Any] | None:
        """The saved Vault connection for one scope, with credentials decrypted; None when never saved."""
        role = "TENANT_ADMIN" if tenant_id else "SUPER_ADMIN"
        with scoped_rls_connection(self._engine, role=role, tenant_id=tenant_id) as conn:
            row = conn.execute(
                text("SELECT config, token_enc, secret_id_enc FROM vault_settings WHERE scope_key = :k"),
                {"k": scope_key},
            ).mappings().fetchone()
        if row is None:
            return None
        cfg = dict(row["config"] or {})
        cfg["token"] = decrypt_secret(str(row["token_enc"] or ""))
        cfg["secret_id"] = decrypt_secret(str(row["secret_id_enc"] or ""))
        return cfg

    def save_vault_config(self, scope_key: str, tenant_id: str | None, cfg: dict[str, Any]) -> None:
        """Save one scope's Vault connection. Credentials are encrypted and kept out of the JSON column."""
        public = {k: v for k, v in cfg.items() if k not in {"token", "secret_id"}}
        role = "TENANT_ADMIN" if tenant_id else "SUPER_ADMIN"
        with scoped_rls_connection(self._engine, role=role, tenant_id=tenant_id) as conn:
            conn.execute(
                text(
                    "INSERT INTO vault_settings (scope_key, tenant_id, config, token_enc, secret_id_enc, updated_at) "
                    "VALUES (:k, CAST(:tid AS uuid), CAST(:cfg AS jsonb), :tok, :sid, NOW()) "
                    "ON CONFLICT (scope_key) DO UPDATE SET config = EXCLUDED.config, token_enc = EXCLUDED.token_enc, "
                    "secret_id_enc = EXCLUDED.secret_id_enc, updated_at = NOW()"
                ),
                {
                    "k": scope_key,
                    "tid": tenant_id,
                    "cfg": json.dumps(public),
                    "tok": encrypt_secret(str(cfg.get("token") or "")),
                    "sid": encrypt_secret(str(cfg.get("secret_id") or "")),
                },
            )

    def upsert_smtp_settings(self, tenant_id: str, data: dict[str, Any]) -> dict[str, Any]:
        with scoped_rls_connection(self._engine, role="TENANT_ADMIN", tenant_id=tenant_id) as conn:
            existing = conn.execute(
                text("SELECT smtp_password_enc FROM tenant_smtp_settings WHERE tenant_id = CAST(:tid AS uuid)"),
                {"tid": tenant_id},
            ).fetchone()
            new_pw = data.get("smtp_password")
            if new_pw is not None and str(new_pw) != "":
                pw_enc = encrypt_secret(str(new_pw))
            elif existing is not None:
                pw_enc = str(existing[0] or "")
            else:
                pw_enc = ""

            conn.execute(
                text(
                    "INSERT INTO tenant_smtp_settings "
                    "(tenant_id, enabled, smtp_host, smtp_port, smtp_username, smtp_password_enc, "
                    "from_email, from_name, use_tls, updated_at) "
                    "VALUES (CAST(:tid AS uuid), :en, :host, :port, :usr, :pw, :fe, :fn, :tls, NOW()) "
                    "ON CONFLICT (tenant_id) DO UPDATE SET "
                    "enabled = EXCLUDED.enabled, smtp_host = EXCLUDED.smtp_host, smtp_port = EXCLUDED.smtp_port, "
                    "smtp_username = EXCLUDED.smtp_username, smtp_password_enc = EXCLUDED.smtp_password_enc, "
                    "from_email = EXCLUDED.from_email, from_name = EXCLUDED.from_name, "
                    "use_tls = EXCLUDED.use_tls, updated_at = NOW()"
                ),
                {
                    "tid": tenant_id,
                    "en": bool(data.get("enabled", True)),
                    "host": str(data.get("smtp_host", "")),
                    "port": int(data.get("smtp_port", 587)),
                    "usr": str(data.get("smtp_username", "")),
                    "pw": pw_enc,
                    "fe": str(data.get("from_email", "")),
                    "fn": str(data.get("from_name", "AgentoNex")),
                    "tls": bool(data.get("use_tls", True)),
                },
            )
        return self.get_smtp_settings(tenant_id, include_secret=False)

    def list_invitations(self, tenant_id: str) -> list[dict[str, Any]]:
        with scoped_rls_connection(self._engine, role="TENANT_ADMIN", tenant_id=tenant_id) as conn:
            conn.execute(
                text(
                    "UPDATE tenant_invitations SET status = 'EXPIRED' "
                    "WHERE status = 'PENDING' AND expires_at < NOW()"
                )
            )
            rows = conn.execute(
                text(
                    "SELECT id::text, tenant_id::text, email, first_name, last_name, roles, allowed_layers, "
                    "mfa_required, password_mode, must_change_password, status, expires_at, invited_by, "
                    "created_at, accepted_at FROM tenant_invitations ORDER BY created_at DESC"
                )
            ).mappings()
            return [
                {
                    "id": r["id"],
                    "tenant_id": r["tenant_id"],
                    "email": r["email"],
                    "first_name": r["first_name"],
                    "last_name": r["last_name"],
                    "roles": list(r["roles"]),
                    "allowed_layers": list(r["allowed_layers"]),
                    "mfa_required": bool(r["mfa_required"]),
                    "password_mode": r["password_mode"],
                    "must_change_password": bool(r["must_change_password"]),
                    "status": r["status"],
                    "expires_at": r["expires_at"].astimezone(timezone.utc).isoformat(),
                    "invited_by": r["invited_by"],
                    "created_at": r["created_at"].astimezone(timezone.utc).isoformat(),
                    "accepted_at": r["accepted_at"].astimezone(timezone.utc).isoformat() if r["accepted_at"] else None,
                }
                for r in rows
            ]

    def create_invitation(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        email: str,
        first_name: str,
        last_name: str,
        roles: list[str],
        allowed_layers: list[str],
        mfa_required: bool,
        token_hash: str,
        password_mode: str,
        initial_password_hash: str | None,
        must_change_password: bool,
        expires_in_days: int,
    ) -> dict[str, Any]:
        inv_id = str(uuid.uuid4())
        expires_at = datetime.now(timezone.utc) + timedelta(days=expires_in_days)
        with scoped_rls_connection(self._engine, role="TENANT_ADMIN", tenant_id=tenant_id) as conn:
            existing_user = conn.execute(
                text("SELECT 1 FROM tenant_users WHERE LOWER(email) = LOWER(:email)"),
                {"email": email},
            ).fetchone()
            if existing_user is not None:
                raise FileExistsError(
                    f"User '{email}' is already a member of this organisation. Edit their roles in Members."
                )
            # Supersede any prior pending invite for the same email in this tenant cleanly
            conn.execute(
                text(
                    "UPDATE tenant_invitations SET status = 'REVOKED' "
                    "WHERE LOWER(email) = LOWER(:email) AND status = 'PENDING'"
                ),
                {"email": email},
            )
            row = conn.execute(
                text(
                    "INSERT INTO tenant_invitations "
                    "(id, tenant_id, email, first_name, last_name, roles, allowed_layers, mfa_required, "
                    "token_hash, password_mode, initial_password_hash, must_change_password, status, expires_at, invited_by) "
                    "VALUES (CAST(:id AS uuid), CAST(:tid AS uuid), :em, :fn, :ln, :roles, :layers, :mfa, "
                    ":thash, :pmode, :phash, :mcp, 'PENDING', :exp, :actor) RETURNING created_at"
                ),
                {
                    "id": inv_id,
                    "tid": tenant_id,
                    "em": email,
                    "fn": first_name,
                    "ln": last_name,
                    "roles": roles,
                    "layers": allowed_layers,
                    "mfa": mfa_required,
                    "thash": token_hash,
                    "pmode": password_mode,
                    "phash": initial_password_hash,
                    "mcp": must_change_password,
                    "exp": expires_at,
                    "actor": actor_id,
                },
            ).one()
            return {
                "id": inv_id,
                "tenant_id": tenant_id,
                "email": email,
                "first_name": first_name,
                "last_name": last_name,
                "roles": list(roles),
                "allowed_layers": list(allowed_layers),
                "mfa_required": mfa_required,
                "password_mode": password_mode,
                "must_change_password": must_change_password,
                "status": "PENDING",
                "expires_at": expires_at.astimezone(timezone.utc).isoformat(),
                "invited_by": actor_id,
                "created_at": row[0].astimezone(timezone.utc).isoformat(),
                "accepted_at": None,
            }

    def resend_invitation(
        self,
        *,
        tenant_id: str,
        invite_id: str,
        new_token_hash: str,
        expires_in_days: int = 7,
    ) -> dict[str, Any] | None:
        expires_at = datetime.now(timezone.utc) + timedelta(days=expires_in_days)
        with scoped_rls_connection(self._engine, role="TENANT_ADMIN", tenant_id=tenant_id) as conn:
            row = conn.execute(
                text(
                    "UPDATE tenant_invitations SET token_hash = :thash, status = 'PENDING', expires_at = :exp "
                    "WHERE id = CAST(:id AS uuid) AND status IN ('PENDING', 'EXPIRED') "
                    "RETURNING id::text, tenant_id::text, email, first_name, last_name, roles, allowed_layers, "
                    "mfa_required, password_mode, must_change_password, status, expires_at, invited_by, created_at"
                ),
                {"id": invite_id, "thash": new_token_hash, "exp": expires_at},
            ).mappings().fetchone()
            if row is None:
                return None
            return {
                "id": row["id"],
                "tenant_id": row["tenant_id"],
                "email": row["email"],
                "first_name": row["first_name"],
                "last_name": row["last_name"],
                "roles": list(row["roles"]),
                "allowed_layers": list(row["allowed_layers"]),
                "mfa_required": bool(row["mfa_required"]),
                "password_mode": row["password_mode"],
                "must_change_password": bool(row["must_change_password"]),
                "status": row["status"],
                "expires_at": row["expires_at"].astimezone(timezone.utc).isoformat(),
                "invited_by": row["invited_by"],
                "created_at": row["created_at"].astimezone(timezone.utc).isoformat(),
                "accepted_at": None,
            }

    def revoke_invitation(self, tenant_id: str, invite_id: str) -> bool:
        with scoped_rls_connection(self._engine, role="TENANT_ADMIN", tenant_id=tenant_id) as conn:
            res = conn.execute(
                text(
                    "UPDATE tenant_invitations SET status = 'REVOKED' "
                    "WHERE id = CAST(:id AS uuid) AND status = 'PENDING' RETURNING id"
                ),
                {"id": invite_id},
            ).fetchone()
            return res is not None

    def get_invitation_by_token_hash(self, token_hash: str) -> dict[str, Any] | None:
        with scoped_rls_connection(self._engine, role="SUPER_ADMIN") as conn:
            row = conn.execute(
                text(
                    "SELECT i.id::text, i.tenant_id::text, i.email, i.first_name, i.last_name, "
                    "i.roles, i.allowed_layers, i.mfa_required, i.password_mode, i.must_change_password, "
                    "i.status, i.expires_at, i.invited_by, i.created_at, i.accepted_at, "
                    "t.name AS org_name, t.slug AS org_slug, t.status AS org_status "
                    "FROM tenant_invitations i "
                    "JOIN tenants t ON t.id = i.tenant_id "
                    "WHERE i.token_hash = :thash LIMIT 1"
                ),
                {"thash": token_hash},
            ).mappings().fetchone()
            if row is None:
                return None
            return {
                "id": row["id"],
                "tenant_id": row["tenant_id"],
                "org_name": row["org_name"],
                "org_slug": row["org_slug"],
                "org_status": row["org_status"],
                "email": row["email"],
                "first_name": row["first_name"],
                "last_name": row["last_name"],
                "roles": list(row["roles"]),
                "allowed_layers": list(row["allowed_layers"]),
                "mfa_required": bool(row["mfa_required"]),
                "password_mode": row["password_mode"],
                "must_change_password": bool(row["must_change_password"]),
                "status": row["status"],
                "expires_at": row["expires_at"],
                "invited_by": row["invited_by"],
                "created_at": row["created_at"].astimezone(timezone.utc).isoformat(),
            }

    def accept_invitation_atomic(
        self,
        *,
        token_hash: str,
        first_name: str,
        last_name: str,
        keycloak_user_id: str | None = None,
    ) -> dict[str, Any]:
        with scoped_rls_connection(self._engine, role="SUPER_ADMIN") as conn:
            inv = conn.execute(
                text(
                    "SELECT i.id::text, i.tenant_id::text, i.email, i.first_name, i.last_name, "
                    "i.roles, i.allowed_layers, i.mfa_required, i.status, i.expires_at, t.name AS org_name, t.status AS org_status "
                    "FROM tenant_invitations i JOIN tenants t ON t.id = i.tenant_id "
                    "WHERE i.token_hash = :thash FOR UPDATE"
                ),
                {"thash": token_hash},
            ).mappings().fetchone()
            if inv is None:
                raise KeyError("Invitation token not found.")
            if inv["org_status"] == "FROZEN":
                raise PermissionError("Organisation ingress is frozen.")
            if inv["status"] != "PENDING":
                raise ValueError(f"Invitation is already {inv['status'].lower()}.")
            exp = inv["expires_at"]
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=timezone.utc)
            if exp < datetime.now(timezone.utc):
                conn.execute(text("UPDATE tenant_invitations SET status = 'EXPIRED' WHERE id = CAST(:id AS uuid)"), {"id": inv["id"]})
                raise ValueError("Invitation link has expired.")

            fn = first_name.strip() or inv["first_name"] or inv["email"].split("@")[0]
            ln = last_name.strip() or inv["last_name"] or "Member"
            tenant_id = inv["tenant_id"]

            existing_u = conn.execute(
                text("SELECT id::text FROM tenant_users WHERE tenant_id = CAST(:tid AS uuid) AND LOWER(email) = LOWER(:em)"),
                {"tid": tenant_id, "em": inv["email"]},
            ).fetchone()
            if existing_u is not None:
                uid = str(existing_u[0])
                conn.execute(
                    text(
                        "UPDATE tenant_users SET status = 'ACTIVE', must_change_password = FALSE, "
                        "keycloak_user_id = COALESCE(:kc_id, keycloak_user_id), updated_at = NOW() "
                        "WHERE id = CAST(:uid AS uuid)"
                    ),
                    {"uid": uid, "kc_id": keycloak_user_id},
                )
            else:
                uid = str(uuid.uuid4())
                conn.execute(
                    text(
                        "INSERT INTO tenant_users "
                        "(id, tenant_id, keycloak_user_id, email, first_name, last_name, allowed_layers, status, mfa_required, must_change_password) "
                        "VALUES (CAST(:uid AS uuid), CAST(:tid AS uuid), :kc_id, :em, :fn, :ln, :layers, 'ACTIVE', :mfa, FALSE)"
                    ),
                    {
                        "uid": uid,
                        "tid": tenant_id,
                        "kc_id": keycloak_user_id,
                        "em": inv["email"],
                        "fn": fn,
                        "ln": ln,
                        "layers": list(inv["allowed_layers"]),
                        "mfa": bool(inv["mfa_required"]),
                    },
                )
                for rname in list(inv["roles"]):
                    conn.execute(
                        text(
                            "INSERT INTO user_role_assignments (tenant_id, user_id, role_name, assigned_by) "
                            "VALUES (CAST(:tid AS uuid), CAST(:uid AS uuid), :role, 'invitation')"
                            " ON CONFLICT (user_id, role_name) DO NOTHING"
                        ),
                        {"tid": tenant_id, "uid": uid, "role": rname},
                    )

            conn.execute(
                text(
                    "UPDATE tenant_invitations SET status = 'ACCEPTED', must_change_password = FALSE, accepted_at = NOW() "
                    "WHERE id = CAST(:id AS uuid)"
                ),
                {"id": inv["id"]},
            )
            return {
                "user_id": uid,
                "tenant_id": tenant_id,
                "org_name": inv["org_name"],
                "email": inv["email"],
                "first_name": fn,
                "last_name": ln,
                "roles": list(inv["roles"]),
                "allowed_layers": list(inv["allowed_layers"]),
            }

    def reopen_invitation(self, token_hash: str) -> bool:
        """Make an accepted invitation usable again after account setup failed, so the person can retry."""
        with scoped_rls_connection(self._engine, role="SUPER_ADMIN") as conn:
            res = conn.execute(
                text(
                    "UPDATE tenant_invitations SET status = 'PENDING', accepted_at = NULL "
                    "WHERE token_hash = :thash AND status = 'ACCEPTED'"
                ),
                {"thash": token_hash},
            )
            return bool(res.rowcount)

    def get_permissions_for_roles(self, tenant_id: str, role_names: list[str]) -> list[str]:
        """Resolve union of custom role permissions defined inside a single tenant."""
        if not tenant_id or not role_names:
            return []
        lowered = [r.strip().lower() for r in role_names if r and r.strip()]
        if not lowered:
            return []
        with scoped_rls_connection(self._engine, role="TENANT_ADMIN", tenant_id=tenant_id) as conn:
            rows = conn.execute(
                text(
                    "SELECT permissions FROM tenant_custom_roles "
                    "WHERE tenant_id = CAST(:tid AS uuid) AND LOWER(name) = ANY(:names)"
                ),
                {"tid": tenant_id, "names": lowered},
            ).fetchall()
            perms: set[str] = set()
            for row in rows:
                for p in row[0] or []:
                    s = str(p).strip()
                    if s and not s.startswith("platform:"):
                        perms.add(s)
            return sorted(perms)

    # ── Global Platform Integrations (Phase 8) ────────────────────────────────────────────────────

    def _serialize_global_integration(self, row: Any, *, include_secrets: bool = False) -> dict[str, Any]:
        raw_cfg = row["config_json"]
        config = dict(raw_cfg) if isinstance(raw_cfg, dict) else (json.loads(raw_cfg) if raw_cfg else {})
        enc_blob = str(row["secrets_enc"] or "")
        decrypted_secrets: dict[str, str] = {}
        if enc_blob:
            plain = decrypt_secret(enc_blob)
            if plain:
                try:
                    loaded = json.loads(plain)
                    if isinstance(loaded, dict):
                        decrypted_secrets = {str(k): str(v) for k, v in loaded.items() if v}
                except ValueError:
                    decrypted_secrets = {}
        item: dict[str, Any] = {
            "id": str(row["id"]),
            "category": str(row["category"]),
            "provider_key": str(row["provider_key"]),
            "display_name": str(row["display_name"]),
            "enabled": bool(row["enabled"]),
            "is_default": bool(row["is_default"]),
            "config": config,
            "configured_secret_keys": sorted(decrypted_secrets.keys()),
            "has_secrets": bool(decrypted_secrets),
            "last_test_status": str(row["last_test_status"] or "UNTESTED"),
            "last_tested_at": (
                row["last_tested_at"].astimezone(timezone.utc).isoformat()
                if row["last_tested_at"]
                else None
            ),
            "last_test_message": str(row["last_test_message"] or ""),
            "updated_by": str(row["updated_by"] or ""),
            "updated_at": row["updated_at"].astimezone(timezone.utc).isoformat(),
        }
        if include_secrets:
            item["secrets"] = decrypted_secrets
        return item

    def list_global_integrations(
        self,
        category: str | None = None,
        *,
        role: str = "SUPER_ADMIN",
        tenant_id: str | None = None,
        include_secrets: bool = False,
    ) -> list[dict[str, Any]]:
        with scoped_rls_connection(self._engine, role=role, tenant_id=tenant_id) as conn:
            sql = (
                "SELECT id, category, provider_key, display_name, enabled, is_default, "
                "config_json, secrets_enc, last_test_status, last_tested_at, last_test_message, "
                "updated_by, updated_at FROM global_integrations"
            )
            params: dict[str, Any] = {}
            if category:
                sql += " WHERE category = :cat"
                params["cat"] = category.upper()
            sql += " ORDER BY category ASC, is_default DESC, display_name ASC"
            rows = conn.execute(text(sql), params).mappings().fetchall()
            return [self._serialize_global_integration(r, include_secrets=include_secrets) for r in rows]

    def get_global_integration(
        self,
        category: str,
        provider_key: str,
        *,
        include_secrets: bool = False,
    ) -> dict[str, Any] | None:
        with scoped_rls_connection(self._engine, role="SUPER_ADMIN") as conn:
            row = conn.execute(
                text(
                    "SELECT id, category, provider_key, display_name, enabled, is_default, "
                    "config_json, secrets_enc, last_test_status, last_tested_at, last_test_message, "
                    "updated_by, updated_at FROM global_integrations "
                    "WHERE category = :cat AND provider_key = :pkey"
                ),
                {"cat": category.upper(), "pkey": provider_key},
            ).mappings().fetchone()
            return self._serialize_global_integration(row, include_secrets=include_secrets) if row else None

    def upsert_global_integration(
        self,
        *,
        category: str,
        provider_key: str,
        display_name: str,
        enabled: bool,
        is_default: bool,
        config: dict[str, Any],
        secrets_patch: dict[str, str] | None,
        updated_by: str,
    ) -> dict[str, Any]:
        cat = category.upper()
        with scoped_rls_connection(self._engine, role="SUPER_ADMIN") as conn:
            existing = conn.execute(
                text("SELECT secrets_enc FROM global_integrations WHERE category = :cat AND provider_key = :pkey"),
                {"cat": cat, "pkey": provider_key},
            ).fetchone()
            merged_secrets: dict[str, str] = {}
            if existing and existing[0]:
                plain = decrypt_secret(str(existing[0]))
                if plain:
                    try:
                        loaded = json.loads(plain)
                        if isinstance(loaded, dict):
                            merged_secrets = {str(k): str(v) for k, v in loaded.items() if v}
                    except ValueError:
                        merged_secrets = {}
            if secrets_patch:
                for k, v in secrets_patch.items():
                    if v is not None and str(v).strip() != "":
                        merged_secrets[str(k)] = str(v).strip()

            enc_blob = encrypt_secret(json.dumps(merged_secrets)) if merged_secrets else ""

            if is_default:
                conn.execute(
                    text("UPDATE global_integrations SET is_default = FALSE WHERE category = :cat"),
                    {"cat": cat},
                )

            conn.execute(
                text(
                    "INSERT INTO global_integrations "
                    "(category, provider_key, display_name, enabled, is_default, config_json, secrets_enc, updated_by, updated_at) "
                    "VALUES (:cat, :pkey, :dname, :en, :is_def, CAST(:cfg AS jsonb), :sec, :uby, NOW()) "
                    "ON CONFLICT (category, provider_key) DO UPDATE SET "
                    "display_name = EXCLUDED.display_name, enabled = EXCLUDED.enabled, "
                    "is_default = EXCLUDED.is_default, config_json = EXCLUDED.config_json, "
                    "secrets_enc = EXCLUDED.secrets_enc, updated_by = EXCLUDED.updated_by, updated_at = NOW()"
                ),
                {
                    "cat": cat,
                    "pkey": provider_key,
                    "dname": display_name,
                    "en": bool(enabled),
                    "is_def": bool(is_default),
                    "cfg": json.dumps(config or {}),
                    "sec": enc_blob,
                    "uby": updated_by,
                },
            )
            row = conn.execute(
                text(
                    "SELECT id, category, provider_key, display_name, enabled, is_default, "
                    "config_json, secrets_enc, last_test_status, last_tested_at, last_test_message, "
                    "updated_by, updated_at FROM global_integrations "
                    "WHERE category = :cat AND provider_key = :pkey"
                ),
                {"cat": cat, "pkey": provider_key},
            ).mappings().fetchone()
            return self._serialize_global_integration(row, include_secrets=False)

    def update_global_integration_test_result(
        self,
        *,
        category: str,
        provider_key: str,
        status_label: str,
        message: str,
    ) -> None:
        with scoped_rls_connection(self._engine, role="SUPER_ADMIN") as conn:
            conn.execute(
                text(
                    "UPDATE global_integrations "
                    "SET last_test_status = :st, last_tested_at = NOW(), last_test_message = :msg "
                    "WHERE category = :cat AND provider_key = :pkey"
                ),
                {"cat": category.upper(), "pkey": provider_key, "st": status_label, "msg": message},
            )

    def delete_global_integration(self, category: str, provider_key: str) -> bool:
        with scoped_rls_connection(self._engine, role="SUPER_ADMIN") as conn:
            res = conn.execute(
                text("DELETE FROM global_integrations WHERE category = :cat AND provider_key = :pkey"),
                {"cat": category.upper(), "pkey": provider_key},
            )
            return bool(res.rowcount and res.rowcount > 0)

    def get_active_global_smtp(self) -> dict[str, Any] | None:
        """Resolve enabled DB-backed Global SMTP settings (with decrypted password) for EmailSender."""
        items = self.list_global_integrations(category="SMTP", role="SUPER_ADMIN", include_secrets=True)
        for item in items:
            if item.get("enabled") and str(item.get("config", {}).get("smtp_host", "")).strip():
                cfg = item["config"]
                sec = item.get("secrets", {})
                return {
                    "enabled": True,
                    "smtp_host": str(cfg.get("smtp_host", "")).strip(),
                    "smtp_port": int(cfg.get("smtp_port") or 587),
                    "smtp_username": str(cfg.get("smtp_username") or "").strip(),
                    "smtp_password": str(sec.get("smtp_password") or ""),
                    "from_email": str(cfg.get("from_email") or cfg.get("smtp_username") or "").strip(),
                    "from_name": str(cfg.get("from_name") or "AgentoNex").strip(),
                    "use_tls": bool(cfg.get("use_tls", True)),
                }
        return None

    def get_user_permissions_by_email(
        self, email: str, tenant_id: str | None = None, only_role: str | None = None
    ) -> dict[str, Any] | None:
        """Resolve authoritative Control Plane roles, allowed_layers, permissions, and resource_scopes by email.

        ``tenant_id`` selects one organisation for members of several; otherwise the active, most recent
        membership is used. ``memberships`` lists all of the user's organisations.
        """
        email_lower = email.strip().lower()
        if not email_lower:
            return None
        if tenant_id is not None:
            try:
                tenant_id = str(uuid.UUID(tenant_id))
            except ValueError:
                return None
        with scoped_rls_connection(self._engine, role="SUPER_ADMIN") as conn:
            membership_rows = conn.execute(
                text(
                    "SELECT tu.tenant_id::text, tu.status FROM tenant_users tu "
                    "WHERE LOWER(tu.email) = :em ORDER BY tu.created_at"
                ),
                {"em": email_lower},
            ).fetchall()
            memberships = [{"tenant_id": str(r[0]), "status": str(r[1])} for r in membership_rows]
            row = conn.execute(
                text(
                    "SELECT tu.id::text AS user_id, tu.tenant_id::text AS tenant_id, tu.email, "
                    "tu.allowed_layers AS user_layers, tu.status AS user_status, t.status AS tenant_status, "
                    "tlp.layer_1_portal, tlp.layer_2_bi, tlp.layer_3_studio, "
                    "tlp.layer_4_execution, tlp.layer_5_presentation, tlp.observability_enabled "
                    "FROM tenant_users tu "
                    "JOIN tenants t ON t.id = tu.tenant_id "
                    "LEFT JOIN tenant_layer_permissions tlp ON tlp.tenant_id = t.id "
                    "WHERE LOWER(tu.email) = :em "
                    "AND (CAST(:tid AS uuid) IS NULL OR tu.tenant_id = CAST(:tid AS uuid)) "
                    "ORDER BY (tu.status = 'ACTIVE') DESC, tu.created_at DESC LIMIT 1"
                ),
                {"em": email_lower, "tid": tenant_id},
            ).mappings().fetchone()
            if row is None:
                return {"found": False, "email": email_lower, "roles": [], "allowed_layers": [],
                        "permissions": [], "memberships": memberships} if memberships else None

            user_id = str(row["user_id"])
            tenant_id = str(row["tenant_id"])
            role_rows = conn.execute(
                text("SELECT role_name FROM user_role_assignments WHERE user_id = CAST(:uid AS uuid)"),
                {"uid": user_id},
            ).fetchall()
            roles = [str(r[0]) for r in role_rows if r[0] and str(r[0]).strip()]
            all_roles = list(roles)
            active_role = None
            if only_role:
                # The member chose to work as one of their own roles: only that role's access applies.
                active_role = next((x for x in roles if x.strip().lower() == only_role.strip().lower()), None)
                if active_role is not None:
                    roles = [active_role]

            user_layers = {str(l) for l in (row["user_layers"] or []) if str(l).strip()}
            tenant_layers: set[str] = set()
            if row["layer_1_portal"]:
                tenant_layers.add("LAYER_1")
            if row["layer_2_bi"]:
                tenant_layers.add("LAYER_2")
            if row["layer_3_studio"]:
                tenant_layers.add("LAYER_3")
            if row["layer_4_execution"]:
                tenant_layers.add("LAYER_4")
            if row["layer_5_presentation"]:
                tenant_layers.add("LAYER_5")
            if row["observability_enabled"]:
                tenant_layers.add("OBSERVABILITY")
            effective_layers = sorted(user_layers.intersection(tenant_layers)) if tenant_layers else sorted(user_layers)

            custom_records: dict[str, dict[str, Any]] = {}
            if roles:
                lowered = [r.strip().lower() for r in roles]
                for name, perms_col, scopes_col in conn.execute(
                    text(
                        "SELECT name, permissions, resource_scopes FROM tenant_custom_roles "
                        "WHERE tenant_id = CAST(:tid AS uuid) AND LOWER(name) = ANY(:names)"
                    ),
                    {"tid": tenant_id, "names": lowered},
                ).fetchall():
                    custom_records[str(name).lower()] = {
                        "permissions": list(perms_col or []),
                        "resource_scopes": dict(scopes_col or {}),
                    }
            access = effective_access(roles, custom_records)

            effective_status = (
                "SUSPENDED"
                if str(row["tenant_status"]).upper() == "FROZEN" or str(row["user_status"]).upper() != "ACTIVE"
                else "ACTIVE"
            )
            return {
                "found": True,
                "user_id": user_id,
                "email": str(row["email"]),
                "tenant_id": tenant_id,
                "status": effective_status,
                "roles": roles,
                "all_roles": all_roles,
                "active_role": active_role,
                "allowed_layers": effective_layers,
                "permissions": access["permissions"],
                "resource_scopes": access["resource_scopes"],
                "memberships": memberships,
            }

    def delete_user(self, tenant_id: str, user_id: str) -> dict[str, Any] | None:
        """Remove a member and their pending/accepted invitations from an organisation."""
        with scoped_rls_connection(self._engine, role="TENANT_ADMIN", tenant_id=tenant_id) as conn:
            row = conn.execute(
                text(
                    "SELECT id, email, keycloak_user_id FROM tenant_users "
                    "WHERE tenant_id = CAST(:tid AS uuid) AND id = CAST(:uid AS uuid)"
                ),
                {"tid": tenant_id, "uid": user_id},
            ).mappings().fetchone()
            if row is None:
                return None

            email_val = str(row["email"])
            kc_uid = str(row["keycloak_user_id"]) if row["keycloak_user_id"] else None
            conn.execute(
                text(
                    "DELETE FROM tenant_invitations "
                    "WHERE tenant_id = CAST(:tid AS uuid) AND LOWER(email) = :em"
                ),
                {"tid": tenant_id, "em": email_val.lower()},
            )
            conn.execute(
                text(
                    "DELETE FROM tenant_users "
                    "WHERE tenant_id = CAST(:tid AS uuid) AND id = CAST(:uid AS uuid)"
                ),
                {"tid": tenant_id, "uid": user_id},
            )

        has_other_orgs = False
        with scoped_rls_connection(self._engine, role="SUPER_ADMIN") as sconn:
            cnt = sconn.execute(
                text("SELECT COUNT(*) FROM tenant_users WHERE LOWER(email) = :em"),
                {"em": email_val.lower()},
            ).scalar_one()
            has_other_orgs = int(cnt or 0) > 0

        return {
            "id": str(row["id"]),
            "email": email_val,
            "keycloak_user_id": kc_uid,
            "has_other_orgs": has_other_orgs,
        }
