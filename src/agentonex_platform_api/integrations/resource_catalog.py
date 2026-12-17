"""Resilient tenant-scoped organisation resource catalog discovery for Layer-by-Layer Role Wizard."""
from __future__ import annotations

import os
import uuid
from typing import Any

import httpx

_DEFAULT_MODEL_CATALOG: list[dict[str, str]] = [
    {"id": "gpt-4o", "name": "OpenAI GPT-4o", "description": "Flagship multimodal reasoning & tool-use model"},
    {"id": "gpt-4o-mini", "name": "OpenAI GPT-4o mini", "description": "Fast, cost-efficient model for high-volume tasks"},
    {"id": "claude-3-5-sonnet", "name": "Anthropic Claude 3.5 Sonnet", "description": "High-accuracy coding, analysis, and agent orchestration"},
    {"id": "gemini-2.5-pro", "name": "Google Gemini 2.5 Pro", "description": "Long-context reasoning across docs, code, and workflows"},
    {"id": "gemini-2.5-flash", "name": "Google Gemini 2.5 Flash", "description": "Low-latency inference for interactive agents"},
    {"id": "azure-openai", "name": "Azure OpenAI (Enterprise)", "description": "Tenant-isolated Azure OpenAI deployment endpoint"},
    {"id": "ollama", "name": "Local / Ollama Runtime", "description": "Self-hosted private LLM inference"},
]


# Layer 2 AI model providers; ids match the {provider} path segment of the BI /ai-models API.
_BI_AI_PROVIDERS: list[dict[str, str]] = [
    {"id": "openai", "name": "OpenAI", "description": "GPT models"},
    {"id": "gemini", "name": "Google Gemini", "description": "Gemini models"},
    {"id": "anthropic", "name": "Anthropic", "description": "Claude models"},
    {"id": "custom", "name": "Other (LiteLLM)", "description": "Any LiteLLM model or custom endpoint"},
]


def _env_url(key: str, default: str) -> str:
    return os.getenv(key, default).strip().rstrip("/")


def _normalize_pg_dsn(raw: str) -> str:
    """Convert SQLAlchemy asyncpg/psycopg DSN into plain psycopg connection string."""
    return (
        raw.replace("postgresql+asyncpg://", "postgresql://")
        .replace("postgresql+psycopg://", "postgresql://")
    )


class OrgResourceCatalogClient:
    """Discovers tenant-scoped Layer 2-5 resources via PostgreSQL (with HTTP fallback)."""

    def __init__(self, timeout_seconds: float = 2.0) -> None:
        self._timeout = timeout_seconds

    def _fetch_json(self, url: str, tenant_id: str) -> Any | None:
        try:
            with httpx.Client(timeout=self._timeout) as client:
                resp = client.get(
                    url,
                    headers={
                        "X-AgentoNex-Tenant-Id": tenant_id,
                        "X-AgentoNex-Roles": "TENANT_ADMIN",
                    },
                )
                if resp.status_code == 200:
                    return resp.json()
        except Exception:
            return None
        return None

    @staticmethod
    def _extract_items(
        payload: Any,
        id_keys: tuple[str, ...],
        name_keys: tuple[str, ...],
        desc_keys: tuple[str, ...],
    ) -> list[dict[str, str]]:
        raw_list: list[Any] = []
        if isinstance(payload, list):
            raw_list = payload
        elif isinstance(payload, dict):
            for k in ("items", "data", "results", "projects", "workflows", "knowledge_bases", "use_cases"):
                val = payload.get(k)
                if isinstance(val, list):
                    raw_list = val
                    break
        items: list[dict[str, str]] = []
        for entry in raw_list:
            if not isinstance(entry, dict):
                continue
            rid = next((str(entry[k]) for k in id_keys if entry.get(k)), "")
            rname = next((str(entry[k]) for k in name_keys if entry.get(k)), rid)
            rdesc = next((str(entry[k]) for k in desc_keys if entry.get(k)), "")
            if rid:
                items.append({"id": rid, "name": rname, "description": rdesc[:140]})
        return items

    @staticmethod
    def _query_business_db(
        dsn: str,
        tenant_id: str,
        admin_email: str | None = None,
    ) -> dict[str, list[dict[str, str]]] | None:
        try:
            import psycopg

            with psycopg.connect(_normalize_pg_dsn(dsn), connect_timeout=2) as conn:
                resolved_tid = tenant_id
                if admin_email:
                    has_direct = conn.execute(
                        "SELECT 1 FROM business_tenants WHERE id = %s LIMIT 1",
                        (tenant_id,),
                    ).fetchone()
                    if has_direct is None:
                        member_row = conn.execute(
                            "SELECT tenant_id FROM business_members WHERE LOWER(email) = LOWER(%s) ORDER BY created_at DESC LIMIT 1",
                            (admin_email,),
                        ).fetchone()
                        if member_row and member_row[0]:
                            resolved_tid = str(member_row[0])

                kb_rows = conn.execute(
                    "SELECT id::text, name, COALESCE(description, '') "
                    "FROM business_knowledge_bases WHERE tenant_id = %s "
                    "ORDER BY name LIMIT 200",
                    (resolved_tid,),
                ).fetchall()
                uc_rows = conn.execute(
                    "SELECT id::text, title, COALESCE(status::text, '') "
                    "FROM business_use_cases WHERE tenant_id = %s "
                    "ORDER BY title LIMIT 200",
                    (resolved_tid,),
                ).fetchall()
                opp_rows = conn.execute(
                    "SELECT id::text, title, COALESCE(description, '') "
                    "FROM business_opportunities WHERE tenant_id = %s "
                    "ORDER BY title LIMIT 200",
                    (resolved_tid,),
                ).fetchall()
                disc_rows = conn.execute(
                    "SELECT id::text, COALESCE(status::text, 'Session') || ' (' || left(id::text, 8) || ')', COALESCE(status::text, '') "
                    "FROM business_discovery_sessions WHERE tenant_id = %s "
                    "ORDER BY id DESC LIMIT 200",
                    (resolved_tid,),
                ).fetchall()

                try:
                    int_rows = conn.execute(
                        "SELECT id::text, name, COALESCE(provider, '') "
                        "FROM business_integration_connections WHERE tenant_id = %s "
                        "ORDER BY name LIMIT 200",
                        (resolved_tid,),
                    ).fetchall()
                except Exception:
                    conn.rollback()
                    int_rows = []

                seen_uc: set[str] = set()
                use_cases: list[dict[str, str]] = []
                for rid, title, desc in [*uc_rows, *opp_rows]:
                    if rid not in seen_uc:
                        seen_uc.add(rid)
                        use_cases.append({"id": rid, "name": title, "description": str(desc)[:140]})

                return {
                    "knowledge_bases": [
                        {"id": r[0], "name": r[1], "description": str(r[2])[:140]} for r in kb_rows
                    ],
                    "use_cases": use_cases,
                    "discoveries": [
                        {"id": r[0], "name": r[1], "description": str(r[2])[:140]} for r in disc_rows
                    ],
                    "integrations": [
                        {"id": r[0], "name": r[1], "description": str(r[2])[:140]} for r in int_rows
                    ],
                }
        except Exception:
            return None

    @staticmethod
    def _query_studio_db(dsn: str, tenant_id: str) -> dict[str, list[dict[str, str]]] | None:
        try:
            uuid.UUID(tenant_id)
        except ValueError:
            return None
        try:
            import psycopg

            with psycopg.connect(_normalize_pg_dsn(dsn), connect_timeout=2) as conn:
                proj_rows = conn.execute(
                    "SELECT id::text, name, COALESCE(description, '') "
                    "FROM projects WHERE tenant_id = %s AND deleted_at IS NULL "
                    "ORDER BY name LIMIT 200",
                    (tenant_id,),
                ).fetchall()
                wf_rows = conn.execute(
                    "SELECT id::text, name, COALESCE(description, '') "
                    "FROM workflows WHERE tenant_id = %s AND deleted_at IS NULL "
                    "ORDER BY name LIMIT 200",
                    (tenant_id,),
                ).fetchall()
                tool_rows = conn.execute(
                    "SELECT DISTINCT td.id::text, td.name, "
                    "COALESCE(NULLIF(td.description, ''), COALESCE(td.category, '') || ' · ' || COALESCE(td.tool_type, '')) "
                    "FROM tool_definitions td "
                    "LEFT JOIN tool_configurations tc ON tc.tool_id = td.id AND tc.tenant_id = %s "
                    "WHERE tc.id IS NOT NULL OR td.is_system = TRUE OR LOWER(COALESCE(td.visibility, '')) = 'public' "
                    "ORDER BY td.name LIMIT 200",
                    (tenant_id,),
                ).fetchall()
                skill_rows = conn.execute(
                    "SELECT id::text, name, "
                    "COALESCE(NULLIF(description, ''), COALESCE(category, '') || ' · ' || COALESCE(skill_type, '')) "
                    "FROM skill_definitions "
                    "WHERE LOWER(COALESCE(visibility, 'public')) IN ('public', 'global', 'system') "
                    "OR LOWER(COALESCE(scope, '')) IN ('global', 'system', 'public') "
                    "OR workspace_id IS NULL "
                    "OR workspace_id IN (SELECT id FROM workspaces WHERE tenant_id = %s) "
                    "ORDER BY name LIMIT 200",
                    (tenant_id,),
                ).fetchall()
                ext_rows = conn.execute(
                    "SELECT id::text, name, COALESCE(provider_type, 'External Provider') "
                    "FROM provider_definitions "
                    "ORDER BY name LIMIT 200"
                ).fetchall()
                model_rows = conn.execute(
                    "SELECT m.id::text, m.name, p.name FROM ai_models m "
                    "JOIN workspace_providers p ON p.id = m.provider_id "
                    "JOIN workspaces w ON w.id = p.workspace_id "
                    "WHERE w.tenant_id = %s ORDER BY m.name LIMIT 200",
                    (tenant_id,),
                ).fetchall()
                dash_rows = conn.execute(
                    "SELECT id::text, name, COALESCE(description, '') "
                    "FROM dashboards WHERE tenant_id = %s "
                    "ORDER BY name LIMIT 200",
                    (tenant_id,),
                ).fetchall()

                return {
                    "projects": [{"id": r[0], "name": r[1], "description": str(r[2])[:140]} for r in proj_rows],
                    "workflows": [{"id": r[0], "name": r[1], "description": str(r[2])[:140]} for r in wf_rows],
                    "tools": [{"id": r[0], "name": r[1], "description": str(r[2])[:140]} for r in tool_rows],
                    "skills": [{"id": r[0], "name": r[1], "description": str(r[2])[:140]} for r in skill_rows],
                    "external_configs": [{"id": r[0], "name": r[1], "description": str(r[2])[:140]} for r in ext_rows],
                    "models": [{"id": r[0], "name": r[1], "description": str(r[2])[:140]} for r in model_rows],
                    "dashboards": [{"id": r[0], "name": r[1], "description": str(r[2])[:140]} for r in dash_rows],
                }
        except Exception:
            return None

    def fetch_catalog(
        self,
        tenant_id: str,
        *,
        allow_local_db: bool = False,
        admin_email: str | None = None,
    ) -> dict[str, Any]:
        """Return selectable org resources strictly scoped to tenant_id."""
        bi_dsn = os.getenv("BUSINESS_DATABASE_URL", "").strip() or (
            "postgresql://agento:password@127.0.0.1:5432/agento_business" if allow_local_db else ""
        )
        studio_dsn = os.getenv("STUDIO_DATABASE_URL", "").strip() or (
            "postgresql://agento:password@127.0.0.1:5432/agento" if allow_local_db else ""
        )

        bi_db = (
            self._query_business_db(bi_dsn, tenant_id, admin_email=admin_email if allow_local_db else None)
            if bi_dsn
            else None
        )
        studio_db = self._query_studio_db(studio_dsn, tenant_id) if studio_dsn else None

        bi_connected = bi_db is not None
        studio_connected = studio_db is not None

        if bi_db is not None:
            kbs = bi_db["knowledge_bases"]
            use_cases = bi_db["use_cases"]
            discoveries = bi_db["discoveries"]
            bi_integrations = bi_db["integrations"]
        else:
            bi_integrations = []
            bi_base = _env_url("BUSINESS_API_URL", "http://127.0.0.1:8002")
            kb_raw = self._fetch_json(f"{bi_base}/api/v1/business/knowledge-bases/", tenant_id)
            uc_raw = self._fetch_json(f"{bi_base}/api/v1/business/use-cases/", tenant_id) or self._fetch_json(
                f"{bi_base}/api/v1/business/opportunities/", tenant_id
            )
            disc_raw = self._fetch_json(f"{bi_base}/api/v1/business/discovery/", tenant_id)
            bi_connected = any(x is not None for x in (kb_raw, uc_raw, disc_raw))
            kbs = self._extract_items(kb_raw, ("id", "collection_id", "slug"), ("name", "title"), ("description",))
            use_cases = self._extract_items(uc_raw, ("id", "use_case_id"), ("title", "name"), ("description", "summary"))
            discoveries = self._extract_items(disc_raw, ("id", "session_id"), ("name", "title"), ("status", "description"))

        if studio_db is not None:
            projects = studio_db["projects"]
            workflows = studio_db["workflows"]
            tools = studio_db["tools"]
            skills = studio_db["skills"]
            external_configs = studio_db["external_configs"]
            models = studio_db["models"]
            dashboards = studio_db["dashboards"]
        else:
            studio_base = _env_url("STUDIO_API_URL", "http://127.0.0.1:8000")
            proj_raw = self._fetch_json(f"{studio_base}/api/v1/projects", tenant_id)
            wf_raw = self._fetch_json(f"{studio_base}/api/v1/workflows", tenant_id) or self._fetch_json(
                f"{studio_base}/api/v1/workflow", tenant_id
            )
            tools_raw = self._fetch_json(f"{studio_base}/api/v1/tools", tenant_id)
            studio_connected = any(x is not None for x in (proj_raw, wf_raw, tools_raw))
            projects = self._extract_items(proj_raw, ("id", "project_id"), ("name", "title"), ("description",))
            workflows = self._extract_items(wf_raw, ("id", "workflow_id"), ("name", "title"), ("description",))
            tools = self._extract_items(tools_raw, ("id", "tool_id", "name"), ("name", "title"), ("description",))
            skills = []
            external_configs = []
            models = list(_DEFAULT_MODEL_CATALOG)
            dashboards = []

        return {
            "tenant_id": tenant_id,
            "connectivity": {
                "layer_2_bi": bi_connected,
                "layer_3_studio": studio_connected,
            },
            "resources": {
                "LAYER_2": {
                    "knowledge_bases": kbs,
                    "use_cases": use_cases,
                    "discoveries": discoveries,
                    "integrations": bi_integrations,
                    "ai_models": _BI_AI_PROVIDERS,
                },
                "LAYER_3": {
                    "projects": projects,
                    "workflows": workflows,
                    "tools": tools,
                    "skills": skills,
                    "models": models,
                    "external_configs": external_configs,
                    "modules": [
                        {"id": "l3_workspaces", "name": "Workspaces & Projects", "description": "Studio project & environment containers"},
                        {"id": "l3_agents", "name": "AI Agents & IDE", "description": "Agent builder, reasoning profiles & playground"},
                        {"id": "l3_prompts", "name": "Prompts & Guardrails", "description": "System prompts, safety rules & eval bench"},
                        {"id": "l3_tools", "name": "Tools, Skills & MCP", "description": "Custom tools, skills & MCP servers"},
                        {"id": "l3_workflows", "name": "Workflows & Pipelines", "description": "Multi-step DAGs & orchestration flows"},
                        {"id": "l3_variables", "name": "Variables & Secrets", "description": "Encrypted runtime variables & secrets"},
                    ],
                },
                "LAYER_4": {
                    "workflows": workflows,
                    "environments": [
                        {"id": "development", "name": "Development", "description": "Sandbox runs & iterative debugging"},
                        {"id": "staging", "name": "Staging", "description": "Pre-production QA & HITL validation"},
                        {"id": "production", "name": "Production", "description": "Live customer & enterprise executions"},
                    ],
                },
                "LAYER_5": {
                    "dashboards": dashboards,
                },
            },
        }
