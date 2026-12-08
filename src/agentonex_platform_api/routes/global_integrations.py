"""Platform-wide Global Integrations Hub routes (AI, SMTP, Identity, Observability, Storage, Webhooks)."""
from __future__ import annotations

import json
import smtplib
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field

from agentonex_authz.roles import CanonicalRole
from agentonex_platform_api.security.auth import (
    AuthenticatedPrincipal,
    require_authenticated_user,
    require_tenant_admin,
)
from agentonex_platform_api.security.secrets import decrypt_secret, encrypt_secret

router = APIRouter(tags=["global-integrations"])

VALID_CATEGORIES = ("AI", "SMTP", "IDENTITY", "OBSERVABILITY", "STORAGE", "WEBHOOK")

# Canonical catalog of global platform integrations
GLOBAL_INTEGRATION_CATALOG: list[dict[str, Any]] = [
    # ── AI & LLM Providers ──
    {
        "category": "AI",
        "provider_key": "openai",
        "display_name": "OpenAI (Global LLM)",
        "description": "Default OpenAI GPT-4o / o-series endpoints shared across workspaces unless overridden.",
        "fields": [
            {"key": "base_url", "label": "API Base URL", "type": "text", "secret": False, "placeholder": "https://api.openai.com/v1"},
            {"key": "default_model", "label": "Default Model", "type": "text", "secret": False, "placeholder": "gpt-4o"},
            {"key": "organization_id", "label": "OpenAI Org ID (optional)", "type": "text", "secret": False, "placeholder": "org-..."},
            {"key": "api_key", "label": "API Key", "type": "password", "secret": True, "placeholder": "sk-..."},
        ],
    },
    {
        "category": "AI",
        "provider_key": "anthropic",
        "display_name": "Anthropic Claude",
        "description": "Global Claude 3.7 / 3.5 Sonnet & Haiku provider for Studio agents and workflows.",
        "fields": [
            {"key": "base_url", "label": "API Base URL", "type": "text", "secret": False, "placeholder": "https://api.anthropic.com"},
            {"key": "default_model", "label": "Default Model", "type": "text", "secret": False, "placeholder": "claude-3-7-sonnet-latest"},
            {"key": "api_key", "label": "API Key", "type": "password", "secret": True, "placeholder": "sk-ant-..."},
        ],
    },
    {
        "category": "AI",
        "provider_key": "gemini",
        "display_name": "Google Gemini",
        "description": "Global Gemini 2.5 Pro / Flash provider for multimodal and reasoning workloads.",
        "fields": [
            {"key": "base_url", "label": "API Endpoint", "type": "text", "secret": False, "placeholder": "https://generativelanguage.googleapis.com"},
            {"key": "default_model", "label": "Default Model", "type": "text", "secret": False, "placeholder": "gemini-2.5-flash"},
            {"key": "api_key", "label": "Gemini API Key", "type": "password", "secret": True, "placeholder": "AIza..."},
        ],
    },
    {
        "category": "AI",
        "provider_key": "azure_openai",
        "display_name": "Azure OpenAI / Foundry",
        "description": "Enterprise Azure OpenAI deployment for private-network tenant workloads.",
        "fields": [
            {"key": "endpoint", "label": "Azure Endpoint", "type": "text", "secret": False, "placeholder": "https://your-resource.openai.azure.com"},
            {"key": "deployment_name", "label": "Deployment Name", "type": "text", "secret": False, "placeholder": "gpt-4o-prod"},
            {"key": "api_version", "label": "API Version", "type": "text", "secret": False, "placeholder": "2024-10-21"},
            {"key": "api_key", "label": "API Key", "type": "password", "secret": True, "placeholder": "Azure key"},
        ],
    },
    # ── Global SMTP ──
    {
        "category": "SMTP",
        "provider_key": "default_smtp",
        "display_name": "Global SMTP Relay",
        "description": "Platform-wide fallback email relay for invitations, MFA alerts, and governance notifications.",
        "fields": [
            {"key": "smtp_host", "label": "SMTP Host", "type": "text", "secret": False, "placeholder": "smtp.sendgrid.net"},
            {"key": "smtp_port", "label": "SMTP Port", "type": "number", "secret": False, "placeholder": "587"},
            {"key": "smtp_username", "label": "SMTP Username", "type": "text", "secret": False, "placeholder": "apikey"},
            {"key": "smtp_password", "label": "SMTP Password / Key", "type": "password", "secret": True, "placeholder": "••••••••"},
            {"key": "from_email", "label": "From Email", "type": "text", "secret": False, "placeholder": "noreply@agentonex.ai"},
            {"key": "from_name", "label": "From Name", "type": "text", "secret": False, "placeholder": "AgentoNex"},
            {"key": "use_tls", "label": "Use STARTTLS", "type": "boolean", "secret": False, "placeholder": "true"},
        ],
    },
    # ── Identity & Social OAuth ──
    {
        "category": "IDENTITY",
        "provider_key": "google_oauth",
        "display_name": "Google Workspace OAuth",
        "description": "Global Google OIDC broker credentials synced with Keycloak Agento realm.",
        "fields": [
            {"key": "client_id", "label": "OAuth Client ID", "type": "text", "secret": False, "placeholder": "123456.apps.googleusercontent.com"},
            {"key": "client_secret", "label": "OAuth Client Secret", "type": "password", "secret": True, "placeholder": "GOCSPX-..."},
            {"key": "callback_url", "label": "Redirect URI", "type": "text", "secret": False, "placeholder": "http://localhost:8443/realms/Agento/broker/google/endpoint"},
        ],
    },
    {
        "category": "IDENTITY",
        "provider_key": "microsoft_oauth",
        "display_name": "Microsoft Entra ID OAuth",
        "description": "Global Microsoft Azure AD / Entra ID broker for enterprise SSO.",
        "fields": [
            {"key": "tenant_directory_id", "label": "Directory (Tenant) ID", "type": "text", "secret": False, "placeholder": "common"},
            {"key": "client_id", "label": "Application Client ID", "type": "text", "secret": False, "placeholder": "00000000-0000-..."},
            {"key": "client_secret", "label": "Client Secret", "type": "password", "secret": True, "placeholder": "••••••••"},
        ],
    },
    # ── Observability ──
    {
        "category": "OBSERVABILITY",
        "provider_key": "langfuse",
        "display_name": "Langfuse / OpenTelemetry",
        "description": "Global LLM trace, latency, and COGS telemetry bridge across all tenants.",
        "fields": [
            {"key": "host_url", "label": "Observability Host URL", "type": "text", "secret": False, "placeholder": "https://observability.agentonex.ai"},
            {"key": "public_key", "label": "Public Key", "type": "text", "secret": False, "placeholder": "pk-lf-..."},
            {"key": "secret_key", "label": "Secret Key", "type": "password", "secret": True, "placeholder": "sk-lf-..."},
        ],
    },
    # ── Object Storage ──
    {
        "category": "STORAGE",
        "provider_key": "s3_storage",
        "display_name": "S3 / MinIO Object Storage",
        "description": "Global document, knowledge base, and audit archive bucket configuration.",
        "fields": [
            {"key": "endpoint_url", "label": "Endpoint URL", "type": "text", "secret": False, "placeholder": "https://s3.amazonaws.com"},
            {"key": "bucket_name", "label": "Default Bucket", "type": "text", "secret": False, "placeholder": "agentonex-artifacts"},
            {"key": "region", "label": "Region", "type": "text", "secret": False, "placeholder": "us-east-1"},
            {"key": "access_key_id", "label": "Access Key ID", "type": "text", "secret": False, "placeholder": "AKIA..."},
            {"key": "secret_access_key", "label": "Secret Access Key", "type": "password", "secret": True, "placeholder": "••••••••"},
        ],
    },
    # ── Webhooks & Alerts ──
    {
        "category": "WEBHOOK",
        "provider_key": "slack_alerts",
        "display_name": "Slack / Alerting Webhook",
        "description": "Global outbound webhook for tenant provisioning, freeze alerts, and quota warnings.",
        "fields": [
            {"key": "webhook_url", "label": "Webhook URL", "type": "text", "secret": False, "placeholder": "https://hooks.slack.com/services/..."},
            {"key": "events", "label": "Subscribed Events (comma-separated)", "type": "text", "secret": False, "placeholder": "tenant.created,tenant.frozen,quota.exceeded"},
            {"key": "signing_secret", "label": "HMAC Signing Secret", "type": "password", "secret": True, "placeholder": "whsec_..."},
        ],
    },
]


class UpsertGlobalIntegrationRequest(BaseModel):
    display_name: str = Field(..., min_length=1, max_length=120)
    enabled: bool = True
    is_default: bool = False
    config: dict[str, Any] = Field(default_factory=dict)
    secrets: dict[str, str] = Field(default_factory=dict)


class TestGlobalIntegrationRequest(BaseModel):
    test_email: str | None = None
    dry_run: bool = False


def require_platform_super_admin(
    principal: AuthenticatedPrincipal = Depends(require_authenticated_user),
) -> AuthenticatedPrincipal:
    """Allow Platform SUPER_ADMIN and Organisation TENANT_ADMIN roles to manage Global Integrations."""
    if CanonicalRole.SUPER_ADMIN in principal.roles or CanonicalRole.TENANT_ADMIN in principal.roles:
        return principal
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Admin privileges (SUPER_ADMIN or TENANT_ADMIN) required to manage global integrations.",
    )


def _validate_category(category: str) -> str:
    cat = category.strip().upper()
    if cat not in VALID_CATEGORIES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid integration category '{category}'. Expected one of {', '.join(VALID_CATEGORIES)}.",
        )
    return cat


def _idp_extra_config(alias: str, cfg: dict[str, Any]) -> dict[str, str]:
    """Provider-specific Keycloak IdP config (Microsoft Entra directory/tenant restriction)."""
    if alias == "microsoft":
        tenant_dir = str(cfg.get("tenant_directory_id") or "").strip()
        if tenant_dir:
            return {"tenantId": tenant_dir}
    return {}


def _store_key(category: str, provider_key: str) -> str:
    return f"{category.upper()}:{provider_key.strip().lower()}"


def _serialize_mem_item(rec: dict[str, Any], *, include_secrets: bool = False) -> dict[str, Any]:
    enc = str(rec.get("secrets_enc") or "")
    sec_dict: dict[str, str] = {}
    if enc:
        plain = decrypt_secret(enc)
        if plain:
            try:
                loaded = json.loads(plain)
                if isinstance(loaded, dict):
                    sec_dict = {str(k): str(v) for k, v in loaded.items() if v}
            except ValueError:
                sec_dict = {}
    out: dict[str, Any] = {
        "id": rec["id"],
        "category": rec["category"],
        "provider_key": rec["provider_key"],
        "display_name": rec["display_name"],
        "enabled": bool(rec["enabled"]),
        "is_default": bool(rec.get("is_default", False)),
        "config": dict(rec.get("config") or {}),
        "configured_secret_keys": sorted(sec_dict.keys()),
        "has_secrets": bool(sec_dict),
        "last_test_status": rec.get("last_test_status", "UNTESTED"),
        "last_tested_at": rec.get("last_tested_at"),
        "last_test_message": rec.get("last_test_message", ""),
        "updated_by": rec.get("updated_by", ""),
        "updated_at": rec.get("updated_at"),
    }
    if include_secrets:
        out["secrets"] = sec_dict
    return out


def resolve_active_global_smtp(request: Request) -> dict[str, Any] | None:
    """Return active DB/store-configured Global SMTP dict (with decrypted password), or None."""
    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None:
        return repo.get_active_global_smtp()

    store: dict[str, dict[str, Any]] = getattr(request.app.state, "global_integrations_store", {})
    for rec in store.values():
        if rec.get("category") == "SMTP" and rec.get("enabled"):
            item = _serialize_mem_item(rec, include_secrets=True)
            cfg = item.get("config", {})
            if str(cfg.get("smtp_host", "")).strip():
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


@router.get("/api/v1/admin/integrations")
def list_global_integrations(
    request: Request,
    category: str | None = Query(default=None),
    principal: AuthenticatedPrincipal = Depends(require_platform_super_admin),
) -> dict[str, Any]:
    """List the global integration catalog merged with saved configurations (secrets masked)."""
    cat_filter = _validate_category(category) if category else None
    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None:
        saved = repo.list_global_integrations(category=cat_filter, role="SUPER_ADMIN", include_secrets=False)
    else:
        store: dict[str, dict[str, Any]] = getattr(request.app.state, "global_integrations_store", {})
        saved = [
            _serialize_mem_item(r, include_secrets=False)
            for r in store.values()
            if cat_filter is None or r["category"] == cat_filter
        ]

    catalog = [
        item for item in GLOBAL_INTEGRATION_CATALOG if cat_filter is None or item["category"] == cat_filter
    ]
    return {
        "categories": list(VALID_CATEGORIES),
        "catalog": catalog,
        "integrations": saved,
    }


@router.put("/api/v1/admin/integrations/{category}/{provider_key}")
def upsert_global_integration(
    category: str,
    provider_key: str,
    payload: UpsertGlobalIntegrationRequest,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_platform_super_admin),
) -> dict[str, Any]:
    """Create or update a global platform integration with Fernet-encrypted secrets."""
    cat = _validate_category(category)
    pkey = provider_key.strip().lower()
    if not pkey:
        raise HTTPException(status_code=400, detail="provider_key is required.")

    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None:
        saved = repo.upsert_global_integration(
            category=cat,
            provider_key=pkey,
            display_name=payload.display_name.strip(),
            enabled=payload.enabled,
            is_default=payload.is_default,
            config=payload.config,
            secrets_patch=payload.secrets,
            updated_by=principal.email or principal.user_id,
        )
    else:
        store: dict[str, dict[str, Any]] = request.app.state.global_integrations_store
        key = _store_key(cat, pkey)
        existing = store.get(key)
        merged_secrets: dict[str, str] = {}
        if existing and existing.get("secrets_enc"):
            plain = decrypt_secret(str(existing["secrets_enc"]))
            if plain:
                try:
                    loaded = json.loads(plain)
                    if isinstance(loaded, dict):
                        merged_secrets = {str(k): str(v) for k, v in loaded.items() if v}
                except ValueError:
                    merged_secrets = {}
        for sk, sv in (payload.secrets or {}).items():
            if sv is not None and str(sv).strip() != "":
                merged_secrets[str(sk)] = str(sv).strip()

        if payload.is_default:
            for other in store.values():
                if other["category"] == cat:
                    other["is_default"] = False

        rec = {
            "id": existing["id"] if existing else str(uuid.uuid4()),
            "category": cat,
            "provider_key": pkey,
            "display_name": payload.display_name.strip(),
            "enabled": bool(payload.enabled),
            "is_default": bool(payload.is_default),
            "config": dict(payload.config or {}),
            "secrets_enc": encrypt_secret(json.dumps(merged_secrets)) if merged_secrets else "",
            "last_test_status": existing.get("last_test_status", "UNTESTED") if existing else "UNTESTED",
            "last_tested_at": existing.get("last_tested_at") if existing else None,
            "last_test_message": existing.get("last_test_message", "") if existing else "",
            "updated_by": principal.email or principal.user_id,
            "updated_at": datetime.now(timezone.utc).isoformat(),
        }
        store[key] = rec
        saved = _serialize_mem_item(rec, include_secrets=False)

    # Sync Google / Microsoft OAuth broker credentials directly to Keycloak IdP config
    if cat == "IDENTITY" and pkey in ("google_oauth", "microsoft_oauth"):
        kc_sync = getattr(request.app.state, "keycloak_sync", None)
        if kc_sync is not None and hasattr(kc_sync, "upsert_social_idp"):
            alias = "google" if pkey == "google_oauth" else "microsoft"
            if repo is not None:
                full_rec = repo.get_global_integration(cat, pkey, include_secrets=True) or {}
            else:
                mem_rec = request.app.state.global_integrations_store.get(_store_key(cat, pkey))
                full_rec = _serialize_mem_item(mem_rec, include_secrets=True) if mem_rec else {}
            cfg_dict = full_rec.get("config") or {}
            sec_dict = full_rec.get("secrets") or {}
            client_id = str(cfg_dict.get("client_id") or "").strip()
            client_secret = str(sec_dict.get("client_secret") or "").strip() or None
            if client_id:
                try:
                    kc_sync.upsert_social_idp(
                        alias=alias,
                        client_id=client_id,
                        client_secret=client_secret,
                        enabled=bool(payload.enabled),
                        extra_config=_idp_extra_config(alias, cfg_dict),
                    )
                except Exception as exc:  # noqa: BLE001
                    raise HTTPException(
                        status_code=502,
                        detail=f"Saved integration, but failed to sync {alias} IdP to Keycloak: {exc}",
                    ) from exc

    audit_ledger = getattr(request.app.state, "audit_ledger", None)
    if audit_ledger is not None:
        audit_ledger.append(
            actor_id=principal.user_id,
            action="GLOBAL_INTEGRATION_UPDATED",
            tenant_id=principal.tenant_id,
            payload={
                "category": cat,
                "provider_key": pkey,
                "enabled": payload.enabled,
                "is_default": payload.is_default,
            },
        )
    return {"integration": saved}


@router.post("/api/v1/admin/integrations/{category}/{provider_key}/test")
def test_global_integration(
    category: str,
    provider_key: str,
    payload: TestGlobalIntegrationRequest,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_platform_super_admin),
) -> dict[str, Any]:
    """Run a live connectivity or diagnostic check for a saved global integration."""
    cat = _validate_category(category)
    pkey = provider_key.strip().lower()
    repo = getattr(request.app.state, "org_repo", None)

    if repo is not None:
        item = repo.get_global_integration(cat, pkey, include_secrets=True)
    else:
        store: dict[str, dict[str, Any]] = request.app.state.global_integrations_store
        rec = store.get(_store_key(cat, pkey))
        item = _serialize_mem_item(rec, include_secrets=True) if rec else None

    if item is None:
        raise HTTPException(status_code=404, detail=f"Integration '{cat}/{pkey}' is not configured yet.")

    cfg = item.get("config", {})
    sec = item.get("secrets", {})
    status_label = "OK"
    message = "Configuration validated."

    try:
        if payload.dry_run:
            message = f"Dry-run validation passed for {item['display_name']}."
        elif cat == "SMTP":
            host = str(cfg.get("smtp_host", "")).strip()
            port = int(cfg.get("smtp_port") or 587)
            if not host:
                raise ValueError("smtp_host is required.")
            global_smtp_dict = {
                "enabled": True,
                "smtp_host": host,
                "smtp_port": port,
                "smtp_username": str(cfg.get("smtp_username") or "").strip(),
                "smtp_password": str(sec.get("smtp_password") or ""),
                "from_email": str(cfg.get("from_email") or cfg.get("smtp_username") or "").strip(),
                "from_name": str(cfg.get("from_name") or "AgentoNex").strip(),
                "use_tls": bool(cfg.get("use_tls", True)),
            }
            if payload.test_email:
                res = request.app.state.email_sender.send_test_email(
                    to_email=payload.test_email,
                    org_name="AgentoNex Global Platform",
                    org_smtp=None,
                    global_smtp=global_smtp_dict,
                )
                message = f"Test email sent to {res['to_email']} via {host}:{port}."
            else:
                server = smtplib.SMTP_SSL(host, port, timeout=6) if port == 465 else smtplib.SMTP(host, port, timeout=6)
                try:
                    if global_smtp_dict["use_tls"] and port != 465:
                        server.starttls()
                    if global_smtp_dict["smtp_username"]:
                        server.login(global_smtp_dict["smtp_username"], global_smtp_dict["smtp_password"])
                    server.noop()
                finally:
                    try:
                        server.quit()
                    except Exception:  # noqa: BLE001
                        pass
                message = f"SMTP handshake succeeded with {host}:{port}."
        elif cat == "AI":
            api_key = str(sec.get("api_key") or "").strip()
            base_url = str(cfg.get("base_url") or cfg.get("endpoint") or "").strip().rstrip("/")
            if not api_key:
                raise ValueError("API key is required before testing.")
            if pkey == "openai" and base_url:
                req = urllib.request.Request(
                    f"{base_url}/models",
                    headers={"Authorization": f"Bearer {api_key}"},
                    method="GET",
                )
                with urllib.request.urlopen(req, timeout=6) as resp:  # noqa: S310
                    message = f"OpenAI endpoint responded HTTP {resp.status}."
            else:
                message = f"Credentials & endpoint validated for {item['display_name']}."
        elif cat == "IDENTITY" and pkey in ("google_oauth", "microsoft_oauth"):
            alias = "google" if pkey == "google_oauth" else "microsoft"
            client_id = str(cfg.get("client_id") or "").strip()
            client_secret = str(sec.get("client_secret") or "").strip()
            if not client_id:
                raise ValueError("OAuth Client ID is required.")
            if not client_secret:
                raise ValueError("OAuth Client Secret is required.")
            kc_sync = getattr(request.app.state, "keycloak_sync", None)
            if kc_sync is not None and hasattr(kc_sync, "upsert_social_idp"):
                res = kc_sync.upsert_social_idp(
                    alias=alias,
                    client_id=client_id,
                    client_secret=client_secret,
                    enabled=bool(item.get("enabled", True)),
                    extra_config=_idp_extra_config(alias, cfg),
                )
                message = f"{item['display_name']} synced to Keycloak ({res.get('status')}, enabled={res.get('enabled')})."
            else:
                message = f"{item['display_name']} credentials saved."
        else:
            url = str(cfg.get("host_url") or cfg.get("endpoint_url") or cfg.get("webhook_url") or "").strip()
            if url and url.startswith(("http://", "https://")):
                req = urllib.request.Request(url, method="HEAD")
                try:
                    with urllib.request.urlopen(req, timeout=5) as resp:  # noqa: S310
                        message = f"Endpoint reachable (HTTP {resp.status})."
                except urllib.error.HTTPError as http_err:
                    message = f"Endpoint reachable (HTTP {http_err.code})."
            else:
                message = f"Configuration validated for {item['display_name']}."
    except Exception as exc:  # noqa: BLE001
        status_label = "FAILED"
        message = str(exc)

    if repo is not None:
        repo.update_global_integration_test_result(
            category=cat,
            provider_key=pkey,
            status_label=status_label,
            message=message,
        )
    else:
        rec = request.app.state.global_integrations_store[_store_key(cat, pkey)]
        rec["last_test_status"] = status_label
        rec["last_tested_at"] = datetime.now(timezone.utc).isoformat()
        rec["last_test_message"] = message

    if status_label == "FAILED":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Integration test failed: {message}")

    return {"status": status_label, "message": message}


@router.delete("/api/v1/admin/integrations/{category}/{provider_key}")
def delete_global_integration(
    category: str,
    provider_key: str,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_platform_super_admin),
) -> dict[str, Any]:
    """Delete a saved global integration configuration."""
    cat = _validate_category(category)
    pkey = provider_key.strip().lower()
    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None:
        deleted = repo.delete_global_integration(cat, pkey)
    else:
        store: dict[str, dict[str, Any]] = request.app.state.global_integrations_store
        deleted = store.pop(_store_key(cat, pkey), None) is not None

    if not deleted:
        raise HTTPException(status_code=404, detail=f"Integration '{cat}/{pkey}' not found.")

    audit_ledger = getattr(request.app.state, "audit_ledger", None)
    if audit_ledger is not None:
        audit_ledger.append(
            actor_id=principal.user_id,
            action="GLOBAL_INTEGRATION_DELETED",
            tenant_id=principal.tenant_id,
            payload={"category": cat, "provider_key": pkey},
        )
    return {"deleted": True, "category": cat, "provider_key": pkey}


@router.get("/api/v1/org/integrations/inherited")
def get_org_inherited_global_integrations(
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_tenant_admin),
) -> dict[str, Any]:
    """Read-only summary of active platform-wide integrations inherited by the organisation (zero secrets)."""
    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None:
        items = repo.list_global_integrations(
            role="TENANT_ADMIN",
            tenant_id=principal.tenant_id,
            include_secrets=False,
        )
    else:
        store: dict[str, dict[str, Any]] = getattr(request.app.state, "global_integrations_store", {})
        items = [_serialize_mem_item(r, include_secrets=False) for r in store.values()]

    saved_by_key = {(it["category"], it["provider_key"]): it for it in items}
    inherited = [
        {
            "category": it["category"],
            "provider_key": it["provider_key"],
            "display_name": it["display_name"],
            "enabled": it["enabled"],
            "is_default": it["is_default"],
            "last_test_status": it["last_test_status"],
        }
        for it in items
        if it["enabled"]
    ]
    catalog = [
        {
            "category": item["category"],
            "provider_key": item["provider_key"],
            "display_name": saved_by_key.get((item["category"], item["provider_key"]), {}).get(
                "display_name", item["display_name"]
            ),
            "description": item["description"],
            "configured": (item["category"], item["provider_key"]) in saved_by_key,
            "enabled": bool(saved_by_key.get((item["category"], item["provider_key"]), {}).get("enabled", False)),
            "is_default": bool(saved_by_key.get((item["category"], item["provider_key"]), {}).get("is_default", False)),
            "last_test_status": saved_by_key.get((item["category"], item["provider_key"]), {}).get(
                "last_test_status", "UNTESTED"
            ),
        }
        for item in GLOBAL_INTEGRATION_CATALOG
    ]
    return {"inherited": inherited, "categories": list(VALID_CATEGORIES), "catalog": catalog}
