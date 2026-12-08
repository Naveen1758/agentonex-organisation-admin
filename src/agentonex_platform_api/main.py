"""FastAPI application factory for AgentoNex Platform & Organisation Admin Control Plane."""
from __future__ import annotations

import os
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request

from agentonex_platform_api.db.database import create_app_engine
from agentonex_platform_api.db.repositories import PostgresAuditLedger, PostgresOrgAdminRepository
from agentonex_platform_api.integrations.email_sender import EmailSender
from agentonex_platform_api.integrations.keycloak_sync import KeycloakUserSync
from agentonex_platform_api.routes.auth_session import router as auth_session_router
from agentonex_platform_api.routes.edge import router as edge_router
from agentonex_platform_api.routes.registry import router as registry_router
from agentonex_platform_api.registry.store import (
    InMemoryManifestStore,
    PostgresManifestStore,
    load_own_manifests,
)
from agentonex_platform_api.routes.global_integrations import router as global_integrations_router
from agentonex_platform_api.routes.org_admin import router as org_admin_router
from agentonex_platform_api.routes.tenants import InMemoryEventBus, router as tenants_router
from agentonex_platform_api.security.audit import InMemoryAuditLedger
from agentonex_platform_api.security.auth import InMemoryBlacklistStore
from agentonex_platform_api.security.jwks import JwtKeyResolver
from agentonex_platform_api.security.redis_blacklist import RedisBlacklistStore
from agentonex_platform_api.security.redis_events import RedisEventBus


@asynccontextmanager
async def _lifespan(app: FastAPI):
    try:
        yield
    finally:
        engine = getattr(app.state, "db_engine", None)
        if engine is not None:
            engine.dispose()


def create_app(
    jwt_public_key: str = "",
    database_url: str | None = None,
    redis_url: str | None = None,
    keycloak_sync: KeycloakUserSync | None = None,
    jwks_url: str = "",
    internal_service_token: str | None = None,
) -> FastAPI:
    """Create and configure the Platform & Organisation Admin FastAPI application."""
    app = FastAPI(
        title="AgentoNex Platform Admin API",
        version="0.5.0",
        docs_url="/api/v1/admin/docs",
        lifespan=_lifespan,
    )
    resolved_db_url = database_url if database_url is not None else os.getenv("PLATFORM_DATABASE_URL")
    resolved_redis_url = redis_url if redis_url is not None else os.getenv("PLATFORM_REDIS_URL")
    resolved_kc = keycloak_sync or KeycloakUserSync()
    resolved_pem = jwt_public_key or os.getenv("PLATFORM_JWT_PUBLIC_KEY", "")
    resolved_jwks_url = jwks_url or os.getenv("KEYCLOAK_JWKS_URL", "")
    if not resolved_pem and not resolved_jwks_url:
        resolved_jwks_url = f"{resolved_kc.server_url}/realms/{resolved_kc.realm}/protocol/openid-connect/certs"

    db_engine = create_app_engine(resolved_db_url) if resolved_db_url else None
    app.state.jwt_public_key = resolved_pem
    # Shared secret that subdomain services present to call internal control-plane endpoints.
    app.state.internal_service_token = (
        internal_service_token
        if internal_service_token is not None
        else os.getenv("PLATFORM_INTERNAL_TOKEN", "")
    )
    app.state.key_resolver = JwtKeyResolver(public_key_pem=resolved_pem, jwks_url=resolved_jwks_url)
    app.state.db_engine = db_engine
    app.state.org_repo = PostgresOrgAdminRepository(db_engine) if db_engine is not None else None
    app.state.blacklist_store = (
        RedisBlacklistStore(resolved_redis_url) if resolved_redis_url else InMemoryBlacklistStore()
    )
    app.state.audit_ledger = (
        PostgresAuditLedger(db_engine) if db_engine is not None else InMemoryAuditLedger()
    )
    app.state.keycloak_sync = resolved_kc
    app.state.email_sender = EmailSender()
    app.state.event_bus = RedisEventBus(resolved_redis_url) if resolved_redis_url else InMemoryEventBus()
    app.state.tenant_store = {}
    app.state.org_user_store = {}
    app.state.org_custom_role_store = {}
    app.state.org_settings_store = {}
    app.state.org_smtp_store = {}
    app.state.org_invitation_store = {}
    app.state.org_usage_store = {}
    app.state.org_totp_store = {}
    app.state.global_integrations_store = {}
    app.state.manifest_store = (
        PostgresManifestStore(db_engine) if db_engine is not None else InMemoryManifestStore()
    )
    # platform-api owns the Portal (Layer 1) and Observability manifests; other subdomains register theirs.
    for own_manifest in load_own_manifests():
        app.state.manifest_store.upsert(own_manifest)

    @app.middleware("http")
    async def stamp_security_headers(request: Request, call_next):
        response = await call_next(request)
        if request.url.path.startswith("/api/v1/auth/") or request.url.path.startswith("/api/v1/org-admin"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {
            "status": "ok",
            "service": "agentonex-platform-api",
            "db_mode": "postgresql-rls" if db_engine is not None else "in-memory",
            "blacklist_mode": "redis" if resolved_redis_url else "in-memory",
            "event_bus": "redis" if resolved_redis_url else "in-memory",
            "keycloak_sync": "enabled" if app.state.keycloak_sync.enabled else "disabled",
        }

    app.include_router(tenants_router)
    app.include_router(org_admin_router)
    app.include_router(global_integrations_router)
    app.include_router(auth_session_router)
    app.include_router(edge_router)
    app.include_router(registry_router)
    return app


app = create_app()
