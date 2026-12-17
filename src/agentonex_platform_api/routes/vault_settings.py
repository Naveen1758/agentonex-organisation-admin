"""Control Plane routes for Internal & External HashiCorp Vault configuration and secret CRUD.

Enforces per-organisation (tenant) isolation:
- SUPER_ADMIN: manages platform-level Vault config & path (default: agentonex/dev).
- TENANT_ADMIN: manages their own organisation's Vault config & isolated path
  (agentonex/organisation/<tenant slug>), preventing cross-tenant secret access.
- Members: only the Layer 2-5 folders their layers and Role Builder permissions allow.
"""
from __future__ import annotations

import logging
import os
import re
from urllib.parse import urlparse
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field, field_validator

from agentonex_authz.roles import CanonicalRole

from agentonex_platform_api.security.client_ip import client_ip
from agentonex_platform_api.security.outbound_guard import is_blocked_host
from agentonex_platform_api.secret_permissions import SECRET_LAYERS, secret_code
from agentonex_platform_api.security.auth import (
    AuthenticatedPrincipal,
    require_authenticated_user,
    resolve_principal_permissions,
)
from agentonex_platform_api.vault import VaultSecretStore

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/v1/admin/vault", tags=["Vault Settings"])


class VaultConfigPayload(BaseModel):
    mode: Literal["INTERNAL", "EXTERNAL"] = "INTERNAL"
    addr: str = Field(..., min_length=1)
    auth_method: Literal["TOKEN", "APPROLE"] = "TOKEN"
    token: str | None = None
    role_id: str | None = None
    secret_id: str | None = None
    namespace: str | None = None
    mount_point: str = "secret"
    secret_path: str = "agentonex/dev"
    skip_verify: bool = False


_SECRET_KEY_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
_MAX_SECRET_VALUE_CHARS = 64 * 1024
_MAX_KEYS_PER_SAVE = 100


class VaultSecretsPatch(BaseModel):
    secrets: dict[str, str] = Field(default_factory=dict)

    @field_validator("secrets")
    @classmethod
    def _check_secrets(cls, secrets: dict[str, str]) -> dict[str, str]:
        """Keys are names, not paths: no slashes, dots-only segments or empty names. Values are bounded."""
        if len(secrets) > _MAX_KEYS_PER_SAVE:
            raise ValueError(f"Save at most {_MAX_KEYS_PER_SAVE} secrets at a time.")
        for key, value in secrets.items():
            if not _SECRET_KEY_RE.fullmatch(key):
                raise ValueError("A secret name may use letters, digits, '_', '-' and '.', up to 128 characters, and no '/'.")
            if len(value) > _MAX_SECRET_VALUE_CHARS:
                raise ValueError(f"The value of '{key}' is longer than {_MAX_SECRET_VALUE_CHARS // 1024} KB.")
        return secrets
    secret_path: str | None = None
    scope_level: Literal["PLATFORM", "ORGANIZATION", "LAYER", "WORKSPACE", "PROJECT"] | None = None
    layer_code: str | None = None
    workspace_name: str | None = None
    project_name: str | None = None


def _is_super_admin(principal: AuthenticatedPrincipal) -> bool:
    # Normalised roles only: raw_roles also carries tenant-defined role names.
    return CanonicalRole.SUPER_ADMIN in principal.roles


def _scope_key(principal: AuthenticatedPrincipal) -> str:
    if _is_super_admin(principal) or not principal.tenant_id:
        return "platform"
    return f"tenant:{principal.tenant_id}"


def _slugify(value: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_-]+", "-", value.strip().lower()).strip("-")


def _tenant_record(request: Request, tenant_id: str) -> dict[str, Any]:
    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None:
        return repo.get_tenant_profile(tenant_id) or {}
    store = getattr(request.app.state, "tenant_store", None) or {}
    return next((rec for rec in store.values() if rec.get("id") == tenant_id), {})


def _org_slug(request: Request, principal: AuthenticatedPrincipal) -> str:
    # The tenant slug is unique and never changes; the display name is neither.
    tenant_id = principal.tenant_id or ""
    slug = str(_tenant_record(request, tenant_id).get("slug") or "") if tenant_id else ""
    return _slugify(slug or tenant_id)


def _is_admin(principal: AuthenticatedPrincipal) -> bool:
    """Platform admin, or an explicit organisation admin (legacy role aliases do not count)."""
    return _is_super_admin(principal) or (
        CanonicalRole.TENANT_ADMIN in principal.roles
        and CanonicalRole.TENANT_ADMIN.value in {r.upper() for r in principal.raw_roles}
    )


def require_vault_admin(
    principal: AuthenticatedPrincipal = Depends(require_authenticated_user),
) -> AuthenticatedPrincipal:
    if not _is_admin(principal):
        raise HTTPException(status_code=403, detail="Organisation admin access required.")
    return principal


def _member_layers(request: Request, principal: AuthenticatedPrincipal) -> dict[str, set[str]]:
    """Layers whose secrets this user may open, with the actions allowed on each."""
    if _is_admin(principal):
        return {layer: {"read", "create", "update", "delete"} for layer in SECRET_LAYERS}
    if not principal.tenant_id:
        return {}
    layers = set(principal.allowed_layers)
    company = _tenant_record(request, principal.tenant_id).get("allowed_layers")
    if company is not None:
        layers &= set(company)
    # Exact codes only: broad wildcards such as "*:read" must not open secrets.
    granted = resolve_principal_permissions(request, principal)
    access: dict[str, set[str]] = {}
    for layer in SECRET_LAYERS:
        actions = {a for a in ("read", "create", "update", "delete") if secret_code(layer, a) in granted}
        if layer in layers and "read" in actions:
            access[layer] = actions
    return access


def _authorised_path(
    request: Request,
    principal: AuthenticatedPrincipal,
    config_path: str,
    action: str,
    scope_level: str | None,
    layer_code: str | None,
    workspace_name: str | None,
    project_name: str | None,
    secret_path: str | None,
) -> str:
    """Resolve the secret path, refusing anything the caller has no permission for."""
    layer = (layer_code or "").upper()
    level = (scope_level or "").upper()
    if level in ("LAYER", "WORKSPACE", "PROJECT") and layer not in SECRET_LAYERS:
        raise HTTPException(status_code=400, detail="Choose Layer 2, 3, 4 or 5.")
    if not _is_admin(principal):
        # Members work only inside layer folders: no free paths, no organisation-wide scope.
        allowed = _member_layers(request, principal).get(layer, set())
        if level not in ("LAYER", "WORKSPACE", "PROJECT") or secret_path or action not in allowed:
            raise HTTPException(status_code=403, detail="Your role does not allow this on these secrets.")
    return _resolve_scoped_path(
        request,
        principal,
        scope_level=scope_level,
        layer_code=layer,
        workspace_name=workspace_name,
        project_name=project_name,
        fallback_path=secret_path or config_path,
    )


def _safe_path(path: str) -> str:
    """Reject paths whose segments could climb out of the intended folder."""
    clean = path.strip().strip("/")
    if clean and not all(
        re.fullmatch(r"[A-Za-z0-9_. -]+", part) and part.strip(". ") for part in clean.split("/")
    ):
        raise HTTPException(status_code=400, detail="Invalid secret path or mount point.")
    return clean


def _resolve_scoped_path(
    request: Request,
    principal: AuthenticatedPrincipal,
    scope_level: str | None = None,
    layer_code: str | None = None,
    workspace_name: str | None = None,
    project_name: str | None = None,
    fallback_path: str | None = None,
) -> str:
    """Resolve Vault path strictly on the server from Organization -> Layer -> Workspace -> Project."""
    level = (scope_level or "").upper()
    is_super = _is_super_admin(principal) or not principal.tenant_id
    if level == "PLATFORM" and is_super:
        return os.getenv("VAULT_SECRET_PATH") or "agentonex/dev"
    if level in ("ORGANIZATION", "LAYER", "WORKSPACE", "PROJECT") and principal.tenant_id:
        org = _org_slug(request, principal)
        base = f"agentonex/organisation/{org}"
        if level == "ORGANIZATION":
            return base
        layer = _slugify(layer_code or "") or "layer-1"
        if level == "LAYER":
            return f"{base}/{layer}"
        ws = _slugify(workspace_name or "") or "default"
        if level == "WORKSPACE":
            return f"{base}/{layer}/{ws}"
        proj = _slugify(project_name or "") or "default"
        return f"{base}/{layer}/{ws}/{proj}"
    if fallback_path:
        return _enforce_tenant_path(request, principal, fallback_path)
    return _default_secret_path(request, principal)


def _default_secret_path(request: Request, principal: AuthenticatedPrincipal) -> str:
    if _is_super_admin(principal) or not principal.tenant_id:
        return os.getenv("VAULT_SECRET_PATH") or "agentonex/dev"
    return f"agentonex/organisation/{_org_slug(request, principal)}"


def _enforce_tenant_path(request: Request, principal: AuthenticatedPrincipal, requested_path: str) -> str:
    clean = _safe_path(requested_path)
    if _is_super_admin(principal) or not principal.tenant_id:
        return clean or "agentonex/dev"
    prefix = f"agentonex/organisation/{_org_slug(request, principal)}"
    if not clean or clean == prefix:
        return prefix
    if clean.startswith(f"{prefix}/"):
        return clean
    if clean.startswith("agentonex/organisation/"):
        clean = clean[len("agentonex/organisation/"):]
    elif clean.startswith("agentonex/"):
        clean = clean[len("agentonex/"):]
    return f"{prefix}/{clean}" if clean else prefix


def _saved_config(request: Request, principal: AuthenticatedPrincipal) -> dict[str, Any] | None:
    """This scope's saved Vault connection: from this process, else from the database (shared by every replica)."""
    configs = getattr(request.app.state, "vault_configs", None)
    if configs is None:
        configs = request.app.state.vault_configs = {}
    key = _scope_key(principal)
    if key in configs:
        return configs[key]
    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None and hasattr(repo, "get_vault_config"):
        try:
            saved = repo.get_vault_config(key, None if key == "platform" else principal.tenant_id)
        except Exception:  # noqa: BLE001
            logger.error("Could not read the saved Vault settings", exc_info=True)
            raise HTTPException(status_code=503, detail="Saved Vault settings are unavailable. Please retry shortly.") from None
        if saved:
            configs[key] = saved
            return saved
    return None


def _get_config(request: Request, principal: AuthenticatedPrincipal) -> dict[str, Any]:
    saved = _saved_config(request, principal)
    if saved is not None:
        return saved
    return {
        "mode": "INTERNAL",
        "addr": os.getenv("VAULT_ADDR") or "http://127.0.0.1:8200",
        "auth_method": "APPROLE" if os.getenv("VAULT_ROLE_ID") else "TOKEN",
        "token": os.getenv("VAULT_TOKEN") or "",
        "role_id": os.getenv("VAULT_ROLE_ID") or "",
        "secret_id": os.getenv("VAULT_SECRET_ID") or "",
        "namespace": os.getenv("VAULT_NAMESPACE") or "",
        "mount_point": os.getenv("VAULT_MOUNT_POINT") or "secret",
        "secret_path": _default_secret_path(request, principal),
        "skip_verify": (os.getenv("VAULT_SKIP_VERIFY") or "").lower() in ("1", "true", "yes"),
        "platform_credentials": True,
    }


def _store_from_config(cfg: dict[str, Any]) -> VaultSecretStore:
    return VaultSecretStore(
        addr=cfg["addr"],
        auth_method=cfg.get("auth_method", "TOKEN"),
        token=cfg.get("token") or None,
        role_id=cfg.get("role_id") or None,
        secret_id=cfg.get("secret_id") or None,
        namespace=cfg.get("namespace") or None,
        mount_point=cfg.get("mount_point") or "secret",
        verify=not bool(cfg.get("skip_verify", False)),
    )


def _mask_config(cfg: dict[str, Any]) -> dict[str, Any]:
    return {
        "mode": cfg.get("mode", "INTERNAL"),
        "addr": cfg.get("addr", ""),
        "auth_method": cfg.get("auth_method", "TOKEN"),
        "has_token": bool(cfg.get("token")),
        "role_id": cfg.get("role_id") or "",
        "has_secret_id": bool(cfg.get("secret_id")),
        "namespace": cfg.get("namespace") or "",
        "mount_point": cfg.get("mount_point") or "secret",
        "secret_path": cfg.get("secret_path") or "agentonex/dev",
        "skip_verify": bool(cfg.get("skip_verify", False)),
    }


@router.get("/config")
def get_vault_config(
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_vault_admin),
) -> dict[str, Any]:
    out = _mask_config(_get_config(request, principal))
    out["org_slug"] = _org_slug(request, principal) if principal.tenant_id else "platform"
    out["is_super_admin"] = _is_super_admin(principal)
    return out


def _refuse_metadata_address(addr: str) -> None:
    """The API server connects to this address with real credentials, so never to a cloud metadata or link-local one."""
    try:
        host = urlparse(addr).hostname
    except ValueError:
        raise HTTPException(status_code=400, detail="That is not a valid Vault address.") from None
    if is_blocked_host(host):
        raise HTTPException(status_code=400, detail="That address is not allowed for a Vault connection.")
    # Production: set VAULT_ADDRESS_ALLOWLIST (comma-separated host names) so an admin can only point at Vault servers
    # you approved. The platform's own VAULT_ADDR host is always allowed. Unset: any non-metadata address (local dev).
    allowed = {h.strip().lower() for h in (os.getenv("VAULT_ADDRESS_ALLOWLIST") or "").split(",") if h.strip()}
    if allowed:
        platform_host = (urlparse(os.getenv("VAULT_ADDR") or "").hostname or "").lower()
        if platform_host:
            allowed.add(platform_host)
        if (host or "").lower() not in allowed:
            raise HTTPException(status_code=400, detail="That Vault address is not on the list your platform allows.")


def _build_config(
    payload: VaultConfigPayload,
    request: Request,
    principal: AuthenticatedPrincipal,
) -> dict[str, Any]:
    """Merge a form submission with the stored config without leaking stored credentials."""
    prev = _get_config(request, principal)
    addr = payload.addr.strip().rstrip("/")
    mount = _safe_path(payload.mount_point) or "secret"
    if not re.match(r"https?://[^/]+", addr):
        raise HTTPException(status_code=400, detail="Address must start with http:// or https://.")
    _refuse_metadata_address(addr)
    if payload.skip_verify and (os.getenv("VAULT_ALLOW_INSECURE_TLS") or "").lower() not in ("1", "true", "yes"):
        raise HTTPException(
            status_code=400,
            detail="Turning off certificate checks is not allowed here. Use a certificate your platform trusts.",
        )

    same_addr = addr == prev["addr"].rstrip("/")
    supplied = bool(payload.token or payload.secret_id)
    # Stored credentials are only ever sent to the address they were saved for.
    if not same_addr and not supplied:
        raise HTTPException(status_code=400, detail="Enter the credentials for the new address.")

    inherited = bool(prev.get("platform_credentials")) and not supplied
    if inherited and not _is_super_admin(principal) and mount != prev["mount_point"]:
        raise HTTPException(status_code=400, detail="Enter your own credentials to use another mount.")

    def secret(name: str) -> str:
        return getattr(payload, name) or (prev.get(name, "") if same_addr else "")

    return {
        "mode": payload.mode,
        "addr": addr,
        "auth_method": payload.auth_method,
        "token": secret("token"),
        "role_id": payload.role_id if payload.role_id is not None else prev.get("role_id", ""),
        "secret_id": secret("secret_id"),
        "namespace": (payload.namespace or "").strip(),
        "mount_point": mount,
        "secret_path": _enforce_tenant_path(request, principal, payload.secret_path),
        "skip_verify": payload.skip_verify,
        "platform_credentials": inherited,
    }


def _call_vault(action):
    """Run a Vault operation, reporting failures instead of pretending the path is empty."""
    try:
        return action()
    except Exception as exc:  # noqa: BLE001
        logger.warning("Vault request failed: %s", type(exc).__name__)
        hint = ""
        if type(exc).__name__ in {"Forbidden", "InvalidRequest", "Unauthorized"}:
            hint = " Vault refused the credentials. Add a valid token or AppRole in Vault settings, then test the connection."
        elif type(exc).__name__ in {"ConnectionError", "ConnectTimeout", "ReadTimeout"}:
            hint = " Vault is unreachable. Check the address in Vault settings."
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Vault request failed: {type(exc).__name__}.{hint}".replace("..", "."),
        ) from exc


def _audit(request: Request, principal: AuthenticatedPrincipal, action: str, payload: dict[str, Any]) -> None:
    """Record before changing anything: an unaudited change is not performed. Never pass secret values."""
    try:
        request.app.state.audit_ledger.append(
            actor_id=principal.user_id,
            action=action,
            tenant_id=principal.tenant_id,
            payload={"email": principal.email, "ip": client_ip(request), "app": "Portal", **payload},
        )
    except Exception as exc:  # noqa: BLE001
        logger.error("Audit write failed for %s", action, exc_info=True)
        raise HTTPException(status_code=503, detail="The audit log is unavailable, so nothing was changed.") from exc


@router.put("/config")
def save_vault_config(
    payload: VaultConfigPayload,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_vault_admin),
) -> dict[str, Any]:
    next_cfg = _build_config(payload, request, principal)
    configs = getattr(request.app.state, "vault_configs", None)
    if configs is None:
        configs = {}
        request.app.state.vault_configs = configs
    _audit(request, principal, "VAULT_CONFIG_UPDATED", {"secret_path": next_cfg["secret_path"]})
    key = _scope_key(principal)
    repo = getattr(request.app.state, "org_repo", None)
    if repo is not None and hasattr(repo, "save_vault_config"):
        try:
            repo.save_vault_config(key, None if key == "platform" else principal.tenant_id, next_cfg)
        except Exception:  # noqa: BLE001
            logger.error("Could not save the Vault settings", exc_info=True)
            raise HTTPException(status_code=503, detail="The Vault settings could not be saved. Nothing was changed.") from None
    configs[key] = next_cfg
    return _mask_config(next_cfg)


@router.post("/test")
def test_vault_connection(
    payload: VaultConfigPayload,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_vault_admin),
) -> dict[str, Any]:
    cfg = _build_config(payload, request, principal)
    result = _call_vault(lambda: _store_from_config(cfg).test_connection(cfg["secret_path"]))
    if not result["ok"]:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=result["message"])
    return result


@router.get("/access")
def get_secret_access(
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_authenticated_user),
) -> dict[str, Any]:
    """What the Scoped Secrets Manager should show this user."""
    return {
        "is_admin": _is_admin(principal),
        "org_slug": _org_slug(request, principal) if principal.tenant_id else "platform",
        "layers": [
            {"code": layer, "actions": sorted(actions)}
            for layer, actions in _member_layers(request, principal).items()
        ],
    }


@router.get("/secrets")
def list_vault_secrets(
    request: Request,
    reveal: bool = False,
    secret_path: str | None = None,
    scope_level: str | None = None,
    layer_code: str | None = None,
    workspace_name: str | None = None,
    project_name: str | None = None,
    principal: AuthenticatedPrincipal = Depends(require_authenticated_user),
) -> dict[str, Any]:
    cfg = _get_config(request, principal)
    target_path = _authorised_path(
        request, principal, cfg["secret_path"], "read",
        scope_level, layer_code, workspace_name, project_name, secret_path,
    )
    raw = _call_vault(lambda: _store_from_config(cfg).read_secrets(target_path))
    if reveal:
        # Showing real values is secret access: record who looked at which keys (never the values).
        _audit(request, principal, "VAULT_SECRETS_REVEALED", {"secret_path": target_path, "keys": sorted(raw)})
    items = [
        {
            "key": k,
            "value": v if reveal else "••••••••",
            "masked": not reveal,
        }
        for k, v in sorted(raw.items())
    ]
    return {"path": f"{cfg['mount_point']}/{target_path}", "items": items, "total": len(items)}


@router.patch("/secrets")
def patch_vault_secrets(
    payload: VaultSecretsPatch,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_authenticated_user),
) -> dict[str, Any]:
    if not payload.secrets:
        raise HTTPException(status_code=400, detail="No secrets provided.")
    cfg = _get_config(request, principal)
    scope = (
        payload.scope_level, payload.layer_code, payload.workspace_name,
        payload.project_name, payload.secret_path,
    )
    target_path = _authorised_path(request, principal, cfg["secret_path"], "read", *scope)
    store = _store_from_config(cfg)
    existing = _call_vault(lambda: store.read_secrets(target_path))
    for action in {"update" if key in existing else "create" for key in payload.secrets}:
        _authorised_path(request, principal, cfg["secret_path"], action, *scope)
    _audit(request, principal, "VAULT_SECRETS_SAVED", {"secret_path": target_path, "keys": sorted(payload.secrets)})
    updated = _call_vault(lambda: store.patch_secrets(target_path, payload.secrets))
    return {"path": f"{cfg['mount_point']}/{target_path}", "total": len(updated)}


@router.delete("/secrets/{key:path}")
def delete_vault_secret_key(
    key: str,
    request: Request,
    secret_path: str | None = None,
    scope_level: str | None = None,
    layer_code: str | None = None,
    workspace_name: str | None = None,
    project_name: str | None = None,
    principal: AuthenticatedPrincipal = Depends(require_authenticated_user),
) -> dict[str, Any]:
    cfg = _get_config(request, principal)
    target_path = _authorised_path(
        request, principal, cfg["secret_path"], "delete",
        scope_level, layer_code, workspace_name, project_name, secret_path,
    )
    _audit(request, principal, "VAULT_SECRET_DELETED", {"secret_path": target_path, "keys": [key]})
    updated = _call_vault(lambda: _store_from_config(cfg).delete_secret_key(target_path, key))
    return {"path": f"{cfg['mount_point']}/{target_path}", "deleted": key, "total": len(updated)}
