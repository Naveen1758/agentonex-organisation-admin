"""HashiCorp Vault client & startup secret loader (Internal & External Vault)."""
from __future__ import annotations

import logging
import os
from typing import Any

logger = logging.getLogger(__name__)


def _build_client(
    addr: str,
    token: str | None = None,
    role_id: str | None = None,
    secret_id: str | None = None,
    namespace: str | None = None,
    verify: bool = True,
):
    import hvac  # type: ignore[import-untyped]

    kwargs: dict[str, Any] = {"url": addr.rstrip("/"), "verify": verify}
    if namespace:
        kwargs["namespace"] = namespace

    if role_id and secret_id:
        client = hvac.Client(**kwargs)
        client.auth.approle.login(role_id=role_id, secret_id=secret_id)
        return client
    if token:
        kwargs["token"] = token
        return hvac.Client(**kwargs)
    return hvac.Client(**kwargs)


def load_vault_secrets(
    path: str | None = None,
    mount_point: str | None = None,
) -> dict[str, str]:
    """Load secrets from HashiCorp Vault KV v2 into os.environ if VAULT_ADDR is set.

    Supports both:
    - Internal/Local Vault: VAULT_ADDR + VAULT_TOKEN
    - External Vault (HCP/Enterprise): VAULT_ADDR + VAULT_ROLE_ID + VAULT_SECRET_ID (+ VAULT_NAMESPACE)
    Falls back silently to .env when VAULT_ADDR is not configured.
    """
    addr = (os.getenv("VAULT_ADDR") or "").strip()
    if not addr:
        return {}

    token = (os.getenv("VAULT_TOKEN") or "").strip() or None
    role_id = (os.getenv("VAULT_ROLE_ID") or "").strip() or None
    secret_id = (os.getenv("VAULT_SECRET_ID") or "").strip() or None
    namespace = (os.getenv("VAULT_NAMESPACE") or "").strip() or None
    verify = (os.getenv("VAULT_SKIP_VERIFY") or "").strip().lower() not in ("1", "true", "yes")
    secret_path = (path or os.getenv("VAULT_SECRET_PATH") or "agentonex/organisation/default").strip().lstrip("/")
    kv_mount = (mount_point or os.getenv("VAULT_MOUNT_POINT") or "secret").strip().strip("/")

    try:
        client = _build_client(
            addr=addr,
            token=token,
            role_id=role_id,
            secret_id=secret_id,
            namespace=namespace,
            verify=verify,
        )
        if not client.is_authenticated():
            logger.warning("Vault authentication failed for %s", addr)
            return {}
        resp = client.secrets.kv.v2.read_secret_version(
            path=secret_path,
            mount_point=kv_mount,
            raise_on_deleted_version=True,
        )
        data = (resp or {}).get("data", {}).get("data") or {}
        loaded: dict[str, str] = {}
        for k, v in data.items():
            if v is not None and k not in os.environ:
                os.environ[k] = str(v)
                loaded[k] = str(v)
        return loaded
    except Exception as exc:  # noqa: BLE001
        logger.warning("Could not load Vault secrets from %s (%s): %s", addr, secret_path, exc)
        return {}


class VaultSecretStore:
    """CRUD helper for KV v2 secrets used by Control Plane Vault Settings & Secrets UI."""

    def __init__(
        self,
        addr: str,
        auth_method: str = "TOKEN",
        token: str | None = None,
        role_id: str | None = None,
        secret_id: str | None = None,
        namespace: str | None = None,
        mount_point: str = "secret",
        verify: bool = True,
    ) -> None:
        self.addr = addr.rstrip("/")
        self.auth_method = auth_method.upper()
        self.token = token
        self.role_id = role_id
        self.secret_id = secret_id
        self.namespace = namespace or None
        self.mount_point = mount_point.strip("/") or "secret"
        self.verify = verify

    def _client(self):
        return _build_client(
            addr=self.addr,
            token=self.token if self.auth_method == "TOKEN" else None,
            role_id=self.role_id if self.auth_method == "APPROLE" else None,
            secret_id=self.secret_id if self.auth_method == "APPROLE" else None,
            namespace=self.namespace,
            verify=self.verify,
        )

    def test_connection(self, path: str) -> dict[str, Any]:
        client = self._client()
        authed = bool(client.is_authenticated())
        if not authed:
            return {"ok": False, "authenticated": False, "message": "Vault authentication failed."}
        clean_path = path.strip().lstrip("/")
        from hvac.exceptions import InvalidPath  # type: ignore[import-untyped]

        try:
            resp = client.secrets.kv.v2.read_secret_version(
                path=clean_path,
                mount_point=self.mount_point,
                raise_on_deleted_version=True,
            )
        except InvalidPath:
            return {
                "ok": True,
                "authenticated": True,
                "path_exists": False,
                "key_count": 0,
                "message": f"Authenticated to Vault (path {self.mount_point}/{clean_path} not created yet).",
            }
        except Exception as exc:  # noqa: BLE001
            return {
                "ok": False,
                "authenticated": True,
                "message": f"Authenticated, but {self.mount_point}/{clean_path} cannot be read: {exc}",
            }
        keys = list(((resp or {}).get("data", {}).get("data") or {}).keys())
        return {
            "ok": True,
            "authenticated": True,
            "path_exists": True,
            "key_count": len(keys),
            "message": f"Connected to Vault ({len(keys)} keys at {self.mount_point}/{clean_path}).",
        }

    def _read(self, client, path: str) -> dict[str, Any]:
        """Current data at path; {} only when it does not exist. Other errors propagate."""
        from hvac.exceptions import InvalidPath  # type: ignore[import-untyped]

        try:
            resp = client.secrets.kv.v2.read_secret_version(
                path=path,
                mount_point=self.mount_point,
                raise_on_deleted_version=True,
            )
        except InvalidPath:
            return {}
        return dict((resp or {}).get("data", {}).get("data") or {})

    def read_secrets(self, path: str) -> dict[str, str]:
        data = self._read(self._client(), path.strip().lstrip("/"))
        return {str(k): str(v) for k, v in data.items() if v is not None}

    def patch_secrets(self, path: str, updates: dict[str, str]) -> dict[str, Any]:
        client = self._client()
        clean_path = path.strip().lstrip("/")
        # A failed read must abort: writing on top of it would erase the other keys.
        merged = {**self._read(client, clean_path), **{k: v for k, v in updates.items() if v is not None}}
        client.secrets.kv.v2.create_or_update_secret(
            path=clean_path,
            secret=merged,
            mount_point=self.mount_point,
        )
        return merged

    def delete_secret_key(self, path: str, key: str) -> dict[str, Any]:
        client = self._client()
        clean_path = path.strip().lstrip("/")
        existing = self._read(client, clean_path)
        if key in existing:
            del existing[key]
            client.secrets.kv.v2.create_or_update_secret(
                path=clean_path,
                secret=existing,
                mount_point=self.mount_point,
            )
        return existing
