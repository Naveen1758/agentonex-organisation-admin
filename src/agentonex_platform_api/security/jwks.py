"""Dynamic RSA public key & Keycloak JWKS resolution with fail-closed behavior."""
from __future__ import annotations

import os
from typing import Any

import jwt
from fastapi import HTTPException, status


class JwtKeyResolver:
    """Resolves RS256 verification keys from pinned PEM or live Keycloak JWKS endpoint."""

    def __init__(
        self,
        public_key_pem: str = "",
        jwks_url: str = "",
        jwk_client: Any = None,
    ) -> None:
        self.public_key_pem = (public_key_pem or os.getenv("PLATFORM_JWT_PUBLIC_KEY", "")).strip()
        self.jwks_url = (jwks_url or os.getenv("KEYCLOAK_JWKS_URL", "")).strip()
        self._jwk_client = jwk_client

    def _get_jwk_client(self) -> Any:
        if self._jwk_client is None and self.jwks_url:
            self._jwk_client = jwt.PyJWKClient(self.jwks_url, cache_keys=True)
        return self._jwk_client

    def resolve_key(self, token: str) -> Any:
        """Return verification key from pinned PEM or matching JWKS kid; fail closed 401 otherwise."""
        if self.public_key_pem:
            return self.public_key_pem

        client = self._get_jwk_client()
        if client is not None:
            try:
                signing_key = client.get_signing_key_from_jwt(token)
                return signing_key.key
            except Exception as exc:  # noqa: BLE001
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail=f"Unable to resolve JWKS signing key: {exc}",
                ) from exc

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication verification key is not configured.",
        )
