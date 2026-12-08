"""Authenticated symmetric encryption (Fernet) for tenant integration secrets such as SMTP passwords."""
from __future__ import annotations

import base64
import hashlib
import os

from cryptography.fernet import Fernet, InvalidToken

_DEV_FALLBACK_SEED = "agentonex-local-control-plane-dev-key-v1"


def _get_fernet() -> Fernet:
    raw_key = os.getenv("PLATFORM_ENCRYPTION_KEY", "").strip()
    if raw_key:
        try:
            return Fernet(raw_key.encode("utf-8"))
        except Exception:  # noqa: BLE001
            digest = hashlib.sha256(raw_key.encode("utf-8")).digest()
            return Fernet(base64.urlsafe_b64encode(digest))

    seed = os.getenv("PLATFORM_JWT_SECRET") or _DEV_FALLBACK_SEED
    digest = hashlib.sha256(seed.encode("utf-8")).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def encrypt_secret(plaintext: str) -> str:
    """Encrypt a plaintext secret (e.g. SMTP password) using Fernet AES-128-CBC + HMAC."""
    if not plaintext:
        return ""
    return _get_fernet().encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt_secret(ciphertext: str) -> str:
    """Decrypt a Fernet-encrypted secret back to plaintext, returning '' if invalid or empty."""
    if not ciphertext:
        return ""
    try:
        return _get_fernet().decrypt(ciphertext.encode("utf-8")).decode("utf-8")
    except InvalidToken:
        return ""
