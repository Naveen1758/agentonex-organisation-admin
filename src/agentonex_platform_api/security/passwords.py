"""Argon2id password hashing and k-Anonymity breach verification."""
from __future__ import annotations

import hashlib
from typing import Callable, Optional

import httpx
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

_HASHER = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
)

HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/{prefix}"


def hash_password(plain_password: str) -> str:
    """Hash a password using memory-hard Argon2id."""
    if len(plain_password) < 12:
        raise ValueError("Password must be at least 12 characters long.")
    return _HASHER.hash(plain_password)


def hash_invite_password(plain_password: str, min_length: int = 8) -> str:
    """Hash an invitation/member password using Argon2id (supports >= 8 char minimum)."""
    if len(plain_password) < min_length:
        raise ValueError(f"Password must be at least {min_length} characters long.")
    return _HASHER.hash(plain_password)


def verify_password(hashed_password: str, plain_password: str) -> bool:
    """Verify a plain password against its Argon2id hash."""
    try:
        return _HASHER.verify(hashed_password, plain_password)
    except VerifyMismatchError:
        return False


def check_password_breached(
    plain_password: str,
    fetcher: Optional[Callable[[str], str]] = None,
) -> bool:
    """Check password against HaveIBeenPwned using k-Anonymity (only 5-char SHA-1 prefix sent)."""
    sha1 = hashlib.sha1(plain_password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]

    if fetcher is not None:
        body = fetcher(prefix)
    else:
        resp = httpx.get(HIBP_RANGE_URL.format(prefix=prefix), timeout=3.0)
        resp.raise_for_status()
        body = resp.text

    for line in body.splitlines():
        parts = line.split(":")
        if parts and parts[0].strip().upper() == suffix:
            return True
    return False
