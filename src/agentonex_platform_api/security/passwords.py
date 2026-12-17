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

MIN_MEMBER_PASSWORD_LENGTH = 10

# The passwords people reach for first. A short list on purpose: it catches the obvious ones with no outside call.
_COMMON_PASSWORDS = frozenset(
    p.lower() for p in (
        "password", "password1", "password123", "passw0rd", "p@ssw0rd", "p@ssword", "letmein", "welcome", "welcome1",
        "welcome123", "qwerty", "qwerty123", "qwertyuiop", "abc123", "abcd1234", "123456", "12345678", "123456789",
        "1234567890", "111111", "iloveyou", "admin", "admin123", "administrator", "changeme", "change_me", "default",
        "letmein123", "monkey", "dragon", "football", "baseball", "master", "login", "agentonex", "agentonex123",
        "agento", "agento123", "atominos", "atominos123", "test1234", "testtest", "secret", "secret123",
    )
)


class PasswordPolicyError(ValueError):
    """The password is too weak. The API answers 422 with this message."""


def validate_password_strength(plain_password: str, email: str | None = None) -> None:
    """Length, variety, not a well-known password, and not built from the person's own email name."""
    if len(plain_password) < MIN_MEMBER_PASSWORD_LENGTH:
        raise PasswordPolicyError(f"Password must be at least {MIN_MEMBER_PASSWORD_LENGTH} characters long.")
    kinds = sum([
        any(c.islower() for c in plain_password),
        any(c.isupper() for c in plain_password),
        any(c.isdigit() for c in plain_password),
        any(not c.isalnum() for c in plain_password),
    ])
    if kinds < 3:
        raise PasswordPolicyError("Use at least three of: lower-case letters, capital letters, numbers, symbols.")
    lowered = plain_password.lower()
    if lowered in _COMMON_PASSWORDS or lowered.rstrip("!@#$%^&*0123456789") in _COMMON_PASSWORDS:
        raise PasswordPolicyError("That password is too common. Choose something harder to guess.")
    local = (email or "").split("@", 1)[0].lower()
    if len(local) >= 4 and local in lowered:
        raise PasswordPolicyError("The password must not contain your email name.")


HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/{prefix}"


def hash_password(plain_password: str) -> str:
    """Hash a password using memory-hard Argon2id."""
    if len(plain_password) < 12:
        raise ValueError("Password must be at least 12 characters long.")
    return _HASHER.hash(plain_password)


def hash_invite_password(plain_password: str, email: str | None = None) -> str:
    """Check a member/invitation password against the password rules, then hash it with Argon2id."""
    validate_password_strength(plain_password, email)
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
