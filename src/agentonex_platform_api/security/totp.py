"""Pure-Python RFC 6238 6-digit TOTP authenticator utilities (no external dependencies)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote


def generate_totp_secret() -> str:
    """Generate a 160-bit Base32 secret compatible with Google/Microsoft Authenticator & FreeOTP."""
    raw = secrets.token_bytes(20)
    return base64.b32encode(raw).decode("ascii").rstrip("=")


def build_otpauth_uri(secret: str, account_name: str, issuer: str = "AgentoNex") -> str:
    """Build standard otpauth://totp URI for Authenticator app QR/manual setup."""
    label = f"{quote(issuer)}:{quote(account_name)}"
    return (
        f"otpauth://totp/{label}"
        f"?secret={quote(secret)}&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period=30"
    )


def compute_totp_code(secret: str, for_time: int | None = None, step_seconds: int = 30) -> str:
    """Compute 6-digit TOTP code for a given Base32 secret and Unix timestamp."""
    cleaned = secret.strip().upper().replace(" ", "")
    padding = (-len(cleaned)) % 8
    key = base64.b32decode(cleaned + ("=" * padding), casefold=True)
    counter = int((for_time if for_time is not None else time.time()) // step_seconds)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    binary = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return f"{binary % 1_000_000:06d}"


def verify_totp_code(secret: str, code: str, window: int = 1, now: int | None = None) -> bool:
    """Verify a 6-digit TOTP code allowing +/- window 30s steps for clock skew."""
    normalized = code.strip().replace(" ", "")
    if len(normalized) != 6 or not normalized.isdigit():
        return False
    ts = int(now if now is not None else time.time())
    for offset in range(-window, window + 1):
        expected = compute_totp_code(secret, for_time=ts + (offset * 30))
        if hmac.compare_digest(expected, normalized):
            return True
    return False
