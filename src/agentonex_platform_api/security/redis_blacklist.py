"""Redis 7 token JTI & user suspension blacklist store (<1ms lookup)."""
from __future__ import annotations

import redis


class RedisBlacklistStore:
    """Implements TokenBlacklistStore protocol backed by live Redis."""

    def __init__(self, redis_url: str = "redis://localhost:6379/0") -> None:
        self._client = redis.Redis.from_url(redis_url, decode_responses=True)

    @staticmethod
    def _jti_key(jti: str) -> str:
        return f"agx:revoked:jti:{jti}"

    @staticmethod
    def _user_key(user_id: str) -> str:
        return f"agx:suspended:user:{user_id}"

    def is_token_revoked(self, jti: str) -> bool:
        return bool(self._client.exists(self._jti_key(jti)))

    def is_user_suspended(self, user_id: str) -> bool:
        return bool(self._client.exists(self._user_key(user_id)))

    def revoke_token(self, jti: str, ttl_seconds: int = 900) -> None:
        self._client.set(self._jti_key(jti), "1", ex=ttl_seconds)

    def suspend_user(self, user_id: str) -> None:
        self._client.set(self._user_key(user_id), "1")

    def unsuspend_user(self, user_id: str) -> None:
        self._client.delete(self._user_key(user_id))
