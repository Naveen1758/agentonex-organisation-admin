"""Redis 7 Pub/Sub EventBus broadcasting authz, layer, and tenant freeze events (<50ms)."""
from __future__ import annotations

import json
from typing import Any

import redis


class RedisEventBus:
    """Publishes authorization and tenant lifecycle events to Redis Pub/Sub channels."""

    def __init__(self, redis_url: str = "redis://localhost:6379/0") -> None:
        self._client = redis.Redis.from_url(redis_url, decode_responses=True)

    def publish(self, channel: str, message: dict[str, Any]) -> None:
        self._client.publish(channel, json.dumps(message, sort_keys=True))
