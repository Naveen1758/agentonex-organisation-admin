"""Per-IP limit on failed sign-ins (password spraying: Keycloak locks one account, not one source address).

Only failures count, so many people behind one office address are not locked out by successful sign-ins.
Kept in this process's memory: each replica counts on its own, so the real limit is at most (replicas x limit).
"""
from __future__ import annotations

import os
import time
from collections import deque

from fastapi import HTTPException, Request, status

from agentonex_platform_api.security.client_ip import client_ip


def _limit() -> int:
    try:
        return max(3, int(os.getenv("LOGIN_MAX_FAILURES_PER_IP", "10")))
    except ValueError:
        return 10


WINDOW_SECONDS = 300


def _store(request: Request) -> dict[str, deque]:
    store = getattr(request.app.state, "login_failures", None)
    if store is None:
        store = request.app.state.login_failures = {}
    return store


def ensure_not_throttled(request: Request) -> None:
    """Refuse with 429 while this address has had too many failed sign-ins in the last 5 minutes."""
    hits = _store(request).get(client_ip(request) or "unknown")
    if not hits:
        return
    now = time.monotonic()
    while hits and now - hits[0] > WINDOW_SECONDS:
        hits.popleft()
    if len(hits) >= _limit():
        wait = max(1, int(WINDOW_SECONDS - (now - hits[0])))
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many failed sign-ins. Try again in {max(1, wait // 60)} minute(s).",
            headers={"Retry-After": str(wait)},
        )


def record_failed_sign_in(request: Request) -> None:
    store = _store(request)
    now = time.monotonic()
    for key in [k for k, v in store.items() if not v or now - v[-1] > WINDOW_SECONDS]:
        store.pop(key, None)  # keep memory bounded
    store.setdefault(client_ip(request) or "unknown", deque()).append(now)
