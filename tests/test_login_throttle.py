"""Too many failed sign-ins from one address are answered with 429; other addresses are unaffected."""
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from agentonex_platform_api.security.login_throttle import ensure_not_throttled, record_failed_sign_in
from test_effective_permissions import _setup

LOGIN = "/api/v1/auth/oidc/login"


def _refuse_every_login(client):
    def deny(**_kw):
        raise PermissionError("Invalid username or password.")
    client.app.state.keycloak_sync.authenticate_oidc = deny


def _bad(client):
    return client.post(LOGIN, json={"username": "admin@alpha.io", "password": "wrong-password-1"})


def test_repeated_failures_from_one_address_are_throttled_with_retry_after() -> None:
    _, client, *_ = _setup()
    _refuse_every_login(client)
    codes = [_bad(client).status_code for _ in range(12)]
    assert codes[:10] == [401] * 10 and codes[10:] == [429, 429]
    blocked = _bad(client)
    assert blocked.status_code == 429 and int(blocked.headers["Retry-After"]) > 0


def _req(host):
    state = SimpleNamespace()
    return state, SimpleNamespace(app=SimpleNamespace(state=state), client=SimpleNamespace(host=host), headers={})


def test_the_count_is_per_address() -> None:
    state, a = _req("8.8.4.4")
    b = SimpleNamespace(app=SimpleNamespace(state=state), client=SimpleNamespace(host="9.9.9.9"), headers={})
    for _ in range(10):
        record_failed_sign_in(a)
    with pytest.raises(HTTPException) as blocked:
        ensure_not_throttled(a)
    assert blocked.value.status_code == 429
    ensure_not_throttled(b)  # another visitor is not blocked
