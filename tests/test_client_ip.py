"""The audit trail records the caller's IP, and a forged X-Forwarded-For cannot choose it."""
import pytest
from starlette.requests import Request

from agentonex_platform_api.security.client_ip import client_ip


def _req(peer, xff=None, real=None):
    headers = ([(b"x-forwarded-for", xff.encode())] if xff else []) + ([(b"x-real-ip", real.encode())] if real else [])
    return Request({"type": "http", "headers": headers, "client": (peer, 5000) if peer else None})


@pytest.mark.parametrize("peer,xff,expected", [
    ("8.8.4.4", None, "8.8.4.4"),                      # direct from the internet
    ("8.8.4.4", "5.5.5.5", "8.8.4.4"),                 # direct caller forging the header: ignored
    ("172.18.0.5", "9.9.9.9", "9.9.9.9"),            # behind our proxy
    ("172.18.0.5", "5.5.5.5, 9.9.9.9", "9.9.9.9"),   # forged first hop, proxy appended the real one
    ("172.18.0.5", "9.9.9.9, 10.0.0.3", "9.9.9.9"),  # extra internal hop on the right
    ("172.18.0.5", "9.9.9.9:4433", "9.9.9.9"),       # port suffix
    ("172.18.0.5", "2606:4700::1111", "2606:4700::1111"),              # IPv6
    ("127.0.0.1", None, "127.0.0.1"),                          # local development
    ("172.18.0.5", "not-an-ip", "172.18.0.5"),                 # garbage header: fall back to the peer
    (None, None, None),                                        # no connection info
])
def test_client_ip(peer, xff, expected):
    assert client_ip(_req(peer, xff)) == expected


def test_real_ip_set_by_our_proxy_wins_over_a_forged_forwarded_for():
    # nginx without an X-Forwarded-For line passes the visitor's own header through; X-Real-IP it always overwrites.
    assert client_ip(_req("127.0.0.1", xff="5.5.5.5", real="9.9.9.9")) == "9.9.9.9"


def test_real_ip_is_ignored_from_a_direct_caller():
    assert client_ip(_req("8.8.4.4", real="5.5.5.5")) == "8.8.4.4"


def test_a_request_without_connection_info_never_raises():
    """Audit writes must not fail (and lose the entry) because the address could not be read."""
    from types import SimpleNamespace
    from agentonex_platform_api.security.app_label import app_label
    assert client_ip(SimpleNamespace()) is None
    assert app_label(SimpleNamespace()) is None
