"""The caller's IP address, for the audit trail.

Classification: personal data. It is written only to the append-only audit ledger, never to application logs.

Behind our reverse proxy the direct peer is the proxy, and the real address is in a header the proxy sets.
Headers are only believed when the direct peer is one of our own (private / loopback) proxies; a caller connecting
directly from the internet is taken as it is. Order: X-Real-IP (our proxy overwrites it, so a client cannot choose
it), then X-Forwarded-For read from the right skipping our own hops, then the peer itself.
"""
from __future__ import annotations

import ipaddress

from fastapi import Request


def _parse(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    value = value.strip().strip("[]")
    if value.count(":") == 1 and "." in value:  # "1.2.3.4:5678"
        value = value.split(":", 1)[0]
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _ours(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return ip.is_private or ip.is_loopback or ip.is_link_local


def client_ip(request: Request) -> str | None:
    client = getattr(request, "client", None)
    headers = getattr(request, "headers", None) or {}
    peer = _parse(client.host) if client and client.host else None
    if peer is not None and not _ours(peer):
        return str(peer)  # connected directly from the internet: the header cannot be trusted
    real = _parse(headers.get("x-real-ip", ""))
    if real is not None and not _ours(real):
        return str(real)
    forwarded = [_parse(p) for p in headers.get("x-forwarded-for", "").split(",") if p.strip()]
    for ip in reversed([p for p in forwarded if p is not None]):
        if not _ours(ip):
            return str(ip)
    # Everything is internal (local development, or a call from inside the network): report the peer.
    return str(peer) if peer is not None else None
