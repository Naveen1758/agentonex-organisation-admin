"""Refuse admin-supplied server addresses that point at cloud metadata or other link-local services.

The API server connects to addresses an organisation admin types in (Vault, SMTP). Those calls must never reach the
cloud metadata service or another link-local / reserved address. Private names and addresses stay allowed: Vault and
the mail server are normally inside the platform network.
"""
from __future__ import annotations

import ipaddress

_METADATA_HOSTS = {"metadata.google.internal", "metadata", "instance-data"}


def is_blocked_host(host: str | None) -> bool:
    host = (host or "").strip().strip("[]").lower()
    if not host:
        return False
    if host in _METADATA_HOSTS:
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False  # a host name
    return ip.is_link_local or ip.is_unspecified or ip.is_multicast or ip.is_reserved
