"""Which AgentoNex app an event came from, for the audit trail (Portal, Business, Studio, Execution, Approvals).

Read from the browser's Origin (or Referer): the host name on live, the port in local development. The value is
informational and chosen by the caller, so it labels the entry but is never used to allow or refuse anything.
"""
from __future__ import annotations

from urllib.parse import urlparse

from fastapi import Request

LAYER_APP_NAMES = {
    "LAYER_1": "Portal",
    "LAYER_2": "Business",
    "LAYER_3": "Studio",
    "LAYER_4": "Execution",
    "LAYER_5": "Approvals",
    "OBSERVABILITY": "Observability",
}

_HOST_PREFIXES = (("bi.", "Business"), ("studio.", "Studio"), ("execution.", "Execution"),
                  ("presentation.", "Approvals"), ("observability.", "Observability"))
_LOCAL_PORTS = {3000: "Studio", 3100: "Business", 3200: "Portal", 3005: "Approvals", 3030: "Observability"}


def layer_app_name(layer: str | None) -> str | None:
    return LAYER_APP_NAMES.get((layer or "").strip().upper())


def app_label(request: Request) -> str | None:
    headers = getattr(request, "headers", None) or {}
    raw = headers.get("origin") or headers.get("referer") or ""
    try:
        url = urlparse(raw)
        host = (url.hostname or "").lower()
        port = url.port
    except ValueError:
        return None
    if not host:
        return None
    if host in ("localhost", "127.0.0.1"):
        return _LOCAL_PORTS.get(port or 0)
    for prefix, name in _HOST_PREFIXES:
        if host.startswith(prefix):
            return name
    return "Portal"  # the bare company domain is the public portal
