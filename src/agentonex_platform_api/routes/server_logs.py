"""Platform admin: read-only runtime logs of the platform's own containers, through the Docker proxy."""
from __future__ import annotations

import json
import logging
from concurrent.futures import ThreadPoolExecutor
import os
import re
import struct
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from agentonex_platform_api.routes.layer_controls import _docker_proxy_url, _docker_request
from agentonex_authz.roles import CanonicalRole
from agentonex_platform_api.routes.health_storage import _tenants, org_admin_sees_server
from agentonex_platform_api.security.auth import (
    AuthenticatedPrincipal,
    _is_explicit_tenant_admin,
    require_authenticated_user,
)

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/v1/admin/server-logs", tags=["Server Logs"])

CONTAINER_PREFIX = os.getenv("SERVER_LOGS_CONTAINER_PREFIX", "agentonex-")
MAX_BYTES = 4_000_000
RETENTION_DAYS = 30
MAX_MINUTES = RETENTION_DAYS * 24 * 60  # nothing older than 30 days is shown

# Logs can carry credentials. Mask the common shapes before anything leaves the server.
_REDACT = [
    (re.compile(r"(?i)(authorization:?\s*(?:bearer|basic)\s+)[^\s\"']+"), r"\1[hidden]"),
    (re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{12,}"), r"\1[hidden]"),
    (re.compile(r"(?i)((?:password|passwd|secret|token|api[_-]?key|client_secret|cookie)[\"']?\s*[:=]\s*[\"']?)[^\s\"',;&]+"), r"\1[hidden]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*"), "[hidden-jwt]"),
]
_TS = re.compile(r"^(\d{4}-\d{2}-\d{2}T[\d:.]+Z)\s?(.*)$", re.S)
_ERR = re.compile(r"\w*(error|exception)s?\b|\b(traceback|fatal|critical|panic|failed)\b", re.I)
_ZERO = re.compile(r"\b(0|no) (errors?|failures?|failed)\b|errors?[=:]\s*0\b", re.I)
_CONTINUATION = re.compile(r"^(\s+|at\s|\.\.\.\s*\d+ more|Caused by:|nested exception is)", re.I)
_WARN = re.compile(r"\bwarn(ing)?\b", re.I)


# Plain names for the services, so nobody has to know container names.
FRIENDLY: dict[str, tuple[str, str]] = {
    "db": ("Database", "Stores all organisations, users and audit records."),
    "redis": ("Cache", "Keeps sessions and quick lookups fast."),
    "keycloak": ("Sign-in service", "Handles logins, passwords and single sign-on."),
    "langfuse": ("Monitoring", "Tracks what the AI agents are doing."),
    "qdrant": ("Search index", "Powers knowledge-base and document search."),
    "minio": ("File storage", "Holds uploaded files and documents."),
    "temporal": ("Workflow engine", "Runs long agent workflows in the background."),
    "temporal-ui": ("Workflow dashboard", "The screen for watching workflows."),
    "vault": ("Secrets vault", "Keeps passwords and keys safe."),
    "vault-ui-proxy": ("Secrets vault screen", "The web page in front of the vault."),
    "docker-proxy": ("Server control", "Lets this page start and stop services."),
    "business-api": ("Layer 2 · Business API", "Business dashboards and discovery."),
    "business-worker": ("Layer 2 · Business worker", "Background jobs for Layer 2."),
    "business-web": ("Layer 2 · Business web", "The Layer 2 website."),
    "frontend": ("Layer 3 · Studio app", "Where agents and prompts are built."),
    "backend": ("Layer 3 · Studio API", "The server behind Studio."),
    "backend-worker": ("Layer 4 · Execution", "Runs agent workflows."),
    "approvals": ("Layer 5 · Approvals", "Approval requests and presentation."),
}


# Which layer each container belongs to. Anything not listed is shared infrastructure.
LAYER_OF: dict[str, str] = {
    "business-api": "layer_2", "business-worker": "layer_2", "business-web": "layer_2",
    "frontend": "layer_3", "backend": "layer_3",
    "backend-worker": "layer_4",
    "approvals": "layer_5",
    "langfuse": "observability",
}
LAYER_NAMES = {
    "layer_2": "Layer 2: BI & AI Transformation",
    "layer_3": "Layer 3: Agent Development (Studio)",
    "layer_4": "Layer 4: Execution & Orchestration",
    "layer_5": "Layer 5: Presentation & Approvals",
    "observability": "Observability (Langfuse)",
    "infrastructure": "Shared infrastructure",
}


def layer_of(container: str) -> str:
    key = re.sub(r"-\d+$", "", container.removeprefix(CONTAINER_PREFIX))
    return LAYER_OF.get(key, "infrastructure")


def friendly(container: str) -> tuple[str, str]:
    key = re.sub(r"-\d+$", "", container.removeprefix(CONTAINER_PREFIX))
    return FRIENDLY.get(key, (key.replace("-", " ").title(), "Part of the AgentoNex platform."))


# (pattern, plain sentence). First match wins, so the specific ones come first.
_EXPLAIN = [
    (r"smtp|mail(ing)? ?exception|messagingexception|send (the )?e-?mail", "It could not send an email (check the email server settings)."),
    (r"no space left|disk full", "The disk is full."),
    (r"out of memory|oom|cannot allocate memory|killed process", "It ran out of memory."),
    (r"connection refused|econnrefused|could not connect|can't connect|unable to connect|name or service not known|no route to host", "It could not reach another service it depends on."),
    (r"timed? ?out|timeout|deadline exceeded", "A request took too long and was given up."),
    (r"too many connections|deadlock|connection pool", "The database was overloaded."),
    (r"certificate|ssl|tls handshake", "There was a problem with a secure connection (certificate)."),
    (r"authentication failed|invalid (password|credentials|token)|unauthori[sz]ed|\b401\b", "A sign-in or access check was rejected."),
    (r"permission denied|forbidden|\b403\b|access denied", "Access was blocked: permission denied."),
    (r"traceback|unhandled|uncaught|exception|panic|fatal", "The service hit an unexpected error."),
    (r"\b5\d\d\b", "A request failed inside the service (server error)."),
    (r"\b404\b|not found", "Something was asked for that does not exist."),
    (r"shutting down|shutdown|stopping|received sigterm|terminated", "The service is shutting down."),
    (r"started|listening|ready to accept|ready for|server running|startup complete|application startup", "The service started and is ready."),
]
_EXPLAIN = [(re.compile(p, re.I), t) for p, t in _EXPLAIN]
# Routine lines that say nothing is wrong: successful web requests, health checks, pings.
_NOISE = re.compile(r"\"\s*(get|head|options)\s+\S*(health|ping|ready|live|metrics|static)\S*|\"\s*[a-z]+\s+\S+\s+http/[\d.]+\"\s+[23]\d\d\b|health ?check|checkpoint (starting|complete)|autovacuum|\bGET /health", re.I)


def json_message(text: str) -> tuple[str, str] | None:
    """Some services log one JSON object per line. Return (level, message) when it is one."""
    if not text.startswith("{"):
        return None
    try:
        obj = json.loads(text)
    except ValueError:
        return None
    if not isinstance(obj, dict):
        return None
    message = str(obj.get("msg") or obj.get("message") or "").strip()
    level = str(obj.get("level") or obj.get("levelname") or obj.get("severity") or "info").lower()
    extra = obj.get("error") or obj.get("err")
    return level, f"{message}: {extra}" if message and extra else message or str(extra or "")


_GENERIC = ("An error was reported.", "A warning was reported.")


def explain(text: str, level: str) -> str:
    for pattern, sentence in _EXPLAIN:
        if pattern.search(text):
            return sentence
    if level == "error":
        return "An error was reported."
    if level == "warning":
        return "A warning was reported."
    return text[:160]


def redact(line: str) -> str:
    for pattern, repl in _REDACT:
        line = pattern.sub(repl, line)
    return line


def level_of(line: str) -> str:
    if _ERR.search(_ZERO.sub("", line)):
        return "error"
    if _WARN.search(line):
        return "warning"
    return "info"


def split_frames(raw: bytes) -> list[tuple[str, str]]:
    """Docker multiplexes stdout/stderr as 8-byte-header frames; a TTY container sends plain text."""
    out: list[tuple[str, str]] = []
    i = 0
    while i + 8 <= len(raw) and raw[i] in (0, 1, 2) and raw[i + 1 : i + 4] == b"\x00\x00\x00":
        size = struct.unpack(">I", raw[i + 4 : i + 8])[0]
        chunk = raw[i + 8 : i + 8 + size]
        out.append(("stderr" if raw[i] == 2 else "stdout", chunk.decode("utf-8", errors="replace")))
        i += 8 + size
    if i == 0 and raw:
        out.append(("stdout", raw.decode("utf-8", errors="replace")))
    return out


def parse_logs(raw: bytes) -> list[dict[str, str]]:
    lines: list[dict[str, str]] = []
    for stream, chunk in split_frames(raw):
        for line in chunk.splitlines():
            m = _TS.match(line)
            ts, text = (m.group(1), m.group(2)) if m else ("", line)
            text = redact(text.rstrip())
            # The lines of one stack trace belong to the event above them, not separate events.
            if lines and _CONTINUATION.match(text):
                head = lines[-1]
                head["text"] = (head["text"] + "\n" + text)[:4000]
                if level_of(text) == "error":
                    head["level"], head["routine"] = "error", False
                if head["level"] != "info":
                    head["plain"] = explain(head["text"], head["level"])
                continue
            if text:
                level = level_of(text)
                parsed = json_message(text)
                plain_text = text
                noise = False
                if parsed:
                    # A JSON log states its own level; trust it over keyword guessing.
                    jlevel, jmsg = parsed
                    level = "error" if jlevel in ("error", "fatal", "critical", "panic") else "warning" if jlevel in ("warn", "warning") else "info"
                    plain_text = jmsg or text
                    noise = level == "info" and jmsg.lower() in ("", "none")
                noise = noise or (level == "info" and bool(_NOISE.search(text)))
                lines.append(
                    {
                        "time": ts,
                        "stream": stream,
                        "level": level,
                        "plain": plain_text if plain_text != text and explain(plain_text, level) in _GENERIC else explain(plain_text, level),
                        "routine": noise,
                        "text": text[:2000],
                    }
                )
    return lines


def require_log_reader(
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_authenticated_user),
) -> AuthenticatedPrincipal:
    """Platform admin always; an organisation admin only on a server that belongs to their organisation alone."""
    if CanonicalRole.SUPER_ADMIN in principal.roles:
        return principal
    if _is_explicit_tenant_admin(principal) and org_admin_sees_server(len(_tenants(request))):
        return principal
    raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="This server is managed by the platform administrator.")


def _time_key(line: dict[str, Any]) -> str:
    base, _, fraction = line["time"].rstrip("Z").partition(".")
    return f"{base}.{fraction.ljust(9, '0')}"


def _containers() -> list[dict[str, Any]]:
    code, data = _docker_request("GET", "/containers/json?all=1", timeout=3.0)
    if code != 200 or not isinstance(data, list):
        return []
    found = []
    for item in data:
        for name in item.get("Names") or []:
            name = str(name).lstrip("/")
            if name.startswith(CONTAINER_PREFIX):
                found.append({"name": name, "running": item.get("State") == "running", "status": item.get("Status", "")})
    return sorted(found, key=lambda c: c["name"])


def _fetch_logs(name: str, tail: int, since_minutes: int | None) -> bytes:
    query = {"stdout": "1", "stderr": "1", "timestamps": "1", "tail": str(tail)}
    if since_minutes:
        import time

        query["since"] = str(int(time.time()) - since_minutes * 60)
    url = f"{_docker_proxy_url()}/containers/{urllib.parse.quote(name, safe='')}/logs?{urllib.parse.urlencode(query)}"
    with urllib.request.urlopen(urllib.request.Request(url), timeout=10.0) as resp:
        return resp.read(MAX_BYTES)


@router.get("/all")
def all_server_logs(
    request: Request,
    minutes: int = Query(default=60, ge=5, le=MAX_MINUTES),
    limit: int = Query(default=200, ge=20, le=1000),
    layer: str | None = Query(default=None, max_length=32),
    principal: AuthenticatedPrincipal = Depends(require_log_reader),
) -> dict[str, Any]:
    """Logs grouped container by container; each group has its own status, counts and newest-first lines."""
    if not _docker_proxy_url():
        return {"enabled": False, "containers": [], "services": 0, "stopped": [], "minutes": minutes}
    containers = _containers()
    if layer:
        containers = [c for c in containers if layer_of(c["name"]) == layer]

    def one(c: dict[str, Any]) -> dict[str, Any]:
        title, about = friendly(c["name"])
        group: dict[str, Any] = {
            "container": c["name"], "layer": layer_of(c["name"]), "layer_name": LAYER_NAMES[layer_of(c["name"])],
            "service": title, "about": about, "running": c["running"],
            "uptime": c["status"], "lines": [], "total": 0, "errors": 0, "warnings": 0,
            "read_error": None, "truncated": False,
        }
        try:
            lines = parse_logs(_fetch_logs(c["name"], 1500, minutes))
        except Exception:  # noqa: BLE001
            group["read_error"] = "Could not read this container's logs."
            return group
        lines.sort(key=_time_key, reverse=True)
        group["total"] = len(lines)
        group["errors"] = sum(1 for l in lines if l["level"] == "error")
        group["warnings"] = sum(1 for l in lines if l["level"] == "warning")
        group["truncated"] = len(lines) > limit
        group["lines"] = lines[:limit]
        for line in group["lines"]:
            line["service"], line["container"] = title, c["name"]
        return group

    with ThreadPoolExecutor(max_workers=6) as pool:
        groups = list(pool.map(one, containers))
    return {
        "enabled": True,
        "containers": groups,
        "services": len(containers),
        "stopped": [g["service"] for g in groups if not g["running"]],
        "events": [e for e in _control_events(request, principal, minutes) if not layer or e["layer"] == layer],
        "minutes": minutes,
    }


def _control_events(request: Request, principal: AuthenticatedPrincipal, minutes: int) -> list[dict[str, Any]]:
    """Who switched a layer or container on or off, taken from the audit ledger."""
    from datetime import datetime, timedelta, timezone

    try:
        ledger = request.app.state.audit_ledger
        if hasattr(ledger, "list_for_tenant"):
            rows = ledger.list_for_tenant(principal.tenant_id, limit=500, action_prefix="layer.")
        else:  # in-memory ledger (no database)
            rows = [
                {"sequence": i, "actor_id": r.actor_id, "action": r.action, "payload": r.payload, "created_at": r.created_at}
                for i, r in reversed(list(enumerate(ledger.records, start=1)))
                if r.tenant_id == principal.tenant_id
            ]
    except Exception:  # noqa: BLE001
        logger.warning("Could not read control events", exc_info=True)
        return []
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=minutes)
    out: list[dict[str, Any]] = []
    for row in rows:
        action = str(row["action"])
        if not action.startswith("layer."):
            continue
        try:
            when = datetime.fromisoformat(row["created_at"])
        except ValueError:
            continue
        if when < cutoff:
            break  # newest first
        p = row["payload"] or {}
        layer_id = str(p.get("layer_id") or "")
        out.append(
            {
                "time": row["created_at"],
                "sequence": row["sequence"],
                "action": action,
                "actor": p.get("email") or row["actor_id"],
                "layer": layer_id,
                "layer_name": LAYER_NAMES.get(layer_id, layer_id),
                "enabled": p.get("enabled"),
                "feature_id": p.get("feature_id"),
                "containers": p.get("containers") or [],
                "failed": action.endswith(".failed"),
            }
        )
    return out


@router.get("/summary")
def server_summary(
    minutes: int = Query(default=60, ge=5, le=MAX_MINUTES),
    _: AuthenticatedPrincipal = Depends(require_log_reader),
) -> dict[str, Any]:
    """One plain row per service: is it up, and did anything go wrong recently."""
    if not _docker_proxy_url():
        return {"enabled": False, "services": [], "minutes": minutes}
    containers = _containers()

    def one(c: dict[str, Any]) -> dict[str, Any]:
        title, about = friendly(c["name"])
        row = {"name": c["name"], "title": title, "about": about, "running": c["running"], "uptime": c["status"],
               "errors": 0, "warnings": 0, "last_problem": None, "state": "stopped" if not c["running"] else "ok"}
        try:
            lines = parse_logs(_fetch_logs(c["name"], 1500, minutes))
        except Exception:  # noqa: BLE001
            row["state"] = "unknown"
            return row
        problems = [l for l in lines if l["level"] != "info"]
        row["errors"] = sum(1 for l in problems if l["level"] == "error")
        row["warnings"] = len(problems) - row["errors"]
        if problems:
            last = problems[-1]
            row["last_problem"] = {"time": last["time"], "plain": last["plain"]}
        if c["running"]:
            row["state"] = "problems" if row["errors"] else "warnings" if row["warnings"] else "ok"
        return row

    with ThreadPoolExecutor(max_workers=6) as pool:
        services = list(pool.map(one, containers))
    return {"enabled": True, "services": services, "minutes": minutes}


@router.get("/containers")
def list_log_containers(_: AuthenticatedPrincipal = Depends(require_log_reader)) -> dict[str, Any]:
    if not _docker_proxy_url():
        return {"enabled": False, "containers": []}
    return {"enabled": True, "containers": _containers()}


@router.get("")
def read_server_logs(
    container: str = Query(min_length=1, max_length=128),
    tail: int = Query(default=300, ge=10, le=2000),
    since_minutes: int | None = Query(default=None, ge=1, le=MAX_MINUTES),
    _: AuthenticatedPrincipal = Depends(require_log_reader),
) -> dict[str, Any]:
    if not _docker_proxy_url():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Server logs are not enabled on this deployment.")
    # Only names the proxy itself lists may be read; nothing from the request reaches the URL unchecked.
    if container not in {c["name"] for c in _containers()}:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Unknown service.")
    try:
        raw = _fetch_logs(container, tail, since_minutes)
    except urllib.error.HTTPError as exc:
        detail = "The Docker proxy does not allow reading logs. Update its configuration." if exc.code == 403 else f"Could not read logs ({exc.code})."
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=detail) from exc
    except Exception as exc:  # noqa: BLE001
        logger.warning("Reading logs failed for %s", container, exc_info=True)
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail="Could not reach the Docker proxy.") from exc
    lines = parse_logs(raw)
    return {"container": container, "lines": lines, "total": len(lines)}
