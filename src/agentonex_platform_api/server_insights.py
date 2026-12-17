"""Health score, per-application resource use and server history for the Health & Storage panels."""
from __future__ import annotations

import json
import re
import subprocess
import time
from typing import Any

import psutil
from sqlalchemy import text

from agentonex_platform_api import health_monitor as monitor
from agentonex_platform_api.db.database import scoped_rls_connection

SAMPLE_SECONDS = 300

# --------------------------------------------------------------------------- health score

def health_score(cpu: float, memory: float, disk: float, services: list[dict[str, Any]]) -> dict[str, Any]:
    """100 minus a penalty for each pressure; the biggest penalty is named as the weak point."""

    def pressure(percent: float, comfortable: float, weight: float) -> float:
        return max(0.0, min(percent, 100.0) - comfortable) / (100.0 - comfortable) * weight

    down = [s["name"] for s in services if not s["up"]]
    penalties = [
        (pressure(cpu, 60, 30), f"CPU is the weak point today ({cpu}% busy)."),
        (pressure(memory, 65, 40), f"Memory is the weak point today ({memory}% used)."),
        (pressure(disk, 70, 45), f"Disk space is the weak point today ({disk}% full)."),
        (min(60.0, 20.0 * len(down)), f"Not responding: {', '.join(down)}."),
    ]
    score = max(0, round(100 - sum(p for p, _ in penalties)))
    worst, sentence = max(penalties, key=lambda item: item[0])
    return {
        "score": score,
        "status": "CRITICAL" if score < 50 or down else ("WARNING" if score < 80 else "OK"),
        "summary": sentence if worst >= 1 else "Everything is running comfortably.",
    }


# --------------------------------------------------------------------------- what is using the server

# First match wins. Matched against each process's command line and working folder, with "/" separators.
_APPLICATIONS = (
    ("Platform API", ("agentonex_platform_api", "agentonex-platform-api")),
    ("Portal", ("agentonex-portal",)),
    ("Presentation (Layer 5)", ("agentonex-approvals",)),
    ("BI (Layer 2)", ("agentonex-business",)),
    ("Studio API & workers (Layers 3-4)", ("agento/apps/backend",)),
    ("Studio web (Layers 3-4)", ("agento/apps/frontend",)),
)
_DOCKER_VM = ("vmmem", "vmmemwsl")
_UNITS = {"b": 1, "kib": 1024, "mib": 1024**2, "gib": 1024**3, "kb": 1000, "mb": 1000**2, "gb": 1000**3}


def classify(command: str, folder: str) -> str | None:
    haystack = f"{command} {folder}".replace("\\", "/").lower()
    return next((name for name, markers in _APPLICATIONS if any(m in haystack for m in markers)), None)


def parse_size(value: str) -> int:
    match = re.match(r"\s*([\d.]+)\s*([a-zA-Z]+)", value)
    return int(float(match[1]) * _UNITS.get(match[2].lower(), 1)) if match else 0


def _containers() -> list[dict[str, Any]] | None:
    """One row per running container, or None when this program cannot ask Docker."""
    try:
        done = subprocess.run(
            ["docker", "stats", "--no-stream", "--format", "{{json .}}"],
            capture_output=True, text=True, timeout=15, check=True,
        )
        rows = []
        for line in done.stdout.splitlines():
            item = json.loads(line)
            rows.append({
                "name": re.sub(r"^agentonex-|-\d+$", "", item["Name"]),
                "kind": "container",
                "memory_bytes": parse_size(item["MemUsage"].split("/")[0]),
                # Docker counts one busy core as 100%.
                "cpu_percent": float(item["CPUPerc"].rstrip("%") or 0) / (psutil.cpu_count() or 1),
            })
        return rows
    except Exception:  # noqa: BLE001
        return None


def application_usage() -> dict[str, Any]:
    """Memory and CPU per application. Only names and totals leave this function, never command lines."""
    found: list[tuple[str, psutil.Process]] = []
    for process in psutil.process_iter(["name"]):
        try:
            if (process.info["name"] or "").lower().split(".")[0] in _DOCKER_VM:
                found.append(("Docker engine", process))
                continue
            try:
                folder = process.cwd()
            except (psutil.Error, OSError):
                folder = ""
            name = classify(" ".join(process.cmdline()), folder)
            if name:
                process.cpu_percent()  # first call only starts the measurement
                found.append((name, process))
        except (psutil.Error, OSError):
            continue
    containers = _containers()
    time.sleep(0.5)
    cores = psutil.cpu_count() or 1
    apps: dict[str, dict[str, Any]] = {}
    for name, process in found:
        try:
            row = apps.setdefault(name, {"name": name, "kind": "application", "memory_bytes": 0, "cpu_percent": 0.0})
            row["memory_bytes"] += process.memory_info().rss
            row["cpu_percent"] += process.cpu_percent() / cores
        except (psutil.Error, OSError):
            continue
    engine = apps.get("Docker engine")
    if engine and containers:
        # The containers run inside the engine: keep only what it uses beyond them, so nothing counts twice.
        engine["name"] = "Docker engine overhead"
        engine["memory_bytes"] = max(0, engine["memory_bytes"] - sum(c["memory_bytes"] for c in containers))
        engine["cpu_percent"] = 0.0
    rows = sorted([r for r in [*apps.values(), *(containers or [])] if r["memory_bytes"] > 0], key=lambda r: r["memory_bytes"], reverse=True)
    for row in rows:
        row["cpu_percent"] = round(row["cpu_percent"], 1)
    memory = psutil.virtual_memory()
    return {
        "items": rows,
        "other_bytes": max(0, memory.used - sum(r["memory_bytes"] for r in rows)),
        "total_bytes": memory.total,
        "containers_visible": containers is not None,
    }


# --------------------------------------------------------------------------- history

def record_sample(engine: Any) -> None:
    if engine is None:
        return
    _, used, total = monitor.disk_usage()
    values = {"c": psutil.cpu_percent(interval=1), "m": psutil.virtual_memory().percent, "d": used / total * 100}
    with scoped_rls_connection(engine, role="SUPER_ADMIN") as conn:
        conn.execute(text("INSERT INTO platform_server_samples (cpu, memory, disk) VALUES (:c, :m, :d)"), values)
        conn.execute(text("DELETE FROM platform_server_samples WHERE sampled_at < NOW() - INTERVAL '31 days'"))


def history(engine: Any, period: str) -> list[dict[str, Any]]:
    """Average and peak per hour (last 24 hours) or per day (last 30 days), oldest first."""
    if engine is None:
        return []
    bucket, window = ("day", "30 days") if period == "30d" else ("hour", "24 hours")
    with scoped_rls_connection(engine, role="SUPER_ADMIN") as conn:
        rows = conn.execute(text(
            f"SELECT date_trunc('{bucket}', sampled_at) AS at, AVG(cpu), MAX(cpu), AVG(memory), MAX(memory), "
            f"AVG(disk), MAX(disk) FROM platform_server_samples WHERE sampled_at >= NOW() - INTERVAL '{window}' "
            "GROUP BY 1 ORDER BY 1"
        ))
        return [
            {"at": at.isoformat(), **{
                key: {"avg": round(float(avg), 1), "max": round(float(peak), 1)}
                for key, avg, peak in (("cpu", ca, cm), ("memory", ma, mm), ("disk", da, dm))
            }}
            for at, ca, cm, ma, mm, da, dm in rows
        ]


# --------------------------------------------------------------------------- capacity planner inputs

def capacity_inputs(engine: Any) -> dict[str, Any]:
    """Real figures the planner starts from: user count, size of the server and recent peaks."""
    users = 0
    peak_cpu = peak_memory = 0.0
    samples = 0
    if engine is not None:
        with scoped_rls_connection(engine, role="SUPER_ADMIN") as conn:
            users = conn.execute(text("SELECT COUNT(*) FROM tenant_users")).scalar() or 0
            samples, peak_cpu, peak_memory = conn.execute(text(
                "SELECT COUNT(*), COALESCE(MAX(cpu), 0), COALESCE(MAX(memory), 0) FROM platform_server_samples "
                "WHERE sampled_at >= NOW() - INTERVAL '7 days'"
            )).one()
    memory = psutil.virtual_memory()
    _, disk_used, disk_total = monitor.disk_usage()
    return {
        "users": int(users),
        "cores": psutil.cpu_count() or 1,
        "memory_total_gb": round(memory.total / monitor.GB, 2),
        "peak_cpu_percent": round(max(float(peak_cpu), psutil.cpu_percent(interval=0.1)), 1),
        "peak_memory_percent": round(max(float(peak_memory), memory.percent), 1),
        "disk_total_gb": round(disk_total / monitor.GB, 2),
        "disk_used_gb": round(disk_used / monitor.GB, 2),
        "samples": int(samples),
    }
