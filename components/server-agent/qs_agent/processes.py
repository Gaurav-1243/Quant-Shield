"""Minimal, non-invasive process observation.

The agent reads ``/proc`` for a small set of high-signal indicators. It does not
inject into processes, does not collect credentials and never executes commands
on behalf of the control plane.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

SUSPICIOUS_NAMES = {"nc", "ncat", "netcat", "socat", "xmrig", "minerd"}
SUSPICIOUS_CMDLINE_PATTERNS = ("nc -e", "/dev/tcp/", "base64 -d | sh", "curl | sh", "wget | sh", "chmod 777 /tmp/")


def _read(path: Path, limit: int = 4096) -> str:
    try:
        return path.read_text(errors="ignore")[:limit]
    except OSError:
        return ""


def observe(max_processes: int = 400) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    proc = Path("/proc")
    if not proc.exists():
        return events
    for entry in sorted(proc.iterdir()):
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        comm = _read(entry / "comm").strip()
        cmdline = _read(entry / "cmdline").replace("\x00", " ").strip()
        status = _read(entry / "status")
        user = next((line.split(":", 1)[1].strip() for line in status.splitlines() if line.startswith("Uid:")), None)
        suspicious, reason = False, None
        if comm in SUSPICIOUS_NAMES:
            suspicious, reason = True, "known dual-use tool name"
        for pattern in SUSPICIOUS_CMDLINE_PATTERNS:
            if pattern in cmdline:
                suspicious, reason = True, f"command line contains '{pattern}'"
                break
        events.append(
            {
                "pid": pid,
                "ppid": _parent_pid(status),
                "name": comm or "unknown",
                "command_line": cmdline[:400],
                "user": user,
                "suspicious": suspicious,
                "reason": reason,
            }
        )
        if len(events) >= max_processes:
            break
    return events


def suspicious(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [e for e in events if e["suspicious"]]


def _parent_pid(status: str) -> int | None:
    for line in status.splitlines():
        if line.startswith("PPid:"):
            try:
                return int(line.split()[1])
            except (IndexError, ValueError):
                return None
    return None


def current_uid() -> int | None:
    try:
        return os.getuid()
    except AttributeError:  # pragma: no cover - Windows
        return None
