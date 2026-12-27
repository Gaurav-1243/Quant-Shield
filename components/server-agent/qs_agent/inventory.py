"""Host inventory collection (Linux first, graceful degradation elsewhere)."""

from __future__ import annotations

import os
import platform
import shutil
import socket
from pathlib import Path
from typing import Any

from .fim import sha256_file  # noqa: F401  (re-exported for convenience)


def _meminfo() -> int | None:
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal:"):
                return int(line.split()[1]) // 1024
    except OSError:
        return None
    return None


def _listening_ports() -> list[int]:
    ports: set[int] = set()
    for candidate in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            lines = Path(candidate).read_text().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            parts = line.split()
            if len(parts) > 3 and parts[3] == "0A":  # LISTEN
                try:
                    ports.add(int(parts[1].split(":")[1], 16))
                except (IndexError, ValueError):
                    continue
    return sorted(ports)


def _recommended_watch_paths() -> list[str]:
    candidates = [
        "/etc/passwd",
        "/etc/shadow",
        "/etc/hosts",
        "/etc/sudoers",
        "/etc/ssh/sshd_config",
        "/etc/crontab",
    ]
    return [c for c in candidates if Path(c).exists()]


def collect() -> dict[str, Any]:
    usage = shutil.disk_usage("/")
    return {
        "hostname": socket.gethostname(),
        "os_name": platform.system(),
        "os_version": platform.version(),
        "kernel": platform.release(),
        "cpu_count": os.cpu_count(),
        "memory_mb": _meminfo(),
        "disk": [
            {
                "mount": "/",
                "total_bytes": usage.total,
                "used_bytes": usage.used,
                "free_bytes": usage.free,
            }
        ],
        "services": [],
        "listening_ports": _listening_ports(),
        "recommended_watch_paths": _recommended_watch_paths(),
    }
