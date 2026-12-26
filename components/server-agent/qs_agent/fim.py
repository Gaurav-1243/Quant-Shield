"""File-integrity monitoring helpers."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path


def sha256_file(path: Path) -> str | None:
    try:
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1 << 20), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except (PermissionError, FileNotFoundError, IsADirectoryError, OSError):
        return None


@dataclass
class FimBaselineEntry:
    path: str
    sha256: str
    size_bytes: int


def capture(paths: list[str]) -> list[FimBaselineEntry]:
    entries: list[FimBaselineEntry] = []
    for raw in paths:
        path = Path(raw)
        if not path.is_file():
            continue
        digest = sha256_file(path)
        if digest is None:
            continue
        entries.append(FimBaselineEntry(path=str(path), sha256=digest, size_bytes=path.stat().st_size))
    return entries


def compare(baseline: dict[str, str], paths: list[str]) -> list[dict[str, object]]:
    """Return the differences observed since the baseline was taken."""
    changes: list[dict[str, object]] = []
    for raw in paths:
        path = Path(raw)
        current = sha256_file(path)
        expected = baseline.get(str(path))
        if expected is None and current is not None:
            changes.append({"path": str(path), "status": "created", "expected": None, "observed": current})
        elif current is None and expected is not None:
            changes.append({"path": str(path), "status": "deleted", "expected": expected, "observed": None})
        elif current != expected:
            changes.append({"path": str(path), "status": "modified", "expected": expected, "observed": current})
    return changes
