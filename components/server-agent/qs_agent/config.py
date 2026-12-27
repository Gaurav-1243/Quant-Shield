"""Agent configuration and local state handling."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_WATCH_PATHS = ["/etc/hosts", "/etc/passwd", "/etc/ssh/sshd_config", "/etc/crontab"]


@dataclass
class AgentState:
    agent_id: str = ""
    api_key: str = ""
    control_plane_url: str = "http://127.0.0.1:8000"
    policy_version: str = ""
    watch_paths: list[str] = field(default_factory=lambda: list(DEFAULT_WATCH_PATHS))

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.__dict__, indent=2))
        try:
            path.chmod(0o600)
        except OSError:  # pragma: no cover - Windows
            pass

    @classmethod
    def load(cls, path: Path) -> "AgentState":
        data = json.loads(path.read_text())
        state = cls()
        for key, value in data.items():
            if hasattr(state, key):
                setattr(state, key, value)
        return state


def default_state_path() -> Path:
    return Path(os.environ.get("QS_AGENT_STATE", "./var/agent/state.json")).expanduser()
