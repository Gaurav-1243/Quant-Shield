"""Unified command-line entry points for QuantShield processes."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]


def _repo_root() -> Path:
    return Path(os.environ.get("QS_REPO_ROOT", REPO_ROOT))


def _load_json(path: Path) -> dict:
    return json.loads(path.read_text()) if path.exists() else {}


def _uvicorn(app_path: str, host: str, port: int, reload: bool = False) -> None:
    import uvicorn

    uvicorn.run(app_path, host=host, port=port, reload=reload, log_level=os.environ.get("QS_LOG_LEVEL", "info"))


def api() -> None:
    parser = argparse.ArgumentParser(prog="quantshield-api")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=int(os.environ.get("QS_API_PORT", "8000")))
    parser.add_argument("--reload", action="store_true")
    args = parser.parse_args()
    os.chdir(_repo_root())
    _uvicorn("control_api.main:app", args.host, args.port, args.reload)


def gateway() -> None:
    parser = argparse.ArgumentParser(prog="quantshield-gateway")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=int(os.environ.get("QS_GW_PORT", "8080")))
    parser.add_argument("--credentials", default="var/dev/gateway.json")
    parser.add_argument("--upstream", default="http://127.0.0.1:8090")
    parser.add_argument("--control-plane", default="http://127.0.0.1:8000")
    args = parser.parse_args()
    os.chdir(_repo_root())
    credentials = _load_json(Path(args.credentials))
    os.environ.setdefault("QS_GW_GATEWAY_ID", credentials.get("gateway_id", "gateway-local"))
    os.environ.setdefault("QS_GW_API_KEY", credentials.get("api_key", ""))
    os.environ.setdefault("QS_GW_CONTROL_PLANE_URL", args.control_plane)
    os.environ.setdefault("QS_GW_UPSTREAM_URL", args.upstream)
    os.environ.setdefault("QS_GW_LISTEN_PORT", str(args.port))
    if not os.environ["QS_GW_API_KEY"]:
        print(
            "warning: no gateway API key found; run the bootstrap or start the API first "
            f"(looked for {args.credentials})",
            file=sys.stderr,
        )
    _uvicorn("qs_gateway.main:app", args.host, args.port)


def agent() -> None:
    from qs_agent.main import main as agent_main

    raise SystemExit(agent_main(sys.argv[1:]))


def demo() -> None:
    parser = argparse.ArgumentParser(prog="quantshield-demo")
    parser.add_argument("--api", default=os.environ.get("QS_DEMO_API", "http://127.0.0.1:8000"))
    parser.add_argument("--gateway", default=os.environ.get("QS_DEMO_GATEWAY", "http://127.0.0.1:8080"))
    args = parser.parse_args()
    script = _repo_root() / "scripts" / "demo" / "e2e_demo.py"
    from runpy import run_path

    sys.argv = ["e2e_demo", "--api", args.api, "--gateway", args.gateway]
    run_path(str(script), run_name="__main__")


def bootstrap() -> None:
    """Create the database, seed demo data and print the generated dev credentials."""
    os.chdir(_repo_root())
    from control_api.db import SessionLocal, create_all
    from control_api.seed import bootstrap as run_bootstrap, bootstrap_summary

    create_all()
    with SessionLocal() as db:
        summary = run_bootstrap(db)
        counts = bootstrap_summary(db)
    printable = {k: v for k, v in summary.items() if k != "gateway_api_key"}
    printable["counts"] = counts
    print(json.dumps(printable, indent=2, default=str))
