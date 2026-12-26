"""Command-line entry point for the QuantShield server agent."""

from __future__ import annotations

import argparse
import json
import logging
from pathlib import Path

from .agent import check_fim, enroll, run_loop, run_once
from .config import AgentState, default_state_path
from .updates import verify_update

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="quantshield-agent", description="QuantShield Linux server agent")
    sub = parser.add_subparsers(dest="command", required=True)

    p_enroll = sub.add_parser("enroll", help="enrol this host with the control plane")
    p_enroll.add_argument("--control-plane", default="http://127.0.0.1:8000")
    p_enroll.add_argument("--token", required=True)
    p_enroll.add_argument("--state", default=str(default_state_path()))
    p_enroll.add_argument("--label", action="append", default=[])

    p_run = sub.add_parser("run", help="run heartbeat/FIM/process cycles")
    p_run.add_argument("--state", default=str(default_state_path()))
    p_run.add_argument("--once", action="store_true")
    p_run.add_argument("--iterations", type=int, default=None)
    p_run.add_argument("--interval", type=int, default=60)

    p_fim = sub.add_parser("fim-check", help="compare watched paths with the local baseline")
    p_fim.add_argument("--state", default=str(default_state_path()))

    p_verify = sub.add_parser("verify-update", help="verify a signed update manifest (no installation)")
    p_verify.add_argument("--manifest", required=True)
    p_verify.add_argument("--signature", required=True)
    p_verify.add_argument("--public-key", required=True)
    p_verify.add_argument("--algorithm", default="ML-DSA-65")

    args = parser.parse_args(argv)
    if args.command == "enroll":
        labels = dict(item.split("=", 1) for item in args.label if "=" in item)
        state = enroll(args.control_plane, args.token, labels=labels, state_path=Path(args.state))
        print(json.dumps({"agent_id": state.agent_id, "state_path": args.state}, indent=2))
        return 0
    if args.command == "run":
        state = AgentState.load(Path(args.state))
        if args.once:
            print(json.dumps(run_once(state), indent=2, default=str))
            return 0
        run_loop(state, interval=args.interval, iterations=args.iterations)
        return 0
    if args.command == "fim-check":
        state = AgentState.load(Path(args.state))
        print(json.dumps(check_fim(state), indent=2, default=str))
        return 0
    if args.command == "verify-update":
        manifest = json.loads(Path(args.manifest).read_text())
        signature = Path(args.signature).read_text().strip()
        public_key = Path(args.public_key).read_text().strip()
        print(json.dumps(verify_update(manifest, signature, public_key, args.algorithm), indent=2))
        return 0
    return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
