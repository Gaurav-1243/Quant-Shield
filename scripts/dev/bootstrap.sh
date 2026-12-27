#!/usr/bin/env bash
# Create/upgrade the database, seed demo data and print the development credentials.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
exec "$ROOT/.venv/bin/python" -c "from quantshield_cli.cli import bootstrap; bootstrap()"
