#!/usr/bin/env bash
# Apply Alembic migrations to the configured database.
#
#   QS_DATABASE_URL=postgresql+psycopg://... scripts/dev/migrate.sh
#   scripts/dev/migrate.sh downgrade base      # roll back one revision / to base
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT/apps/control-api"

if [ "${1:-}" = "downgrade" ]; then
  exec "$ROOT/.venv/bin/alembic" -c alembic.ini downgrade "${2:-base}"
fi
exec "$ROOT/.venv/bin/alembic" -c alembic.ini upgrade "${1:-head}"
