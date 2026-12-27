#!/usr/bin/env bash
# Start the local QuantShield stack (control plane, gateway, demo upstream).
#
#   scripts/dev/start.sh [--build-dashboard]
#
# Logs: var/logs/*.log   PIDs: var/run/*.pid
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

PYTHON="${PYTHON:-$ROOT/.venv/bin/python}"
if [ ! -x "$PYTHON" ]; then
  echo "virtualenv not found at $PYTHON. Run: python3 -m venv .venv && .venv/bin/pip install -e '.[dev,postgres]'" >&2
  exit 1
fi

mkdir -p var/logs var/run var/dev

if [ "${1:-}" = "--build-dashboard" ]; then
  if command -v npm >/dev/null 2>&1; then
    (cd apps/admin-dashboard && npm install --no-audit --no-fund && npm run build)
  else
    echo "npm not found: skipping the dashboard build (the API still serves /api)" >&2
  fi
fi

start() {
  local name="$1"; shift
  if [ -f "var/run/$name.pid" ] && kill -0 "$(cat "var/run/$name.pid")" 2>/dev/null; then
    echo "$name already running (pid $(cat "var/run/$name.pid"))"
    return
  fi
  "$@" >>"var/logs/$name.log" 2>&1 &
  echo $! > "var/run/$name.pid"
  echo "started $name (pid $!)"
}

start control-plane "$PYTHON" -m uvicorn control_api.main:app --host 0.0.0.0 --port 8000 --app-dir apps/control-api
sleep 3
start demo-app "$PYTHON" -m uvicorn demo_app.main:app --host 0.0.0.0 --port 8090 --app-dir apps/demo-protected-app
start gateway "$ROOT/.venv/bin/quantshield-gateway" --host 0.0.0.0 --port 8080 \
  --upstream http://127.0.0.1:8090 --control-plane http://127.0.0.1:8000

cat <<'EOF'

QuantShield local stack
  dashboard + API : http://127.0.0.1:8000/      (login: admin@quantshield.example.com / ChangeMe!QuantShield2026)
  gateway         : http://127.0.0.1:8080/docs/handbook
  demo upstream   : http://127.0.0.1:8090/docs/handbook
  logs            : var/logs/
  stop            : scripts/dev/stop.sh
EOF
