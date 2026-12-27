#!/usr/bin/env bash
# Run the whole automated verification suite and write a report to var/test_report.txt.
#
#   scripts/test/run_tests.sh              # unit/integration/security/recovery/performance
#   scripts/test/run_tests.sh --with-demo  # also rebuild the dashboard and run the 22-step e2e demo
#
# The e2e demo needs the local stack running (scripts/dev/start.sh).
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
mkdir -p var
REPORT="var/test_report.txt"
PYTHON="${PYTHON:-$ROOT/.venv/bin/python}"
status=0

{
  echo "QuantShield automated verification"
  echo "generated: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "python:    $("$PYTHON" --version)"
  echo "git:       $(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
  echo
} > "$REPORT"

echo "== pytest ==" | tee -a "$REPORT"
if "$PYTHON" -m pytest -q 2>&1 | tee -a "$REPORT"; then
  echo "pytest: PASS" | tee -a "$REPORT"
else
  echo "pytest: FAIL" | tee -a "$REPORT"
  status=1
fi

if [ "${1:-}" = "--with-demo" ]; then
  echo | tee -a "$REPORT"
  echo "== dashboard build ==" | tee -a "$REPORT"
  if command -v npm >/dev/null 2>&1 && (cd apps/admin-dashboard && npm run build >>"$REPORT" 2>&1); then
    echo "dashboard build: PASS" | tee -a "$REPORT"
  else
    echo "dashboard build: FAIL or npm missing" | tee -a "$REPORT"
    status=1
  fi
  echo | tee -a "$REPORT"
  echo "== end-to-end demo (22 steps) ==" | tee -a "$REPORT"
  if "$PYTHON" scripts/demo/e2e_demo.py 2>&1 | tee -a "$REPORT"; then
    echo "e2e demo: PASS" | tee -a "$REPORT"
  else
    echo "e2e demo: FAIL" | tee -a "$REPORT"
    status=1
  fi
fi

echo | tee -a "$REPORT"
echo "report: $REPORT" | tee -a "$REPORT"
exit "$status"
