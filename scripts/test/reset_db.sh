#!/usr/bin/env bash
# Delete the local SQLite database and regenerated runtime state (development only).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

if [ "${1:-}" != "--yes" ]; then
  echo "This deletes var/quantshield.db, var/protected, var/backups and var/dev credentials."
  echo "Re-run with --yes to continue."
  exit 1
fi

rm -f var/quantshield.db var/quantshield.db-shm var/quantshield.db-wal var/master.key var/jwt_secret.key
rm -rf var/protected var/backups var/dev var/demo-exchange var/restore-drills
echo "local state cleared; run quantshield-api (or scripts/dev/start.sh) to bootstrap again"
