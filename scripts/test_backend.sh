#!/usr/bin/env bash
# Backend tests (offline by default). Local PostgreSQL binaries (Homebrew postgresql@15+, or PCC_TEST_PG_BIN) enable
# the real-Postgres tests (migrations, audit chain, role grants); without them those tests skip.
#
#   scripts/test_backend.sh                     offline suite (tests/backend — every package's tests)
#   scripts/test_backend.sh tests/backend/core  one package
#   scripts/test_backend.sh -m live             live checks against the workspace (your CLI user, app schema pcc_dev)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
if [[ $# -eq 0 ]]; then
  set -- tests/backend
elif [[ "$1" == -* ]]; then
  set -- tests/backend "$@"
fi
exec uv run -q --no-project --python 3.11 --index-url https://pypi.org/simple/ \
  --with-requirements app/requirements.txt --with pytest --with httpx \
  python -m pytest "$@" -q -p no:cacheprovider -W ignore::DeprecationWarning
