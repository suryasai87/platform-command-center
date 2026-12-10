#!/usr/bin/env bash
# Run the backend locally on :8060 against the hosted workspace (the Vite dev server proxies /api here).
#
#   scripts/run_local.sh                               live tiers (Lakebase pcc_serving → warehouse gold → synthetic)
#   PCC_FORCE_TIER=synthetic scripts/run_local.sh      synthetic estate only (no network needed for reads; UI work)
#   PCC_PROFILE=OTHER PORT=8070 scripts/run_local.sh       (PCC_PORT works too)
#   PCC_SKIP_MIGRATIONS=1 scripts/run_local.sh         do not touch the Lakebase app schema at startup
#
# IMPORTANT — Lakebase schema ownership: the deployed app's service principal must CREATE and OWN the app schema
# `pcc` (it runs the migrations on its first start). If you start the app locally with PCC_APP_SCHEMA=pcc, YOUR
# user creates and owns `pcc` and the deployed app then fails with "permission denied for schema pcc" (42501).
# Local runs therefore use PCC_APP_SCHEMA=pcc_dev (a schema your user owns); this script refuses `pcc`.
#
# Workspace defaults below are for local/live runs only; the deployed app gets every PCC_* value from
# resources/app.yml. The signed-in CLI user becomes PCC_LOCAL_USER and the (only) bootstrap admin.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export PCC_PROFILE="${PCC_PROFILE:-DEFAULT}"
DB="databricks -p $PCC_PROFILE"

export PCC_APP_NAME="${PCC_APP_NAME:-platform-command-center}"
export PCC_CATALOG="${PCC_CATALOG:-demo_catalog}"
export PCC_SCHEMA="${PCC_SCHEMA:-platform_cc}"
export PCC_SANDBOX_SCHEMA="${PCC_SANDBOX_SCHEMA:-platform_cc_sandbox}"
export PCC_SERVING_SCHEMA="${PCC_SERVING_SCHEMA:-pcc_serving}"
export PCC_WAREHOUSE_ID="${PCC_WAREHOUSE_ID:-<warehouse-id>}"
export PCC_LAKEBASE_PROJECT="${PCC_LAKEBASE_PROJECT:-platform-command-center}"
export PCC_APP_SCHEMA="${PCC_APP_SCHEMA:-pcc_dev}"
export PCC_EXECUTION_MODE="${PCC_EXECUTION_MODE:-dry_run}"     # local runs never mutate the platform by default
if [[ "$PCC_APP_SCHEMA" == "pcc" ]]; then
  echo "refusing PCC_APP_SCHEMA=pcc locally — the deployed app's service principal must own it (use pcc_dev)" >&2
  exit 2
fi

if [[ -z "${PCC_LOCAL_USER:-}" || -z "${PCC_PLATFORM_ADMINS:-}" || -z "${DATABRICKS_HOST:-}" ]]; then
  ME_JSON="$($DB current-user me -o json 2>/dev/null || echo '{}')"
  ME="$(printf '%s' "$ME_JSON" | python3 -c 'import json,sys; print((json.load(sys.stdin).get("userName") or "").lower())')"
  if [[ -z "$ME" ]]; then
    echo "could not resolve the CLI user for profile $PCC_PROFILE — set PCC_LOCAL_USER / PCC_PLATFORM_ADMINS" >&2
    ME="local.user@example.com"
  fi
  export PCC_LOCAL_USER="${PCC_LOCAL_USER:-$ME}"
  export PCC_PLATFORM_ADMINS="${PCC_PLATFORM_ADMINS:-$ME}"
  HOST="$($DB auth describe -o json 2>/dev/null | python3 -c 'import json,sys
try:
    d = json.load(sys.stdin); print((d.get("details") or {}).get("host") or d.get("host") or "")
except Exception:
    print("")' || true)"
  export DATABRICKS_HOST="${DATABRICKS_HOST:-$HOST}"
fi

# job ids from the deployed bundle, when it exists (Where-it-runs links)
if [[ -z "${PCC_SETUP_JOB_ID:-}" ]]; then
  IDS="$(cd "$ROOT" && $DB bundle summary -t "${TARGET:-hosted}" -o json 2>/dev/null | python3 -c '
import json, sys
try:
    jobs = json.load(sys.stdin)["resources"].get("jobs", {})
except Exception:
    jobs = {}
ids = {v.get("name", "").rsplit("-", 1)[-1]: v.get("id") for v in jobs.values() if v.get("id")}
print(ids.get("setup") or "none", ids.get("collect") or "none", ids.get("audit") or "none", ids.get("executor") or "none")' || true)"
  read -r SETUP_ID COLLECT_ID AUDIT_ID EXECUTOR_ID <<<"${IDS:-none none none none}" || true
  export PCC_SETUP_JOB_ID="${SETUP_ID:-none}" PCC_COLLECT_JOB_ID="${COLLECT_ID:-none}" \
         PCC_AUDIT_JOB_ID="${AUDIT_ID:-none}" PCC_EXECUTOR_JOB_ID="${EXECUTOR_ID:-none}"
fi

# PCC_PORT, not DATABRICKS_APP_PORT: that variable marks "running on Databricks Apps" (identity + schema rules)
export PCC_PORT="${PCC_PORT:-${PORT:-8060}}"
echo "backend → http://localhost:$PCC_PORT  (user $PCC_LOCAL_USER, app schema $PCC_APP_SCHEMA, tier ${PCC_FORCE_TIER:-auto}, mode $PCC_EXECUTION_MODE)"
cd "$ROOT/app"
exec uv run -q --no-project --python 3.11 --index-url https://pypi.org/simple/ \
  --with-requirements requirements.txt python app.py
