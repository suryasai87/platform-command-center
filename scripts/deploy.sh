#!/usr/bin/env bash
# Deploy the Platform Command Center to a workspace.
#
#   scripts/deploy.sh                    full: UI → secret → bundle → setup job → app → grants → verify
#   scripts/deploy.sh --code-only        UI + app code only (bundle deploy + app restart, no setup job)
#   scripts/deploy.sh --skip-setup       bundle + app + grants, but don't run the setup job
#   scripts/deploy.sh -t fevm -p <your-profile> --verify-profile <your-oauth-profile>
#
# --verify-profile: profile whose token is used to call the app URL (app proxies reject PATs — use an OAuth profile).
#
# Order matters: the bundle creates the Lakebase project before the app (the app's postgres resource references
# it), the secret scope must exist before the app resource that reads it, and grant_app needs the app SP.
set -euo pipefail

TARGET=demo
PROFILE=DEFAULT
VERIFY_PROFILE=""
CODE_ONLY=false
SKIP_SETUP=false
while [[ $# -gt 0 ]]; do
  case "$1" in
    -t|--target) TARGET="$2"; shift 2 ;;
    -p|--profile) PROFILE="$2"; shift 2 ;;
    --verify-profile) VERIFY_PROFILE="$2"; shift 2 ;;
    --code-only) CODE_ONLY=true; shift ;;
    --skip-setup) SKIP_SETUP=true; shift ;;
    *) echo "unknown arg $1" >&2; exit 2 ;;
  esac
done

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
DB="databricks -p $PROFILE"
log() { printf '\n\033[1;36m▶ %s\033[0m\n' "$*"; }

summary_json() { $DB bundle summary -t "$TARGET" -o json; }
var_of() { summary_json | python3 -c "import json,sys; print(json.load(sys.stdin)['variables']['$1']['value'])"; }
job_id() { summary_json | python3 -c "import json,sys; print(json.load(sys.stdin)['resources']['jobs']['$1']['id'])"; }

wait_run() {  # wait_run <run_id> <label>
  while true; do
    STATE="$($DB jobs get-run "$1" -o json | python3 -c 'import json,sys; s=json.load(sys.stdin)["state"]; print(s.get("result_state") or s["life_cycle_state"])')"
    case "$STATE" in
      SUCCESS) echo "$2: SUCCESS"; return 0 ;;
      FAILED|TIMEDOUT|CANCELED|INTERNAL_ERROR|SKIPPED) echo "$2: $STATE (run $1)" >&2; return 1 ;;
      *) sleep 30 ;;
    esac
  done
}

log "1/7 frontend build → app/static"
( cd frontend && npm ci --no-audit --no-fund && npm run build )
test -f app/static/index.html || { echo "UI build did not produce app/static/index.html" >&2; exit 1; }

log "2/7 secret scope + action-confirm-key (HMAC, created once, never printed)"
[[ -f resources/app.yml ]] || { [[ -f resources/app.yml.pending ]] && mv resources/app.yml.pending resources/app.yml; }
$DB bundle validate -t "$TARGET" >/dev/null
APP_NAME="$(var_of app_name)"
if ! $DB secrets list-scopes -o json | python3 -c "import json,sys; sys.exit(0 if any(s['name']=='$APP_NAME' for s in json.load(sys.stdin)) else 1)"; then
  $DB secrets create-scope "$APP_NAME"
fi
if ! $DB secrets list-secrets "$APP_NAME" -o json | python3 -c "import json,sys; sys.exit(0 if any(s['key']=='action-confirm-key' for s in (json.load(sys.stdin) or [])) else 1)"; then
  $DB secrets put-secret "$APP_NAME" action-confirm-key --string-value "$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
fi

log "3/7 bundle deploy (-t $TARGET)"
$DB bundle deploy -t "$TARGET"

log "4/7 app deploy + start"
$DB bundle run pcc_app -t "$TARGET"

if [[ "$CODE_ONLY" == false && "$SKIP_SETUP" == false ]]; then
  log "5/7 setup job (sandbox → full snapshot → analyse → Lakebase → Genie → grants)"
  SETUP_ID="$(job_id pcc_setup)"
  RUN_ID="$($DB jobs run-now --json "{\"job_id\": $SETUP_ID, \"idempotency_token\": \"deploy-$(date +%s)\", \"job_parameters\": {\"mode\": \"install\"}}" --no-wait -o json | python3 -c 'import json,sys; print(json.load(sys.stdin)["run_id"])')"
  echo "setup run $RUN_ID"
  wait_run "$RUN_ID" setup
elif [[ "$CODE_ONLY" == false ]]; then
  log "5/7 setup skipped — grants only"
  SETUP_ID="$(job_id pcc_setup)"
  RUN_ID="$($DB jobs run-now --json "{\"job_id\": $SETUP_ID, \"idempotency_token\": \"grants-$(date +%s)\", \"only\": [\"grant_app\"], \"job_parameters\": {\"mode\": \"install\"}}" --no-wait -o json | python3 -c 'import json,sys; print(json.load(sys.stdin)["run_id"])')"
  wait_run "$RUN_ID" grant_app
else
  log "5/7 setup skipped (--code-only)"
fi

log "6/7 Genie space CAN_RUN for the app SP (idempotent)"
SP="$($DB apps get "$APP_NAME" -o json | python3 -c 'import json,sys; print(json.load(sys.stdin)["service_principal_client_id"])')"
SPACE="$($DB experimental aitools tools query "SELECT value FROM $(var_of catalog).$(var_of schema).app_settings WHERE key='genie_space_id'" 2>/dev/null | python3 -c 'import json,sys
try: print(json.load(sys.stdin)[0]["value"])
except Exception: print("")' || true)"
if [[ -n "$SPACE" ]]; then
  $DB api patch "/api/2.0/permissions/genie/$SPACE" --json "{\"access_control_list\": [{\"service_principal_name\": \"$SP\", \"permission_level\": \"CAN_RUN\"}]}" >/dev/null && echo "Genie $SPACE: CAN_RUN → $SP"
else
  echo "no Genie space recorded yet (setup job creates it)"
fi

log "7/7 verify RUNNING + 200"
URL="$($DB apps get "$APP_NAME" -o json | python3 -c 'import json,sys; print(json.load(sys.stdin)["url"])')"
TOKEN="$(databricks -p "${VERIFY_PROFILE:-$PROFILE}" auth token -o json | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')"
for i in $(seq 1 30); do
  STATUS="$($DB apps get "$APP_NAME" -o json | python3 -c 'import json,sys; a=json.load(sys.stdin); print(a.get("app_status",{}).get("state"), a.get("compute_status",{}).get("state"))')"
  CODE_ROOT="$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $TOKEN" "$URL/")"
  CODE_HEALTH="$(curl -s -o /tmp/pcc_health.json -w '%{http_code}' -H "Authorization: Bearer $TOKEN" "$URL/api/health")"
  echo "app: $STATUS  /: $CODE_ROOT  /api/health: $CODE_HEALTH"
  if [[ "$STATUS" == "RUNNING ACTIVE" && "$CODE_ROOT" == 200 && "$CODE_HEALTH" == 200 ]]; then
    python3 -m json.tool /tmp/pcc_health.json | head -40
    echo "✅ $URL"
    exit 0
  fi
  sleep 10
done
echo "app did not become healthy" >&2
exit 1
