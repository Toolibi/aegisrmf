#!/usr/bin/env bash
# Move the public demo's database from Azure PostgreSQL Flexible Server to a free Neon project and let the
# apps scale to zero, so the demo costs ~nothing to keep online. Run in Azure Cloud Shell (Bash):
#
#   NEON_URL='postgresql://neondb_owner:...@ep-....neon.tech/neondb?sslmode=require' \
#     bash infra/azure/move-to-neon.sh            # switch over and verify
#   DELETE_AZURE_PG=yes ... bash infra/azure/move-to-neon.sh   # also delete the old Azure database afterwards
#
# The demo data is synthetic and re-seeded on start-up, so nothing needs copying: the API container runs the
# migrations, creates the non-superuser app role (row-level security stays enforced) and seeds the fictional
# tenant with the same read-only demo key, so every link already shared keeps working.
set -euo pipefail
RG="${RG:-aegisrmf-demo}"
: "${NEON_URL:?set NEON_URL to the Neon connection string (connection pooling off)}"
say() { printf '\n\033[1;34m== %s\033[0m\n' "$*"; }

# postgresql://user:pw@host/db?x  ->  parts
rest="${NEON_URL#postgresql://}"; rest="${rest#postgres://}"
userpass="${rest%%@*}"; hostdb="${rest#*@}"
OWNER="${userpass%%:*}"; OWNER_PW="${userpass#*:}"
HOST="${hostdb%%/*}"; DB="${hostdb#*/}"; DB="${DB%%\?*}"
[ -n "$OWNER" ] && [ -n "$OWNER_PW" ] && [ -n "$HOST" ] && [ -n "$DB" ] || { echo "could not parse NEON_URL"; exit 1; }
case "$HOST" in *-pooler*) echo "Use the direct connection string (turn connection pooling off in Neon)"; exit 1;; esac

APP_PW="$(openssl rand -hex 24)"
MIG_URL="postgresql+psycopg://${OWNER}:${OWNER_PW}@${HOST}/${DB}?sslmode=require"
APP_URL="postgresql+psycopg://aegis_app:${APP_PW}@${HOST}/${DB}?sslmode=require"

say "Pointing the apps at Neon"
az containerapp secret set -g "$RG" -n aegis-api --secrets migurl="$MIG_URL" appurl="$APP_URL" apppw="$APP_PW" -o none
az containerapp secret set -g "$RG" -n aegis-mcp --secrets appurl="$APP_URL" -o none

say "Letting the apps sleep when idle (Azure's monthly free allowance covers a quiet demo)"
for a in aegis-api aegis-mcp aegis-web; do
  az containerapp update -g "$RG" -n "$a" --min-replicas 0 --max-replicas 1 --cpu 0.25 --memory 0.5Gi \
    --revision-suffix "neon$(date +%m%d%H%M)" -o none
  echo "  $a updated"
done

say "Waiting for the API to start against Neon (migrations + seed)"
API_HOST="$(az containerapp show -g "$RG" -n aegis-api --query properties.configuration.ingress.fqdn -o tsv)"
WEB_HOST="$(az containerapp show -g "$RG" -n aegis-web --query properties.configuration.ingress.fqdn -o tsv)"
ok=""
for i in $(seq 1 40); do
  if curl -fsS -m 30 "https://${API_HOST}/healthz" >/dev/null 2>&1; then ok=1; break; fi
  sleep 10
done
[ -n "$ok" ] || { echo "API did not come up; check: az containerapp logs show -g $RG -n aegis-api --type console"; exit 1; }
KEY="$(az containerapp secret show -g "$RG" -n aegis-api --secret-name demokey --query value -o tsv)"
n="$(curl -fsS -m 30 -H "Authorization: Bearer $KEY" "https://${API_HOST}/v1/assessments" | python3 -c 'import sys,json; print(len(json.load(sys.stdin)))')"
w="$(curl -s -o /dev/null -w '%{http_code}' -m 30 -X POST -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' -d '{"name":"x"}' "https://${API_HOST}/v1/systems")"
echo "  demo assessments visible with the public key: $n   write attempt with it: HTTP $w (expect 403)"
[ "$n" -ge 1 ] && [ "$w" = "403" ] || { echo "verification failed; leaving the Azure database in place"; exit 1; }

if [ "${DELETE_AZURE_PG:-no}" = "yes" ]; then
  say "Deleting the old Azure PostgreSQL server(s) in $RG (synthetic demo data only)"
  for s in $(az postgres flexible-server list -g "$RG" --query "[].name" -o tsv); do
    az postgres flexible-server delete -g "$RG" -n "$s" --yes -o none && echo "  deleted $s"
  done
fi

say "Done"
echo "  Dashboard: https://${WEB_HOST}   (first visit after a quiet spell takes ~15-30 s to wake up)"
echo "  API:       https://${API_HOST}/docs"
