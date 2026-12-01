#!/usr/bin/env bash
# Deploy the public, read-only AegisRMF demo to Azure (run in Azure Cloud Shell, bash).
#
#   git clone https://github.com/Toolibi/aegisrmf && bash aegisrmf/infra/azure/deploy-demo.sh
#
# Creates, in one resource group:
#   - Azure Container Registry (Basic) and cloud builds of the API and dashboard images
#   - Azure Database for PostgreSQL Flexible Server (Burstable B1ms), migrations + row-level security
#   - Container Apps environment with three apps: api, mcp (streamable HTTP) and web (dashboard)
# The demo tenant holds only fictional data and is served with a read-only key.
# Approximate cost: about $1.50-$2 per day while running. Remove everything with:
#   az group delete -n "$RG" --yes
set -euo pipefail

RG="${RG:-aegisrmf-demo}"
LOC="${LOC:-westus3}"
SUFFIX="${SUFFIX:-$(openssl rand -hex 3)}"
ACR="aegisrmf${SUFFIX}"
PG="aegisrmf-pg-${SUFFIX}"
ENV="aegisrmf-env"
SRC="$(cd "$(dirname "$0")/../.." && pwd)"
STATE="$HOME/.aegisrmf-demo.env"

say() { printf '\n\033[1;34m== %s\033[0m\n' "$*"; }

if [ -f "$STATE" ]; then
  say "Reusing settings from a previous run ($STATE)"
  # shellcheck disable=SC1090
  . "$STATE"
else
  PG_ADMIN_PW="Aa1$(openssl rand -hex 16)"
  APP_DB_PW="Aa1$(openssl rand -hex 16)"
  PEPPER="$(openssl rand -hex 32)"
  MANIFEST_KEY="$(openssl rand -hex 32)"
  DEMO_KEY="aeg_demo0public_$(openssl rand -hex 24)"
  umask 077
  cat > "$STATE" <<EOF
RG=$RG; LOC=$LOC; SUFFIX=$SUFFIX; ACR=$ACR; PG=$PG
PG_ADMIN_PW=$PG_ADMIN_PW; APP_DB_PW=$APP_DB_PW; PEPPER=$PEPPER; MANIFEST_KEY=$MANIFEST_KEY; DEMO_KEY=$DEMO_KEY
EOF
fi

say "Subscription: $(az account show --query name -o tsv)  Region: $LOC  Group: $RG"
for ns in Microsoft.App Microsoft.OperationalInsights Microsoft.ContainerRegistry Microsoft.DBforPostgreSQL; do
  az provider register -n "$ns" --wait -o none
done
az extension add -n containerapp --upgrade -y -o none 2>/dev/null || true
az group create -n "$RG" -l "$LOC" -o none

say "Container registry and image builds (runs in Azure, no local Docker needed)"
az acr show -n "$ACR" -o none 2>/dev/null || az acr create -g "$RG" -n "$ACR" --sku Basic --admin-enabled true -o none
az acr build -r "$ACR" -t aegis-api:v1 "$SRC/backend" -o none
ACR_SERVER="$(az acr show -n "$ACR" --query loginServer -o tsv)"
ACR_USER="$(az acr credential show -n "$ACR" --query username -o tsv)"
ACR_PW="$(az acr credential show -n "$ACR" --query 'passwords[0].value' -o tsv)"

say "PostgreSQL Flexible Server (takes 5-10 minutes)"
if ! az postgres flexible-server show -g "$RG" -n "$PG" -o none 2>/dev/null; then
  az postgres flexible-server create -g "$RG" -n "$PG" -l "$LOC" --tier Burstable --sku-name Standard_B1ms \
    --storage-size 32 --version 16 --admin-user aegisadmin --admin-password "$PG_ADMIN_PW" \
    --public-access 0.0.0.0 --database-name aegis --yes -o none
fi
PG_HOST="$(az postgres flexible-server show -g "$RG" -n "$PG" --query fullyQualifiedDomainName -o tsv)"
MIG_URL="postgresql+psycopg://aegisadmin:${PG_ADMIN_PW}@${PG_HOST}:5432/aegis?sslmode=require"
APP_URL="postgresql+psycopg://aegis_app:${APP_DB_PW}@${PG_HOST}:5432/aegis?sslmode=require"

say "Container Apps environment"
az containerapp env show -g "$RG" -n "$ENV" -o none 2>/dev/null || az containerapp env create -g "$RG" -n "$ENV" -l "$LOC" -o none
DOMAIN="$(az containerapp env show -g "$RG" -n "$ENV" --query properties.defaultDomain -o tsv)"
API_HOST="aegis-api.${DOMAIN}"; MCP_HOST="aegis-mcp.${DOMAIN}"; WEB_HOST="aegis-web.${DOMAIN}"

upsert() {  # name, target port, extra args...
  local name="$1" port="$2"; shift 2
  if az containerapp show -g "$RG" -n "$name" -o none 2>/dev/null; then
    # update doesn't take --secrets (they were set with 'secret set' above): drop that flag and its values
    local args=() skip=0
    for a in "$@"; do
      if [ "$a" = "--secrets" ]; then skip=1; continue; fi
      if [ $skip = 1 ] && [[ "$a" == --* ]]; then skip=0; fi
      [ $skip = 1 ] || args+=("$a")
    done
    az containerapp update -g "$RG" -n "$name" "${args[@]}" -o none
  else
    az containerapp create -g "$RG" -n "$name" --environment "$ENV" --ingress external --target-port "$port" \
      --registry-server "$ACR_SERVER" --registry-username "$ACR_USER" --registry-password "$ACR_PW" \
      --cpu 0.5 --memory 1.0Gi --min-replicas 1 --max-replicas 2 "$@" -o none
  fi
}
COMMON_SECRETS=(appurl="$APP_URL" pepper="$PEPPER" manifest="$MANIFEST_KEY")
COMMON_ENV=(AEGIS_DATABASE_URL=secretref:appurl AEGIS_KEY_PEPPER=secretref:pepper AEGIS_MANIFEST_KEY=secretref:manifest AEGIS_ENV=demo)

say "API app (runs migrations, creates the app database role, seeds the fictional demo)"
if az containerapp show -g "$RG" -n aegis-api -o none 2>/dev/null; then
  az containerapp secret set -g "$RG" -n aegis-api --secrets "${COMMON_SECRETS[@]}" migurl="$MIG_URL" apppw="$APP_DB_PW" demokey="$DEMO_KEY" -o none
fi
upsert aegis-api 8000 --image "$ACR_SERVER/aegis-api:v1" \
  --secrets "${COMMON_SECRETS[@]}" migurl="$MIG_URL" apppw="$APP_DB_PW" demokey="$DEMO_KEY" \
  --env-vars "${COMMON_ENV[@]}" AEGIS_MIGRATION_DATABASE_URL=secretref:migurl AEGIS_APP_DB_USER=aegis_app \
    AEGIS_APP_DB_PASSWORD=secretref:apppw AEGIS_DEMO_VIEWER_KEY=secretref:demokey AEGIS_CORS_ORIGINS="https://${WEB_HOST}"

say "MCP app (streamable HTTP, bearer auth, host-pinned)"
if az containerapp show -g "$RG" -n aegis-mcp -o none 2>/dev/null; then
  az containerapp secret set -g "$RG" -n aegis-mcp --secrets "${COMMON_SECRETS[@]}" -o none
fi
upsert aegis-mcp 8001 --image "$ACR_SERVER/aegis-api:v1" --secrets "${COMMON_SECRETS[@]}" \
  --env-vars "${COMMON_ENV[@]}" AEGIS_SERVICE=mcp PORT=8001 AEGIS_PUBLIC_URL="https://${MCP_HOST}" \
    AEGIS_MCP_ALLOWED_HOSTS="${MCP_HOST}" AEGIS_MCP_RATE_PER_MIN=60

say "Dashboard image (demo API address and read-only key baked in) and web app"
az acr build -r "$ACR" -t aegis-web:v1 "$SRC/frontend" \
  --build-arg NEXT_PUBLIC_DEMO_API_URL="https://${API_HOST}" --build-arg NEXT_PUBLIC_DEMO_KEY="$DEMO_KEY" -o none
upsert aegis-web 3000 --image "$ACR_SERVER/aegis-web:v1"

say "Checking the API"
for i in $(seq 1 30); do
  if curl -fsS "https://${API_HOST}/healthz" >/dev/null 2>&1; then break; fi; sleep 10
done
curl -fsS -H "Authorization: Bearer $DEMO_KEY" "https://${API_HOST}/v1/me" && echo

cat <<EOF

AegisRMF demo is up.
  Dashboard:  https://${WEB_HOST}
  API docs:   https://${API_HOST}/docs
  MCP:        https://${MCP_HOST}/mcp   (Authorization: Bearer ${DEMO_KEY})
Read-only demo key (safe to publish; it can only read the fictional tenant): ${DEMO_KEY}
Secrets for re-runs are in ${STATE} (keep it private). Remove everything: az group delete -n ${RG} --yes
EOF
