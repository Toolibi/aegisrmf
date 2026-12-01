#!/bin/sh
# AEGIS_SERVICE=api (default) | mcp. Migrations/seeding only run where their env vars are set.
set -e
cd /app
python tools/db_init.py
if [ -n "$AEGIS_DEMO_VIEWER_KEY" ] && [ "${AEGIS_SERVICE:-api}" = "api" ]; then python tools/seed_public_demo.py; fi
if [ "${AEGIS_SERVICE:-api}" = "mcp" ]; then
  export AEGIS_MCP_TRANSPORT=streamable-http AEGIS_MCP_HOST=0.0.0.0 AEGIS_MCP_PORT=${PORT:-8001}
  exec aegisrmf-mcp
fi
exec uvicorn aegisrmf.api.main:app --host 0.0.0.0 --port ${PORT:-8000} --proxy-headers --forwarded-allow-ips='*'
