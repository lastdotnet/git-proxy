#!/bin/bash
set -e

mkdir -p /app/.data/db /app/.tmp /app/.remote
chown -R 1000:1000 /app/.data /app/.tmp /app/.remote

cat >/app/dist/build/runtime-config.json <<EOF
{
  "apiUrl": "${API_URL:-}",
  "allowedOrigins": [
    "${ALLOWED_ORIGINS:-*}"
  ],
  "environment": "${NODE_ENV:-production}"
}
EOF
chown 1000:1000 /app/dist/build/runtime-config.json

echo "Created runtime configuration with:"
echo "  API URL: ${API_URL:-auto-detect}"
echo "  Allowed Origins: ${ALLOWED_ORIGINS:-*}"
echo "  Environment: ${NODE_ENV:-production}"

exec gosu 1000:1000 "$@"
