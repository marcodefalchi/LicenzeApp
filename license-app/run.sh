#!/usr/bin/env bash
set -euo pipefail
export $(grep -v '^#' .env | xargs) || true
uvicorn app.main:app --host "${APP_HOST:-0.0.0.0}" --port "${APP_PORT:-8000}" --workers 2 --proxy-headers
