#!/bin/sh
# Entrypoint for single-instance hosting without background workers (the Render demo,
# render.yaml): migrate, register the dashboard's key, run one Celery worker with an
# embedded beat scheduler, and serve the API in the foreground. If the API exits, the
# container exits and the platform restarts it, worker included.
set -eu

alembic -c packages/core/alembic.ini upgrade head

packsentinel-admin ensure-key --org demo --name dashboard \
  --scopes package:read,scan:read,scan:write --seed-env PACKSENTINEL_DEMO_KEY_SEED

celery -A packsentinel_worker.celery_app worker -B \
  --schedule "${TMPDIR:-/tmp}/celerybeat-schedule" \
  -Q fetch,analyze --concurrency 1 --loglevel INFO &

exec uvicorn packsentinel_api.main:app --host 0.0.0.0 --port "${PORT:-8000}" \
  --proxy-headers --forwarded-allow-ips '*'  # only the platform's proxy can reach it
