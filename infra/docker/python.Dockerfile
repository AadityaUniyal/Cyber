# One image for every Python service (api, worker, cli); docker compose picks the command.
# Build from the repository root:  docker build -f infra/docker/python.Dockerfile .

# Provenance verifier (apps/worker/provenance-js): sigstore-js, the library the npm CLI
# uses, installed strictly from its lockfile with install scripts disabled.
FROM node:22-slim AS provenance-js
WORKDIR /verifier
COPY apps/worker/provenance-js/package.json apps/worker/provenance-js/package-lock.json ./
RUN npm ci --ignore-scripts --omit=dev --no-audit --no-fund

FROM python:3.13-slim AS runtime

COPY --from=ghcr.io/astral-sh/uv:0.11 /uv /usr/local/bin/uv

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/app/.venv \
    PYTHONUNBUFFERED=1 \
    PATH="/app/.venv/bin:${PATH}" \
    SIGSTORE_TUF_CACHE=/tmp/sigstore-tuf

WORKDIR /app

# 1) Dependencies only, so this layer is cached until uv.lock changes.
COPY pyproject.toml uv.lock .python-version ./
COPY packages/core/pyproject.toml packages/core/
COPY packages/rules/pyproject.toml packages/rules/
COPY apps/api/pyproject.toml apps/api/
COPY apps/worker/pyproject.toml apps/worker/
COPY apps/cli/pyproject.toml apps/cli/
COPY eval/pyproject.toml eval/
RUN uv sync --frozen --no-dev --no-install-workspace

# 2) Our own code.
COPY packages/core packages/core
COPY packages/rules packages/rules
COPY apps/api apps/api
COPY apps/worker apps/worker
COPY apps/cli apps/cli
COPY eval/src eval/src
COPY infra/render/start-api.sh /usr/local/bin/packsentinel-start-api
RUN uv sync --frozen --no-dev
COPY --from=provenance-js /usr/local/bin/node /usr/local/bin/node
COPY --from=provenance-js /verifier/node_modules apps/worker/provenance-js/node_modules

# Never run as root (threat model T1/T3: workers parse untrusted archives).
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin packsentinel
USER packsentinel

EXPOSE 8000
CMD ["uvicorn", "packsentinel_api.main:app", "--host", "0.0.0.0", "--port", "8000"]

# Sandbox worker (compose.sandbox.yaml): the same image plus the Docker CLI, which the
# runner uses to start each isolated sandbox. Build with --target sandbox-worker.
FROM runtime AS sandbox-worker
COPY --from=docker:28-cli /usr/local/bin/docker /usr/local/bin/docker
CMD ["celery", "-A", "packsentinel_worker.celery_app", "worker", "-Q", "dynamic", "--concurrency", "1", "--loglevel=INFO"]

# Default target: api, worker and cli.
FROM runtime AS app
