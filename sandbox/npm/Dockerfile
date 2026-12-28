# Dynamic analysis sandbox for npm packages (docs/adr/0004). Build from the repo root:
#   docker build -f sandbox/npm/Dockerfile -t packsentinel-sandbox-npm .
# Never run it directly: the runner (packsentinel_worker.sandbox.runner) adds the
# isolation flags (gVisor, no capabilities, read-only root, no network but the sinkhole).
FROM node:22-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends strace \
    && rm -rf /var/lib/apt/lists/*

COPY sandbox/npm/entrypoint.sh sandbox/npm/report.js /sandbox/
RUN chmod 0555 /sandbox/entrypoint.sh && chmod 0444 /sandbox/report.js

# npm reads ~/.npmrc itself; point it elsewhere so only the package can touch the honeytoken.
ENV NPM_CONFIG_USERCONFIG=/dev/null \
    NPM_CONFIG_UPDATE_NOTIFIER=false \
    NPM_CONFIG_OFFLINE=true \
    NPM_CONFIG_AUDIT=false \
    NPM_CONFIG_FUND=false \
    NODE_ENV=production \
    # Accept the sinkhole's certificate so HTTPS payloads can be read. A package could
    # check this variable and stay quiet: a documented limitation (threat model T12).
    NODE_TLS_REJECT_UNAUTHORIZED=0

USER node
WORKDIR /sandbox/app
ENTRYPOINT ["/sandbox/entrypoint.sh"]
