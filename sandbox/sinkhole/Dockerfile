# Network sinkhole for the dynamic sandbox. Build from the repository root:
#   docker build -f sandbox/sinkhole/Dockerfile -t packsentinel-sinkhole .
FROM python:3.13-slim

# A throwaway self-signed certificate so TLS clients complete a handshake and their
# plaintext can be logged. The key protects nothing, so it may be world-readable.
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssl \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir /sinkhole \
    && openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=sinkhole" \
       -keyout /sinkhole/key.pem -out /sinkhole/cert.pem 2>/dev/null \
    && chmod 0444 /sinkhole/key.pem /sinkhole/cert.pem

COPY apps/worker/src/packsentinel_worker/sandbox/sinkhole.py /sinkhole/sinkhole.py

# Ports below 1024 need no capability: Docker sets ip_unprivileged_port_start=0 inside
# the container's network namespace.
USER 65534:65534
ENTRYPOINT ["python", "-u", "/sinkhole/sinkhole.py", "--cert", "/sinkhole/cert.pem", "--key", "/sinkhole/key.pem"]
