# Recording egress proxy image manifest for AEGIS v2 V2-10.
# NOT built or run in this environment (no Docker here); label unverified until CI.
# Binds loopback only and requires an explicit scope include list; fails closed.
# Build from the repository root:
#   docker build -f deploy/docker/proxy/Dockerfile .
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    AEGIS_PROXY_HOST=127.0.0.1 \
    HOME=/tmp

RUN useradd --create-home --uid 10002 aegis \
    && mkdir -p /opt/aegis \
    && chown -R aegis:aegis /opt/aegis /tmp

COPY --chown=aegis:aegis aegis /opt/aegis/aegis
COPY --chown=aegis:aegis deploy/docker/proxy/proxy_entry.py /opt/aegis/proxy_entry.py
# Optional adapter required for CONNECT TLS MITM (ephemeral CA + leaf certs).
# Without it CONNECT fails closed with MITM_CRYPTO_UNAVAILABLE.
RUN pip install --no-cache-dir cryptography==44.0.0

USER aegis
WORKDIR /opt/aegis
ENV PYTHONPATH=/opt/aegis
ENTRYPOINT ["python3", "/opt/aegis/proxy_entry.py"]
