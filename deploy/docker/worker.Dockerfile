# syntax=docker/dockerfile:1
# AEGIS Python worker: claims jobs from PostgreSQL, runs scans, remediation, and retests.
# The operator signing key is mounted at runtime (never baked into the image).
# Build context: repository root.
#   docker build -f deploy/docker/worker.Dockerfile -t aegis-worker .

FROM python:3.12-alpine AS runtime
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONPATH=/app

RUN apk upgrade --no-cache \
    && apk add --no-cache ca-certificates git util-linux \
    && pip install --no-cache-dir "psycopg[binary]==3.3.11" "cryptography==51.0.1" \
    && python3 -c "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey; from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305" \
    && addgroup -S -g 10001 aegis \
    && adduser -S -D -H -u 10001 -G aegis -h /nonexistent -s /sbin/nologin aegis

WORKDIR /app
COPY aegis/ /app/aegis/
COPY migrations/ /app/migrations/

RUN mkdir -p /data/runs && chown -R 10001:10001 /data
USER 10001:10001
VOLUME ["/data"]
EXPOSE 8080

# The operator key path and DSN come from the environment. The key file must be
# mode 0600 inside the pod/container and readable only by uid 10001.
# Production hardening: native ``cryptography`` is installed above and required
# (pure-Python signing/AEAD fails closed), and the sandbox runs in production
# mode (namespace sandbox + seccomp profile, no rlimit-only fallback).
# NOTE: this Dockerfile was not built in the development VM; the native wheel
# install and seccomp behaviour are verified only when the image is built in CI.
ENV AEGIS_KEY_PATH=/run/secrets/operator.key \
    AEGIS_OUT_ROOT=/data/runs \
    AEGIS_REQUIRE_NATIVE_CRYPTO=1 \
    AEGIS_SANDBOX_MODE=production

CMD ["sh", "-c", "exec python -m aegis.worker --dsn \"$AEGIS_DATABASE_URL\" --key \"$AEGIS_KEY_PATH\" --out-root \"$AEGIS_OUT_ROOT\" --encrypt-evidence"]
