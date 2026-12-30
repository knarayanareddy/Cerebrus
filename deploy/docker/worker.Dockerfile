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
    && apk add --no-cache ca-certificates git \
    && pip install --no-cache-dir "psycopg[binary]>=3.2,<4" \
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
ENV AEGIS_KEY_PATH=/run/secrets/operator.key \
    AEGIS_OUT_ROOT=/data/runs

CMD ["sh", "-c", "exec python -m aegis.worker --dsn \"$AEGIS_DATABASE_URL\" --key \"$AEGIS_KEY_PATH\" --out-root \"$AEGIS_OUT_ROOT\" --encrypt-evidence"]
