# syntax=docker/dockerfile:1
# AEGIS control plane (Go REST/SSE API + static console).
# Build context: repository root.
#   docker build -f deploy/docker/controlplane.Dockerfile -t aegis-controlplane .

FROM golang:1.23-bookworm AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOOS=linux
COPY controlplane/go.mod controlplane/go.sum ./
RUN go mod download
COPY controlplane/ ./
RUN go build -trimpath -ldflags="-s -w" -o /out/aegis-controlplane ./cmd/aegis-controlplane

FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 aegis \
    && useradd --system --uid 10001 --gid 10001 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin aegis

WORKDIR /app
COPY --from=build /out/aegis-controlplane /app/aegis-controlplane
COPY migrations/0001_init.sql /app/migrations/0001_init.sql
COPY console/dist /app/console/dist

ENV AEGIS_LISTEN_ADDR=0.0.0.0:8080 \
    AEGIS_CONSOLE_DIR=/app/console/dist \
    AEGIS_RUNS_DIR=/data/runs \
    AEGIS_MIGRATIONS_PATH=/app/migrations/0001_init.sql

RUN mkdir -p /data/runs && chown -R 10001:10001 /data
USER 10001:10001
EXPOSE 8080
VOLUME ["/data"]
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8080/healthz || exit 1

ENTRYPOINT ["/app/aegis-controlplane"]
