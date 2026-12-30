# syntax=docker/dockerfile:1
# AEGIS control plane (Go REST/SSE API + static console).
# Build context: repository root.
#   docker build -f deploy/docker/controlplane.Dockerfile -t aegis-controlplane .

FROM golang:1.27.5-trixie AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOOS=linux
COPY controlplane/go.mod controlplane/go.sum ./
RUN go mod download
COPY controlplane/ ./
RUN mkdir -p /out/data/runs \
    && go build -trimpath -ldflags="-s -w" -o /out/aegis-controlplane ./cmd/aegis-controlplane \
    && chown -R 10001:10001 /out/data

FROM gcr.io/distroless/static-debian12:nonroot AS runtime
WORKDIR /app
COPY --from=build /out/aegis-controlplane /app/aegis-controlplane
COPY migrations/ /app/migrations/
COPY console/dist /app/console/dist
COPY --from=build --chown=10001:10001 /out/data/ /data/

ENV AEGIS_LISTEN_ADDR=0.0.0.0:8080 \
    AEGIS_CONSOLE_DIR=/app/console/dist \
    AEGIS_RUNS_DIR=/data/runs \
    AEGIS_MIGRATIONS_PATH=/app/migrations

USER 10001:10001
EXPOSE 8080
VOLUME ["/data"]
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD ["/app/aegis-controlplane", "healthcheck"]

ENTRYPOINT ["/app/aegis-controlplane"]
