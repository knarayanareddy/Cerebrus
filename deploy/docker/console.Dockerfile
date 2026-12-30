# syntax=docker/dockerfile:1
# Optional standalone console image: builds the React app and serves it with a
# non-root nginx that proxies /api to the control plane service.
# The control plane can also serve console/dist directly (AEGIS_CONSOLE_DIR).
# Build context: repository root.
#   docker build -f deploy/docker/console.Dockerfile -t aegis-console .

FROM node:22-alpine AS build
WORKDIR /src
COPY console/package.json console/package-lock.json* ./
RUN npm ci --no-audit --no-fund || npm install --no-audit --no-fund
COPY console/ ./
RUN npm run build

FROM nginxinc/nginx-unprivileged:1.31.7-alpine3.24 AS runtime
USER root
RUN apk upgrade --no-cache
COPY deploy/docker/console-nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /src/dist /usr/share/nginx/html
USER 101:101
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD wget -q -O /dev/null http://127.0.0.1:8080/ || exit 1
