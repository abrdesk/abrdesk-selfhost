# Gateway on Bun (project standard: Bun instead of npm/node). Version pinned for
# reproducible builds; dependencies come from bun.lock. 1.4.5 or later: before it a socket did not say all it
# holds (web/viewer-budget.js; 19 of 60 MiB were missing on 1.4.3).
FROM oven/bun:1.5.0-alpine

WORKDIR /app

COPY package.json bun.lock ./
RUN bun install --frozen-lockfile --production

COPY . .

# Uploads go here before they reach a computer (server.js DOWNLOADS_DIR). Made in the image,
# as the gateway runs as 1000:1000 and cannot create it under /app (2026-11-01: a build
# without a local web/data crashed app-web with EACCES).
RUN mkdir -p /app/data/downloads && chown -R 1000:1000 /app/data

# The release this image is (deploy/release.sh); shown at /api/version
ARG ABRDESK_VERSION=dev
ENV ABRDESK_VERSION=$ABRDESK_VERSION

EXPOSE 3000

CMD ["bun", "server.js"]
