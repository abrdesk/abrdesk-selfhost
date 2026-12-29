# The orchestrator (docs/SPEC.md 8.3): the only container with the Docker socket. Build
# context is the repository root: it shares the desktop rules with the gateway.
FROM oven/bun:1.4.3-alpine
WORKDIR /app
COPY web/desktops.js ./web/desktops.js
COPY web/addons.js ./web/addons.js
# Every module, both backends (Docker and k3s); tests stay out
COPY orchestrator/*.js orchestrator/*.json ./orchestrator/
EXPOSE 4000
CMD ["bun", "orchestrator/server.js"]
