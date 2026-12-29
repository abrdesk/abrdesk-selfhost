# udesk agent (server.js): a computer's Files panel side and, on Windows, its password.
# Runs as the desktop user (1000) next to the desktop in the computer's pod.
# On an Android computer it also pushes files to the guest with adb (adb.js; android-tools-adb, adb only).
FROM oven/bun:1.4.3-alpine
RUN apk add --no-cache android-tools-adb
WORKDIR /app
COPY server.js adb.js ./
USER 1000:1000
EXPOSE 8090
CMD ["bun", "server.js"]
