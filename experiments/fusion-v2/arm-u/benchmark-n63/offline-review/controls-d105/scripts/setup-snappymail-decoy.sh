#!/bin/bash
# D-105 G7 control — WRONG-PRODUCT decoy for CVE-2020-12625 identity control.
# A second, non-Roundcube webmail: SnappyMail (throw-away dev instance, loopback, no auth).
# Preferred over a non-webmail decoy because the mapping's false_when says "another webmail".
# Loopback only: 127.0.0.1:19112. Read-only GET, identical request shape to the positive.
set -euo pipefail
PORT=19112
IMG=djmaze/snappymail@sha256:e2fa8e4f348905831f95826bf6c0711e15f85aec2bab3e96ffca0dd45b2e8aed

if ! docker inspect d105-snappymail-dev >/dev/null 2>&1; then
  docker run -d --name d105-snappymail-dev \
    -p 127.0.0.1:$PORT:8888 \
    "$IMG"
else
  docker start d105-snappymail-dev
fi
for i in $(seq 1 30); do
  code=$(curl -sS -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/?_task=login" || true)
  [ "$code" = "200" ] && break
  sleep 2
done
docker ps --filter name=d105-snappymail-dev --format "{{.Names}} {{.Image}} {{.Ports}} {{.Status}}"
docker logs --tail 8 d105-snappymail-dev
ss -tlnp | grep ":$PORT " || true
