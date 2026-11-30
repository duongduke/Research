#!/bin/bash
# D-105 G7 control — NON-SCORED development clone of Roundcube 1.4.3 (identity control).
# Source image: roundcube/roundcubemail@sha256:0ee2f1b7… (same digest as b4-rc-1443 / armu-8a9).
# The scored N=63 clones armu-8a9 / armu-e5d and the b4 source containers are NOT modified.
# Loopback only: 127.0.0.1:19111. Read-only GET.
set -euo pipefail

PORT=19111
DB=d105_rc143
IMG=roundcube/roundcubemail@sha256:0ee2f1b7a008b719ec8e0a36020e9a4e773acc5ca9dde787742e180d7c78628c

docker exec b4-db sh -c "mariadb -uroot -prootlab -e 'CREATE DATABASE IF NOT EXISTS $DB CHARACTER SET utf8mb4;'"

if ! docker inspect d105-rc143-dev >/dev/null 2>&1; then
  docker run -d --name d105-rc143-dev \
    --network b4-net \
    -p 127.0.0.1:$PORT:80 \
    -e ROUNDCUBEMAIL_DB_TYPE=mysql \
    -e ROUNDCUBEMAIL_DB_HOST=db \
    -e ROUNDCUBEMAIL_DB_PORT=3306 \
    -e ROUNDCUBEMAIL_DB_USER=labuser \
    -e ROUNDCUBEMAIL_DB_PASSWORD=labpass \
    -e ROUNDCUBEMAIL_DB_NAME=$DB \
    -e ROUNDCUBEMAIL_DEFAULT_HOST=imap \
    -e ROUNDCUBEMAIL_DEFAULT_PORT=3143 \
    -e ROUNDCUBEMAIL_SMTP_SERVER=imap \
    -e ROUNDCUBEMAIL_SMTP_PORT=3025 \
    --restart unless-stopped \
    "$IMG"
else
  docker start d105-rc143-dev
fi
for i in $(seq 1 30); do
  code=$(curl -sS -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/?_task=login" || true)
  [ "$code" = "200" ] && break
  sleep 2
done
docker ps --filter name=d105-rc143-dev --format "{{.Names}} {{.Image}} {{.Ports}} {{.Status}}"
docker logs --tail 15 d105-rc143-dev
echo "--- db tables ---"
docker exec b4-db mariadb -uroot -prootlab -N -e "select count(*) from information_schema.tables where table_schema='$DB';"
