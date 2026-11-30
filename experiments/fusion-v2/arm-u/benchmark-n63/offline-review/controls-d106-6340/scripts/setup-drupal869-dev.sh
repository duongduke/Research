#!/bin/bash
# D-106 control — NON-SCORED development clone of Drupal 8.6.9 (JSON:API entry-point condition).
# Source: non-scored pilot source ~/pilot-lab/drupal/vuln/html (pilot case, NOT an N=63 armu-* scored case).
# Loopback only 127.0.0.1:19120. Read-only GET after the module toggle.
set -euo pipefail

PORT=19120
DB=d106_d869
IMG=drupal@sha256:d6073e2f6c662a9406cbe0b00215276ca206ded5e170268a29faa104bf2b97f0   # drupal:8.6.9-apache
SRC=/home/labtest/pilot-lab/drupal/vuln/html
DEV=/home/labtest/d106-lab/drupal869-dev
NET=pilot-net

mkdir -p "$DEV"
if [ ! -d "$DEV/html/core" ]; then
  cp -a "$SRC" "$DEV/html"
fi
chmod u+w "$DEV/html/sites/default/settings.php"

# fresh dev DB seeded from the non-scored pilot drupal_vuln DB (module state: jsonapi NOT enabled)
docker exec pilot-db sh -c "mariadb -uroot -prootlab -e \"DROP DATABASE IF EXISTS $DB; CREATE DATABASE $DB CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci;\""
docker exec pilot-db sh -c "mariadb-dump -uroot -prootlab --single-transaction --routines --triggers drupal_vuln" \
  | docker exec -i pilot-db mariadb -uroot -prootlab "$DB"

sed -i "s/'database' => 'drupal_vuln'/'database' => '$DB'/" "$DEV/html/sites/default/settings.php"
grep -n "'database' =>\|'host' =>" "$DEV/html/sites/default/settings.php"

docker rm -f d106-drupal869-dev >/dev/null 2>&1 || true
docker run -d --name d106-drupal869-dev --network "$NET" -p 127.0.0.1:$PORT:80 \
  -v "$DEV/html:/var/www/html" --restart no "$IMG"

for i in $(seq 1 40); do
  code=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/" || true)
  [ "$code" = "200" ] && break
  sleep 2
done
echo "root status: ${code:-none}"
docker ps --filter name=d106-drupal869-dev --format "{{.Names}} {{.Image}} {{.Ports}} {{.Status}}"
