#!/usr/bin/env bash
# D-109 — deeper read-only state checks (tables, version, rest config, perms).
set -uo pipefail
set -a
. /home/labtest/armu-phase2/lab.env
set +a
q() { docker exec -e MYPASS="$ARMU_CLONE_DB_PASS" armu-db mysql -uarmu_$1 -p"$ARMU_CLONE_DB_PASS" armu_$1 -N -e "$2" 2>&1; }

for t in dnw 7fq gc9 9j6; do
  echo "== $t"
  echo "-- tables matching perm/role --"
  q "$t" "SHOW TABLES LIKE '%perm%'; SHOW TABLES LIKE '%role%';"
  echo "-- table count --"
  q "$t" "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='armu_$t';"
  echo "-- drupal version (system.schema) --"
  q "$t" "SELECT value FROM key_value WHERE name='system' AND collection='system.schema';"
  echo "-- core.extension raw --"
  q "$t" "SELECT data FROM config WHERE name='core.extension';"
  echo "-- rest.resource.entity.node --"
  q "$t" "SELECT data FROM config WHERE name='rest.resource.entity.node';"
  echo "-- docroot listing --"
  docker exec "armu-$t" ls /var/www/html 2>&1 | head -12
done
