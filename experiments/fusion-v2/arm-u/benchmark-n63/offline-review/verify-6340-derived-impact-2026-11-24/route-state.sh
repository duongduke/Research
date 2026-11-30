#!/usr/bin/env bash
# D-109 — why 406? read router/rest ground truth (read-only DB).
set -uo pipefail
set -a
. /home/labtest/armu-phase2/lab.env
set +a
q() { docker exec -e MYPASS="$ARMU_CLONE_DB_PASS" armu-db mysql -uarmu_$1 -p"$ARMU_CLONE_DB_PASS" armu_$1 -N -e "$2" 2>&1; }
for t in dnw 7fq gc9 9j6; do
  echo "== $t"
  echo "-- router rows matching node/rest --"
  q "$t" "SELECT name FROM router WHERE name LIKE '%entity.node%' ORDER BY name;"
  echo "-- rest.settings --"
  q "$t" "SELECT data FROM config WHERE name='rest.settings';"
  echo "-- rest.resource.entity.node --"
  q "$t" "SELECT data FROM config WHERE name='rest.resource.entity.node';"
  echo "-- hal module config? --"
  q "$t" "SELECT name FROM config WHERE name LIKE 'hal.%';"
done
