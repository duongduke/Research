#!/usr/bin/env bash
# D-109 — read the role config (Drupal 8 roles are config entities).
set -uo pipefail
set -a
. /home/labtest/armu-phase2/lab.env
set +a
q() { docker exec -e MYPASS="$ARMU_CLONE_DB_PASS" armu-db mysql -uarmu_$1 -p"$ARMU_CLONE_DB_PASS" armu_$1 -N -e "$2" 2>&1; }
for t in dnw 7fq gc9 9j6; do
  echo "== $t"
  echo "-- user.role.anonymous --"
  q "$t" "SELECT data FROM config WHERE name='user.role.anonymous';"
  echo "-- user.role.authenticated (permission list trimmed) --"
  q "$t" "SELECT data FROM config WHERE name='user.role.authenticated';" | grep -oE 's:[0-9]+:"[a-z ]+";' | sed 's/.*:"//; s/";//' | paste -sd, -
  echo "-- node 1 field_link rows --"
  q "$t" "SELECT entity_id,delta,field_link_uri FROM node__field_link ORDER BY entity_id,delta;"
done
