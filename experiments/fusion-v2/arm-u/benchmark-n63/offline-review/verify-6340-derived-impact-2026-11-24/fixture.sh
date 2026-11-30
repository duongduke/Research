#!/usr/bin/env bash
# D-109 — confirm the D-015 fixture (field_link on article) as config entities.
set -uo pipefail
set -a
. /home/labtest/armu-phase2/lab.env
set +a
q() { docker exec -e MYPASS="$ARMU_CLONE_DB_PASS" armu-db mysql -uarmu_$1 -p"$ARMU_CLONE_DB_PASS" armu_$1 -N -e "$2" 2>&1; }
for t in dnw 7fq gc9 9j6; do
  echo "== $t"
  echo -n "field.storage.node.field_link: "; q "$t" "SELECT COUNT(*) FROM config WHERE name='field.storage.node.field_link';"
  echo -n "field.field.node.article.field_link: "; q "$t" "SELECT COUNT(*) FROM config WHERE name='field.field.node.article.field_link';"
  echo -n "field type: "; q "$t" "SELECT data FROM config WHERE name='field.storage.node.field_link';" | grep -oE 's:4:"type";s:[0-9]+:"[a-z_]+";' | head -1
done
