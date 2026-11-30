#!/usr/bin/env bash
# D-109 — compare the GT reproduction container's REST routes with the clones'.
# Read-only (drush sqlq / DB SELECT). Loopback not contacted.
set -uo pipefail
echo "== pilot (GT reproduction env) =="
for c in pilot-drupal-vuln pilot-drupal-fixed; do
  echo "-- $c"
  docker exec -w /var/www/html "$c" drush sqlq "SELECT name FROM router WHERE name LIKE 'rest.entity.node%' ORDER BY name" 2>&1
  docker exec -w /var/www/html "$c" drush sqlq "SELECT value FROM config WHERE name='core.extension'" 2>/dev/null \
    | grep -oE 's:[0-9]+:"(rest|jsonapi|hal|basic_auth|serialization)";' | sed 's/.*:"//; s/";//' | paste -sd, -
done
echo
echo "== clone route bodies (requirements/defaults) =="
set -a; . /home/labtest/armu-phase2/lab.env; set +a
q() { docker exec -e MYPASS="$ARMU_CLONE_DB_PASS" armu-db mysql -uarmu_$1 -p"$ARMU_CLONE_DB_PASS" armu_$1 -N -e "$2" 2>&1; }
for t in 7fq gc9 9j6; do
  echo "-- $t"
  q "$t" "SELECT name, route FROM router WHERE name IN ('rest.entity.node.POST','rest.entity.node.GET','rest.entity.node.GET.hal_json','rest.entity.node.PATCH','rest.entity.node.DELETE') ORDER BY name" \
    | sed 's/;s:[0-9]*:/;/g' | cut -c1-400
done
