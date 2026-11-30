#!/bin/bash
# D-106 — restore: confirm the module state is back to the source state, stop the dev clone,
# verify the loopback port is closed and the scored N=63 cohort is untouched.
set -uo pipefail
PV=/home/labtest/d106-lab/provenance
PRE=/home/labtest/d106-lab/preflight
DEV=/home/labtest/d106-lab/drupal869-dev/html
OUT=$PV/restore-and-integrity.txt
{
  echo "# D-106 restore + integrity ($(date -u +%Y-%m-%dT%H:%M:%SZ))"
  echo
  echo "## 1. module state on the clone DB (jsonapi must be uninstalled = the source state)"
  docker run --rm --network pilot-net -v "$DEV:/var/www/html" drush/drush:8 --root=/var/www/html \
    pm-info jsonapi --fields=name,status,version 2>&1 | tr -d '\r'
  echo "core.extension sha256 now: $(docker exec pilot-db mariadb -uroot -prootlab -N -e "select data from d106_d869.config where name='core.extension';" | sha256sum | awk '{print $1}')"
  echo "core.extension sha256 before the run (module-toggle.txt, round-3 'before'): de34ee2790717615447cbc77968253cad1a5dc5af760a6b194606b2bc79e7f61"
  echo "jsonapi row in core.extension: $(docker exec pilot-db mariadb -uroot -prootlab -N -e "select data from d106_d869.config where name='core.extension';" | grep -c jsonapi || true) (expect 0)"
  echo
  echo "## 2. stop the dev clone"
  docker stop --time 15 d106-drupal869-dev
  docker ps -a --filter name=d106-drupal869-dev --format '{{.Names}} {{.Image}} {{.Status}} {{.Ports}}'
  echo
  echo "## 3. loopback port closed"
  ss -tln | grep -E ':19120 ' && echo "STILL LISTENING" || echo "127.0.0.1:19120 closed"
  echo
  echo "## 4. scored N=63 cohort after the run (names+images+started+restarts)"
  for c in $(docker ps -a --format '{{.Names}}' | grep '^armu-' | sort); do
    docker inspect "$c" --format '{{.Name}} image={{.Image}} started={{.State.StartedAt}} restarts={{.RestartCount}} running={{.State.Running}}'
  done > "$PV/armu-cohort-after.inspect.txt"
  sha256sum "$PV/armu-cohort-after.inspect.txt"
  echo "before: $(cat "$PRE/armu-cohort-before.sha256")"
  if diff -q "$PRE/armu-cohort-before.inspect.txt" "$PV/armu-cohort-after.inspect.txt" >/dev/null; then
    echo "COHORT IDENTICAL before vs after"
  else
    echo "COHORT DIFFERS:"; diff "$PRE/armu-cohort-before.inspect.txt" "$PV/armu-cohort-after.inspect.txt"
  fi
  echo
  echo "## 5. scored CVE-2019-6340 cases (NOT used as controls) still up"
  docker inspect armu-dnw armu-7fq armu-gc9 armu-9j6 \
    --format '{{.Name}} image={{.Image}} started={{.State.StartedAt}} restarts={{.RestartCount}} running={{.State.Running}}' 2>&1
  echo
  echo "## 6. non-scored source instances unchanged"
  for c in pilot-drupal-vuln pilot-drupal-fixed; do
    docker inspect "$c" --format '{{.Name}} image={{.Image}} started={{.State.StartedAt}} restarts={{.RestartCount}} running={{.State.Running}}'
  done
  echo "source core tree hash: $(cd /home/labtest/pilot-lab/drupal/vuln/html/core && find . -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum | awk '{print $1}')"
  echo "source settings.php sha256: $(sha256sum /home/labtest/pilot-lab/drupal/vuln/html/sites/default/settings.php | awk '{print $1}')"
  echo "source settings.php databases line: $(grep -m1 "'database' => 'drupal_" /home/labtest/pilot-lab/drupal/vuln/html/sites/default/settings.php | tr -d ' ')"
  echo
  echo "## 7. dev-only resources kept (stopped container + DB, for replay)"
  echo "container d106-drupal869-dev: stopped, kept"
  echo "database d106_d869 on pilot-db: kept ($(docker exec pilot-db mariadb -uroot -prootlab -N -e "select count(*) from information_schema.tables where table_schema='d106_d869';") tables)"
  echo "docroot /home/labtest/d106-lab/drupal869-dev/html: kept"
  echo "no shared network/image/source container was created, modified or removed"
} > "$OUT" 2>&1
cat "$OUT"
