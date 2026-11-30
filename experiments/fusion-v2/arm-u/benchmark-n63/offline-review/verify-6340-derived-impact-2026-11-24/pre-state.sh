#!/usr/bin/env bash
# D-109 lab verification — capture the pre-POST state of the four CVE-2019-6340
# Arm-U cases (Arm U clones on labtest). Read-only; no HTTP request is sent here.
# usage: pre-state.sh <outdir> <label: pre|post>
set -uo pipefail
OUT="${1:?outdir}"
LABEL="${2:?label}"
mkdir -p "$OUT/$LABEL"
set -a
# shellcheck disable=SC1091
. /home/labtest/armu-phase2/lab.env
set +a

q() { # $1 token, $2 sql
  docker exec -e MYPASS="$ARMU_CLONE_DB_PASS" armu-db \
    sh -c "mysql -uarmu_$1 -p\"\$MYPASS\" armu_$1 -N -e \"$2\"" 2>/dev/null
}

{
  echo "# $LABEL state $(date -u +%FT%TZ)"
  echo "## listeners (lab host 127.0.0.1)"
  ss -tln | awk 'NR==1 || $4 ~ /:80$/ || $4 ~ /:1901[0-9]$/'
  echo "## containers"
  docker ps --filter name=armu- --format '{{.Names}} {{.Status}} {{.Ports}}' \
    | grep -E 'armu-(dnw|7fq|gc9|9j6|ingress)' | sort
} > "$OUT/$LABEL/cluster.txt"

for t in dnw 7fq gc9 9j6; do
  {
    echo "== case $t  ($(date -u +%FT%TZ)) =="
    echo -n "changelog: "
    docker exec "armu-$t" sh -c 'head -1 /var/www/html/CHANGELOG.txt' 2>/dev/null
    echo -n "core.extension modules: "
    q "$t" "SELECT data FROM config WHERE name='core.extension'" \
      | grep -oE 's:[0-9]+:"(rest|jsonapi|serialization|hal|basic_auth|node|field|link|taxonomy|text)";' \
      | sed 's/.*:"//; s/";//' | paste -sd, -
    echo "nodes (nid type title changed):"
    q "$t" "SELECT nid,type,title,changed FROM node_field_data ORDER BY nid"
    echo -n "tables node__*: "
    q "$t" "SHOW TABLES LIKE 'node__%'" | paste -sd, -
    echo "field_link columns:"
    q "$t" "SHOW COLUMNS FROM node__field_link" | awk '{print $1}' | paste -sd, -
    echo "field_link rows (entity_id delta uri title options):"
    q "$t" "SELECT entity_id,delta,field_link_uri,field_link_title,field_link_options FROM node__field_link ORDER BY entity_id,delta"
    echo -n "node 1 revisions: "
    q "$t" "SELECT COUNT(*) FROM node_revision WHERE nid=1"
    echo -n "anon permissions: "
    q "$t" "SELECT permission FROM role_permissions WHERE rid='anonymous' ORDER BY permission" | paste -sd, -
    echo -n "rest/jsonapi config names: "
    q "$t" "SELECT name FROM config WHERE name LIKE 'rest.%' OR name LIKE 'jsonapi.%'" | paste -sd, -
  } > "$OUT/$LABEL/$t.txt" 2>&1
done
echo "wrote $OUT/$LABEL"
