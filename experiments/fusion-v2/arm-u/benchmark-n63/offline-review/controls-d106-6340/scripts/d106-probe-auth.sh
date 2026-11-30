#!/bin/bash
# Read-only probe: entry point WITH basic auth (pilot account) vs unauth.
set -uo pipefail
DEV=/home/labtest/d106-lab/drupal869-dev/html
BASE=http://127.0.0.1:19120
DRUSH=(docker run --rm --network pilot-net -v "$DEV:/var/www/html" drush/drush:8 --root=/var/www/html)
"${DRUSH[@]}" pm-enable jsonapi -y >/dev/null 2>&1
for i in 1 2 3 4 5; do c=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/jsonapi/node/article"); [ "$c" = "200" ] && break; sleep 2; done
p() { local label=$1; shift; local out code bytes keys; out=$(curl -sS -D /tmp/a.head -o /tmp/a.body -w '%{http_code}|%{size_download}|%{content_type}' "$@"); code=${out%%|*}; rest=${out#*|}; bytes=${rest%%|*}; keys=$(python3 -c 'import json;d=json.load(open("/tmp/a.body"));print(",".join(sorted(d.keys()))[:50])' 2>/dev/null || echo non-json); printf '%-44s -> %s %sB keys=%s\n' "$label" "$code" "$bytes" "$keys"; head -c 200 /tmp/a.body; echo; }
p "unauth /jsonapi (vnd)"            -H 'Accept: application/vnd.api+json' "$BASE/jsonapi"
p "auth   /jsonapi (vnd)"            -u admin:<lab-admin-pass> -H 'Accept: application/vnd.api+json' "$BASE/jsonapi"
p "auth   /jsonapi?_format=api_json" -u admin:<lab-admin-pass> -H 'Accept: application/vnd.api+json' "$BASE/jsonapi?_format=api_json"
p "auth   /jsonapi/"                 -u admin:<lab-admin-pass> -H 'Accept: application/vnd.api+json' "$BASE/jsonapi/"
p "unauth /jsonapi?_format=api_json" -H 'Accept: application/vnd.api+json' "$BASE/jsonapi?_format=api_json"
"${DRUSH[@]}" pm-uninstall jsonapi -y >/dev/null 2>&1
for i in 1 2 3 4 5; do c=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/jsonapi"); [ "$c" = "404" ] && break; sleep 2; done
echo "reverted: /jsonapi -> $c"
