#!/bin/bash
# Read-only variant probe: which GET shape makes the JSON:API entry point answer 200?
set -uo pipefail
DEV=/home/labtest/d106-lab/drupal869-dev/html
PORT=19120
BASE="http://127.0.0.1:$PORT"
DRUSH=(docker run --rm --network pilot-net -v "$DEV:/var/www/html" drush/drush:8 --root=/var/www/html)

"${DRUSH[@]}" pm-enable jsonapi -y 2>&1 | tr -d '\r' | tail -2
for i in 1 2 3 4 5; do c=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/jsonapi/node/article"); [ "$c" = "200" ] && break; sleep 2; done
echo "warmup node/article -> $c"

probe() { # probe <label> <url> <accept-or-EMPTY>
  local label=$1 url=$2 acc=$3 code ctype bytes
  if [ -n "$acc" ]; then
    out=$(curl -sS -H "Accept: $acc" -o /tmp/p.body -D /tmp/p.head -w '%{http_code}|%{size_download}|%{content_type}' "$url")
  else
    out=$(curl -sS -H 'Accept:' -o /tmp/p.body -D /tmp/p.head -w '%{http_code}|%{size_download}|%{content_type}' "$url")
  fi
  code=$(echo "$out"|cut -d'|' -f1); bytes=$(echo "$out"|cut -d'|' -f2); ctype=$(echo "$out"|cut -d'|' -f3)
  printf '%-52s url=%-42s accept=%-38s -> %s %sB ct=%s keys=%s\n' "$label" "$url" "${acc:-<none>}" "$code" "$bytes" "$ctype" \
    "$(python3 -c 'import json,sys
try:
  d=json.load(open("/tmp/p.body"));print(",".join(sorted(d.keys()))[:60])
except Exception: print("non-json")' 2>/dev/null)"
  head -c 220 /tmp/p.body | tr -d '\n'; echo; echo "---"
}

probe "entry, canonical accept"      "$BASE/jsonapi"                        "application/vnd.api+json"
probe "entry, star accept"           "$BASE/jsonapi"                        "*/*"
probe "entry, no accept header"      "$BASE/jsonapi"                        ""
probe "entry, accept text/html"      "$BASE/jsonapi"                        "text/html"
probe "entry, _format=api_json"      "$BASE/jsonapi?_format=api_json"       "application/vnd.api+json"
probe "entry, trailing slash"        "$BASE/jsonapi/"                       "application/vnd.api+json"
probe "collection, canonical accept" "$BASE/jsonapi/node/article"           "application/vnd.api+json"
probe "collection, accept json"      "$BASE/jsonapi/node/article"           "application/json"

echo "=== revert: uninstall jsonapi ==="
"${DRUSH[@]}" pm-uninstall jsonapi -y 2>&1 | tr -d '\r' | tail -2
for i in 1 2 3 4 5; do c=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/jsonapi"); [ "$c" = "404" ] && break; sleep 2; done
echo "post-uninstall /jsonapi -> $c"
