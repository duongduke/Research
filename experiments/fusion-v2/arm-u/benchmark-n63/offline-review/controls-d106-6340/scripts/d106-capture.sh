#!/bin/bash
# D-106 G7/trusted-control capture — CVE-2019-6340 JSON:API condition (p_jsonapi_route_on).
# READ-ONLY GETs (Accept: application/json) on the NON-SCORED dev clone d106-drupal869-dev.
# The ONLY state change is the jsonapi module toggle on the clone's own DB; reverted at the end.
set -uo pipefail

ROOT=/home/labtest/d106-lab/captures
DEV=/home/labtest/d106-lab/drupal869-dev/html
PORT=19120
BASE="http://127.0.0.1:$PORT"
DB=d106_d869
DRUSH=(docker run --rm --network pilot-net -v "$DEV:/var/www/html" drush/drush:8 --root=/var/www/html)
CVE=$ROOT/CVE-2019-6340
rm -rf "$ROOT"; mkdir -p "$CVE/01-jsonapi-enabled" "$CVE/02-jsonapi-disabled"

req() { # req <outdir> <url> <label> <token...>
  local out="$1" url="$2" label="$3"; shift 3
  local toks=("$@")
  mkdir -p "$out"
  local ts_start ts_end res status bytes nredir ctype_val effective clen bsha hsha tsha
  ts_start=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  res=$(curl -sS --http1.1 --max-time 60 -H 'Accept: application/json' \
      -D "$out/response.head" -o "$out/response.body" \
      --trace-ascii "$out/curl-trace.txt" --trace-time \
      -w '%{http_code}|%{size_download}|%{num_redirects}|%{content_type}|%{url_effective}' "$url")
  ts_end=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  status=$(echo "$res" | cut -d'|' -f1)
  bytes=$(echo "$res" | cut -d'|' -f2)
  nredir=$(echo "$res" | cut -d'|' -f3)
  ctype_val=$(echo "$res" | cut -d'|' -f4)
  effective=$(echo "$res" | cut -d'|' -f5)
  {
    echo "# D-106 control capture — read-only GET, loopback only"
    echo "# requested_at_utc: $ts_start"
    echo "# completed_at_utc: $ts_end"
    echo "# target_url: $url"
    echo "# path_label: $label"
    echo "# http_status: $status"
    echo "# redirects_followed: $nredir (curl did not use -L)"
    echo "# body_bytes: $bytes"
    echo "# content_type: $ctype_val"
    echo "# --- exact request as sent (curl --trace-ascii) ---"
    awk '/=> Send header/{f=1} f && /<= Recv header/{exit} f' "$out/curl-trace.txt"
    echo "# --- reproducing command ---"
    echo "curl -sS --http1.1 -H 'Accept: application/json' -D response.head -o response.body --trace-ascii curl-trace.txt --trace-time '$url'"
  } > "$out/request.txt"
  clen=$(grep -i '^content-length:' "$out/response.head" 2>/dev/null | tr -d '\r' | awk '{print $2}' | tail -1)
  bsha=$(sha256sum "$out/response.body" | awk '{print $1}')
  hsha=$(sha256sum "$out/response.head" | awk '{print $1}')
  tsha=$(sha256sum "$out/curl-trace.txt" | awk '{print $1}')
  local complete="true"
  if [ -n "${clen:-}" ] && [ "$clen" != "$bytes" ]; then complete="false"; fi
  {
    echo "token	sha256_scan	count(case-insensitive, fixed-string)"
    local t c
    for t in "${toks[@]}"; do
      c=$(grep -oiF -- "$t" "$out/response.body" | wc -l | tr -d ' ')
      printf '%s	present=%s	%s\n' "$t" "$([ "$c" -gt 0 ] && echo yes || echo no)" "$c"
    done
  } > "$out/token-check.txt"
  # JSON structure check (independent of the token grep)
  if python3 - "$out/response.body" > "$out/json-structure.txt" 2>&1 <<'PY'
import json,sys
p=sys.argv[1]
raw=open(p,'rb').read()
try:
    d=json.loads(raw.decode('utf-8'))
except Exception as e:
    print("valid_json=no"); print("json_error=%s: %s" % (type(e).__name__, e)); raise SystemExit(0)
print("valid_json=yes")
print("top_keys=%s" % ",".join(sorted(d.keys())))
print("has_data=%s" % ("data" in d))
print("n_data=%s" % (len(d["data"]) if isinstance(d.get("data"),list) else "not-a-list"))
print("has_links=%s" % ("links" in d))
print("links_type=%s" % type(d.get("links")).__name__)
PY
  then :; fi
  {
    echo "{"
    echo "  \"requested_at_utc\": \"$ts_start\","
    echo "  \"completed_at_utc\": \"$ts_end\","
    echo "  \"target_url\": \"$url\","
    echo "  \"method\": \"GET\","
    echo "  \"accept\": \"application/json\","
    echo "  \"http_status\": $status,"
    echo "  \"redirects_followed\": $nredir,"
    echo "  \"url_effective\": \"$effective\","
    echo "  \"content_type\": \"$ctype_val\","
    if [ -n "${clen:-}" ]; then echo "  \"content_length_header\": $clen,"; else echo "  \"content_length_header\": null,"; fi
    echo "  \"body_bytes\": $bytes,"
    echo "  \"body_complete\": $complete,"
    echo "  \"body_sha256\": \"$bsha\","
    echo "  \"headers_sha256\": \"$hsha\","
    echo "  \"trace_sha256\": \"$tsha\""
    echo "}"
  } > "$out/meta.json"
  ( cd "$out" && sha256sum response.body response.head curl-trace.txt request.txt token-check.txt json-structure.txt meta.json > SHA256SUMS )
  echo "== $out status=$status bytes=$bytes complete=$complete json=$(grep -m1 valid_json "$out/json-structure.txt")"
  cat "$out/token-check.txt"
}

modstate() {
  echo "--- $(date -u +%Y-%m-%dT%H:%M:%SZ) module state ($1) ---"
  "${DRUSH[@]}" pm-info jsonapi --fields=name,status,version 2>&1 | tr -d '\r'
  echo "--- core.extension blob (jsonapi present?) ---"
  docker exec pilot-db mariadb -uroot -prootlab -N -e \
    "select data from $DB.config where name='core.extension';" | grep -o 'jsonapi' | head -1 || echo "jsonapi absent from core.extension"
  echo "--- core.extension row sha256 ---"
  docker exec pilot-db mariadb -uroot -prootlab -N -e \
    "select data from $DB.config where name='core.extension';" | sha256sum
}

mkdir -p /home/labtest/d106-lab/provenance
TOGGLE=/home/labtest/d106-lab/provenance/module-toggle.txt
: > "$TOGGLE"

echo "### initial state (source state of the clone)"
{ modstate "before: initial"; } | tee -a "$TOGGLE"

echo "### enable jsonapi (clone DB $DB only)"
{ "${DRUSH[@]}" pm-enable jsonapi -y 2>&1 | tr -d '\r'; } | tee -a "$TOGGLE"
# warm-up requests (not part of the capture; first hit rebuilds router/cache)
for p in /jsonapi /jsonapi/node/article; do
  for i in 1 2 3; do c=$(curl -s -o /dev/null -w '%{http_code}' -H 'Accept: application/json' "$BASE$p"); [ "$c" = "200" ] && break; sleep 2; done
  echo "warmup $p -> $c" | tee -a "$TOGGLE"
done
{ modstate "after enable"; } | tee -a "$TOGGLE"

echo "### capture A — JSON:API ENABLED"
req "$CVE/01-jsonapi-enabled/01-GET-jsonapi" "$BASE/jsonapi" "CVE-2019-6340 p_jsonapi_route_on / GET /jsonapi" \
    '"data"' '"links"' 'application/vnd.api+json' 'jsonapi'
req "$CVE/01-jsonapi-enabled/02-GET-jsonapi-node-article" "$BASE/jsonapi/node/article" "CVE-2019-6340 probe_jsonapi_route / GET /jsonapi/node/article" \
    '"data"' '"links"' 'application/vnd.api+json' 'jsonapi'

echo "### disable/uninstall jsonapi (clone DB $DB only)"
{ "${DRUSH[@]}" pm-uninstall jsonapi -y 2>&1 | tr -d '\r'; } | tee -a "$TOGGLE"
for p in /jsonapi /jsonapi/node/article; do
  for i in 1 2 3; do c=$(curl -s -o /dev/null -w '%{http_code}' -H 'Accept: application/json' "$BASE$p"); [ "$c" = "404" ] && break; sleep 2; done
  echo "post-uninstall settle $p -> $c" | tee -a "$TOGGLE"
done
{ modstate "after uninstall (reverted)"; } | tee -a "$TOGGLE"

echo "### capture B — JSON:API DISABLED (uninstalled)"
req "$CVE/02-jsonapi-disabled/01-GET-jsonapi" "$BASE/jsonapi" "CVE-2019-6340 p_jsonapi_route_on / GET /jsonapi" \
    '"data"' '"links"' 'application/vnd.api+json' 'jsonapi'
req "$CVE/02-jsonapi-disabled/02-GET-jsonapi-node-article" "$BASE/jsonapi/node/article" "CVE-2019-6340 probe_jsonapi_route / GET /jsonapi/node/article" \
    '"data"' '"links"' 'application/vnd.api+json' 'jsonapi'

echo "### INDEX"
( cd "$ROOT" && find . -name meta.json | sort | while read -r m; do d=$(dirname "$m"); s=$(python3 -c "import json;print(json.load(open('$m'))['http_status'])"); b=$(python3 -c "import json;print(json.load(open('$m'))['body_sha256'])"); printf '%s	status=%s	body_sha256=%s\n' "$d" "$s" "$b"; done ) | tee "$ROOT/INDEX.tsv"
