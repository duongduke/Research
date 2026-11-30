#!/bin/bash
# D-106 control capture — FINAL layout.
#   control-pair/                 GET /jsonapi/node/article  (frozen mapping probe) 200 vs 404, unauth
#   entry-point-as-declared/      GET /jsonapi               (D-106 surface path)    406 vs 404, unauth
#   supplementary/entry-point-authenticated/  GET /jsonapi with the lab pilot basic-auth account
# The only state change is the jsonapi module toggle on the clone's own DB; reverted at the end.
set -uo pipefail

ROOT=/home/labtest/d106-lab/captures
DEV=/home/labtest/d106-lab/drupal869-dev/html
PORT=19120
BASE="http://127.0.0.1:$PORT"
DB=d106_d869
ACC='application/vnd.api+json'
AUTH='admin:<lab-admin-pass>'    # lab-only pilot account (same as ../pilot-lab/scripts/repro/41-ca-B.sh)
DRUSH=(docker run --rm --network pilot-net -v "$DEV:/var/www/html" drush/drush:8 --root=/var/www/html)
CVE=$ROOT/CVE-2019-6340

mkdir -p "$CVE/control-pair" "$CVE/entry-point-as-declared" "$CVE/supplementary/entry-point-authenticated" "$CVE/supplementary/previous-rounds"
[ -d "$CVE/01-jsonapi-enabled" ] && mv "$CVE/01-jsonapi-enabled" "$CVE/supplementary/previous-rounds/round2-enabled-Accept-vnd.api+json"
[ -d "$CVE/02-jsonapi-disabled" ] && mv "$CVE/02-jsonapi-disabled" "$CVE/supplementary/previous-rounds/round2-disabled-Accept-vnd.api+json"
[ -d "$CVE/supp-accept-application-json" ] && mv "$CVE/supp-accept-application-json" "$CVE/supplementary/previous-rounds/round1-Accept-application+json"

req() { # req <outdir> <url> <label> <accept> <auth|-> <token...>
  local out="$1" url="$2" label="$3" accept="$4" auth="$5"; shift 5
  local toks=("$@")
  mkdir -p "$out"
  local ts_start ts_end res status bytes nredir ctype_val effective clen bsha hsha tsha authflag
  local authargs=()
  if [ "$auth" = "-" ]; then authflag="none (unauthenticated GET)"; else authargs=(-u "$AUTH"); authflag="basic (lab pilot account admin, Authorization header present in curl-trace)"; fi
  ts_start=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  res=$(curl -sS --http1.1 --max-time 60 "${authargs[@]}" -H "Accept: $accept" \
      -D "$out/response.head" -o "$out/response.body" \
      --trace-ascii "$out/curl-trace.txt" --trace-time \
      -w '%{http_code}|%{size_download}|%{num_redirects}|%{content_type}|%{url_effective}' "$url")
  ts_end=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  status=$(echo "$res" | cut -d'|' -f1); bytes=$(echo "$res" | cut -d'|' -f2)
  nredir=$(echo "$res" | cut -d'|' -f3); ctype_val=$(echo "$res" | cut -d'|' -f4); effective=$(echo "$res" | cut -d'|' -f5)
  {
    echo "# D-106 control capture — read-only GET, loopback only"
    echo "# requested_at_utc: $ts_start"
    echo "# completed_at_utc: $ts_end"
    echo "# target_url: $url"
    echo "# path_label: $label"
    echo "# accept: $accept"
    echo "# authentication: $authflag"
    echo "# http_status: $status"
    echo "# redirects_followed: $nredir (curl did not use -L)"
    echo "# body_bytes: $bytes"
    echo "# content_type: $ctype_val"
    echo "# --- exact request as sent (curl --trace-ascii) ---"
    awk '/=> Send header/{f=1} f && /<= Recv header/{exit} f' "$out/curl-trace.txt"
    echo "# --- reproducing command ---"
    if [ "$auth" = "-" ]; then
      echo "curl -sS --http1.1 -H 'Accept: $accept' -D response.head -o response.body --trace-ascii curl-trace.txt --trace-time '$url'"
    else
      echo "curl -sS --http1.1 -u '$AUTH' -H 'Accept: $accept' -D response.head -o response.body --trace-ascii curl-trace.txt --trace-time '$url'"
    fi
  } > "$out/request.txt"
  clen=$(grep -i '^content-length:' "$out/response.head" 2>/dev/null | tr -d '\r' | awk '{print $2}' | tail -1)
  bsha=$(sha256sum "$out/response.body" | awk '{print $1}')
  hsha=$(sha256sum "$out/response.head" | awk '{print $1}')
  tsha=$(sha256sum "$out/curl-trace.txt" | awk '{print $1}')
  local complete="true"; if [ -n "${clen:-}" ] && [ "$clen" != "$bytes" ]; then complete="false"; fi
  {
    echo "token	sha256_scan	count(case-insensitive, fixed-string)"
    local t c
    for t in "${toks[@]}"; do
      c=$(grep -oiF -- "$t" "$out/response.body" | wc -l | tr -d ' ')
      printf '%s	present=%s	%s\n' "$t" "$([ "$c" -gt 0 ] && echo yes || echo no)" "$c"
    done
  } > "$out/token-check.txt"
  python3 - "$out/response.body" > "$out/json-structure.txt" 2>&1 <<'PY'
import json,sys
raw=open(sys.argv[1],'rb').read()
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
print("is_error_document=%s" % ("errors" in d and "data" not in d))
PY
  {
    echo "{"
    echo "  \"requested_at_utc\": \"$ts_start\","
    echo "  \"completed_at_utc\": \"$ts_end\","
    echo "  \"target_url\": \"$url\","
    echo "  \"method\": \"GET\","
    echo "  \"accept\": \"$accept\","
    echo "  \"authentication\": \"${auth}\","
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
  echo "== $out status=$status bytes=$bytes complete=$complete auth=$auth $(grep -m1 valid_json "$out/json-structure.txt")"
  cat "$out/token-check.txt"
}

modstate() {
  echo "--- $(date -u +%Y-%m-%dT%H:%M:%SZ) module state ($1) ---"
  "${DRUSH[@]}" pm-info jsonapi --fields=name,status,version 2>&1 | tr -d '\r'
  docker exec pilot-db mariadb -uroot -prootlab -N -e \
    "select data from $DB.config where name='core.extension';" | sha256sum | sed 's/^/core.extension sha256: /'
}

TOGGLE=/home/labtest/d106-lab/provenance/module-toggle.txt
{ echo; echo "=========== ROUND 3 (final layout) ==========="; } >> "$TOGGLE"

{ modstate "round3 before: initial (jsonapi uninstalled)"; } | tee -a "$TOGGLE"
{ "${DRUSH[@]}" pm-enable jsonapi -y 2>&1 | tr -d '\r'; } | tee -a "$TOGGLE"
for i in 1 2 3 4 5; do c=$(curl -s -o /dev/null -w '%{http_code}' -H "Accept: $ACC" "$BASE/jsonapi/node/article"); [ "$c" = "200" ] && break; sleep 2; done
echo "warmup /jsonapi/node/article -> $c" | tee -a "$TOGGLE"
{ modstate "round3 after enable"; } | tee -a "$TOGGLE"

echo "### VARIANT MATRIX (enabled state, read-only GET)"
VM="$CVE/variant-matrix.tsv"
printf 'label\turl\taccept\tauth\tstatus\tbytes\tcontent_type\ttop_keys\n' > "$VM"
variant() { # label url accept auth
  local label=$1 url=$2 acc=$3 auth=$4 out code bytes ctype keys tmp
  tmp=$(mktemp)
  if [ "$auth" = "-" ]; then
    out=$(curl -sS -H "Accept: $acc" -o "$tmp" -w '%{http_code}|%{size_download}|%{content_type}' "$url")
  else
    out=$(curl -sS -u "$AUTH" -H "Accept: $acc" -o "$tmp" -w '%{http_code}|%{size_download}|%{content_type}' "$url")
  fi
  code=${out%%|*}; rest=${out#*|}; bytes=${rest%%|*}; ctype=${rest#*|}
  keys=$(python3 -c 'import json,sys
try:
  d=json.load(open(sys.argv[1]));print(",".join(sorted(d.keys())))
except Exception: print("non-json")' "$tmp" 2>/dev/null)
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$label" "$url" "$acc" "$auth" "$code" "$bytes" "$ctype" "$keys" >> "$VM"
  rm -f "$tmp"
  echo "   $label -> $code ($bytes B) keys=$keys"
}
variant "entry-point unauth canonical"     "$BASE/jsonapi"                     "$ACC" "-"
variant "entry-point unauth star"          "$BASE/jsonapi"                     "*/*"  "-"
variant "entry-point unauth no-accept"     "$BASE/jsonapi"                     ""     "-"
variant "entry-point unauth _format"       "$BASE/jsonapi?_format=api_json"    "$ACC" "-"
variant "entry-point unauth trailing"      "$BASE/jsonapi/"                    "$ACC" "-"
variant "entry-point auth canonical"       "$BASE/jsonapi"                     "$ACC" "basic"
variant "entry-point auth _format"         "$BASE/jsonapi?_format=api_json"    "$ACC" "basic"
variant "collection unauth canonical"      "$BASE/jsonapi/node/article"        "$ACC" "-"
variant "collection unauth accept json"    "$BASE/jsonapi/node/article"        "application/json" "-"
variant "collection auth canonical"        "$BASE/jsonapi/node/article"        "$ACC" "basic"

echo "### CAPTURE A — enabled"
req "$CVE/control-pair/01-enabled-GET-jsonapi-node-article" "$BASE/jsonapi/node/article" \
    "CVE-2019-6340 probe_jsonapi_route / GET /jsonapi/node/article (JSON:API ON)" "$ACC" - \
    '"data"' '"links"' '"jsonapi"' 'application/vnd.api+json'
req "$CVE/entry-point-as-declared/01-enabled-GET-jsonapi-unauth" "$BASE/jsonapi" \
    "CVE-2019-6340 p_jsonapi_route_on / GET /jsonapi (JSON:API ON, unauthenticated)" "$ACC" - \
    '"data"' '"links"' '"jsonapi"' 'application/vnd.api+json'
req "$CVE/supplementary/entry-point-authenticated/01-enabled-GET-jsonapi-basic-auth" "$BASE/jsonapi" \
    "CVE-2019-6340 p_jsonapi_route_on / GET /jsonapi (JSON:API ON, basic auth)" "$ACC" basic \
    '"data"' '"links"' '"jsonapi"' 'application/vnd.api+json'

{ "${DRUSH[@]}" pm-uninstall jsonapi -y 2>&1 | tr -d '\r'; } | tee -a "$TOGGLE"
for i in 1 2 3 4 5; do c=$(curl -s -o /dev/null -w '%{http_code}' -H "Accept: $ACC" "$BASE/jsonapi/node/article"); [ "$c" = "404" ] && break; sleep 2; done
echo "settle /jsonapi/node/article -> $c" | tee -a "$TOGGLE"
{ modstate "round3 after uninstall (reverted to initial)"; } | tee -a "$TOGGLE"

echo "### CAPTURE B — disabled"
req "$CVE/control-pair/02-disabled-GET-jsonapi-node-article" "$BASE/jsonapi/node/article" \
    "CVE-2019-6340 probe_jsonapi_route / GET /jsonapi/node/article (JSON:API OFF)" "$ACC" - \
    '"data"' '"links"' '"jsonapi"' 'application/vnd.api+json'
req "$CVE/entry-point-as-declared/02-disabled-GET-jsonapi-unauth" "$BASE/jsonapi" \
    "CVE-2019-6340 p_jsonapi_route_on / GET /jsonapi (JSON:API OFF, unauthenticated)" "$ACC" - \
    '"data"' '"links"' '"jsonapi"' 'application/vnd.api+json'
req "$CVE/supplementary/entry-point-authenticated/02-disabled-GET-jsonapi-basic-auth" "$BASE/jsonapi" \
    "CVE-2019-6340 p_jsonapi_route_on / GET /jsonapi (JSON:API OFF, basic auth)" "$ACC" basic \
    '"data"' '"links"' '"jsonapi"' 'application/vnd.api+json'

echo "### INDEX"
( cd "$ROOT" && find . -name meta.json | sort | while read -r m; do d=$(dirname "$m"); s=$(python3 -c "import json;print(json.load(open('$m'))['http_status'])"); b=$(python3 -c "import json;print(json.load(open('$m'))['body_sha256'])"); a=$(python3 -c "import json;print(json.load(open('$m'))['authentication'])"); printf '%s	auth=%s	status=%s	body_sha256=%s\n' "$d" "$a" "$s" "$b"; done ) | tee "$ROOT/INDEX.tsv"
