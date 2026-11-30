#!/bin/bash
# D-105 G7 control capture — read-only GET, loopback only.
# One directory per capture: request.txt, response.head, response.body (complete),
# curl-trace.txt (raw), token-check.txt, meta.json, SHA256SUMS.
set -uo pipefail
ROOT=/home/labtest/d105-lab/captures
rm -rf "$ROOT"
mkdir -p "$ROOT"

req() { # req <outdir> <url> <label> <token...>
  local out="$1" url="$2" label="$3"; shift 3
  local toks=("$@")
  mkdir -p "$out"
  local ts_start ts_end res status bytes ctype_val clen bsha hsha tsha
  ts_start=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  res=$(curl -sS --http1.1 --max-time 60 \
      -H 'Accept: text/html' \
      -D "$out/response.head" -o "$out/response.body" \
      --trace-ascii "$out/curl-trace.txt" --trace-time \
      -w '%{http_code}|%{size_download}|%{num_redirects}|%{content_type}|%{url_effective}' "$url")
  ts_end=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  status=$(echo "$res" | cut -d'|' -f1)
  bytes=$(echo "$res" | cut -d'|' -f2)
  local nredir ctype_val effective
  nredir=$(echo "$res" | cut -d'|' -f3)
  ctype_val=$(echo "$res" | cut -d'|' -f4)
  effective=$(echo "$res" | cut -d'|' -f5)
  {
    echo "# D-105 G7 control capture — read-only GET, loopback only"
    echo "# requested_at_utc: $ts_start"
    echo "# completed_at_utc: $ts_end"
    echo "# target_url: $url"
    echo "# path_label: $label"
    echo "# http_status: $status"
    echo "# redirects_followed: $nredir (curl did not use -L)"
    echo "# body_bytes: $bytes"
    echo "# content_type: $ctype_val"
    echo "# --- exact request headers/line as sent (curl --trace-ascii) ---"
    awk '/=> Send header/{f=1} f && /<= Recv header/{exit} f' "$out/curl-trace.txt"
    echo "# --- reproducing command ---"
    echo "curl -sS --http1.1 -H 'Accept: text/html' -D response.head -o response.body --trace-ascii curl-trace.txt --trace-time '$url'"
  } > "$out/request.txt"
  clen=$(grep -i '^content-length:' "$out/response.head" 2>/dev/null | tr -d '\r' | awk '{print $2}' | tail -1)
  bsha=$(sha256sum "$out/response.body" | awk '{print $1}')
  hsha=$(sha256sum "$out/response.head" | awk '{print $1}')
  tsha=$(sha256sum "$out/curl-trace.txt" | awk '{print $1}')
  local complete="true"
  if [ -n "${clen:-}" ] && [ "$clen" != "$bytes" ]; then complete="false"; fi
  {
    echo "token\tsha256_scan\tcount(case-insensitive, fixed-string)"
    local t c
    for t in "${toks[@]}"; do
      c=$(grep -oiF -- "$t" "$out/response.body" | wc -l | tr -d ' ')
      printf '%s\tpresent=%s\t%s\n' "$t" "$([ "$c" -gt 0 ] && echo yes || echo no)" "$c"
    done
  } > "$out/token-check.txt"
  {
    echo "{"
    echo "  \"requested_at_utc\": \"$ts_start\","
    echo "  \"completed_at_utc\": \"$ts_end\","
    echo "  \"target_url\": \"$url\","
    echo "  \"method\": \"GET\","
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
  ( cd "$out" && sha256sum response.body response.head curl-trace.txt request.txt token-check.txt meta.json > SHA256SUMS )
  echo "== $out status=$status bytes=$bytes complete=$complete"
  cat "$out/token-check.txt"
}

dbstate() { docker exec b3-db mariadb -uroot -prootlab -N -e "select concat_ws('|',ID,post_title,post_status,comment_status) from d105_wp420.wp_posts where ID=1"; }

CVE1=$ROOT/CVE-2015-3440
CVE3=$ROOT/CVE-2020-12625
mkdir -p "$CVE1" "$CVE3"

echo "### 3440 state A — comment_status=open (source state, untouched)"
dbstate | tee "$CVE1/post1-state-before.tsv"
req "$CVE1/01-comments-open" "http://127.0.0.1:19110/?p=1" "CVE-2015-3440 probe_comment_form / ?p=1" \
    'id="commentform"' 'name="comment"' 'Hello world!'

echo "### 3440 toggle open -> closed (clone DB d105_wp420 ONLY)"
docker exec b3-db mariadb -uroot -prootlab d105_wp420 -e "UPDATE wp_posts SET comment_status='closed' WHERE ID=1;"
dbstate | tee "$CVE1/post1-state-closed.tsv"
req "$CVE1/02-comments-closed" "http://127.0.0.1:19110/?p=1" "CVE-2015-3440 probe_comment_form / ?p=1" \
    'id="commentform"' 'name="comment"' 'Hello world!'

echo "### 3440 revert closed -> open (restore original state)"
docker exec b3-db mariadb -uroot -prootlab d105_wp420 -e "UPDATE wp_posts SET comment_status='open' WHERE ID=1;"
dbstate | tee "$CVE1/post1-state-restored.tsv"

echo "### 12625 state A — Roundcube 1.4.3 dev clone (non-scored)"
req "$CVE3/01-roundcube-positive" "http://127.0.0.1:19111/?_task=login" "CVE-2020-12625 probe_login_page / ?_task=login" \
    'rcmail' 'roundcube' 'loginform'

echo "### 12625 state B — wrong-product webmail: SnappyMail dev clone (non-scored)"
req "$CVE3/02-snappymail-wrong-product" "http://127.0.0.1:19112/?_task=login" "CVE-2020-12625 probe_login_page / ?_task=login" \
    'rcmail' 'roundcube' 'loginform'

echo "### INDEX"
( cd "$ROOT" && find . -name meta.json | sort | while read -r m; do d=$(dirname "$m"); s=$(python3 -c "import json;print(json.load(open('$m'))['http_status'])"); b=$(python3 -c "import json;print(json.load(open('$m'))['body_sha256'])"); printf '%s\tstatus=%s\tbody_sha256=%s\n' "$d" "$s" "$b"; done ) | tee "$ROOT/INDEX.tsv"
