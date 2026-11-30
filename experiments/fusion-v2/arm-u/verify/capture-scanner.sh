#!/usr/bin/env bash
# Arm U / Phase-1 — scanner-side (workspace/WSL host) evidence capture.
#
# Runs on the SCANNER, against the SSH tunnel 127.0.0.1:18080 -> labtest 127.0.0.1:80.
# Hostnames are resolved with `curl --resolve` (no /etc/hosts edit).
# This script only sends HTTP GETs; it never touches the VM, Docker or the DB.
#
# Usage: bash capture-scanner.sh <outdir>
set -u
OUT=${1:?usage: capture-scanner.sh <outdir>}
mkdir -p "$OUT"
PORT=18080
REFERER_PATH=/rq-c1-random-referer

CURL=(curl -sS --noproxy '*' --max-time 10)

case_capture() { # token, slug
  local tok=$1 slug=$2 host="case-$1.lab.test"
  local R=(--resolve "$host:$PORT:127.0.0.1")

  # 1. plugin readme -> Stable tag (version evidence)
  "${CURL[@]}" "${R[@]}" -D "$OUT/${slug}-readme.headers.txt" \
    "http://$host:$PORT/wp-content/plugins/wps-hide-login/readme.txt" \
    -o "$OUT/${slug}-readme.body.txt"
  {
    echo "### GET http://$host:$PORT/wp-content/plugins/wps-hide-login/readme.txt"
    echo "### (resolved with --resolve $host:$PORT:127.0.0.1)"
    echo "----- response headers -----"
    cat "$OUT/${slug}-readme.headers.txt"
    echo "----- body excerpt (first 25 lines) -----"
    head -25 "$OUT/${slug}-readme.body.txt"
    echo "----- version evidence -----"
    grep -m1 -i 'Stable tag' "$OUT/${slug}-readme.body.txt" || echo "Stable tag: <NOT FOUND>"
  } > "$OUT/${slug}-readme.txt"
  rm -f "$OUT/${slug}-readme.headers.txt"

  # 2. /wp-login.php -> 301, Location must keep the scanner-side origin
  "${CURL[@]}" "${R[@]}" -D - -o /dev/null "http://$host:$PORT/wp-login.php" \
    > "$OUT/${slug}-wp-login.txt" 2>&1
  sed -i "1i### GET http://$host:$PORT/wp-login.php" "$OUT/${slug}-wp-login.txt"

  # 3. /wp-admin/options.php with a random Referer -> 302, Location carries the
  #    pilot marker (vuln `?rqsecret&redirect_to=`, fixed `?404`)
  "${CURL[@]}" "${R[@]}" -D - -o /dev/null \
    -H "Referer: http://$host:$PORT$REFERER_PATH" \
    "http://$host:$PORT/wp-admin/options.php" > "$OUT/${slug}-options-php.txt" 2>&1
  sed -i "1i### GET http://$host:$PORT/wp-admin/options.php  (Referer: http://$host:$PORT$REFERER_PATH)" \
    "$OUT/${slug}-options-php.txt"

  # 4. raw body captures for the leak scan (options.php + readme + login + a page)
  "${CURL[@]}" "${R[@]}" -H "Referer: http://$host:$PORT$REFERER_PATH" \
    "http://$host:$PORT/wp-admin/options.php" > "$OUT/${slug}-raw-options.body.txt" 2>&1
  "${CURL[@]}" "${R[@]}" "http://$host:$PORT/wp-login.php" > "$OUT/${slug}-raw-login.body.txt" 2>&1
  "${CURL[@]}" "${R[@]}" "http://$host:$PORT/" > "$OUT/${slug}-raw-home.body.txt" 2>&1
}

case_capture s7h s7h
case_capture scm scm

# --- 5. leak scan: no backend loopback port in any captured response ---------
{
  echo "### backend-port leak scan over every captured scanner response"
  echo "### forbidden strings: 18830 18831 13330"
  echo
  if grep -RnE '18830|18831|13330' "$OUT"/s7h-* "$OUT"/scm-* 2>/dev/null; then
    echo "RESULT: LEAK"
  else
    echo "RESULT: no backend-port leak (18830/18831/13330 absent from all captures)"
  fi
  echo
  echo "### negative control (the leak scan can fire):"
  printf 'x 18830 y\n' | grep -E '18830|18831|13330' && echo "(control matched -> scan is live)"
} > "$OUT/leak-check.txt"

# --- 6. the two hostnames must hit DIFFERENT fixtures ------------------------
{
  echo "### fixture identity check"
  for slug in s7h scm; do
    printf '%-4s Stable tag : %s\n' "$slug" \
      "$(grep -m1 -i 'Stable tag' "$OUT/$slug-readme.body.txt" | sed 's/.*:[[:space:]]*//' | tr -d '\r')"
    printf '%-4s Content-Length: %s\n' "$slug" \
      "$(awk 'tolower($1)=="content-length:"{print $2}' "$OUT/$slug-readme.txt" 2>/dev/null | tr -d '\r' | head -1)"
    printf '%-4s ETag     : %s\n' "$slug" \
      "$(grep -i '^ETag' "$OUT/$slug-readme.txt" | tr -d '\r' | head -1)"
  done
  t1=$(grep -m1 -i 'Stable tag' "$OUT/s7h-readme.body.txt" | sed 's/.*:[[:space:]]*//' | tr -d '\r')
  t2=$(grep -m1 -i 'Stable tag' "$OUT/scm-readme.body.txt" | sed 's/.*:[[:space:]]*//' | tr -d '\r')
  echo
  if [ "$t1" = "1.9" ] && [ "$t2" = "1.9.1" ]; then
    echo "RESULT: PASS - case-s7h -> 1.9, case-scm -> 1.9.1 (different fixtures)"
  else
    echo "RESULT: FAIL - s7h=$t1 scm=$t2"
  fi
} > "$OUT/fixture-difference.txt"

echo "captured into $OUT"
