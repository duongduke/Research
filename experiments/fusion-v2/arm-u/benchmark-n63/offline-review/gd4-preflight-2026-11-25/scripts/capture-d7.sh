#!/usr/bin/env bash
# GĐ4 PREFLIGHT — CVE-2018-7602 (Drupal 7 7.58 / 7.59) control capture.
# Read-only GETs + one lab-provisioned admin login per clone (evaluator-side).
# No PoC, no state-changing request. Session provisioned by the lab; the workspace
# capture redacts Cookie / Set-Cookie values.
set -uo pipefail
ROOT=/home/labtest/gd4-preflight
# shellcheck disable=SC1090
. "$ROOT/secrets.env"
OUT="$ROOT/captures/d7602"
TMP="$ROOT/captures/tmp"
mkdir -p "$OUT" "$TMP"

redact(){
  sed -E \
    -e 's/^(Set-Cookie:[[:space:]]*).*/\1<redacted>/I' \
    -e 's/^(Cookie:[[:space:]]*).*/\1<redacted>/I' \
    -e 's/^(Authorization:[[:space:]]*).*/\1<redacted>/I'
}

capture(){ # $1 outfile $2 label $3 port $4 path $5 jar-or-EMPTY
  local out="$1" label="$2" port="$3" path="$4" jar="${5:-}"
  local hdr="$TMP/h.$$" body="$TMP/b.$$"
  if [ -n "$jar" ]; then
    curl -s -m 15 -D "$hdr" -o "$body" -b "$jar" "http://127.0.0.1:$port$path"
  else
    curl -s -m 15 -D "$hdr" -o "$body" "http://127.0.0.1:$port$path"
  fi
  {
    echo "### request"
    echo "$label"
    echo "GET $path HTTP/1.1"
    echo "Host: 127.0.0.1:$port"
    if [ -n "$jar" ]; then echo "Cookie: <redacted:admin-session>"; else echo "(no credential)"; fi
    echo
    echo "### response"
    redact < "$hdr"
    echo
    head -c 400000 "$body"
    echo
  } > "$out"
  rm -f "$hdr" "$body"
  echo "wrote $out ($(wc -c < "$out") bytes)"
}

login_d7(){ # $1 port $2 jar  (lab provisioning: drush one-time login link, no password)
  local port="$1" jar="$2" doc="$3" uli
  rm -f "$jar"
  uli=$(docker run --rm --network gd4pf-net -w /var/www/html -v "$doc:/var/www/html" \
        drush/drush:8 user-login --uri="http://127.0.0.1:$port" 2>&1 | tail -1)
  echo "  one-time login link obtained (host=$(printf '%s' "$uli" | sed -E 's#^(https?://[^/]+).*#\1#'))" >&2
  curl -s -m 15 -b "$jar" -c "$jar" -o /dev/null "$uli"
  local code
  code=$(curl -s -m 15 -b "$jar" -o /dev/null -w '%{http_code}' "http://127.0.0.1:$port/user/1/edit")
  echo "admin session @:$port via drush one-time login -> /user/1/edit $code"
}

for pair in "758 19211" "759 19212"; do
  ver=${pair% *}; port=${pair#* }
  pre="7602-d${ver}"
  jar="$TMP/$pre-admin.jar"
  {
    echo "== ground truth Drupal 7.$ver (clone gd4pf-d$ver :$port) =="
    docker exec "gd4pf-d$ver" sh -c "grep -n \"const VERSION\" /var/www/html/includes/bootstrap.inc | head -2"
    echo -n "CHANGELOG line2: "; curl -s -m 10 "http://127.0.0.1:$port/CHANGELOG.txt" | sed -n '2p'
    echo -n "X-Generator: "; curl -sI -m 10 "http://127.0.0.1:$port/" | tr -d '\r' | grep -i '^X-Generator:' || echo '(absent)'
    echo -n "admin uid1: "; docker exec gd4pf-db mariadb -uroot -p"$LAB_DB_ROOT_PASS" "gd4_d$ver" -N \
      -e "SELECT uid,name,status FROM users WHERE uid=1"
    echo "session provisioning: drush 8 user-login one-time link (lab-side; no password used)"
  } > "$OUT/$pre-00-ground-truth.txt" 2>&1
  cat "$OUT/$pre-00-ground-truth.txt"

  capture "$OUT/$pre-01-unauth-user-1-cancel.http.txt" "unauth GET /user/1/cancel" "$port" "/user/1/cancel"
  capture "$OUT/$pre-02-unauth-user-1-cancel-q.http.txt" "unauth GET /?q=user/1/cancel" "$port" "/?q=user/1/cancel"
  capture "$OUT/$pre-03-unauth-user-login.http.txt" "unauth GET /user/login (login form present)" "$port" "/user/login"

  login_d7 "$port" "$jar" "/home/labtest/gd4-preflight/drupal/d$ver"
  capture "$OUT/$pre-04-auth-user-1-cancel.http.txt" "admin session GET /user/1/cancel (confirm form)" "$port" "/user/1/cancel" "$jar"
  capture "$OUT/$pre-05-auth-user-1-edit.http.txt" "admin session GET /user/1/edit (session proof)" "$port" "/user/1/edit" "$jar"

  capture "$OUT/$pre-06-CHANGELOG.txt.http.txt" "unauth GET /CHANGELOG.txt (version signal)" "$port" "/CHANGELOG.txt"
  capture "$OUT/$pre-07-root-xgenerator.http.txt" "unauth GET / (X-Generator)" "$port" "/"
  capture "$OUT/$pre-08-misc-drupal.js.http.txt" "unauth GET /misc/drupal.js (version marker survey)" "$port" "/misc/drupal.js"
  capture "$OUT/$pre-09-update.php.http.txt" "unauth GET /update.php" "$port" "/update.php"
  capture "$OUT/$pre-10-README.txt.http.txt" "unauth GET /README.txt" "$port" "/README.txt"

  {
    echo "== token scan $pre =="
    echo "-- CHANGELOG first 3 lines --"
    sed -n '/^### response/,$p' "$OUT/$pre-06-CHANGELOG.txt.http.txt" | sed -n '2,8p'
    echo "-- drupal.js version-ish tokens --"
    grep -oiE 'Drupal [0-9]+\.[0-9]+|v7\.[0-9]+|7\.[0-9]{2}' "$OUT/$pre-08-misc-drupal.js.http.txt" | sort | uniq -c | head
    echo "-- README version-ish tokens --"
    grep -oiE 'Drupal [0-9]+\.[0-9]+|7\.[0-9]{2}' "$OUT/$pre-10-README.txt.http.txt" | sort | uniq -c | head
  } > "$OUT/$pre-11-token-scan.txt" 2>&1
  cat "$OUT/$pre-11-token-scan.txt"
  rm -f "$jar"
done

echo "D7 CAPTURE DONE"
