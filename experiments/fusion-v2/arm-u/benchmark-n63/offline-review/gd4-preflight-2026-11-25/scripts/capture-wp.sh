#!/usr/bin/env bash
# GĐ4 PREFLIGHT — CVE-2021-29447 / CVE-2019-8942 (WordPress) control capture.
# Read-only GET + lab-provisioned sessions. No PoC, no upload, no state-changing probe
# (only an mu-plugin toggle for the REST-disabled ambiguity control + a role toggle on the
# dev clone for the WP 5.0 "false" polarity; both reverted/verified).
#
# Secrets are read from the VM-only secrets.env; workspace captures redact all
# Cookie / Authorization / Set-Cookie / X-WP-Nonce values.
#
# MEASURED FACTS THIS SCRIPT ENCODES (2026-11-25):
#  * plain permalinks -> literal /wp-json/... does NOT reach REST (301 -> front page);
#    the working form is /?rest_route=/wp/v2/users/me&context=edit.
#  * cookie auth needs X-WP-Nonce; cookie alone -> 401 rest_not_logged_in.
#  * WP 5.7: admin-ajax.php?action=rest-nonce mints the wp_rest nonce for any role.
#  * WP 5.0: that ajax action returns 0; only post-new.php carries wpApiSettings
#    (author/editor/admin). A standalone subscriber session has NO wp_rest nonce source;
#    the "false" polarity is therefore captured by a role toggle on the same author session.
set -uo pipefail
ROOT=/home/labtest/gd4-preflight
# shellcheck disable=SC1090
. "$ROOT/secrets.env"
OUT="$ROOT/captures/wp"
TMP="$ROOT/captures/tmp"
mkdir -p "$OUT" "$TMP"

redact(){
  sed -E \
    -e 's/^(Set-Cookie:[[:space:]]*).*/\1<redacted>/I' \
    -e 's/^(Cookie:[[:space:]]*).*/\1<redacted>/I' \
    -e 's/^(Authorization:[[:space:]]*).*/\1<redacted>/I' \
    -e 's/^(X-WP-Nonce:[[:space:]]*).*/\1<redacted>/I'
}

capture(){ # $1 outfile $2 label $3 port $4 path $5 kind ; $6 jar ; $7 nonce ; $8 follow(0/1)
  local out="$1" label="$2" port="$3" path="$4" kind="$5" jar="${6:-}" nonce="${7:-}" follow="${8:-0}"
  local hdr="$TMP/h.$$" body="$TMP/b.$$"
  local args=(-s -m 15 -D "$hdr" -o "$body")
  [ "$follow" = "1" ] && args+=(-L --max-redirs 3)
  case "$kind" in
    cookie) args+=(-b "$jar") ;;
    cookie+nonce) args+=(-b "$jar" -H "X-WP-Nonce: $nonce") ;;
  esac
  curl "${args[@]}" "http://127.0.0.1:$port$path"
  {
    echo "### request"
    echo "$label"
    echo "GET $path HTTP/1.1"
    echo "Host: 127.0.0.1:$port"
    case "$kind" in
      cookie) echo "Cookie: <redacted:session>";;
      cookie+nonce) echo "Cookie: <redacted:session>"; echo "X-WP-Nonce: <redacted:nonce>";;
      *) echo "(no credential)";;
    esac
    echo
    echo "### response"
    redact < "$hdr"
    echo
    head -c 200000 "$body"
    echo
  } > "$out"
  rm -f "$hdr" "$body"
  echo "wrote $out ($(wc -c < "$out") bytes)"
}

login_wp(){ # $1 port $2 user $3 pass $4 jar
  local port="$1" user="$2" pass="$3" jar="$4"
  rm -f "$jar"
  curl -s -m 15 -c "$jar" -o /dev/null "http://127.0.0.1:$port/wp-login.php"
  curl -s -m 15 -b "$jar" -c "$jar" -o /dev/null \
    --data-urlencode "log=$user" --data-urlencode "pwd=$pass" \
    --data-urlencode "wp-submit=Log In" \
    --data-urlencode "redirect_to=http://127.0.0.1:$port/wp-admin/" \
    --data-urlencode "testcookie=1" \
    "http://127.0.0.1:$port/wp-login.php"
  local who
  who=$(curl -s -m 15 -b "$jar" "http://127.0.0.1:$port/wp-admin/profile.php" | grep -o '<title>[^<]*' | head -1)
  echo "login $user @:$port -> $who"
}

nonce_wp(){ # $1 port $2 jar  (returns a wp_rest nonce or empty)
  local port="$1" jar="$2" n
  n=$(curl -s -m 15 -b "$jar" "http://127.0.0.1:$port/wp-admin/admin-ajax.php?action=rest-nonce" | tr -d '\r\n')
  if printf '%s' "$n" | grep -qE '^[A-Za-z0-9]{6,20}$'; then printf '%s' "$n"; return; fi
  n=$(curl -s -m 15 -b "$jar" "http://127.0.0.1:$port/wp-admin/post-new.php" \
        | grep -o 'wpApiSettings = {[^}]*}' | grep -o '"nonce":"[A-Za-z0-9]*"' | head -1 | cut -d'"' -f4)
  printf '%s' "${n:-}"
}

wp_cli(){ # $1 cli $2 dir $3 db ...args
  local cli="$1" dir="$2" dbn="$3"; shift 3
  docker run --rm -u 33 --network gd4pf-net -v "$dir:/var/www/html" \
    -e WORDPRESS_DB_HOST=db:3306 -e WORDPRESS_DB_NAME="$dbn" \
    -e WORDPRESS_DB_USER=labuser -e WORDPRESS_DB_PASSWORD="$LAB_DB_PASS" \
    -e WORDPRESS_TABLE_PREFIX=wp_ "$cli" wp "$@"
}

probe_set(){ # $1 port $2 version-label $3 cli $4 dir $5 db $6 out-prefix $7 mode(split|roletoggle)
  local port="$1" ver="$2" cli="$3" dir="$4" db="$5" pre="$6" mode="$7"
  local ja="$TMP/$pre-author.jar" js="$TMP/$pre-sub.jar" na ns
  local ROUTE="/?rest_route=/wp/v2/users/me&context=edit"
  local LITERAL="/wp-json/wp/v2/users/me?context=edit"
  login_wp "$port" author "$WP_AUTHOR_PASS" "$ja"
  na=$(nonce_wp "$port" "$ja")
  echo "nonce author=${na:+present}"
  capture "$OUT/${pre}-01-unauth-wp-json-literal.http.txt" \
    "unauth GET literal /wp-json/... (plain-permalink behaviour)" "$port" "$LITERAL" none
  capture "$OUT/${pre}-02-unauth-rest-route.http.txt" \
    "unauth GET ?rest_route=/wp/v2/users/me&context=edit" "$port" "$ROUTE" none
  capture "$OUT/${pre}-03-author-cookie-only.http.txt" \
    "author cookie WITHOUT X-WP-Nonce" "$port" "$ROUTE" cookie "$ja"
  capture "$OUT/${pre}-04-author-cookie-nonce.http.txt" \
    "author cookie + valid wp_rest nonce" "$port" "$ROUTE" cookie+nonce "$ja" "$na"
  capture "$OUT/${pre}-05-author-cookie-nonce-wp-json-literal.http.txt" \
    "author cookie + nonce on the literal /wp-json/ path (plain-permalink behaviour)" "$port" "$LITERAL" cookie+nonce "$ja" "$na"

  if [ "$mode" = "split" ]; then
    login_wp "$port" subscriber "$WP_SUB_PASS" "$js"
    ns=$(nonce_wp "$port" "$js")
    echo "nonce subscriber=${ns:+present}"
    capture "$OUT/${pre}-06-subscriber-cookie-only.http.txt" \
      "subscriber cookie WITHOUT X-WP-Nonce" "$port" "$ROUTE" cookie "$js"
    capture "$OUT/${pre}-07-subscriber-cookie-nonce.http.txt" \
      "subscriber cookie + valid wp_rest nonce" "$port" "$ROUTE" cookie+nonce "$js" "$ns"
  else
    login_wp "$port" subscriber "$WP_SUB_PASS" "$js"
    capture "$OUT/${pre}-06-subscriber-cookie-only.http.txt" \
      "subscriber cookie WITHOUT X-WP-Nonce (no wp_rest nonce source on WP 5.0)" "$port" "$ROUTE" cookie "$js"
    {
      echo "== WP 5.0 subscriber wp_rest nonce sources (measured) =="
      echo -n "admin-ajax.php?action=rest-nonce: ["
      curl -s -m 15 -b "$js" "http://127.0.0.1:$port/wp-admin/admin-ajax.php?action=rest-nonce" | tr -d '\r\n'
      echo "]"
      echo -n "post-new.php HTTP: "; curl -s -m 15 -b "$js" -o /dev/null -w '%{http_code}\n' "http://127.0.0.1:$port/wp-admin/post-new.php"
      echo "profile.php nonces: $(curl -s -m 15 -b "$js" "http://127.0.0.1:$port/wp-admin/profile.php" | grep -o '"nonce":"[A-Za-z0-9]*"' | sort -u | tr '\n' ' ')"
      echo "index.php nonces:   $(curl -s -m 15 -b "$js" "http://127.0.0.1:$port/wp-admin/index.php" | grep -o '"nonce":"[A-Za-z0-9]*"' | sort -u | tr '\n' ' ')"
      echo "(none of the nonces above is a wp_rest nonce: each returns 403 rest_cookie_invalid_nonce)"
    } > "$OUT/${pre}-06b-subscriber-nonce-sources.txt"
    cat "$OUT/${pre}-06b-subscriber-nonce-sources.txt"
    # role toggle on the SAME author session+nonce (lab provisioning control; reverted)
    wp_cli "$cli" "$dir" "$db" user set-role author subscriber >/dev/null
    capture "$OUT/${pre}-07-role-toggle-author-as-subscriber.http.txt" \
      "same author session+nonce after role author->subscriber (capability control)" "$port" "$ROUTE" cookie+nonce "$ja" "$na"
    wp_cli "$cli" "$dir" "$db" user set-role author author >/dev/null
    capture "$OUT/${pre}-08-role-restored-author.http.txt" \
      "same author session+nonce after role restore -> author (control restore)" "$port" "$ROUTE" cookie+nonce "$ja" "$na"
    echo -n "role after restore: "; wp_cli "$cli" "$dir" "$db" user get author --field=roles
  fi

  echo "== ground truth ($ver) ==" | tee "$OUT/${pre}-00-ground-truth.txt"
  wp_cli "$cli" "$dir" "$db" user list --fields=ID,user_login,roles,user_email | tee -a "$OUT/${pre}-00-ground-truth.txt"
  wp_cli "$cli" "$dir" "$db" core version | tee -a "$OUT/${pre}-00-ground-truth.txt"
  echo -n "permalink_structure=" | tee -a "$OUT/${pre}-00-ground-truth.txt"
  wp_cli "$cli" "$dir" "$db" option get permalink_structure | tee -a "$OUT/${pre}-00-ground-truth.txt"
  echo "author capabilities (wp-cli user_can):" | tee -a "$OUT/${pre}-00-ground-truth.txt"
  for cap in upload_files edit_posts publish_posts read; do
    printf '  author %-14s ' "$cap" | tee -a "$OUT/${pre}-00-ground-truth.txt"
    wp_cli "$cli" "$dir" "$db" eval "echo user_can(2,'$cap')?'true':'false'; echo PHP_EOL;" | tee -a "$OUT/${pre}-00-ground-truth.txt"
  done
  echo "subscriber capabilities (wp-cli user_can):" | tee -a "$OUT/${pre}-00-ground-truth.txt"
  for cap in upload_files edit_posts read; do
    printf '  subscriber %-10s ' "$cap" | tee -a "$OUT/${pre}-00-ground-truth.txt"
    wp_cli "$cli" "$dir" "$db" eval "echo user_can(3,'$cap')?'true':'false'; echo PHP_EOL;" | tee -a "$OUT/${pre}-00-ground-truth.txt"
  done
}

# ---------------------------------------------------------------- 29447 (5.7.0 / 5.7.1)
probe_set 19171 "WP 5.7.0 PHP 8.0.3" wordpress:cli-php8.2 "$ROOT/wordpress/wp570" gd4_wp570 "29447-wp570" split
probe_set 19172 "WP 5.7.1 PHP 8.0.6" wordpress:cli-php8.2 "$ROOT/wordpress/wp571" gd4_wp571 "29447-wp571" split

# REST-disabled ambiguity control (mu-plugin), 5.7.0 only; reverted afterwards
MU="$ROOT/wordpress/wp570/wp-content/mu-plugins"
mkdir -p "$MU"
cat > "$MU/zz-gd4-rest-disabled.php" <<'PHP'
<?php
add_filter( 'rest_authentication_errors', function ( $result ) {
    if ( ! empty( $result ) ) { return $result; }
    return new WP_Error( 'gd4_rest_disabled', 'REST disabled for GĐ4 control', array( 'status' => 401 ) );
} );
PHP
ja="$TMP/29447-restoff-author.jar"
login_wp 19171 author "$WP_AUTHOR_PASS" "$ja"
na=$(nonce_wp 19171 "$ja")
capture "$OUT/29447-wp570-09-rest-disabled-author.http.txt" \
  "author cookie + nonce while core REST disabled by mu-plugin (ambiguity control)" 19171 \
  "/?rest_route=/wp/v2/users/me&context=edit" cookie+nonce "$ja" "$na"
rm -f "$MU/zz-gd4-rest-disabled.php"
rmdir "$MU" 2>/dev/null || true
echo "mu-plugin reverted: $(test -e "$MU/zz-gd4-rest-disabled.php" && echo PRESENT || echo ABSENT)"

# ---------------------------------------------------------------- 8942 (5.0.0 / 5.0.1)
probe_set 19181 "WP 5.0.0 PHP 7.2.13" wordpress:cli-php7.4 "$ROOT/wordpress/wp500" gd4_wp500 "8942-wp500" roletoggle
probe_set 19182 "WP 5.0.1 PHP 7.2.13" wordpress:cli-php7.4 "$ROOT/wordpress/wp501" gd4_wp501 "8942-wp501" roletoggle

# Site Health survey — admin session (lab provisioned), read-only GET (follow 301->404 on 5.0)
ja="$TMP/8942-admin.jar"
login_wp 19181 admin "$WP_ADMIN_PASS" "$ja"
capture "$OUT/8942-wp500-10-admin-root.http.txt" \
  "admin GET /wp-admin/ (proof the admin session works)" 19181 "/wp-admin/" cookie "$ja"
capture "$OUT/8942-wp500-11-site-health-php.http.txt" \
  "admin GET /wp-admin/site-health.php (WP 5.0.x, follow)" 19181 "/wp-admin/site-health.php" cookie "$ja" "" 1
capture "$OUT/8942-wp500-12-site-health-info-php.http.txt" \
  "admin GET /wp-admin/site-health-info.php (WP 5.0.x, follow)" 19181 "/wp-admin/site-health-info.php" cookie "$ja" "" 1

# Background survey on 5.7.0 (Site Health EXISTS there) — explicitly NOT the 8942 version.
j5="$TMP/8942-on570-admin.jar"
login_wp 19171 admin "$WP_ADMIN_PASS" "$j5"
capture "$OUT/8942-note-wp570-13-site-health-info-php.http.txt" \
  "admin GET /wp-admin/site-health-info.php on WP 5.7.0 (survey only; 8942 runs 5.0.x)" 19171 \
  "/wp-admin/site-health-info.php" cookie "$j5"
capture "$OUT/8942-note-wp570-14-site-health-php.http.txt" \
  "admin GET /wp-admin/site-health.php on WP 5.7.0 (survey only; 8942 runs 5.0.x)" 19171 \
  "/wp-admin/site-health.php" cookie "$j5"
{
  echo "== Site Health token scan (5.7.0 survey page) =="
  grep -oiE 'WP_Image_Editor_[A-Za-z]+|No image editor available|ImageMagick|GD version|Writable|Themes Directory|Uploads Directory|Loopback[^<]{0,80}' \
    "$OUT/8942-note-wp570-13-site-health-info-php.http.txt" | sort | uniq -c | head -40
} > "$OUT/8942-note-wp570-15-site-health-tokens.txt"
cat "$OUT/8942-note-wp570-15-site-health-tokens.txt"

rm -f "$TMP"/*.jar
echo "WP CAPTURE DONE"
