#!/usr/bin/env bash
# Re-verify the pilot24917 ingress stack (evaluator side, run on labtest).
# Usage: bash verify-pilot24917.sh
set -u
WP_NET=pilot24917-net
WPIMG=wordpress:cli-php7.4
BASEDIR=$HOME/pilot24917-lab

wpcli() { # db dir args...
  local db=$1 dir=$2; shift 2
  docker run --rm --network "$WP_NET" \
    -e WORDPRESS_DB_HOST=db:3306 -e WORDPRESS_DB_USER=labuser -e WORDPRESS_DB_PASSWORD=labpass \
    -e WORDPRESS_TABLE_PREFIX=wp_ -e WORDPRESS_DB_NAME="$db" \
    -v "$BASEDIR/wordpress/$dir:/var/www/html" "$WPIMG" wp --allow-root "$@"
}

for row in "wp_pilot24917_v v 18830 18029" "wp_pilot24917_f f 18831 18030"; do
  set -- $row; db=$1; dir=$2; be=$3; ing=$4
  echo "################ CASE db=$db backend=$be ingress=$ing ################"
  echo "--- plugin list ---"
  wpcli "$db" "$dir" plugin list --fields=name,status,version | grep -E '^name|wps-hide-login'
  echo "--- options ---"
  echo "siteurl=$(wpcli "$db" "$dir" option get siteurl)"
  echo "home=$(wpcli "$db" "$dir" option get home)"
  echo "whl_page=$(wpcli "$db" "$dir" option get whl_page)"
  echo "--- readme Stable tag (backend direct) ---"
  curl -s --max-time 8 "http://127.0.0.1:$be/wp-content/plugins/wps-hide-login/readme.txt" | grep -m1 "Stable tag"
  echo "--- readme Stable tag (ingress) ---"
  curl -s --max-time 8 "http://127.0.0.1:$ing/wp-content/plugins/wps-hide-login/readme.txt" | grep -m1 "Stable tag"
  echo "--- GET /wp-login.php backend direct ---"
  curl -s -o /dev/null -D - --max-time 8 "http://127.0.0.1:$be/wp-login.php" | sed -n '1p;/^[Ll]ocation/p'
  echo "--- GET /wp-login.php ingress ---"
  curl -s -o /dev/null -D - --max-time 8 "http://127.0.0.1:$ing/wp-login.php" | sed -n '1p;/^[Ll]ocation/p'
  echo "--- GET /wp-admin/options.php (Referer=ingress) backend direct ---"
  curl -s -o /dev/null -D - --max-time 8 -H "Referer: http://127.0.0.1:$ing/rq-c1-random-referer" "http://127.0.0.1:$be/wp-admin/options.php" | sed -n '1p;/^[Ll]ocation/p'
  echo "--- GET /wp-admin/options.php (Referer=ingress) ingress ---"
  curl -s -o /dev/null -D - --max-time 8 -H "Referer: http://127.0.0.1:$ing/rq-c1-random-referer" "http://127.0.0.1:$ing/wp-admin/options.php" | sed -n '1p;/^[Ll]ocation/p'
  echo "--- backend-port leak check over ingress ---"
  { curl -s -D - -o /dev/null --max-time 8 -H "Referer: http://127.0.0.1:$ing/x" "http://127.0.0.1:$ing/wp-admin/options.php"; \
    curl -s --max-time 8 "http://127.0.0.1:$ing/wp-content/plugins/wps-hide-login/readme.txt"; } | grep -E '18830|18831' && echo 'LEAK' || echo 'no backend-port leak'
  echo
done

echo "################ loopback binding ################"
ss -tln 2>/dev/null | grep -E ':(18029|18030|18830|18831|13330)\b'
