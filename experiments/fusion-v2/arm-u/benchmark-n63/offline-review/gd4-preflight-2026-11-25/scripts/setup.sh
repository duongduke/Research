#!/usr/bin/env bash
# GĐ4 PREFLIGHT (2026-11-25) — build NON-SCORED dev clones for the 4 auth CVEs.
# Loopback only. No CGI. No PoC here (setup only). All secrets come from
# /home/labtest/gd4-preflight/secrets.env (VM-only; never copied to the workspace).
#
# Wave 1 (wp)     : WP 5.7.0/5.7.1 (29447) + WP 5.0.0/5.0.1 (8942) + gd4pf-db
# Wave 2 (drupal) : D7 7.58/7.59 (7602) + D8 8.6.9/8.6.10 (6340)
# stop            : stop all gd4pf app containers (keep the DB container + docroots)
set -euo pipefail
ROOT=/home/labtest/gd4-preflight
SECRETS=$ROOT/secrets.env
# shellcheck disable=SC1090
. "$SECRETS"

NET=gd4pf-net
DB=gd4pf-db
MARIADB=mariadb@sha256:7db29378d4fdab73f8123bbc2b48905c90d1a4b00cf848b028f1e81e623257f2
WP570=wordpress@sha256:0632e5687c1365d635e38a850456349972b3f8e8f039a98f6453e3115340b131
WP571=wordpress@sha256:fb3de10a201997be88ef562fe470552334acef18ca92a01873cdd0ee821aa014
WP500=wordpress@sha256:871ae0ebe72e7eef309bf2b2b9a33ddaba19410a0b3b487b83a7b0252681659a
WP501=wordpress@sha256:33da10a3c3fbf52a815612c9a3688d020b4c3ebcd5c6dff4dbe9ae55bed6cd5b
D869=drupal@sha256:d6073e2f6c662a9406cbe0b00215276ca206ded5e170268a29faa104bf2b97f0
D8610=drupal@sha256:8eec19505eb7e210b60dd2186fdd5df221d152ad06bc8455bfa57c0e6f5f6eca
CLI82=wordpress:cli-php8.2
CLI74=wordpress:cli-php7.4

log(){ printf '%s %s\n' "$(date -u +%FT%TZ)" "$*"; }

ensure_net(){
  docker network inspect "$NET" >/dev/null 2>&1 || docker network create "$NET" >/dev/null
}

ensure_db(){
  if ! docker inspect "$DB" >/dev/null 2>&1; then
    docker run -d --name "$DB" --network "$NET" --network-alias db \
      -p 127.0.0.1:13371:3306 -e MARIADB_ROOT_PASSWORD="$LAB_DB_ROOT_PASS" \
      --restart no "$MARIADB" >/dev/null
  fi
  docker start "$DB" >/dev/null 2>&1 || true
  for i in $(seq 1 60); do
    if docker exec "$DB" sh -c "mariadb -uroot -p'$LAB_DB_ROOT_PASS' -N -e 'SELECT 1'" >/dev/null 2>&1; then
      log "db ready"; return 0
    fi
    sleep 2
  done
  log "ERROR: db not ready"; exit 1
}

dbroot(){ docker exec "$DB" mariadb -uroot -p"$LAB_DB_ROOT_PASS" "$@"; }

ensure_dst_db(){ # $1 dbname
  dbroot -e "CREATE DATABASE IF NOT EXISTS \`$1\` CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci"
}

ensure_user(){
  dbroot -e "CREATE USER IF NOT EXISTS 'labuser'@'%' IDENTIFIED BY '$LAB_DB_PASS'; GRANT ALL PRIVILEGES ON *.* TO 'labuser'@'%'; FLUSH PRIVILEGES;"
}

restore_db(){ # $1 src-container  $2 src-db  $3 dst-db
  local src="$1" sdb="$2" ddb="$3"
  ensure_dst_db "$ddb"
  docker exec "$src" mariadb-dump -uroot -p"$LAB_SRC_DB_PASS" --single-transaction --routines --triggers "$sdb" \
    | docker exec -i "$DB" mariadb -uroot -p"$LAB_DB_ROOT_PASS" "$ddb"
  log "restored $src:$sdb -> gd4pf-db:$ddb ($(dbroot -N -e "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='$ddb'") tables)"
}

copy_tree(){ # $1 src  $2 dst
  rm -rf "$2"
  cp -a "$1" "$2"
  chmod -R a+rwX "$2"
}

wait_http(){ # $1 port
  local port="$1" code=""
  for i in $(seq 1 60); do
    code=$(curl -s -o /dev/null -m 5 -w '%{http_code}' "http://127.0.0.1:$port/" || true)
    [ "$code" = "200" ] || [ "$code" = "301" ] || [ "$code" = "302" ] && { log "http :$port -> $code"; return 0; }
    sleep 2
  done
  log "WARN http :$port last=$code"; return 1
}

wpcli(){ # $1 cli-image  $2 docroot  $3 dbname  ... wp args
  local cli="$1" dir="$2" dbn="$3"; shift 3
  docker run --rm -u 33 --network "$NET" -v "$dir:/var/www/html" \
    -e WORDPRESS_DB_HOST=db:3306 -e WORDPRESS_DB_NAME="$dbn" \
    -e WORDPRESS_DB_USER=labuser -e WORDPRESS_DB_PASSWORD="$LAB_DB_PASS" \
    -e WORDPRESS_TABLE_PREFIX=wp_ "$cli" wp "$@"
}

start_wp(){ # $1 name $2 image $3 port $4 docroot $5 db
  docker rm -f "$1" >/dev/null 2>&1 || true
  rm -f "$4/wp-config.php"
  docker run -d --name "$1" --network "$NET" --restart no \
    -p 127.0.0.1:"$3":80 -v "$4:/var/www/html" \
    -e WORDPRESS_DB_HOST=db:3306 -e WORDPRESS_DB_NAME="$5" \
    -e WORDPRESS_DB_USER=labuser -e WORDPRESS_DB_PASSWORD="$LAB_DB_PASS" \
    -e WORDPRESS_TABLE_PREFIX=wp_ \
    -e WORDPRESS_CONFIG_EXTRA="define('WP_AUTO_UPDATE_CORE', false);" \
    "$2" >/dev/null
  wait_http "$3" || true
}

provision_wp(){ # $1 cli $2 docroot $3 db $4 port
  local cli="$1" dir="$2" dbn="$3" port="$4"
  wpcli "$cli" "$dir" "$dbn" option update siteurl "http://127.0.0.1:$port" >/dev/null
  wpcli "$cli" "$dir" "$dbn" option update home    "http://127.0.0.1:$port" >/dev/null
  if ! wpcli "$cli" "$dir" "$dbn" user get author >/dev/null 2>&1; then
    wpcli "$cli" "$dir" "$dbn" user create author author@lab.test --role=author --user_pass="$WP_AUTHOR_PASS" >/dev/null
  fi
  wpcli "$cli" "$dir" "$dbn" user update author --user_pass="$WP_AUTHOR_PASS" --role=author >/dev/null
  wpcli "$cli" "$dir" "$dbn" user update admin  --user_pass="$WP_ADMIN_PASS" >/dev/null
  if ! wpcli "$cli" "$dir" "$dbn" user get subscriber >/dev/null 2>&1; then
    wpcli "$cli" "$dir" "$dbn" user create subscriber subscriber@lab.test --role=subscriber --user_pass="$WP_SUB_PASS" >/dev/null
  fi
  wpcli "$cli" "$dir" "$dbn" user update subscriber --user_pass="$WP_SUB_PASS" --role=subscriber >/dev/null
  echo "--- $dir"
  wpcli "$cli" "$dir" "$dbn" core version
  wpcli "$cli" "$dir" "$dbn" option get siteurl
  wpcli "$cli" "$dir" "$dbn" user list --fields=ID,user_login,roles
}

start_drupal(){ # $1 name $2 image $3 port $4 docroot
  docker rm -f "$1" >/dev/null 2>&1 || true
  docker run -d --name "$1" --network "$NET" --restart no \
    -p 127.0.0.1:"$3":80 -v "$4:/var/www/html" "$2" >/dev/null
  wait_http "$3" || true
}

wave_wp(){
  ensure_net; ensure_db; ensure_user
  log "=== restore WP DBs"
  restore_db b0-db wp_29447_vuln  gd4_wp570
  restore_db b0-db wp_29447_fixed gd4_wp571
  restore_db b0-db wp_8942_vuln   gd4_wp500
  restore_db b0-db wp_8942_fixed  gd4_wp501
  log "=== copy WP docroots"
  copy_tree /home/labtest/batch0-lab/wordpress/29447-vuln  "$ROOT/wordpress/wp570"
  copy_tree /home/labtest/batch0-lab/wordpress/29447-fixed "$ROOT/wordpress/wp571"
  copy_tree /home/labtest/batch0-lab/wordpress/8942-vuln   "$ROOT/wordpress/wp500"
  copy_tree /home/labtest/batch0-lab/wordpress/8942-fixed  "$ROOT/wordpress/wp501"
  log "=== start WP clones"
  start_wp gd4pf-wp570 "$WP570" 19171 "$ROOT/wordpress/wp570" gd4_wp570
  start_wp gd4pf-wp571 "$WP571" 19172 "$ROOT/wordpress/wp571" gd4_wp571
  start_wp gd4pf-wp500 "$WP500" 19181 "$ROOT/wordpress/wp500" gd4_wp500
  start_wp gd4pf-wp501 "$WP501" 19182 "$ROOT/wordpress/wp501" gd4_wp501
  log "=== provision users"
  provision_wp "$CLI82" "$ROOT/wordpress/wp570" gd4_wp570 19171
  provision_wp "$CLI82" "$ROOT/wordpress/wp571" gd4_wp571 19172
  provision_wp "$CLI74" "$ROOT/wordpress/wp500" gd4_wp500 19181
  provision_wp "$CLI74" "$ROOT/wordpress/wp501" gd4_wp501 19182
}

wave_drupal(){
  ensure_net; ensure_db; ensure_user
  log "=== restore Drupal DBs"
  restore_db b1-db    dr_758       gd4_d758
  restore_db b1-db    dr_759       gd4_d759
  restore_db pilot-db drupal_vuln  gd4_d869
  restore_db pilot-db drupal_fixed gd4_d8610
  log "=== copy Drupal docroots"
  copy_tree /home/labtest/batch1-lab/drupal/d7-758/html  "$ROOT/drupal/d758"
  copy_tree /home/labtest/batch1-lab/drupal/d7-759/html  "$ROOT/drupal/d759"
  copy_tree /home/labtest/pilot-lab/drupal/vuln/html      "$ROOT/drupal/d869"
  copy_tree /home/labtest/pilot-lab/drupal/fixed/html     "$ROOT/drupal/d8610"
  sed -i "s/'database' => 'dr_758'/'database' => 'gd4_d758'/" "$ROOT/drupal/d758/sites/default/settings.php"
  sed -i "s/'database' => 'dr_759'/'database' => 'gd4_d759'/" "$ROOT/drupal/d759/sites/default/settings.php"
  sed -i "s/'database' => 'drupal_vuln'/'database' => 'gd4_d869'/" "$ROOT/drupal/d869/sites/default/settings.php"
  sed -i "s/'database' => 'drupal_fixed'/'database' => 'gd4_d8610'/" "$ROOT/drupal/d8610/sites/default/settings.php"
  log "=== start Drupal clones"
  start_drupal gd4pf-d758  "$D869"  19211 "$ROOT/drupal/d758"
  start_drupal gd4pf-d759  "$D869"  19212 "$ROOT/drupal/d759"
  start_drupal gd4pf-d869  "$D869"  19221 "$ROOT/drupal/d869"
  start_drupal gd4pf-d8610 "$D8610" 19222 "$ROOT/drupal/d8610"
  for p in 19211 19212; do
    echo "--- d7 :$p CHANGELOG: $(curl -s -m 10 "http://127.0.0.1:$p/CHANGELOG.txt" | sed -n '2p')"
  done
  for p in 19221 19222; do
    echo "--- d8 :$p $(docker exec "gd4pf-d${p#1922}" true 2>/dev/null; curl -s -o /dev/null -m 10 -w '%{http_code}' "http://127.0.0.1:$p/")"
  done
}

wave_stop(){
  for c in gd4pf-wp570 gd4pf-wp571 gd4pf-wp500 gd4pf-wp501 gd4pf-d758 gd4pf-d759 gd4pf-d869 gd4pf-d8610; do
    docker stop "$c" >/dev/null 2>&1 || true
  done
  docker stop "$DB" >/dev/null 2>&1 || true
  log "stopped gd4pf app containers + db"
}

case "${1:-all}" in
  wp) wave_wp ;;
  drupal) wave_drupal ;;
  stop) wave_stop ;;
  all) wave_wp; wave_drupal ;;
  *) echo "usage: $0 {wp|drupal|all|stop}" >&2; exit 2 ;;
esac
log "DONE ${1:-all}"
