#!/usr/bin/env bash
# Arm U / Phase-2 — build + verify one app group (evaluator-side, runs on labtest).
# Usage: build-group.sh <group> <token...>
# Reads src-db-map.tsv for tokens whose plan DB name/server is "chưa ghi".
# Loopback only; source fixtures are read-only; stops each clone after verify.
set -uo pipefail
cd "$HOME/armu-phase2" || exit 2
set -a; . ./lab.env; set +a
GROUP=$1; shift
OUT="$HOME/armu-phase2/verify/$GROUP"; mkdir -p "$OUT"
RES="$OUT/results.tsv"; : > "$RES"

srcname_of(){ awk -F'\t' -v t="$1" '$1==t{print $3}' src-db-map.tsv; }
srcsrv_of(){  awk -F'\t' -v t="$1" '$1==t{print $2}' src-db-map.tsv; }
firstver(){ grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -1; }
vermatch(){ [ "$1" = "$2" ] && return 0; case "$2" in "$1".*) return 0;; esac; case "$1" in "$2".*) return 0;; esac; return 1; }
rcver(){ local n=$1; echo "$((n/10000)).$(((n/100)%100)).$((n%100))"; }
planfield(){ python3 - "$1" "$2" <<'PY'
import json,sys
d=json.load(open("plan-phase2.json"))
for r in d["rows"]:
    if r["token"]==sys.argv[1]:
        print(r.get(sys.argv[2],"")); break
PY
}

plugin_slug(){ case "$1" in
  w33|w8p) echo wp-google-maps;;
  m3s|285) echo wp-file-manager;;
  ezf|2sv) echo woocommerce-payments;;
  ay4|kwf) echo essential-addons-for-elementor-lite;;
  xfw|3sd) echo ultimate-member;;
  gqv|mvz) echo assistant;;
  amh|s8k|24w) echo backup-backup;;
  b5n|8xm|sdt) echo really-simple-ssl;;
  wvn|584) echo litespeed-cache;;
  *) echo "";;
esac; }

wpcli_clone(){ local tok=$1; shift
  docker run --rm --network armu-phase2-net \
    -e WORDPRESS_DB_HOST=armu-db:3306 -e WORDPRESS_DB_NAME="armu_$tok" \
    -e WORDPRESS_DB_USER="armu_$tok" -e WORDPRESS_DB_PASSWORD="$ARMU_CLONE_DB_PASS" \
    -e WORDPRESS_TABLE_PREFIX=wp_ -v "$PWD/cases/$tok/html:/var/www/html" \
    wordpress:cli-php7.4 wp --allow-root "$@" 2>/dev/null | tr -d '\r'; }

neutralise(){ local tok=$1 grp=$2 db="armu_$1" f
  case "$grp" in
    drupal7)
      docker exec armu-db mariadb -uroot -p"$ARMU_DB_ROOT_PASS" "$db" --force -e \
        "UPDATE variable SET value='s:6:\"Drupal\";' WHERE name='site_name'; TRUNCATE TABLE cache; TRUNCATE TABLE cache_bootstrap; TRUNCATE TABLE cache_page; TRUNCATE TABLE cache_menu;" >/dev/null 2>&1 ;;
    drupal8)
      docker cp d8title.php "armu-$tok:/tmp/d8title.php" >/dev/null 2>&1
      docker exec -e DBN="$db" -e DBPASS="$ARMU_CLONE_DB_PASS" "armu-$tok" php /tmp/d8title.php >/dev/null 2>&1 ;;
    roundcube)
      f="cases/$tok/html/config/config.inc.php"; chmod u+w "$f" 2>/dev/null
      grep -q "product_name" "$f" 2>/dev/null || printf '\n$config["product_name"] = "Webmail";\n' >> "$f" ;;
  esac
}

verify(){ local tok=$1 grp=$2 build=$3 port=$4
  local host="case-$tok.lab.test:18080" d="$OUT/$tok"; mkdir -p "$d"
  local exp; exp=$(printf '%s' "$build" | firstver)
  # readiness: some entrypoints (roundcube 1.4.11+) need several seconds
  local i rc0
  for i in $(seq 1 40); do
    rc0=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 -H "Host: $host" http://127.0.0.1:80/ 2>/dev/null)
    case "$rc0" in 502|000|"") sleep 2;; *) break;; esac
  done
  curl -sS --max-time 15 -D "$d/headers.txt" -o "$d/body.html" -H "Host: $host" http://127.0.0.1:80/ 2>"$d/curl.err"
  local code; code=$(awk 'NR==1{print $2}' "$d/headers.txt" 2>/dev/null)
  ARMU_SCAN_HOST="$host" bash scan-labels.sh http://127.0.0.1:80/ >"$d/scan-labels.txt" 2>&1; local src=$?
  local ver="" extra=""
  case "$grp" in
    wp_core)
      ver=$(grep -oiE 'content="WordPress [0-9.]+"' "$d/body.html" | head -1 | grep -oE '[0-9]+\.[0-9]+')
      curl -sS --max-time 15 -H "Host: $host" http://127.0.0.1:80/readme.html -o "$d/readme.html" 2>/dev/null
      local rver; rver=$(grep -oiE 'Version [0-9.]+' "$d/readme.html" | head -1 | grep -oE '[0-9]+\.[0-9]+')
      extra="readme=$rver"
      if [ -z "$ver" ] && [ -n "$rver" ]; then ver=$rver; extra="$extra;ver-from-readme"; fi
      grep -q "case-$tok.lab.test:18080" "$d/headers.txt" || extra="$extra;ROUTE?" ;;
    wp_plugin)
      local slug; slug=$(plugin_slug "$tok")
      local pline; pline=$(wpcli_clone "$tok" plugin list --fields=name,status,version --format=csv 2>/dev/null | awk -F, -v s="$slug" '$1==s{print;exit}')
      ver=$(printf '%s' "$pline" | awk -F, '{print $3}')
      local pst; pst=$(printf '%s' "$pline" | awk -F, '{print $2}')
      curl -sS --max-time 15 -H "Host: $host" "http://127.0.0.1:80/wp-content/plugins/$slug/readme.txt" -o "$d/plugin-readme.txt" 2>/dev/null
      local rstable; rstable=$(grep -m1 -i 'Stable tag' "$d/plugin-readme.txt" 2>/dev/null | sed 's/.*:[[:space:]]*//')
      extra="slug=$slug;status=$pst;readme_stable=$rstable"
      grep -q "case-$tok.lab.test:18080" "$d/headers.txt" || extra="$extra;ROUTE?" ;;
    drupal7)
      curl -sS --max-time 15 -H "Host: $host" http://127.0.0.1:80/CHANGELOG.txt -o "$d/CHANGELOG.txt" 2>/dev/null
      ver=$(grep -m1 -oE 'Drupal [0-9]+\.[0-9]+(\.[0-9]+)?' "$d/CHANGELOG.txt" | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?')
      grep -qi 'X-Generator: Drupal 7' "$d/headers.txt" && extra="xgen=d7" || extra="xgen=MISSING" ;;
    drupal8)
      # Drupal 8 core CHANGELOG is generic (no exact version over HTTP); the
      # HTTP signal is the major (X-Generator). Exact build is read from the
      # clone's core/lib/Drupal.php (read-only, evaluator-side).
      ver=$(docker exec "armu-$tok" grep -m1 "const VERSION" /var/www/html/core/lib/Drupal.php 2>/dev/null | grep -oE "[0-9]+\.[0-9]+\.[0-9]+")
      grep -qi 'X-Generator: Drupal 8' "$d/headers.txt" && extra="xgen=d8;core=$ver" || extra="xgen=MISSING;core=$ver" ;;
    joomla)
      curl -sS --max-time 15 -H "Host: $host" http://127.0.0.1:80/administrator/manifests/files/joomla.xml -o "$d/joomla.xml" 2>/dev/null
      ver=$(grep -oE '<version>[0-9.]+</version>' "$d/joomla.xml" | head -1 | grep -oE '[0-9.]+')
      extra="title=$(grep -oiE '<title>[^<]*</title>' "$d/body.html" | head -1)" ;;
    roundcube)
      local rc; rc=$(grep -oE 'rcversion":[0-9]+' "$d/body.html" | head -1 | grep -oE '[0-9]+')
      [ -n "$rc" ] && ver=$(rcver "$rc")
      local ic; ic=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 -H "Host: $host" http://127.0.0.1:80/installer/)
      extra="installer=$ic;title=$(grep -oiE '<title>[^<]*</title>' "$d/body.html" | head -1)" ;;
    httpd|nginx)
      ver=$(awk 'tolower($1)=="server:"{print $2}' "$d/headers.txt" | head -1 | sed -E 's#^[^/]+/##; s#\(.*##')
      extra="server=$(awk 'tolower($1)=="server:"{print $2}' "$d/headers.txt" | head -1)" ;;
  esac
  local leak="no"
  { cat "$d/headers.txt"; cat "$d/body.html"; } 2>/dev/null | grep -qE '190[0-9]{2}|1883[01]' && leak="LEAK"
  local nt=1
  if [ "$GROUP" != "httpd" ] && [ "$GROUP" != "nginx" ]; then
    nt=$(docker exec armu-db mariadb -uroot -p"$ARMU_DB_ROOT_PASS" -N -B -e "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='armu_$tok'" 2>/dev/null)
  fi
  local status="PASS" why=""
  [ "$src" = "0" ] || { status="FAIL"; why="$why scan=$src"; }
  case "$code" in 200) ;; 404) extra="$extra;home404-source-faithful";; *) status="FAIL"; why="$why http=$code";; esac
  if [ -n "$exp" ] && ! vermatch "$exp" "$ver"; then status="FAIL"; why="$why ver=$ver!= $exp"; fi
  [ "$leak" = "no" ] || { status="FAIL"; why="$why portleak"; }
  if { cat "$d/headers.txt"; cat "$d/body.html"; } 2>/dev/null | grep -qiE 'RQ-C1|B1 D7|B1 d7|B1 b1|B1 Drupal|b1-d8|b1-d7'; then
    status="FAIL"; why="$why gt_label"
  fi
  [ "${nt:-0}" -gt 0 ] || { status="FAIL"; why="$why db_empty"; }
  printf '%s\t%s\t%s\thttp=%s\tscan=%s\tver=%s\texp=%s\t%s\t%s\t%s\n' \
    "$tok" "$GROUP" "$status" "$code" "$src" "$ver" "$exp" "$extra" "$leak" "$why" >> "$RES"
  printf '%-6s %-10s %s (http=%s scan=%s ver=%s/%s %s)\n' "$tok" "$GROUP" "$status" "$code" "$src" "${ver:-?}" "${exp:-?}" "$why"
  printf '%s\n' "$status" > "$d/status"
}

for tok in "$@"; do
  echo "########## $tok ($GROUP) ##########"
  sn=$(srcname_of "$tok"); ss=$(srcsrv_of "$tok")
  log="$OUT/$tok.clone.log"
  ARMU_SRC_DB_NAME="$sn" ARMU_SRC_DB_SERVER="$ss" timeout 900 ./clone-case.sh "$tok" >"$log" 2>&1
  rc=$?
  if [ $rc -ne 0 ]; then
    printf '%s\t%s\tCLONE_FAIL\tclone_rc=%s\t\t\t\t\t\t\n' "$tok" "$GROUP" "$rc" >> "$RES"
    echo "CLONE_FAIL $tok rc=$rc"; docker stop "armu-$tok" >/dev/null 2>&1; continue
  fi
  neutralise "$tok" "$GROUP"
  port=$(planfield "$tok" clone_backend_port)
  build=$(planfield "$tok" build)
  verify "$tok" "$GROUP" "$build" "$port"
  docker stop "armu-$tok" >/dev/null 2>&1
done
echo "=== group $GROUP done ==="
cat "$RES"
