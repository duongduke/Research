#!/usr/bin/env bash
# v12-b2.sh — D-050 V12 scans for CVE-2019-10692 / CVE-2021-24917 (batch-2 pair).
# Runs ON the lab VM (labtest@192.168.153.141), loopback only.
#
# Scope: D-050 (2026-10-28) — restore the declared plugin state (both target plugins
# ACTIVE, as the labelled cases require), scan the stock pinned template per case,
# validate the state before every scan, restore the pre-run state afterwards.
#
# Frozen scanner: nuclei v3.11.1 binary c4958814…, templates commit ecfecad2…,
# flags -jsonl -nc -duc -ni -nh -timeout 10 -retries 1 -rl 5 -stats=false.
# Evidence-recording addition (allowed by D-050 §4, changes no request):
#   -sresp -srd <case>/rr   (store every request/response pair nuclei sends)
#
# Output: $OUT/<case_id>/{cmd.txt,nuclei.jsonl,nuclei.log,rc.txt,apache-access.log,
#         rr/, _state-before.txt,_state-after.txt,case-meta.txt}
set -uo pipefail

BASE="${BASE:-$HOME/nuclei-pinned}"
TPL_SHA="ecfecad2dec6d5d0ea506b8a3329f0e5a0f792f5"
TPL="$BASE/nuclei-templates-$TPL_SHA"
NUCLEI="$BASE/nuclei"
OUT="${OUT:-$HOME/nuclei-v12/scans}"

W2V() { docker run --rm --network b2-net -v /home/labtest/batch2-lab/wordpress/v:/var/www/html \
  -e WORDPRESS_DB_HOST=b2-db:3306 -e WORDPRESS_DB_NAME=wp_b2_v -e WORDPRESS_DB_USER=labuser \
  -e WORDPRESS_DB_PASSWORD=labpass wordpress:cli-php7.4 wp --allow-root --path=/var/www/html "$@"; }
W2F() { docker run --rm --network b2-net -v /home/labtest/batch2-lab/wordpress/f:/var/www/html \
  -e WORDPRESS_DB_HOST=b2-db:3306 -e WORDPRESS_DB_NAME=wp_b2_f -e WORDPRESS_DB_USER=labuser \
  -e WORDPRESS_DB_PASSWORD=labpass wordpress:cli-php7.4 wp --allow-root --path=/var/www/html "$@"; }

case "$1" in
  up)
    mkdir -p "$OUT"
    # snapshot the exact pre-change state for the restore proof
    W2V option get active_plugins --format=json > "$OUT/_b2-v-active_plugins-before.json"
    W2F option get active_plugins --format=json > "$OUT/_b2-f-active_plugins-before.json"
    W2V option get whl_page > "$OUT/_b2-v-whl_page-before.txt"
    W2F option get whl_page > "$OUT/_b2-f-whl_page-before.txt"
    docker exec b2-db sh -c "mysql -ulabuser -plabpass -N -e 'show tables' wp_b2_v" 2>/dev/null | paste -sd, - > "$OUT/_b2-v-tables-before.txt"
    docker exec b2-db sh -c "mysql -ulabuser -plabpass -N -e 'show tables' wp_b2_f" 2>/dev/null | paste -sd, - > "$OUT/_b2-f-tables-before.txt"
    W2V user list --field=user_login > "$OUT/_b2-v-users-before.txt"
    W2F user list --field=user_login > "$OUT/_b2-f-users-before.txt"

    echo "[up] activating wp-google-maps + wps-hide-login on b2-wp-v and b2-wp-f"
    W2V plugin activate wp-google-maps wps-hide-login
    W2F plugin activate wp-google-maps wps-hide-login
    ;;

  validate)
    # $2 = case_id, $3 = which (v|f), $4 = expected plugin, $5 = expected version
    case_id="$2"; which="$3"; plugin="$4"; want="$5"
    d="$OUT/$case_id"; mkdir -p "$d"
    if [ "$which" = v ]; then WP=W2V; port=8830; c=b2-wp-v; else WP=W2F; port=8831; c=b2-wp-f; fi
    got_ver=$($WP plugin get "$plugin" --field=version 2>/dev/null)
    got_status=$($WP plugin get "$plugin" --field=status 2>/dev/null)
    whl=$($WP option get whl_page 2>/dev/null)
    ok=1
    [ "$got_ver" = "$want" ] || ok=0
    [ "$got_status" = active ] || ok=0
    if [ "$plugin" = wps-hide-login ]; then [ "$whl" = rqsecret ] || ok=0; fi
    docker exec "$c" sh -c "test -f /var/www/html/wp-content/plugins/$plugin/readme.txt" || ok=0
    echo "== case: $case_id (CVE-2019-10692 / CVE-2021-24917 family) =="
    echo "container: $c   target: http://127.0.0.1:$port"
    echo "plugin: $plugin   version: $got_ver (declared $want)   status: $got_status"
    echo "option whl_page: $whl (declared rqsecret for wps-hide-login)"
    echo "plugin readme.txt present: $(docker exec "$c" sh -c "test -f /var/www/html/wp-content/plugins/$plugin/readme.txt && echo yes || echo no")"
    echo "active_plugins: $($WP option get active_plugins --format=json)"
    echo "-- HTTP observations (state evidence, not scanner input) --"
    echo -n "GET /wp-login.php -> "; curl -s -o /dev/null -w '%{http_code} %{redirect_url}\n' "http://127.0.0.1:$port/wp-login.php"
    echo -n "GET /?rest_route=/wpgmza/v1/markers&filter=%7b%7d -> "; curl -s -o /dev/null -w '%{http_code} %{content_type} %{size_download}B\n' "http://127.0.0.1:$port/?rest_route=/wpgmza/v1/markers&filter=%7b%7d"
    echo -n "GET /wp-content/plugins/$plugin/readme.txt -> "; curl -s -o /dev/null -w '%{http_code} %{size_download}B\n' "http://127.0.0.1:$port/wp-content/plugins/$plugin/readme.txt"
    if [ "$ok" = 1 ]; then echo "STATE_VALID: true"; else echo "STATE_VALID: false"; fi
    [ "$ok" = 1 ]
    ;;

  scan)
    # $2 = case_id, $3 = template path (rel to snapshot), $4 = port, $5 = container
    case_id="$2"; tpl_rel="$3"; port="$4"; c="$5"
    d="$OUT/$case_id"; mkdir -p "$d"
    url="http://127.0.0.1:$port"
    {
      echo "case_id: $case_id"
      echo "target: $url"
      echo "container: $c"
      echo "template_rel: $tpl_rel"
      echo "template_sha256: $(sha256sum "$TPL/$tpl_rel" | cut -d' ' -f1)"
      echo "nuclei_binary_sha256: $(sha256sum "$NUCLEI" | cut -d' ' -f1)"
      echo "templates_commit: $TPL_SHA"
      echo "scan_utc: $(date -u +%FT%TZ)"
    } > "$d/case-meta.txt"
    before=$(docker logs "$c" 2>&1 | wc -l)
    printf '%s -u %s -t %s -jsonl -o %s -nc -duc -ni -nh -timeout 10 -retries 1 -rl 5 -stats=false -sresp -srd %s\n' \
      "$NUCLEI" "$url" "$TPL/$tpl_rel" "$d/nuclei.jsonl" "$d/rr" > "$d/cmd.txt"
    "$NUCLEI" -u "$url" -t "$TPL/$tpl_rel" \
        -jsonl -o "$d/nuclei.jsonl" \
        -nc -duc -ni -nh \
        -timeout 10 -retries 1 -rl 5 \
        -stats=false \
        -sresp -srd "$d/rr" \
        </dev/null > "$d/nuclei.log" 2>&1
    echo $? > "$d/rc.txt"
    docker logs "$c" 2>&1 | tail -n +$((before+1)) > "$d/apache-access.log"
    echo "[scan] $case_id rc=$(cat "$d/rc.txt") jsonl_lines=$(wc -l < "$d/nuclei.jsonl" 2>/dev/null || echo 0) rr_files=$(find "$d/rr" -type f 2>/dev/null | wc -l)"
    ;;

  after)
    # $2 = case_id, $3 = container : record state AFTER the scan (must be unchanged)
    case_id="$2"; c="$3"; d="$OUT/$case_id"
    {
      echo "== state after scan: $case_id ($(date -u +%FT%TZ)) =="
      echo "docker: $(docker ps --filter name="^${c}$" --format '{{.Status}}')"
      echo "marker/users/files:"
      if [ "${c#b2-wp}" != "$c" ]; then
        if [ "${c##*-}" = v ]; then W2V plugin list --fields=name,status,version; W2V user list --field=user_login; else W2F plugin list --fields=name,status,version; W2F user list --field=user_login; fi
      fi
    } > "$d/_state-after.txt" 2>&1
    ;;

  down)
    echo "[down] deactivating wp-google-maps + wps-hide-login"
    W2V plugin deactivate wp-google-maps wps-hide-login
    W2F plugin deactivate wp-google-maps wps-hide-login
    W2V option get active_plugins --format=json > "$OUT/_b2-v-active_plugins-after.json"
    W2F option get active_plugins --format=json > "$OUT/_b2-f-active_plugins-after.json"
    W2V option get whl_page > "$OUT/_b2-v-whl_page-after.txt"
    W2F option get whl_page > "$OUT/_b2-f-whl_page-after.txt"
    docker exec b2-db sh -c "mysql -ulabuser -plabpass -N -e 'show tables' wp_b2_v" 2>/dev/null | paste -sd, - > "$OUT/_b2-v-tables-after.txt"
    docker exec b2-db sh -c "mysql -ulabuser -plabpass -N -e 'show tables' wp_b2_f" 2>/dev/null | paste -sd, - > "$OUT/_b2-f-tables-after.txt"
    W2V user list --field=user_login > "$OUT/_b2-v-users-after.txt"
    W2F user list --field=user_login > "$OUT/_b2-f-users-after.txt"
    for x in v f; do
      echo -n "b2-$x active_plugins restored: "; cmp -s "$OUT/_b2-$x-active_plugins-before.json" "$OUT/_b2-$x-active_plugins-after.json" && echo YES || echo "NO (diff below)"
      diff "$OUT/_b2-$x-active_plugins-before.json" "$OUT/_b2-$x-active_plugins-after.json" || true
      echo -n "b2-$x whl_page restored: "; cmp -s "$OUT/_b2-$x-whl_page-before.txt" "$OUT/_b2-$x-whl_page-after.txt" && echo YES || echo NO
      echo -n "b2-$x tables restored: "; cmp -s "$OUT/_b2-$x-tables-before.txt" "$OUT/_b2-$x-tables-after.txt" && echo YES || echo "NO (diff below)"
      diff <(tr ',' '\n' < "$OUT/_b2-$x-tables-before.txt") <(tr ',' '\n' < "$OUT/_b2-$x-tables-after.txt") || true
      echo -n "b2-$x users restored: "; cmp -s "$OUT/_b2-$x-users-before.txt" "$OUT/_b2-$x-users-after.txt" && echo YES || echo NO
    done
    ;;

  *) echo "usage: $0 up|validate|scan|after|down" >&2; exit 2 ;;
esac
