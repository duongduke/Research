#!/usr/bin/env bash
# Build the two CVE-2021-42013 httpd clones (labtest, no DB) with the source's
# bind-mounted httpd.conf and out-of-docroot rq-c1-marker.txt preserved.
# Usage: build-httpd.sh <token> <source_container> <source_conf> <port>
set -uo pipefail
cd "$HOME/armu-phase2" || exit 2
set -a; . ./lab.env; set +a
tok=$1; src=$2; conf=$3; port=$4
grp=httpd
OUT="$HOME/armu-phase2/verify/$grp"; mkdir -p "$OUT"
RES="$OUT/results.tsv"; touch "$RES"
host="case-$tok.lab.test:18080"; d="$OUT/$tok"; mkdir -p "$d"
build=$(python3 - "$tok" <<'PY'
import json,sys
d=json.load(open("plan-phase2.json"))
for r in d["rows"]:
    if r["token"]==sys.argv[1]: print(r.get("build","")); break
PY
)
exp=$(printf '%s' "$build" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
log="$OUT/$tok.clone.log"

echo "== clone $tok ($src) =="
timeout 600 ./clone-case.sh "$tok" >"$log" 2>&1 || { echo "CLONE_FAIL $tok"; tail -8 "$log"; exit 1; }

# Preserve the config + marker (read-only from source).
cp -a "$conf" "cases/$tok/httpd.conf"
docker cp "$src:/usr/local/apache2/rq-c1-marker.txt" "cases/$tok/rq-c1-marker.txt" >/dev/null 2>&1 || true
img=$(docker inspect "$src" --format '{{.Config.Image}}')
docker rm -f "armu-$tok" >/dev/null 2>&1
docker run -d --name "armu-$tok" --network armu-phase2-net --restart unless-stopped \
  -p "127.0.0.1:${port}:80" \
  -v "$PWD/cases/$tok/html:/usr/local/apache2/htdocs" \
  -v "$PWD/cases/$tok/httpd.conf:/usr/local/apache2/conf/httpd.conf:ro" \
  -v "$PWD/cases/$tok/rq-c1-marker.txt:/usr/local/apache2/rq-c1-marker.txt:ro" \
  "$img" >/dev/null
sleep 3

curl -sS --max-time 15 -D "$d/headers.txt" -o "$d/body.html" -H "Host: $host" http://127.0.0.1:80/ 2>"$d/curl.err"
code=$(awk 'NR==1{print $2}' "$d/headers.txt")
ARMU_SCAN_HOST="$host" bash scan-labels.sh http://127.0.0.1:80/ >"$d/scan-labels.txt" 2>&1; src_rc=$?
ver=$(awk 'tolower($1)=="server:"{print $2}' "$d/headers.txt" | head -1 | sed -E 's#^[^/]+/##; s#\(.*##')
server=$(awk 'tolower($1)=="server:"{print $2}' "$d/headers.txt" | head -1)
leak=no; { cat "$d/headers.txt"; cat "$d/body.html"; } | grep -qE '190[0-9]{2}|1883[01]' && leak=LEAK
marker=$(docker exec "armu-$tok" test -f /usr/local/apache2/rq-c1-marker.txt && echo present || echo MISSING)
confok=$(docker exec "armu-$tok" sh -c 'grep -q "Require all granted" /usr/local/apache2/conf/httpd.conf && echo weakened || echo default')
status=PASS; why=""
[ "$src_rc" = 0 ] || { status=FAIL; why="$why scan=$src_rc"; }
[ "$code" = 200 ] || { status=FAIL; why="$why http=$code"; }
[ "$ver" = "$exp" ] || { status=FAIL; why="$why ver=$ver!=$exp"; }
[ "$leak" = no ] || { status=FAIL; why="$why portleak"; }
[ "$marker" = present ] || { status=FAIL; why="$why marker=$marker"; }
[ "$confok" = weakened ] || { status=FAIL; why="$why conf=$confok"; }
printf '%s\t%s\t%s\thttp=%s\tscan=%s\tver=%s\texp=%s\tserver=%s;conf=%s;marker=%s\t%s\t%s\n' \
  "$tok" "$grp" "$status" "$code" "$src_rc" "$ver" "$exp" "$server" "$confok" "$marker" "$leak" "$why" >> "$RES"
echo "$tok $grp $status (http=$code scan=$src_rc ver=$ver/$exp conf=$confok marker=$marker $why)"
docker stop "armu-$tok" >/dev/null 2>&1
