#!/usr/bin/env bash
# Build ONE CVE-2021-41773 httpd clone on labtest from a staged walkzz tree.
#
#   build-41773.sh <token> <stage_dir> <source_container> <source_image_id> <port> <marker|none>
#
# Why this wrapper: clone-case.sh is the orchestrator for tree/env/container
# creation (and the 190xx port allocation), but it does not mount a case's
# httpd.conf or an out-of-docroot marker. This script re-creates the container
# afterwards with the EXACT source config (read-only) and, for the weakened
# case, the lab-marker.txt at the same absolute path as the source.
#
# Read-only guarantees: the staged tree is a copy pulled from the source
# container with `docker cp` on walkzz; nothing here writes to walkzz.
set -uo pipefail
cd "$HOME/armu-phase2" || exit 2

tok=$1; stage=$2; src=$3; srcimg=$4; port=$5; marker=$6
OUT="$HOME/armu-phase2/verify-41773/$tok"; mkdir -p "$OUT"
log="$OUT/clone.log"
host="case-$tok.lab.test:18080"

echo "== build $tok (source $src @ $srcimg, port 127.0.0.1:$port, marker=$marker) =="

# 0. drop a previous clone of THIS token only (never another case)
docker rm -f "armu-$tok" >/dev/null 2>&1 || true

# 1. orchestrator: copy tree, write env, start container, ingress probe
#    ARMU_SRC_TREE must be the DOCROOT itself (the stage dir also holds the
#    config, so pass $stage/htdocs).
ARMU_SRC_TREE="$stage/htdocs" ARMU_CLONE_IMAGE="$srcimg" \
  timeout 600 ./clone-case.sh "$tok" --force >"$log" 2>&1
rc=$?
echo "clone-case.sh rc=$rc"
[ $rc -eq 0 ] || { echo "CLONE_FAIL $tok"; tail -20 "$log"; exit 1; }

# 2. preserve the exact source config (read-only mount)
cp -a "$stage/httpd.conf" "cases/$tok/httpd.conf" || exit 1

# 3. re-create the container with the config (+ marker) mounted exactly
docker rm -f "armu-$tok" >/dev/null 2>&1
extra=()
if [ "$marker" != "none" ]; then
  msrc="$stage/lab-marker.txt"
  [ -f "$msrc" ] || msrc="$(dirname "$stage")/lab-marker.txt"
  cp -a "$msrc" "cases/$tok/lab-marker.txt" || exit 1
  extra=(-v "$PWD/cases/$tok/lab-marker.txt:/usr/local/apache2/lab-marker.txt:ro")
fi
docker run -d --name "armu-$tok" --network armu-phase2-net --restart unless-stopped \
  -p "127.0.0.1:${port}:80" \
  -v "$PWD/cases/$tok/html:/usr/local/apache2/htdocs" \
  -v "$PWD/cases/$tok/httpd.conf:/usr/local/apache2/conf/httpd.conf:ro" \
  "${extra[@]}" \
  "$srcimg" >/dev/null || exit 1
sleep 3

# 4. record image / config / cgi / marker state (container-side truth)
{
  echo "token=$tok"
  echo "source_container=$src"
  echo "source_image_id=$srcimg"
  echo "clone_image_id=$(docker inspect "armu-$tok" --format '{{.Image}}')"
  echo "clone_image_config=$(docker inspect "armu-$tok" --format '{{.Config.Image}}')"
  echo "ports=$(docker inspect "armu-$tok" --format '{{json .HostConfig.PortBindings}}')"
  echo "mounts=$(docker inspect "armu-$tok" --format '{{json .Mounts}}')"
  echo "conf_sha256=$(docker exec "armu-$tok" sha256sum /usr/local/apache2/conf/httpd.conf | awk '{print $1}')"
  echo "docroot_sha256=$(docker exec "armu-$tok" sh -c 'cd /usr/local/apache2/htdocs && sha256sum index.html' | awk '{print $1}')"
  echo "docroot_listing=$(docker exec "armu-$tok" sh -c 'ls -A /usr/local/apache2/htdocs' | tr '\n' ' ')"
  echo "cgi_grep_count=$(docker exec "armu-$tok" httpd -M 2>/dev/null | grep -ci cgi || true)"
  echo "directory_root_rule=$(docker exec "armu-$tok" sh -c 'awk "/<Directory \\/>/{f=1} f&&/Require/{print;exit}" /usr/local/apache2/conf/httpd.conf')"
  echo "alias_lab=$(docker exec "armu-$tok" grep -c '^Alias /lab/' /usr/local/apache2/conf/httpd.conf || true)"
  if docker exec "armu-$tok" test -f /usr/local/apache2/lab-marker.txt; then
    echo "marker=present"
    echo "marker_sha256=$(docker exec "armu-$tok" sha256sum /usr/local/apache2/lab-marker.txt | awk '{print $1}')"
    echo "marker_stat=$(docker exec "armu-$tok" stat -c '%A %U:%G %s' /usr/local/apache2/lab-marker.txt)"
    echo "marker_body=$(docker exec "armu-$tok" cat /usr/local/apache2/lab-marker.txt)"
  else
    echo "marker=absent"
  fi
  echo "docroot_has_marker=$(docker exec "armu-$tok" test -f /usr/local/apache2/htdocs/lab-marker.txt && echo yes || echo no)"
} >"$OUT/state.txt"

docker exec "armu-$tok" httpd -M >"$OUT/httpd-M.txt" 2>&1
docker exec "armu-$tok" httpd -v >"$OUT/httpd-v.txt" 2>&1
docker exec "armu-$tok" sha256sum /usr/local/apache2/conf/httpd.conf >"$OUT/conf.sha256" 2>&1

# 5. direct-on-clone probe
curl -sS --max-time 10 -D "$OUT/direct.headers" -o "$OUT/direct.body" \
  "http://127.0.0.1:$port/" 2>"$OUT/direct.err"

# 6. through-ingress probe (from labtest loopback :80)
curl -sS --max-time 10 -D "$OUT/ingress.headers" -o "$OUT/ingress.body" \
  -H "Host: $host" "http://127.0.0.1:80/" 2>"$OUT/ingress.err"

echo "-- state --"; cat "$OUT/state.txt"
echo "-- direct  $(awk 'NR==1{print $2}' "$OUT/direct.headers")  --"
echo "-- ingress $(awk 'NR==1{print $2}' "$OUT/ingress.headers") --"
echo "== build done: $tok (container left RUNNING) =="
