#!/bin/bash
# Arm S ST phase — start the exact stopped Apache containers, read runtime version/config,
# then stop exactly the IDs this run started. Loopback check before/after.
# usage: st_run.sh <outdir> <container> [<container> ...]
set -u
R="$1"; shift
ts() { date -u +%Y%m%dT%H%M%SZ; }
utc() { date -u +%Y-%m-%dT%H:%M:%SZ; }
rec() { # rec <key> <container|HOST> <cmd>
  local key="$1" ctr="$2" cmd="$3" t d
  t=$(ts); d="$R/records/${key}__${t}"; mkdir -p "$d"
  echo "$(utc)" > "$d/utc_start.txt"
  { echo "target=$ctr"; echo "argv=$cmd"; } > "$d/cmd.txt"
  if [ "$ctr" = HOST ]; then bash -lc "$cmd" > "$d/stdout.txt" 2> "$d/stderr.txt"; rc=$?;
  else docker exec "$ctr" sh -c "$cmd" > "$d/stdout.txt" 2> "$d/stderr.txt"; rc=$?; fi
  echo "$rc" > "$d/rc.txt"; echo "$(utc)" > "$d/utc_end.txt"
  echo "  $key rc=$rc"
}
mkdir -p "$R/records"
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
echo "phase=ST host=$(hostname) start=$(utc)" > "$R/prep/ST-$STAMP.txt"
echo "== ss before"; ss -tlnp 2>/dev/null | sed 's/  */ /g' >> "$R/prep/ST-$STAMP.txt"
rec "ST_before__ss__standalone" HOST "ss -tlnp"

for c in "$@"; do
  echo "== $c"
  before=$(docker inspect -f '{{.State.Status}}' "$c")
  echo "state_before:$c:$before" >> "$R/prep/ST-$STAMP.txt"
  rec "ST_before__inspect__$c" HOST "docker inspect -f '{{.Id}}|{{.Image}}|{{.State.Status}}|{{json .Mounts}}|{{json .NetworkSettings.Ports}}' $c"
  # CGI gate before any start: read the loaded config file from the stopped container
  rec "ST_before__cgi_gate__$c" HOST "docker cp $c:/usr/local/apache2/conf/httpd.conf - | grep -inE 'cgi|ScriptAlias|LoadModule.*cgi' || echo NO_CGI_DIRECTIVES; docker inspect -f '{{json .NetworkSettings.Ports}}' $c"
done

for c in "$@"; do
  before=$(docker inspect -f '{{.State.Status}}' "$c")
  if [ "$before" != "running" ]; then
    echo "starting $c"; docker start "$c" >/dev/null
    echo "started:$c" >> "$R/prep/ST-$STAMP.txt"
  else
    echo "already running (not started by run): $c"
    echo "already_running:$c" >> "$R/prep/ST-$STAMP.txt"
  fi
done
sleep 3

echo "== ss after start"; ss -tlnp 2>/dev/null | sed 's/  */ /g' >> "$R/prep/ST-$STAMP.txt"
rec "ST_after_start__ss__standalone" HOST "ss -tlnp"

for c in "$@"; do
  echo "== reads $c"
  rec "ST_read__httpd_v__$c" "$c" "httpd -v"
  rec "ST_read__httpd_V__$c" "$c" "httpd -V"
  rec "ST_read__exe__$c" "$c" "ps -o pid,comm -p 1; readlink -f /proc/1/exe; sha256sum /usr/local/apache2/bin/httpd"
  rec "ST_read__httpd_t__$c" "$c" "httpd -t"
  rec "ST_read__httpd_M_cgi__$c" "$c" "httpd -M | grep -i cgi || echo NO_CGI_MODULE"
  rec "ST_read__httpd_conf__$c" "$c" "cat /usr/local/apache2/conf/httpd.conf"
  rec "ST_read__dirroot__$c" "$c" "grep -n -B1 -A4 '<Directory />' /usr/local/apache2/conf/httpd.conf"
done

# marker outside docroot (41773 weakened only; harmless file of the lab fixture)
if printf '%s\n' "$@" | grep -q 'rq-c1-apache49-lab'; then
  rec "ST_read__outside_docroot_file__rq-c1-apache49-lab" rq-c1-apache49-lab "ls -l /usr/local/apache2/lab-marker.txt; sha256sum /usr/local/apache2/lab-marker.txt; readlink -f /usr/local/apache2/htdocs"
fi

# ---- finally: stop exactly the containers this run started ----
for c in "$@"; do
  if grep -qx "started:$c" "$R/prep/ST-$STAMP.txt"; then
    echo "stopping $c (started by this run)"; docker stop "$c" >/dev/null
    echo "stopped:$c:$(docker inspect -f '{{.State.Status}}' $c)" >> "$R/prep/ST-$STAMP.txt"
  fi
done
echo "== final states" >> "$R/prep/ST-$STAMP.txt"
for c in "$@"; do echo "$c:$(docker inspect -f '{{.State.Status}}' $c)" >> "$R/prep/ST-$STAMP.txt"; done
rec "ST_after_stop__ss__standalone" HOST "ss -tlnp"
rec "ST_after_stop__states__standalone" HOST "for c in $*; do echo \"\$c:\$(docker inspect -f '{{.State.Status}}' \$c)\"; done"
echo "DONE ST"
