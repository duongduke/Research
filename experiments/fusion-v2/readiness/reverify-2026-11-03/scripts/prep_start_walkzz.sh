#!/usr/bin/env bash
# Prep P2.1 (walkzz): start the 3 Apache pilot containers, enforce the CGI gate
# (httpd -M must show NO cgi_module / cgid_module), verify loopback + header.
# Snapshot: config sha256 per container (mounted/baked httpd.conf) before start.
# Rollback: if the CGI gate fails, stop exactly the container that was started.
set -u
STAMP="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
SNAP=/tmp/rq-prep-walkzz-snapshot.txt
echo "started_at_utc=$STAMP" > "$SNAP"
changed=0
fail=0

for c in rq-c1-apache49-lab rq-c1-apache49 rq-c1-apache51; do
  echo "--- $c pre-start: $(docker inspect -f '{{.State.Status}}|{{.HostConfig.RestartPolicy.Name}}' "$c")" | tee -a "$SNAP"
  docker cp "$c:/usr/local/apache2/conf/httpd.conf" "/tmp/$c-httpd.conf.before" >/dev/null 2>&1
  echo "httpd_conf_sha_before=$(sha256sum "/tmp/$c-httpd.conf.before" | cut -d' ' -f1)" | tee -a "$SNAP"
done

for c in rq-c1-apache49-lab rq-c1-apache49 rq-c1-apache51; do
  echo "=== start $c"
  docker start "$c" >/dev/null && changed=1
  sleep 2
  mods=$(docker exec "$c" httpd -M 2>&1)
  echo "$mods" | grep -E "cgi_module|cgid_module" >/dev/null
  if [ $? -eq 0 ]; then
    echo "CGI_GATE=FAIL ($c) — stopping immediately"
    docker stop "$c" >/dev/null
    fail=1
  else
    echo "CGI_GATE=OK (NO_CGI_MODULE) modules=$(echo "$mods" | grep -c '^ ')"
  fi
done

echo "--- post-start state ---"
for c in rq-c1-apache49-lab rq-c1-apache49 rq-c1-apache51; do
  echo "$c $(docker inspect -f '{{.State.Status}}|{{.HostConfig.RestartPolicy.Name}}' "$c")"
  docker cp "$c:/usr/local/apache2/conf/httpd.conf" "/tmp/$c-httpd.conf.after" >/dev/null 2>&1
  echo "httpd_conf_sha_after=$(sha256sum "/tmp/$c-httpd.conf.after" | cut -d' ' -f1)"
done

echo "--- loopback listeners (published) ---"
ss -tlnp | grep -E ':(8081|8082|8083)\b'

echo "--- HTTP check (loopback) ---"
for p in 8083 8081 8082; do
  echo "port $p: $(curl -s -o /dev/null -w '%{http_code}' --max-time 5 http://127.0.0.1:$p/) server=$(curl -sI --max-time 5 http://127.0.0.1:$p/ | tr -d '\r' | awk -F': ' 'tolower($1)=="server"{print $2}')"
done
echo "changed_containers=$changed gate_fail=$fail"
echo "finished_at_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)" | tee -a "$SNAP"
