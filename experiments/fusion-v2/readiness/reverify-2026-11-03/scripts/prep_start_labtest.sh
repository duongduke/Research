#!/usr/bin/env bash
# Prep P2.1 (labtest): start 14 exited app containers + 2 DB companions.
# No config/state edits. Every started container gets a post-start verification;
# Apache containers must pass the CGI gate (httpd -M) or are stopped again.
# Baseline (pre-start status + restart policy) is written to a snapshot file.
set -u
STAMP="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
SNAP=/tmp/rq-prep-labtest-snapshot.txt
APP=(b0-wp-8942-vuln b0-wp-8942-fixed b0-wp-29447-vuln b0-wp-29447-fixed \
     b0-wp-21661-vuln b0-wp-21661-fixed b3-wp-3440-vuln b3-wp-3440-fixed \
     b3-wp-2745-vuln b3-wp-2745-fixed brepl-wp-vuln brepl-wp-fixed \
     b1-httpd-2450 b1-httpd-2451)
DB=(b0-db brepl-db)
PORTS="b0-wp-8942-vuln:8111 b0-wp-8942-fixed:8112 b0-wp-29447-vuln:8121 b0-wp-29447-fixed:8122 b0-wp-21661-vuln:8131 b0-wp-21661-fixed:8132 b3-wp-3440-vuln:8731 b3-wp-3440-fixed:8732 b3-wp-2745-vuln:8721 b3-wp-2745-fixed:8722 brepl-wp-vuln:8611 brepl-wp-fixed:8612 b1-httpd-2450:8860 b1-httpd-2451:8861"

{
  echo "started_at_utc=$STAMP"
  for c in "${DB[@]}" "${APP[@]}"; do
    echo "pre|$c|$(docker inspect -f '{{.State.Status}}|{{.HostConfig.RestartPolicy.Name}}|{{.Config.Image}}' "$c")"
  done
} > "$SNAP"

echo "=== DB companions ==="
for c in "${DB[@]}"; do
  docker start "$c" >/dev/null && echo "started $c"
done
for i in $(seq 1 20); do
  ok=1
  for c in "${DB[@]}"; do
    docker exec "$c" sh -c 'mysqladmin ping -h127.0.0.1 -uroot -p"$MARIADB_ROOT_PASSWORD" --silent' >/dev/null 2>&1 || ok=0
  done
  [ "$ok" = 1 ] && { echo "db_ready_after=${i}s"; break; }
  sleep 1
done

echo "=== app containers ==="
fail=0
for entry in $PORTS; do
  c=${entry%%:*}; p=${entry##*:}
  docker start "$c" >/dev/null && echo "started $c"
  sleep 2
  if [ "$c" = b1-httpd-2450 ] || [ "$c" = b1-httpd-2451 ]; then
    if docker exec "$c" httpd -M 2>&1 | grep -E "cgi_module|cgid_module" >/dev/null; then
      echo "CGI_GATE=FAIL $c → stop"; docker stop "$c" >/dev/null; fail=1; continue
    fi
    echo "CGI_GATE=OK (NO_CGI_MODULE) $c"
  fi
  code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 8 "http://127.0.0.1:$p/")
  echo "http|$c|$p|$code"
  case "$code" in
    2*|3*|4*) : ;;
    *) echo "UNREACHABLE $c:$p → stop"; docker stop "$c" >/dev/null; fail=1 ;;
  esac
done

echo "=== post state ==="
for c in "${DB[@]}" "${APP[@]}"; do
  echo "post|$c|$(docker inspect -f '{{.State.Status}}' "$c")"
done
echo "=== loopback published ports for this batch ==="
ss -tlnp | grep -E ':(8111|8112|8121|8122|8131|8132|8731|8732|8721|8722|8611|8612|8860|8861)\b'
echo "gate_or_reach_fail=$fail"
echo "finished_at_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
