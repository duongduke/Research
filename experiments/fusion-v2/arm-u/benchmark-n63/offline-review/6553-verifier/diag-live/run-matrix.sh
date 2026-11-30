#!/usr/bin/env bash
# D-081 diagnostic — run on the LAB VM (labtest), loopback only.
# Replays the exact D-080 benign recon request for CVE-2023-6553 on the 3 clones,
# over the backend-direct leg and the nginx-ingress leg, and records build/state
# before and after so the same fixture is proven.
#
# Not a scanner / benchmark / PoC: 8 benign POSTs total (6 matrix + 2 Accept-Encoding
# controls), empty body, fixed headers, no payload, no CGI, no file written on a clone.
#
# Usage:  bash run-matrix.sh /path/to/outdir      (probe_6553.py must sit next to it)
set -u

OUT="${1:?usage: run-matrix.sh <outdir>}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
mkdir -p "$OUT"

TOKENS="amh s8k 24w"
port_of() { case "$1" in amh) echo 19055;; s8k) echo 19056;; 24w) echo 19057;; esac; }

state() {   # $1 = tag (before|after)
  local tag="$1" t p
  echo "=== build+state $tag (UTC $(date -u +%Y-%m-%dT%H:%M:%SZ)) ==="
  docker ps --format '{{.Names}}\t{{.Status}}\t{{.Ports}}' \
    | grep -E '^armu-(amh|s8k|24w|db|ingress)' | sort
  for t in $TOKENS; do
    p="$(port_of "$t")"
    echo "--- $t (armu-$t, backend 127.0.0.1:$p) ---"
    echo -n "readme Stable tag: "
    curl -s -H "Host: 127.0.0.1" "http://127.0.0.1:$p/wp-content/plugins/backup-backup/readme.txt" \
      | grep -m1 'Stable tag' || echo "(no stable tag)"
    docker exec "armu-$t" sha256sum \
      /var/www/html/wp-content/plugins/backup-backup/includes/backup-heart.php
    local db usr pw
    db=$(docker inspect "armu-$t" --format '{{range .Config.Env}}{{println .}}{{end}}' | sed -n 's/^WORDPRESS_DB_NAME=//p')
    usr=$(docker inspect "armu-$t" --format '{{range .Config.Env}}{{println .}}{{end}}' | sed -n 's/^WORDPRESS_DB_USER=//p')
    pw=$(docker inspect "armu-$t" --format '{{range .Config.Env}}{{println .}}{{end}}' | sed -n 's/^WORDPRESS_DB_PASSWORD=//p')
    echo -n "wp_options.active_plugins: "
    docker exec armu-db mariadb -u"$usr" -p"$pw" -N -B "$db" \
      -e "SELECT option_value FROM wp_options WHERE option_name='active_plugins';" 2>/dev/null
    echo -n "siteurl/home: "
    docker exec armu-db mariadb -u"$usr" -p"$pw" -N -B "$db" \
      -e "SELECT CONCAT(option_name,'=',option_value) FROM wp_options WHERE option_name IN ('siteurl','home');" \
      2>/dev/null | tr '\n' ' '
    echo
  done
  echo
}

one() {   # $1 label  $2 connect  $3 host-header  $4 accept-encoding  $5 note
  echo ">>> $1  connect=$2  Host=$3  Accept-Encoding=$4"
  python3 "$HERE/probe_6553.py" --label "$1" --connect "$2" --host-header "$3" \
    --accept-encoding "$4" --out "$OUT/$1" --note "$5"
}

state before | tee "$OUT/state-before.txt"

echo "=== matrix (D-080 request replay) ==="
for t in $TOKENS; do
  p="$(port_of "$t")"
  one "$t-direct"  "127.0.0.1:$p" "127.0.0.1:$p" identity \
      "backend direct (bypasses nginx+tunnel); Host is forced to differ from D-080 (D-081 scope item 1)"
  one "$t-ingress" "127.0.0.1:80" "case-$t.lab.test:18080" identity \
      "nginx ingress on the VM loopback; Host kept literally as D-080 sent it (port 18080)"
done

echo "=== Accept-Encoding control (NOT part of the D-080 request) ==="
one "amh-direct-gzip"  "127.0.0.1:19055" "127.0.0.1:19055" gzip \
    "variant AC-2: same request, gzip negotiation only; reproduces the 2026-10-17 helper client"
one "amh-ingress-gzip" "127.0.0.1:80"    "case-amh.lab.test:18080" gzip \
    "variant AC-2 through the ingress: shows whether nginx alters gzip negotiation"

state after | tee "$OUT/state-after.txt"

echo "=== logs ==="
{
  for t in $TOKENS; do
    echo "########## docker logs --tail 200 armu-$t ##########"
    docker logs --tail 200 "armu-$t" 2>&1
    echo
  done
} > "$OUT/backend-logs-raw.txt"
grep -nE 'backup-heart|PHP (Fatal|Warning|Notice|Parse)|error_log|Incorrect parameters' \
  "$OUT/backend-logs-raw.txt" > "$OUT/backend-logs-filtered.txt" || true
docker logs --tail 200 armu-ingress > "$OUT/nginx-logs-raw.txt" 2>&1
grep -nE 'case-(amh|s8k|24w)\.lab\.test' "$OUT/nginx-logs-raw.txt" > "$OUT/nginx-logs-filtered.txt" || true
echo "done -> $OUT"
