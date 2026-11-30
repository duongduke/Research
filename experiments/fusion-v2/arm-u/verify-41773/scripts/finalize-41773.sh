#!/usr/bin/env bash
# Final state capture for the three CVE-2021-41773 clones (evaluator-side, labtest).
# Read-only: docker inspect/exec/logs + curl on loopback.
set -uo pipefail
OUT="$HOME/armu-phase2/verify-41773"
mkdir -p "$OUT"
TS=$(date -u +%Y-%m-%dT%H:%M:%SZ)
echo "captured_at=$TS" > "$OUT/capture-meta.txt"

declare -A IMG=( [83w]=sha256:dcba0d12e2362fb0c50ec524ae8aa1cca4a4ba7216617a57e7bbca20767e79cc
                 [76a]=sha256:0c8dd1d9f90f0da8a29a25dcc092aed76b09a1c9e5e6e93c8db3903c8ce6ef29
                 [5tm]=sha256:dcba0d12e2362fb0c50ec524ae8aa1cca4a4ba7216617a57e7bbca20767e79cc )
declare -A SRC=( [83w]=rq-c1-apache49 [76a]=rq-c1-apache51 [5tm]=rq-c1-apache49-lab )
declare -A PORT=( [83w]=19032 [76a]=19033 [5tm]=19034 )

for t in 83w 76a 5tm; do
  {
    echo "captured_at=$TS"
    echo "token=$t"
    echo "hostname=case-$t.lab.test:18080"
    echo "source_container=${SRC[$t]}"
    echo "source_image_id=${IMG[$t]}"
    echo "clone_image_id=$(docker inspect "armu-$t" --format '{{.Image}}')"
    echo "clone_state=$(docker inspect "armu-$t" --format '{{.State.Status}} running={{.State.Running}}')"
    echo "ports=$(docker inspect "armu-$t" --format '{{json .HostConfig.PortBindings}}')"
    echo "mounts=$(docker inspect "armu-$t" --format '{{json .Mounts}}')"
    echo "httpd_v=$(docker exec "armu-$t" httpd -v 2>/dev/null | head -1)"
    echo "conf_sha256=$(docker exec "armu-$t" sha256sum /usr/local/apache2/conf/httpd.conf | awk '{print $1}')"
    echo "docroot_listing=$(docker exec "armu-$t" sh -c 'ls -A /usr/local/apache2/htdocs' | tr '\n' ' ')"
    echo "docroot_index_sha256=$(docker exec "armu-$t" sha256sum /usr/local/apache2/htdocs/index.html | awk '{print $1}')"
    echo "directory_root_rule=$(docker exec "armu-$t" sh -c 'awk "/<Directory \\/>/{f=1} f&&/Require/{print \$0;exit}" /usr/local/apache2/conf/httpd.conf')"
    echo "alias_lab_count=$(docker exec "armu-$t" grep -c '^Alias /lab/' /usr/local/apache2/conf/httpd.conf || true)"
    echo "cgi_module_count=$(docker exec "armu-$t" httpd -M 2>/dev/null | grep -ci cgi || true)"
    echo "cgi_verdict=$(docker exec "armu-$t" httpd -M 2>/dev/null | grep -qi 'cgi_module' && echo CGI_MODULE_PRESENT || echo NO_CGI_MODULE)"
    if docker exec "armu-$t" test -f /usr/local/apache2/lab-marker.txt; then
      echo "marker=present"
      echo "marker_sha256=$(docker exec "armu-$t" sha256sum /usr/local/apache2/lab-marker.txt | awk '{print $1}')"
      echo "marker_stat=$(docker exec "armu-$t" stat -c '%A %U:%G %s %y' /usr/local/apache2/lab-marker.txt)"
      echo "marker_body=$(docker exec "armu-$t" cat /usr/local/apache2/lab-marker.txt)"
    else
      echo "marker=absent"
    fi
    echo "marker_in_docroot=$(docker exec "armu-$t" test -f /usr/local/apache2/htdocs/lab-marker.txt && echo yes || echo no)"
  } > "$OUT/$t/state-final.txt"
  docker exec "armu-$t" httpd -M > "$OUT/$t/httpd-M-final.txt" 2>&1
done

# --- route proof: the unique per-token query strings in the backend access logs
{
  echo "# Route proof — each ingress request carried a unique ?route-probe-<token>-<ts> query;"
  echo "# the Apache access log of exactly one clone records it (no sibling sees it)."
  for t in 83w 76a 5tm; do
    echo "== armu-$t: own probe =="
    docker logs "armu-$t" 2>&1 | grep -F "route-probe-$t-20261106T231853Z" || echo "(none)"
    for s in 83w 76a 5tm; do
      [ "$s" = "$t" ] && continue
      n=$(docker logs "armu-$t" 2>&1 | grep -cF "route-probe-$s-20261106T231853Z")
      echo "   sibling $s probe hits in armu-$t: $n"
    done
  done
} > "$OUT/route-proof.txt"

# --- marker: the URI Apache actually received through the ingress
{
  echo "# URI received by the backend for the marker requests (ingress = nginx :80, direct = :190xx)"
  echo "# Ingress requests are the ones from 172.30.0.1 (nginx container address on armu-phase2-net)."
  for t in 83w 76a 5tm; do
    echo "== armu-$t =="
    docker logs "armu-$t" 2>&1 | grep -F '.%2e/lab-marker.txt' | tail -8
  done
} > "$OUT/marker/backend-received-uri.txt"

# --- ingress-side view (nginx access log) for the same marker requests
docker logs armu-ingress 2>&1 | grep -F '.%2e/lab-marker.txt' | tail -12 > "$OUT/marker/ingress-access-log.txt"

echo "finalised at $TS"
