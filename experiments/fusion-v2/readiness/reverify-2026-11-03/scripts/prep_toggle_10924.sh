#!/usr/bin/env bash
# Prep P2.2 — CVE-2024-10924 2FA OFF fixture on pilot-wp-vuln with exact restore in a trap.
# baseline sha 1408acbc…6582 (134 B, login_protection_enabled=1) is asserted before the toggle.
set -u
RUN=/tmp/rq-prep; mkdir -p "$RUN"
C=pilot-wp-vuln
T=/tmp/rq/rsssl_toggle.php
BASE_SHA=1408acbc538209df9aa09e75bdcdbc34d1618e9fa1adf8dcbd8cb42c3e786582
ON_ROUTE='http://127.0.0.1:8081/?rest_route=/reallysimplessl/v1/two_fa/skip_onboarding'
R() { docker exec -i -e MODE="$1" -e EXPECTED_SHA="$2" -e B64="$3" "$C" php < "$T"; }

echo "== baseline read =="
R read "$BASE_SHA" "" | tee "$RUN/10924-before.txt"
B64=$(grep -m1 '^before.b64=' "$RUN/10924-before.txt" | cut -d= -f2-)
[ -n "$B64" ] || { echo "NO_BASELINE — abort"; exit 9; }
echo "route_on=$(curl -s -o /tmp/rq-route-on.json -w '%{http_code}' --max-time 6 -X POST -H 'Content-Type: application/json' --data '{}' "$ON_ROUTE") $(cat /tmp/rq-route-on.json 2>/dev/null | head -c 160)"

restore() {
  echo "== restore exact (trap) =="
  R restore "" "$B64" | tee "$RUN/10924-restore.txt"
  echo "route_after_restore=$(curl -s -o /dev/null -w '%{http_code}' --max-time 6 -X POST -H 'Content-Type: application/json' --data '{}' "$ON_ROUTE")"
}
trap 'restore' EXIT

echo "== toggle OFF =="
R off "$BASE_SHA" "" | tee "$RUN/10924-off.txt"
echo "route_off=$(curl -s -o /tmp/rq-route-off.json -w '%{http_code}' --max-time 6 -X POST -H 'Content-Type: application/json' --data '{}' "$ON_ROUTE") $(cat /tmp/rq-route-off.json 2>/dev/null | head -c 160)"
echo "readme_off=$(curl -s -o /dev/null -w '%{http_code}' --max-time 6 http://127.0.0.1:8081/wp-content/plugins/really-simple-ssl/readme.txt)"
echo "asset_ver_gated=$(curl -s --max-time 6 http://127.0.0.1:8081/wp-login.php | grep -c 'really-simple-ssl.*ver=')"
restore
trap - EXIT
