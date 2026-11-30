#!/usr/bin/env bash
# Arm U / D-079 execution-plan Phase C — targeted HTTP probes for the changed
# items (25213 connector, 10692 REST route) + full `case-gate.sh verify` logs.
# Read-only GETs through the loopback ingress and directly on the clone port.
set -uo pipefail

ROOT=${ARMU_CLONE_ROOT:-$HOME/armu-phase2}
OUT=$ROOT/preflight2/probes
GATES=$ROOT/preflight2/gate-verify
OPS=$ROOT/ops
mkdir -p "$OUT" "$GATES"
export ARMU_CLONE_ROOT=$ROOT
export ARMU_INGRESS_CONF=$ROOT/nginx-ingress-all.conf
set -a; . "$ROOT/lab.env"; set +a

probe() { # name host port path
  local name=$1 host=$2 port=$3 path=$4
  {
    echo "## $name"
    echo "ingress: GET http://127.0.0.1${path}  Host: ${host}:18080"
    curl -sS --max-time 10 -o "$OUT/$name.ingress.body" -D "$OUT/$name.ingress.headers" \
      -w 'http_code=%{http_code} redirect=%{redirect_url}\n' \
      -H "Host: ${host}:18080" "http://127.0.0.1${path}"
    echo "-- ingress headers"; cat "$OUT/$name.ingress.headers"
    echo "direct:  GET http://127.0.0.1:${port}${path}"
    curl -sS --max-time 10 -o "$OUT/$name.direct.body" -D "$OUT/$name.direct.headers" \
      -w 'http_code=%{http_code} redirect=%{redirect_url}\n' \
      "http://127.0.0.1:${port}${path}"
    echo "-- direct headers"; cat "$OUT/$name.direct.headers"
    echo "-- ingress body (first 400 bytes)"; head -c 400 "$OUT/$name.ingress.body"; echo
  } > "$OUT/$name.txt" 2>&1
  cat "$OUT/$name.txt"
}

probe 285-connector case-285.lab.test 19028 /wp-content/plugins/wp-file-manager/lib/php/connector.minimal.php
probe m3s-connector case-m3s.lab.test 19027 /wp-content/plugins/wp-file-manager/lib/php/connector.minimal.php
probe w33-rest      case-w33.lab.test 19011 '/?rest_route=/wpgmza/v1/markers'
probe w8p-rest      case-w8p.lab.test 19012 '/?rest_route=/wpgmza/v1/markers'

cd "$OPS"
for t in 285 m3s w33 w8p mcv 38d 8a9 a4g c4e e5d g6p nnc s75 v5c wvn 584 ay4 kwf; do
  ./case-gate.sh "$t" verify > "$GATES/$t.log" 2>&1
  echo "case-gate verify rc=$? $t"
done
