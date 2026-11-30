#!/usr/bin/env bash
# D-109 — benign format/route discrimination probes (NO gadget body), run from the scanner
# through the sanctioned tunnel. Empty JSON body only; expected to be refused before any
# controller write. Distinguishes "format rejected" from "no POST route on this path".
set -uo pipefail
RUN=/home/walkzz/d109-6340-derived-verify-2026-11-24
T=7fq
B="http://case-$T.lab.test:18080"
OUT="$RUN/probes"; mkdir -p "$OUT"
{
  echo "scan_utc: $(date -u +%FT%TZ)"
  echo "note: empty {} body, no gadget, no credentials; diagnostic only"
} > "$OUT/meta.txt"
echo -n "A) POST /node/1?_format=hal_json (hal+json headers, {}) -> " | tee -a "$OUT/results.txt"
curl -sS --max-time 10 -o "$OUT/A-node1-hal.body" -w '%{http_code}\n' \
  -X POST -H 'Content-Type: application/hal+json' -H 'Accept: application/hal+json' \
  --data '{}' "$B/node/1?_format=hal_json" | tee -a "$OUT/results.txt"
echo -n "   body: " | tee -a "$OUT/results.txt"; head -c 200 "$OUT/A-node1-hal.body" | tee -a "$OUT/results.txt"; echo | tee -a "$OUT/results.txt"
echo -n "B) POST /node/1?_format=json (json headers, {}) -> " | tee -a "$OUT/results.txt"
curl -sS --max-time 10 -o "$OUT/B-node1-json.body" -w '%{http_code}\n' \
  -X POST -H 'Content-Type: application/json' -H 'Accept: application/json' \
  --data '{}' "$B/node/1?_format=json" | tee -a "$OUT/results.txt"
echo -n "   body: " | tee -a "$OUT/results.txt"; head -c 200 "$OUT/B-node1-json.body" | tee -a "$OUT/results.txt"; echo | tee -a "$OUT/results.txt"
echo -n "C) POST /node?_format=hal_json (hal+json headers, {}) -> " | tee -a "$OUT/results.txt"
curl -sS --max-time 10 -o "$OUT/C-node-collection-hal.body" -w '%{http_code}\n' \
  -X POST -H 'Content-Type: application/hal+json' -H 'Accept: application/hal+json' \
  --data '{}' "$B/node?_format=hal_json" | tee -a "$OUT/results.txt"
echo -n "   body: " | tee -a "$OUT/results.txt"; head -c 200 "$OUT/C-node-collection-hal.body" | tee -a "$OUT/results.txt"; echo | tee -a "$OUT/results.txt"
