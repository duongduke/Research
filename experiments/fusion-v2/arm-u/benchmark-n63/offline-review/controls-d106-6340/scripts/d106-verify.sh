#!/bin/bash
# D-106 — offline verification of the stored captures (no new HTTP requests) + INDEX regeneration.
set -uo pipefail
ROOT=/home/labtest/d106-lab/captures
for d in $(find "$ROOT" -name meta.json -printf '%h\n' | sort); do
  {
    echo "# Stored-capture verification (no new request; scan of the saved bytes)"
    echo "capture_dir: $d"
    echo "verified_at_utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo
    echo "## sizes"
    wc -c "$d/request.txt" "$d/response.head" "$d/response.body" "$d/curl-trace.txt"
    echo
    echo "## transport framing (from response.head)"
    grep -iE '^(HTTP/|content-length:|transfer-encoding:|content-type:)' "$d/response.head" | tr -d '\r' || true
    echo
    echo "## curl transfer completion"
    tail -2 "$d/curl-trace.txt"
    echo
    echo "## failure markers in trace (expect none)"
    grep -nE 'Recv failure|transfer closed|partial file|Operation timed out' "$d/curl-trace.txt" || echo "none"
    echo
    echo "## body token scan (fixed-string, case-insensitive, whole stored body)"
    cat "$d/token-check.txt"
    echo
    echo "## JSON structure"
    cat "$d/json-structure.txt"
    echo
    echo "## Drupal 404 marker (only meaningful on the disabled side)"
    printf '  "Page not found" occurrences=%s\n' "$(grep -oiF 'Page not found' "$d/response.body" | wc -l | tr -d ' ')"
    echo
    echo "## sha256 (recomputed)"
    ( cd "$d" && sha256sum response.body response.head request.txt curl-trace.txt )
    echo
    echo "## SHA256SUMS as written at capture time (re-verified)"
    ( cd "$d" && sha256sum -c SHA256SUMS )
  } > "$d/verification.txt"
  echo "wrote $d/verification.txt"
done

python3 - "$ROOT" <<'PY' | tee "$ROOT/INDEX.tsv"
import json,os,sys
root=sys.argv[1]
rows=[]
for dp,_,fs in os.walk(root):
    if 'meta.json' in fs:
        m=json.load(open(os.path.join(dp,'meta.json')))
        rows.append((os.path.relpath(dp,root), m.get('authentication','unknown'), m.get('accept','?'),
                     m.get('http_status'), m.get('body_bytes'), m.get('body_complete'), m.get('body_sha256')))
rows.sort()
print("capture_dir\tauth\taccept\tstatus\tbytes\tbody_complete\tbody_sha256")
for r in rows:
    print("\t".join(str(x) for x in r))
PY
