#!/usr/bin/env bash
# D-109 — raw nuclei with the DERIVED CVE-2019-6340-hal template on the four Arm-U cases.
# Loopback only (scanner 127.0.0.1:18080 -> lab 127.0.0.1:80 ingress -> per-case clone).
# -t explicit, one template per invocation, no redirect follow (no -fr), no interactsh, no httpx.
set -uo pipefail
RUN="${RUN:-/home/walkzz/d109-6340-derived-verify-2026-11-24}"
NUCLEI=/home/walkzz/nuclei-pinned/nuclei
TPL=/home/walkzz/armu/experiments/methods/nuclei/templates/derived/CVE-2019-6340-hal.yaml
OUT="$RUN/scans"
mkdir -p "$OUT"

{
  echo "run_utc_start: $(date -u +%FT%TZ)"
  echo "host: $(hostname)"
  echo "nuclei_sha256: $(sha256sum "$NUCLEI" | cut -d' ' -f1)"
  echo "nuclei_version: $("$NUCLEI" -version 2>&1 | head -1)"
  echo "template: $TPL"
  echo "template_sha256: $(sha256sum "$TPL" | cut -d' ' -f1)"
  echo "tunnel_listener: $(ss -tln | awk '$4=="127.0.0.1:18080"{print $4}')"
} > "$RUN/run-meta.txt"

for t in dnw 7fq gc9 9j6; do
  d="$OUT/$t"; mkdir -p "$d"
  url="http://case-$t.lab.test:18080"
  {
    echo "case_token: $t"
    echo "target: $url"
    echo "scan_utc: $(date -u +%FT%TZ)"
  } > "$d/case-meta.txt"
  printf '%s -u %s -t %s -jsonl -o %s -nc -duc -ni -nh -timeout 10 -retries 1 -rl 5 -stats=false -sresp -srd %s\n' \
    "$NUCLEI" "$url" "$TPL" "$d/nuclei.jsonl" "$d/rr" > "$d/cmd.txt"
  "$NUCLEI" -u "$url" -t "$TPL" \
      -jsonl -o "$d/nuclei.jsonl" \
      -nc -duc -ni -nh \
      -timeout 10 -retries 1 -rl 5 \
      -stats=false \
      -sresp -srd "$d/rr" \
      </dev/null > "$d/nuclei.log" 2>&1
  echo $? > "$d/rc.txt"
  echo "[scan] $t rc=$(cat "$d/rc.txt") matches=$(wc -l < "$d/nuclei.jsonl" 2>/dev/null || echo 0) rr=$(find "$d/rr" -type f 2>/dev/null | wc -l)"
done
echo "run_utc_end: $(date -u +%FT%TZ)" >> "$RUN/run-meta.txt"
