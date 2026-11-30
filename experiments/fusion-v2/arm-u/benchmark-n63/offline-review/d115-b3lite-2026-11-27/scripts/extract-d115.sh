#!/usr/bin/env bash
# extract-d115.sh — split each nuclei rr dump into request/response, redact DB
# credential VALUES (if present), and write per-case evidence. Raw stays on the VM.
set -uo pipefail
BASE="$HOME/d115-b3lite"
OUT="$BASE/export"
mkdir -p "$OUT"
redact() {
  sed -E "s/(DB_NAME[^A-Za-z0-9_]{0,4}['\"]?)[^'\"[:space:];,]+/\1<redacted:D115>/Ig; \
          s/(DB_PASSWORD[^A-Za-z0-9_]{0,4}['\"]?)[^'\"[:space:];,]+/\1<redacted:D115>/Ig; \
          s/(DB_USER[^A-Za-z0-9_]{0,4}['\"]?)[^'\"[:space:];,]+/\1<redacted:D115>/Ig; \
          s/(DB_HOST[^A-Za-z0-9_]{0,4}['\"]?)[^'\"[:space:];,]+/\1<redacted:D115>/Ig; \
          s/(AUTH_KEY|SECURE_AUTH_KEY|LOGGED_IN_KEY|NONCE_KEY|AUTH_SALT|SECURE_AUTH_SALT|LOGGED_IN_SALT|NONCE_SALT)([^A-Za-z0-9_]{0,4}['\"]?)[^'\"[:space:];,]+/\1\2<redacted:D115>/Ig"
}
for n in 21661-w44 21661-ctq 2745-4ta 2745-4ss; do
  mkdir -p "$OUT/$n"
  f=$(find "$BASE/scans/$n/rr" -type f | head -1)
  [ -z "$f" ] && { echo "$n NO-RR"; continue; }
  # status + body head from the raw response
  grep -m1 -E '^HTTP/1\.[01] [0-9]{3}' "$f" > "$OUT/$n/status.txt" || true
  awk '/^HTTP\/1\.[01] [0-9]{3}/{p=1} p' "$f" | head -40 > "$OUT/$n/response-head.txt"
  awk '/^HTTP\/1\.[01] [0-9]{3}/{p=1} p' "$f" | tail -n +1 | sed '1,/^$/d' > "$OUT/$n/response-body.raw.txt"
  head -c 800 "$OUT/$n/response-body.raw.txt" > "$OUT/$n/body-head.txt"
  grep -aoE 'DB_NAME|DB_PASSWORD|DB_USER|uid=[0-9]+\([^)]*\)|RQ-C1-POC-MARKER' "$OUT/$n/response-body.raw.txt" | sort | uniq -c > "$OUT/$n/extract-lines.txt" || true
  redact < "$OUT/$n/response-body.raw.txt" > "$OUT/$n/response-body.redacted.txt"
  redact < "$f" > "$OUT/$n/exchange.redacted.txt"
  cp "$BASE/scans/$n/results.jsonl" "$OUT/$n/results.jsonl" 2>/dev/null || : > "$OUT/$n/results.jsonl"
  cp "$BASE/scans/$n/stdout.txt" "$OUT/$n/stdout.txt"
  rm -f "$OUT/$n/response-body.raw.txt"
  echo "$n status=$(cat "$OUT/$n/status.txt") results=$(wc -l < "$OUT/$n/results.jsonl") db_tokens=$(grep -c 'DB_' "$OUT/$n/response-body.redacted.txt" || true)"
done
# GT re-check evidence
cp "$BASE/gt-2745-marker.txt" "$OUT/gt-2745-marker.txt" 2>/dev/null || true
cp "$BASE/gt-21661-timing.txt" "$OUT/gt-21661-timing.txt" 2>/dev/null || true
find "$OUT" -type f | sort | head -40
