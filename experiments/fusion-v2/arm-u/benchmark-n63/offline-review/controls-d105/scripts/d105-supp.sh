#!/bin/bash
set -uo pipefail
out=/home/labtest/d105-lab/captures/CVE-2020-12625/00-roundcube-root-supplementary
mkdir -p "$out"
ts=$(date -u +%Y-%m-%dT%H:%M:%SZ)
res=$(curl -sS --http1.1 --max-time 60 -H 'Accept: text/html' -D "$out/response.head" -o "$out/response.body" --trace-ascii "$out/curl-trace.txt" --trace-time -w '%{http_code}|%{size_download}|%{num_redirects}' "http://127.0.0.1:19111/")
echo "$ts $res"
for t in rcmail roundcube loginform; do printf '%s %s\n' "$t" "$(grep -oiF -- "$t" "$out/response.body" | wc -l)"; done
( cd "$out" && sha256sum response.body response.head curl-trace.txt > SHA256SUMS )
