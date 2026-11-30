#!/usr/bin/env bash
# finalize-captures.sh <dir> [token] — write a hashes/verdict note per capture.
set -uo pipefail
D="${1:?dir}"; T="${2:-$(basename "$D")}"
{
  echo "case=$T"
  echo "status=$(cat "$D/status.txt")"
  echo "request_redacted_sha256=$(sha256sum "$D/request.redacted.txt" 2>/dev/null | cut -d' ' -f1)"
  echo "response_head_redacted_sha256=$(sha256sum "$D/response-head.redacted.txt" 2>/dev/null | cut -d' ' -f1)"
  echo "response_body_raw_sha256=$(sha256sum "$D/response-body.txt" 2>/dev/null | cut -d' ' -f1)"
  echo "response_body_redacted_sha256=$(sha256sum "$D/response-body.redacted.txt" 2>/dev/null | cut -d' ' -f1)"
  echo "payload_sha256=$(sha256sum "$D/payload.json" 2>/dev/null | cut -d' ' -f1)"
  echo "uid_lines=$(grep -c 'uid=' "$D/response-body.redacted.txt" 2>/dev/null || true)"
  echo "uid_line=$(grep -o 'uid=[0-9]*([^)]*) gid=[0-9]*([^)]*) groups=[0-9]*([^)]*)' "$D/response-body.redacted.txt" 2>/dev/null | tail -1)"
} > "$D/hashes.txt"
cat "$D/hashes.txt"
