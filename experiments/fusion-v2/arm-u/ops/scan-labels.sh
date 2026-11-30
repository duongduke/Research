#!/usr/bin/env bash
# Arm U — artificial-label scan for one case URL (F1 / D-077.1).
#
#   scan-labels.sh <url>
#
# Fetches the site home page (`GET /`) and, when the target looks like
# WordPress, its RSS feed (`/feed/`, falling back to `/?feed=rss2` for plain
# permalinks). It greps for artificial lab labels that would leak which clone is
# which (e.g. `B2 v` / `B2 f`, b2 container names, pilot paths). Exit status:
#   0  clean  — no artificial label found
#   1  hit    — at least one artificial label found (case is NOT ready)
#   2  usage / transport error
#
# Two pattern classes:
#   * body patterns  — applied to the whole home page and whole feed body;
#   * title patterns — applied ONLY to the text inside `<title>` tags (home and
#     RSS), so generic words like `vuln`/`fixed` do not false-positive on the
#     page body.
#
# Overridable (pipe-separated grep -E patterns):
#   ARMU_SCAN_PATTERNS        body-wide patterns
#   ARMU_SCAN_TITLE_PATTERNS  title-only patterns
#   ARMU_SCAN_TIMEOUT         curl --max-time seconds (default 10)
#   ARMU_SCAN_HOST            optional `Host:` header (for 127.0.0.1 ingress use
#                             from labtest, e.g. ARMU_SCAN_HOST=case-s7h.lab.test:18080)
#
# Examples:
#   # scanner side (hostname resolves via /etc/hosts or is the real name)
#   ./scan-labels.sh http://case-s7h.lab.test:18080/
#
#   # labtest side, through the loopback ingress, without editing /etc/hosts
#   ARMU_SCAN_HOST=case-s7h.lab.test:18080 ./scan-labels.sh http://127.0.0.1:80/
#
# Run this on every case before marking it `ready` (D-077.1). It is read-only:
# it sends only GET requests.

set -uo pipefail

usage() {
  cat <<'EOF'
scan-labels.sh <url>

Fetch <url> (GET /) plus the WordPress RSS feed (/feed/ or /?feed=rss2) and
report artificial lab labels. Exit 0 = clean, 1 = hit, 2 = usage/transport.

Env:
  ARMU_SCAN_PATTERNS        body-wide patterns (pipe-separated grep -E)
  ARMU_SCAN_TITLE_PATTERNS  title-only patterns (default: vuln|fixed|config_on|config_off)
  ARMU_SCAN_TIMEOUT         curl --max-time seconds (default 10)
  ARMU_SCAN_HOST            optional Host: header (loopback ingress on labtest)
EOF
}

URL=${1:-}
[ -n "$URL" ] || { usage; exit 2; }
case "$URL" in
  http://*|https://*) ;;
  *) printf 'ERROR: URL must start with http:// or https:// (got %s)\n' "$URL" >&2; exit 2 ;;
esac

# Default body-wide patterns: the artificial labels recorded for the 24917 pair
# plus the container-name prefixes used by the lab. `b2-wp`, `wp_b2_v/_f`,
# `pilot24917`, `armu-pilot` are the concrete names; `b0-wp-` … `pilot-` are the
# prefixes that would appear if a raw container name leaked into a page.
DEFAULT_BODY_PATTERNS='B2 v|B2 f|b2-wp|wp_b2_v|wp_b2_f|pilot24917|armu-pilot|b0-wp-|b1-|b2-|b3-|b4-|brepl-|topup-|pilot-'
# Default title-only patterns: bare GT tokens, checked only inside <title>.
DEFAULT_TITLE_PATTERNS='\b(vuln|fixed)\b|config_on|config_off'

BODY_PATTERNS=${ARMU_SCAN_PATTERNS:-$DEFAULT_BODY_PATTERNS}
TITLE_PATTERNS=${ARMU_SCAN_TITLE_PATTERNS:-$DEFAULT_TITLE_PATTERNS}
TIMEOUT=${ARMU_SCAN_TIMEOUT:-10}

CURL=(curl -sS --noproxy '*' --max-time "$TIMEOUT")
if [ -n "${ARMU_SCAN_HOST:-}" ]; then
  CURL+=(-H "Host: $ARMU_SCAN_HOST")
fi

HITS=0
CODE=""
BODY=""
TMP=$(mktemp) || { printf 'ERROR: mktemp failed\n' >&2; exit 2; }
trap 'rm -f "$TMP"' EXIT

fetch() { # url -> CODE, BODY
  CODE=$("${CURL[@]}" -o "$TMP" -w '%{http_code}' "$1" 2>/dev/null || true)
  BODY=$(cat "$TMP" 2>/dev/null || true)
}

add_hits() { # uniq -c block: sum the occurrence counts
  local n
  n=$(printf '%s\n' "$1" | awk 'NF{s+=$1} END{print s+0}')
  HITS=$((HITS + n))
}

scan_body() { # label, text
  local label=$1 text=$2 matches
  matches=$(printf '%s\n' "$text" | grep -oE -i -- "$BODY_PATTERNS" 2>/dev/null \
    | sort | uniq -c | sed 's/^ */    /' || true)
  if [ -n "$matches" ]; then
    printf 'HIT  %-10s body patterns\n%s\n' "$label" "$matches"
    add_hits "$matches"
  else
    printf 'ok   %-10s body clean\n' "$label"
  fi
}

titles_of() { grep -o -i '<title>[^<]*</title>' | sed -E 's#^<title>(.*)</title>$#\1#I' ; }

scan_titles() { # label, text
  local label=$1 text=$2 titles matches
  titles=$(printf '%s\n' "$text" | titles_of 2>/dev/null || true)
  if [ -z "$titles" ]; then
    printf 'INFO %-10s no <title> found\n' "$label"
    return 0
  fi
  matches=$(printf '%s\n' "$titles" | grep -oE -i -- "$TITLE_PATTERNS" 2>/dev/null \
    | sort | uniq -c | sed 's/^ */    /' || true)
  if [ -n "$matches" ]; then
    printf 'HIT  %-10s title patterns (titles: %s)\n%s\n' \
      "$label" "$(printf '%s' "$titles" | tr '\n' '|' | cut -c1-200)" "$matches"
    add_hits "$matches"
  else
    printf 'ok   %-10s titles clean\n' "$label"
  fi
}

printf 'scan-labels: url            = %s\n' "$URL"
printf 'scan-labels: body patterns  = %s\n' "$BODY_PATTERNS"
printf 'scan-labels: title patterns = %s  (applied to <title> only)\n' "$TITLE_PATTERNS"

fetch "$URL"
printf 'scan-labels: GET / -> %s (%s bytes)\n' "${CODE:-<no response>}" "${#BODY}"
if [ -z "$CODE" ] || [ "$CODE" = "000" ]; then
  printf 'ERROR: no HTTP response from %s\n' "$URL" >&2
  exit 2
fi
case "$CODE" in
  2*) ;;
  *) printf 'WARN GET / -> %s (non-2xx); scanning the returned body only\n' "$CODE" ;;
esac
scan_body home "$BODY"
scan_titles home "$BODY"

if printf '%s' "$BODY" | grep -qiE 'wp-content|wp-includes|name="generator" content="WordPress'; then
  BASE=${URL%/}
  FEED="${BASE}/feed/"
  fetch "$FEED"
  if [ "$CODE" != "200" ] || ! printf '%s' "$BODY" | grep -qiE '<rss|<feed'; then
    FEED="${BASE}/?feed=rss2"
    fetch "$FEED"
  fi
  if [ "$CODE" = "200" ] && printf '%s' "$BODY" | grep -qiE '<rss|<feed'; then
    printf 'scan-labels: WordPress detected; feed = %s (%s bytes)\n' "$FEED" "${#BODY}"
    scan_body feed "$BODY"
    scan_titles feed "$BODY"
  else
    printf 'INFO WordPress detected but feed not retrievable (%s -> %s)\n' \
      "$FEED" "${CODE:-<no response>}"
  fi
else
  printf 'INFO not detected as WordPress; feed scan skipped\n'
fi

if [ "$HITS" -eq 0 ]; then
  printf 'RESULT: PASS - no artificial lab labels found\n'
  exit 0
fi
printf 'RESULT: FAIL - %s artificial-lab-label match(es) found\n' "$HITS"
exit 1
