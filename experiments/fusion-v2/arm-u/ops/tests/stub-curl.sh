#!/usr/bin/env bash
# Test stub for `curl` used by ops/tests/smoke.sh. NOT a deliverable runtime
# tool: it serves canned 24917 responses so case-ops.sh / scan-labels.sh can be
# exercised without a VM.
#
# Knobs (environment):
#   STUB_HOME_TITLE   <title> of GET /            (default WordPress)
#   STUB_FEED_TITLE   <title> of the RSS feed     (default WordPress)
#   STUB_FORCE_CODE   force every response code   (e.g. 421)
#   STUB_FORCE_BODY   force every response body
#   STUB_TOKEN        fallback token when no Host/backend port identifies the case
set -u
url=""
out=""
writefmt=""
headers=0
host=""
args=("$@")
i=0
while [ $i -lt ${#args[@]} ]; do
  a=${args[$i]}
  case "$a" in
    -H)
      h=${args[$((i+1))]}
      case "$h" in Host:*) host=${h#Host: }; host=${host# } ;; esac
      i=$((i+2)) ;;
    -o) out=${args[$((i+1))]}; i=$((i+2)) ;;
    -w) writefmt=${args[$((i+1))]}; i=$((i+2)) ;;
    -D) headers=1; i=$((i+2)) ;;
    --max-time|--noproxy) i=$((i+2)) ;;
    -sS|-s) i=$((i+1)) ;;
    http://*|https://*) url=$a; i=$((i+1)) ;;
    *) i=$((i+1)) ;;
  esac
done

rest=${url#*://}
path=${rest#*/}
path="/${path}"

tok=""
case "$host" in
  case-s7h*) tok=s7h ;;
  case-scm*) tok=scm ;;
esac
case "$url" in
  *:18830*) tok=${tok:-s7h} ;;
  *:18831*) tok=${tok:-scm} ;;
esac
tok=${tok:-${STUB_TOKEN:-s7h}}

home_title=${STUB_HOME_TITLE:-WordPress}
feed_title=${STUB_FEED_TITLE:-WordPress}
tag=$([ "$tok" = s7h ] && printf '1.9' || printf '1.9.1')

loc=""
case "$path" in
  /)
    body="<html><head><title>${home_title}</title></head><body>wp-content</body></html>"
    code=200 ;;
  /feed/|'/?feed=rss2')
    body="<?xml version=\"1.0\"?><rss><channel><title>${feed_title}</title></channel></rss>"
    code=200 ;;
  /wp-content/plugins/wps-hide-login/readme.txt)
    body="=== WPS Hide Login ===
Stable tag: ${tag}
"
    code=200 ;;
  /wp-login.php)
    body=""
    code=301
    loc="http://${host}/wp-login.php?redirect_to=x" ;;
  /wp-admin/options.php)
    body=""
    code=302
    if [ "$tok" = s7h ]; then
      loc="http://${host}/?rqsecret&redirect_to=http%3A%2F%2F${host}%2Frq-c1-random-referer&reauth=1"
    else
      loc="http://${host}/?404"
    fi ;;
  *)
    body="not found"
    code=404 ;;
esac

if [ "${STUB_FORCE_CODE:-}" != "" ]; then
  code=$STUB_FORCE_CODE
  body=${STUB_FORCE_BODY:-"$body"}
  loc=""
fi

if [ "$headers" = "1" ]; then
  printf 'HTTP/1.1 %s X\r\n' "$code"
  if [ -n "$loc" ]; then
    printf 'Location: %s\r\n' "$loc"
  fi
  printf '\r\n'
  exit 0
fi

if [ -n "$out" ] && [ "$out" != "-" ]; then
  printf '%s' "$body" > "$out"
  printf '%s' "$code"
  exit 0
fi

if [ -n "$writefmt" ]; then
  printf '%s\n%s' "$body" "$code"
  exit 0
fi

printf '%s' "$body"
