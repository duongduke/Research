#!/usr/bin/env bash
# Test-only stub for `curl` used by ops/tests/smoke-gate.sh.
# NOT a runtime tool.  Serves canned Arm U responses for a representative set
# of cases so case-gate.sh's version/config/label/route/port checks can be
# exercised without a VM.  Failure knobs:
#   STUB_WRONG_VERSION=<token>     corrupt that case's version signal
#   STUB_WRONG_CONFIG=<token>      make that case's config probes return 500
#   STUB_LABEL_HIT=1               put 'B2 v' in the home/feed <title>
#   STUB_PORT_LEAK=1               put 127.0.0.1:19001 in the body
#   STUB_PORT_LEAK_DB=1            put 127.0.0.1:13340 in the body (real DB port)
#   STUB_DIGIT_RUN=1               put a JSON timestamp containing 13335 in the body
#   STUB_MARKER_DIRECT_DIFF=1      direct marker request differs from ingress
set -u

url=""; out=""; hdrfile=""; writefmt=""; host=""
args=("$@")
i=0
while [ $i -lt ${#args[@]} ]; do
  a=${args[$i]}
  case "$a" in
    -X) i=$((i+2)) ;;
    -H)
      h=${args[$((i+1))]:-}
      case "$h" in Host:*) host=${h#Host: }; host=${host# } ;; esac
      i=$((i+2)) ;;
    -o) out=${args[$((i+1))]:-}; i=$((i+2)) ;;
    -D) hdrfile=${args[$((i+1))]:-}; i=$((i+2)) ;;
    -w) writefmt=${args[$((i+1))]:-}; i=$((i+2)) ;;
    --path-as-is) i=$((i+1)) ;;
    --resolve) i=$((i+2)) ;;
    --data) i=$((i+2)) ;;
    --max-time|--noproxy) i=$((i+2)) ;;
    -sS|-s) i=$((i+1)) ;;
    http://*|https://*) url=$a; i=$((i+1)) ;;
    *) i=$((i+1)) ;;
  esac
done

token=""
direct=0
case "$host" in
  case-*.lab.test*) token=${host#case-}; token=${token%%.*} ;;
esac
if [ -z "$token" ]; then
  case "$url" in
    http://case-*.lab.test:*) rest=${url#http://case-}; token=${rest%%.*} ;;
  esac
fi
if [ -z "$token" ]; then
  case "$url" in
    http://127.0.0.1:18830/*) token=s7h; direct=1 ;;
    http://127.0.0.1:18831/*) token=scm; direct=1 ;;
    http://127.0.0.1:19001/*) token=bth; direct=1 ;;
    http://127.0.0.1:19003/*) token=8r5; direct=1 ;;
    http://127.0.0.1:19007/*) token=tp8; direct=1 ;;
    http://127.0.0.1:19011/*) token=w33; direct=1 ;;
    http://127.0.0.1:19013/*) token=gc9; direct=1 ;;
    http://127.0.0.1:19020/*) token=8a9; direct=1 ;;
    http://127.0.0.1:19022/*) token=fpf; direct=1 ;;
    http://127.0.0.1:19027/*) token=m3s; direct=1 ;;
    http://127.0.0.1:19028/*) token=285; direct=1 ;;
    http://127.0.0.1:19029/*) token=xem; direct=1 ;;
    http://127.0.0.1:19034/*) token=5tm; direct=1 ;;
    http://127.0.0.1:19035/*) token=8am; direct=1 ;;
    http://127.0.0.1:19039/*) token=ctq; direct=1 ;;
    http://127.0.0.1:19041/*) token=jt4; direct=1 ;;
    http://127.0.0.1:19042/*) token=8t9; direct=1 ;;
    http://127.0.0.1:19049/*) token=xfw; direct=1 ;;
    http://127.0.0.1:19058/*) token=b5n; direct=1 ;;
    http://127.0.0.1:19059/*) token=8xm; direct=1 ;;
    *) token=generic ;;
  esac
fi

rest=${url#*://}
path="/${rest#*/}"
[ "$path" = "/" ] || true

code=200; body=""; loc=""
server="Apache/2.4.25 (Debian)"; xgen=""; xphp=""; title=""; feed_title=""
rctag=""

# ---- representative canned cases ----------------------------------------- #
case "$token" in
  s7h|scm)
    server="Apache/2.4.25 (Debian)"; xphp="PHP/7.2.15"; title="WordPress"
    feed_title="WordPress"
    case "$path" in
      /wp-content/plugins/wps-hide-login/readme.txt)
        if [ "$token" = s7h ]; then body="Stable tag: 1.9"; else body="Stable tag: 1.9.1"; fi ;;
      /wp-login.php)
        code=301; loc="http://case-$token.lab.test:18080/-/-/-/-/-/-/" ;;
      /wp-admin/options.php)
        code=302
        if [ "$token" = s7h ]; then
          loc="http://case-s7h.lab.test:18080/?rqsecret&redirect_to=http%3A%2F%2Fcase-s7h.lab.test%3A18080%2Frq-c1-random-referer&reauth=1"
        else
          loc="http://case-scm.lab.test:18080/?404"
        fi ;;
      /|/index.php)
        body="<html><head><title>WordPress</title><meta name=\"generator\" content=\"WordPress 6.7.1\" /></head><body>wp-content</body></html>" ;;
      /feed/|'/?feed=rss2')
        body="<rss><channel><title>$feed_title</title></channel></rss>" ;;
      *) code=404; body="not found" ;;
    esac ;;
  bth|j33|8wr|zm4)
    xgen="Drupal 7 (http://drupal.org)"
    title="Page not found | Drupal"
    case "$path" in
      /CHANGELOG.txt)
        case "$token" in
          bth) body=$'\nDrupal 7.32, 2014-10-15\n-----------------------\n- Fixed security issues.' ;;
          j33) body=$'\nDrupal 7.31, 2014-08-06\n-----------------------\n- Fixed security issues.' ;;
          8wr) body=$'\nDrupal 7.59, 2018-04-25\n-----------------------\n- Fixed security issues.' ;;
          zm4) body=$'\nDrupal 7.58, 2018-03-28\n-----------------------\n- Fixed security issues.' ;;
        esac ;;
      *)
        case "$token" in bth|j33) code=404 ;; esac
        body="<html><head><title>$title</title></head><body>drupal</body></html>" ;;
    esac ;;
  tp8|bpv|gc9|dnw|9j6|7fq|epb|mcv|38d|9k3)
    xgen="Drupal 8 (https://www.drupal.org)"; title="Home | Drupal"
    case "$path" in
      /jsonapi/node/article)
        case "$token" in
          gc9) code=404 ;;
          dnw) code=200 ;;
          *) code=404 ;;
        esac ;;
      /node/1\?_format=hal_json|/node/1?_format=hal_json)
        case "$token" in
          dnw) code=406 ;;
          *) code=200 ;;
        esac ;;
      *)
        body="<html><head><title>$title</title><meta name=\"Generator\" content=\"Drupal 8 (https://www.drupal.org)\" /></head><body>drupal</body></html>" ;;
    esac ;;
  8a9|e5d|fpf|m89|g6p|a4g|s75|v5c|c4e|nnc)
    title="Webmail :: Welcome to Webmail"
    case "$token" in
      8a9|fpf|m89) rctag=10403 ;;
      e5d) rctag=10404 ;;
      g6p) rctag=10412 ;;
      a4g|v5c) rctag=10411 ;;
      s75) rctag=10505 ;;
      c4e) rctag=10507 ;;
      nnc) rctag=10506 ;;
    esac
    case "$path" in
      /installer/) code=404; body="not found" ;;
      *) body="<html><head><title>$title</title></head><body><script>rcmail.set_env({\"rcversion\":$rctag});</script></body></html>" ;;
    esac ;;
  jt4|8t9)
    title="Home"
    case "$path" in
      /administrator/manifests/files/joomla.xml)
        if [ "$token" = jt4 ]; then body="<extension><version>4.2.7</version></extension>"; else body="<extension><version>4.2.8</version></extension>"; fi ;;
      /api/index.php/v1/config/application\?public=true|/api/index.php/v1/config/application?public=true)
        if [ "$token" = jt4 ]; then code=200; body='{"data":[]}'; else code=401; body='{"errors":[{"title":"Forbidden"}]}'; fi ;;
      *) body="<html><head><title>Home</title><meta name=\"generator\" content=\"Joomla! - Open Source Content Management\"></head><body>joomla</body></html>" ;;
    esac ;;
  83w|76a|5tm|8am|acb)
    case "$token" in
      83w|5tm) server="Apache/2.4.49 (Unix)" ;;
      76a|8am) server="Apache/2.4.51 (Unix)" ;;
      acb) server="Apache/2.4.50 (Unix)" ;;
    esac
    title="It works!"
    case "$path" in
      /cgi-bin/.%2e/lab-marker.txt)
        if [ "$direct" = "1" ] && [ "${STUB_MARKER_DIRECT_DIFF:-0}" = "1" ]; then
          code=404; body="direct-diff"
        else
          case "$token" in
            83w) code=403; body="Forbidden" ;;
            76a) code=404; body="Not Found" ;;
            5tm) code=200; body="RQ-C1-LAB-MARKER" ;;
            *) code=404; body="Not Found" ;;
          esac
        fi ;;
      /cgi-bin/%%32%65%%32%65/rq-c1-marker.txt|/cgi-bin/%32%65%32%65/rq-c1-marker.txt)
        if [ "$direct" = "1" ] && [ "${STUB_MARKER_DIRECT_DIFF:-0}" = "1" ]; then
          code=404; body="direct-diff"
        else
          case "$token" in
            8am) code=400; body="Bad Request" ;;
            acb) code=200; body="RQ-C1-POC-MARKER" ;;
            *) code=404; body="Not Found" ;;
          esac
        fi ;;
      *) body="<html><head><title>It works!</title></head><body>It works!</body></html>" ;;
    esac ;;
  xem)
    server="nginx/1.18.0 (Ubuntu)"; title="Welcome to nginx!"
    body="<html><head><title>Welcome to nginx!</title></head><body>Welcome to nginx!</body></html>" ;;
  8r5|dkg|vrs|q7r|ycj|3mk|83x|qv8|ctq|w44|4ss|4ta)
    title="WordPress"
    case "$token" in
      8r5) wpver="4.2.1" ;; dkg) wpver="4.2-src" ;; vrs) wpver="4.7.2" ;;
      q7r) wpver="4.7.1" ;; ycj) wpver="5.0.1" ;; 3mk) wpver="5.0" ;;
      83x) wpver="5.7.1" ;; qv8) wpver="5.7" ;; ctq) wpver="5.8.3" ;;
      w44) wpver="5.8.2" ;; 4ss) wpver="6.2.1" ;; 4ta) wpver="6.2" ;;
      *) wpver="6.1.1" ;;
    esac
    case "$token" in
      83x) xphp="PHP/8.0.6" ;; qv8) xphp="PHP/8.0.3" ;;
    esac
    extra=""
    case "$token" in ctq|w44) extra='<link rel="stylesheet" href="wp-content/plugins/ele-custom-skin/assets/css/ecs-style.css?ver=3.1.3">' ;; esac
    body="<html><head><title>$title</title><meta name=\"generator\" content=\"WordPress $wpver\" />$extra</head><body>wp-content</body></html>"
    feed_title="$title" ;;
  w33|w8p|m3s|285|ezf|2sv|ay4|kwf|xfw|3sd|gqv|mvz|amh|s8k|24w|b5n|8xm|sdt|wvn|584)
    title="WordPress"
    case "$token" in
      w33|w8p) tag="trunk"; slug="wp-google-maps" ;;
      m3s) tag="8.0.5"; slug="wp-file-manager" ;;
      285) tag="6.0"; slug="wp-file-manager" ;;
      ezf) tag="5.6.2"; slug="woocommerce-payments" ;;
      2sv) tag="5.6.1"; slug="woocommerce-payments" ;;
      ay4) tag="5.7.2"; slug="essential-addons-for-elementor-lite" ;;
      kwf) tag="5.7.1"; slug="essential-addons-for-elementor-lite" ;;
      xfw) tag="2.6.7"; slug="ultimate-member" ;;
      3sd) tag="2.6.6"; slug="ultimate-member" ;;
      gqv) tag="1.4.4"; slug="assistant" ;;
      mvz) tag="1.4.3"; slug="assistant" ;;
      amh|s8k) tag="1.3.7"; slug="backup-backup" ;;
      24w) tag="1.3.8"; slug="backup-backup" ;;
      b5n|8xm) tag="9.1.1.1"; slug="really-simple-ssl" ;;
      sdt) tag="9.1.2"; slug="really-simple-ssl" ;;
      wvn) tag="6.4"; slug="litespeed-cache" ;;
      584) tag="6.3.0.1"; slug="litespeed-cache" ;;
    esac
    : "$slug"
    case "$path" in
      /wp-content/plugins/wp-file-manager/lib/php/connector.minimal.php)
        if [ "$token" = "m3s" ]; then
          # fixed 8.0.6: file absent -> WordPress canonical redirect to a slash
          code=301
          loc="http://case-m3s.lab.test:18080/wp-content/plugins/wp-file-manager/lib/php/connector.minimal.php/"
          body=""
        else
          # vulnerable 6.0: elFinder executes and answers errUnknownCmd (no cmd)
          code=200; body='{"error":["errUnknownCmd"]}'
        fi ;;
      /wp-content/plugins/*/readme.txt) body="Stable tag: $tag" ;;
      /\?rest_route=/wpgmza/v1/markers|/?rest_route=/wpgmza/v1/markers)
        code=200; body='[{"marker":"ok"}]' ;;
      /\?page_id=6|/?page_id=6)
        code=200; body='<form class="um-form"><input name="user_login-7"></form>' ;;
      /\?rest_route=/reallysimplessl/v1/two_fa/skip_onboarding|/?rest_route=/reallysimplessl/v1/two_fa/skip_onboarding)
        case "$token" in b5n) code=404; body='{"code":"rest_no_route"}' ;; *) code=400; body='{"code":"rest_missing_callback_param"}' ;; esac ;;
      *)
        body="<html><head><title>$title</title><meta name=\"generator\" content=\"WordPress 6.1.1\" /></head><body>wp-content</body></html>" ;;
    esac ;;
  *)
    title="WordPress"
    body="<html><head><title>WordPress</title><meta name=\"generator\" content=\"WordPress 6.1.1\" /></head><body>wp-content</body></html>" ;;
esac

# ---- failure knobs -------------------------------------------------------- #
if [ -n "${STUB_WRONG_VERSION:-}" ] && [ "$token" = "$STUB_WRONG_VERSION" ]; then
  [ -n "$xgen" ] && xgen="Drupal 6 (http://drupal.org)"
  case "$server" in Apache/*) server="Apache/0.0 (Unix)" ;; nginx/*) server="nginx/0.0" ;; esac
  body=$(printf '%s' "$body" | sed -E 's/content="WordPress [^"]*"/content="WordPress 0.0"/g; s/"rcversion":[0-9]+/"rcversion":99999/g; s/Stable tag: [^<]*/Stable tag: 0.0/g; s#<version>[^<]*</version>#<version>0.0</version>#g; s/^Drupal [0-9.]+/Drupal 0.0/')
fi

if [ -n "${STUB_WRONG_CONFIG:-}" ] && [ "$token" = "$STUB_WRONG_CONFIG" ]; then
  if printf '%s' "$path" | grep -Eq '^(/jsonapi/node/article|/node/1\?_format=hal_json|/installer/|/\?page_id=6|/\?rest_route=/wpgmza/v1/markers|/\?rest_route=/reallysimplessl/|/api/index.php/|/cgi-bin/|/wp-admin/options.php|/wp-login.php)'; then
    code=500; body="wrong config"; loc=""
  fi
fi

if [ "${STUB_LABEL_HIT:-0}" = "1" ]; then
  title="B2 v"; feed_title="B2 v"
  body=$(printf '%s' "$body" | sed -E 's#<title>[^<]*</title>#<title>B2 v</title>#')
fi

if [ "${STUB_PORT_LEAK:-0}" = "1" ]; then
  body="${body} 127.0.0.1:19001"
fi

if [ "${STUB_PORT_LEAK_DB:-0}" = "1" ]; then
  body="${body} 127.0.0.1:13340"
fi

if [ "${STUB_DIGIT_RUN:-0}" = "1" ]; then
  # a real Drupal HAL payload shape: 13335 is inside the timestamp, not a port
  body="${body} {\"last_comment_timestamp\":1791333506}"
fi

# ---- emit ----------------------------------------------------------------- #
if [ -n "$hdrfile" ] && [ "$hdrfile" != "-" ]; then
  {
    printf 'HTTP/1.1 %s X\r\n' "$code"
    [ -n "$server" ] && printf 'Server: %s\r\n' "$server"
    [ -n "$xgen" ] && printf 'X-Generator: %s\r\n' "$xgen"
    [ -n "$xphp" ] && printf 'X-Powered-By: %s\r\n' "$xphp"
    [ -n "$loc" ] && printf 'Location: %s\r\n' "$loc"
    printf 'Content-Type: text/html\r\n\r\n'
  } > "$hdrfile"
fi

if [ -n "$out" ] && [ "$out" != "-" ]; then
  printf '%s' "$body" > "$out"
  printf '%s' "$code"
  exit 0
fi

if [ -n "$writefmt" ]; then
  printf '%s' "$code"
  exit 0
fi

printf '%s' "$body"
