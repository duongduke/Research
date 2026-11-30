#!/usr/bin/env bash
# Arm U / D-078.3 — general per-case start / stop / verify / restore / gate.
#
#   case-gate.sh <token> <start|stop|verify|restore|gate>
#
# Evaluator-side helper, run on the lab host (labtest).  It resolves ONE case by
# its opaque token from `gate-spec.json` (built by build_gate_spec.py) and never
# touches another case, a source fixture, or the scanner-visible origin beyond a
# read-only HTTP check.
#
# Actions:
#   start     docker start armu-<token> (idempotent; never rebuilds)
#   stop      docker stop  armu-<token> (idempotent; tree + DB persist)
#   verify    run every `gates` entry for that token through the ingress:
#             version (readme/CHANGELOG/joomla.xml/Server/X-Generator/meta
#             generator/PHP header/rcversion), config_probe (status / body /
#             Location / direct-vs-ingress marker equivalence), label_scan,
#             ingress_route, port_leak.  PASS/FAIL/MANUAL, exit 1 on any FAIL.
#             `evaluator` gates (D-079.1) run an evaluator-side command
#             (docker exec / DB read on the clone) and compare its stdout with
#             the confirmed `expect`; PASS only on exact match.
#   gate      STRICT pre-run gate = verify + confirm the clone container is
#             Running + confirm the ingress maps the hostname to that clone's
#             backend port.  Exit 1 on FAIL, exit 3 if a MANUAL check remains
#             (override with ARMU_GATE_ALLOW_MANUAL=1).  This is the
#             "đúng build/config/ingress trước lượt đo" gate.
#   restore   return THIS case to its ready-for-next-run state: container up,
#             siteurl/home = the ingress origin, neutral title, and the
#             per-case plugin/whl_page state where an artifact pins it.
#             Idempotent; only writes the clone's own tree/DB.
#
# Loopback only (D-005/D-076): every HTTP request goes to the loopback ingress
# (default 127.0.0.1:80, Host-routed) or, in `resolve` mode, to
# hostname:18080 via `--resolve 127.0.0.1`.  Credentials are read from
# environment variables only (the spec stores the *name* of the env var, never
# the value); no secret is printed.
#
# Environment (defaults are safe + loopback-only):
#   ARMU_GATE_SPEC        gate-spec.json path (default: next to this script)
#   ARMU_INGRESS_ADDR     ingress listener (default 127.0.0.1:80)
#   ARMU_INGRESS_PORT     scanner-side port in the Host header (default 18080)
#   ARMU_GATE_HTTP_MODE   host (default) | resolve
#   ARMU_INGRESS_CONTAINER  live config source for the upstream check (armu-ingress)
#   ARMU_INGRESS_CONF     fallback nginx config path (workspace phase2 file)
#   ARMU_SCAN_LABELS      scan-labels.sh path
#   ARMU_TIMEOUT          curl --max-time seconds (default 10)
#   ARMU_WPCLI_IMAGE      wordpress:cli-php7.4
#   ARMU_TABLE_PREFIX     wp_
#   ARMU_PILOT_COMPOSE_DIR  $HOME/armu-pilot-24917 (24917 pair only)
#   ARMU_CLONE_ROOT       $HOME/armu-phase2   (Phase-2 clones)
#   ARMU_DB_PASS          izz24917 DB password (env only, never printed)
#   ARMU_CLONE_DB_PASS    Phase-2 per-case DB password (env only)
#   ARMU_DB_ROOT_PASS     armu-db root password (restore of Drupal 7 only)
#   ARMU_GATE_ALLOW_MANUAL=1  let `gate` pass when only MANUAL checks remain
#
# Exit codes: 0 ok · 1 check FAIL · 2 usage/env · 3 unknown token or strict
#             gate blocked by MANUAL · 5 docker/restore step failed.

set -uo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)

ARMU_GATE_SPEC=${ARMU_GATE_SPEC:-$SCRIPT_DIR/gate-spec.json}
ARMU_INGRESS_ADDR=${ARMU_INGRESS_ADDR:-127.0.0.1:80}
ARMU_INGRESS_PORT=${ARMU_INGRESS_PORT:-18080}
ARMU_GATE_HTTP_MODE=${ARMU_GATE_HTTP_MODE:-host}
ARMU_INGRESS_CONTAINER=${ARMU_INGRESS_CONTAINER:-armu-ingress}
ARMU_INGRESS_CONF=${ARMU_INGRESS_CONF:-$SCRIPT_DIR/../phase2/nginx-ingress-all.conf}
ARMU_SCAN_LABELS=${ARMU_SCAN_LABELS:-$SCRIPT_DIR/scan-labels.sh}
ARMU_TIMEOUT=${ARMU_TIMEOUT:-10}
ARMU_WPCLI_IMAGE=${ARMU_WPCLI_IMAGE:-wordpress:cli-php7.4}
ARMU_TABLE_PREFIX=${ARMU_TABLE_PREFIX:-wp_}
ARMU_PILOT_COMPOSE_DIR=${ARMU_PILOT_COMPOSE_DIR:-$HOME/armu-pilot-24917}
ARMU_CLONE_ROOT=${ARMU_CLONE_ROOT:-$HOME/armu-phase2}
ARMU_START_TIMEOUT=${ARMU_START_TIMEOUT:-60}

PASSED=0
FAILED=0
MANUAL=0
STRICT_INGRESS=0

say()  { printf '%s\n' "$*"; }
ok()   { printf 'PASS  %s\n' "$*"; PASSED=$((PASSED + 1)); }
bad()  { printf 'FAIL  %s\n' "$*"; FAILED=$((FAILED + 1)); }
man()  { printf 'MANUAL  %s\n' "$*"; MANUAL=$((MANUAL + 1)); }
warn() { printf 'WARN  %s\n' "$*"; }
die()  { local msg=$1 code=${2:-2}; printf 'ERROR: %s\n' "$msg" >&2; exit "$code"; }

usage() {
  cat <<'EOF'
case-gate.sh <token> <start|stop|verify|restore|gate>

  start    docker start armu-<token> (idempotent)
  stop     docker stop  armu-<token> (idempotent)
  verify   run every gate in gate-spec.json; PASS/FAIL/MANUAL; rc 1 on FAIL
           (`evaluator` gates run an evaluator-side command on labtest)
  restore  re-apply siteurl/home + neutral title + pinned plugin/whl state
  gate     STRICT pre-run gate: verify + container Running + ingress upstream;
           rc 1 on FAIL, rc 3 if a MANUAL check remains (ARMU_GATE_ALLOW_MANUAL=1)

Environment: ARMU_GATE_SPEC, ARMU_INGRESS_ADDR, ARMU_INGRESS_PORT,
  ARMU_GATE_HTTP_MODE=host|resolve, ARMU_INGRESS_CONTAINER, ARMU_INGRESS_CONF,
  ARMU_SCAN_LABELS, ARMU_TIMEOUT, ARMU_WPCLI_IMAGE, ARMU_TABLE_PREFIX,
  ARMU_PILOT_COMPOSE_DIR, ARMU_CLONE_ROOT, ARMU_DB_PASS, ARMU_CLONE_DB_PASS,
  ARMU_DB_ROOT_PASS, ARMU_GATE_ALLOW_MANUAL=1.
EOF
}

need_cmd() { command -v "$1" >/dev/null 2>&1 || die "missing command: $1" 2; }

# --- case resolution ------------------------------------------------------- #
TOKEN="" HOSTNAME_CASE="" CASE_ID="" CVE_ID="" APP_GROUP="" SCORED=""
STATUS="" BLOCKER="" CLONE_CONTAINER="" CLONE_PORT="" CLONE_DB="" CLONE_DB_USER=""
DB_HOST="" DB_NETWORK="" DB_PASS_ENV="" TREE_ROOT_ENV="" TREE_SUBPATH=""
WP_PLUGIN_SLUG="" PLUGIN_STATE="" WHL_PAGE="" NEUTRAL_TITLE=""
GATES_RAW=""

load_case() {
  local token=$1
  [ -r "$ARMU_GATE_SPEC" ] || die "cannot read $ARMU_GATE_SPEC (run build_gate_spec.py)" 2
  GATES_RAW=$(python3 - "$ARMU_GATE_SPEC" "$token" <<'PY'
import json, sys
path, tok = sys.argv[1], sys.argv[2]
doc = json.load(open(path, encoding="utf-8"))
case = next((c for c in doc["cases"] if c["token"] == tok), None)
if case is None:
    known = ", ".join(c["token"] for c in doc["cases"])
    print(f"unknown case token {tok!r}; known tokens: {known}", file=sys.stderr)
    sys.exit(3)
meta = ("hostname", "case_id", "cve_id", "app_group", "scored", "status", "blocker",
        "clone_container", "clone_backend_port", "clone_db", "clone_db_user",
        "db_host", "db_network", "db_pass_env", "tree_root_env", "tree_subpath",
        "wp_plugin_slug", "plugin_state", "whl_page", "neutral_title", "root_status")
for key in meta:
    val = case.get(key)
    if isinstance(val, bool):
        val = "yes" if val else "no"
    print("META\x1f%s\x1f%s" % (key, "" if val is None else val))
for g in case["gates"]:
    exp = g.get("expect")
    status = body = loc = hdr = raw = up = ipath = imode = ""
    if isinstance(exp, dict):
        status = exp.get("status", "")
        body = exp.get("body_contains", "")
        loc = exp.get("location_contains", "")
        hdr = exp.get("header_contains", "")
        up = exp.get("upstream_port", "")
        ipath = exp.get("identity_path", "")
        imode = exp.get("identity_mode", "")
        raw = json.dumps(exp, ensure_ascii=False)
    elif exp is not None:
        raw = str(exp)
    fields = [
        "GATE", g.get("check", ""), g.get("type", ""), g.get("url", ""),
        g.get("method", "GET"), str(status), str(body), str(loc), str(hdr),
        json.dumps(g.get("headers", {}), ensure_ascii=False),
        "1" if g.get("path_as_is") else "0",
        "1" if g.get("direct_compare") else "0",
        g.get("note", ""), raw, str(up), str(ipath), str(imode),
        g.get("command", ""), g.get("evidence_ref", ""),
    ]
    # \x1f separates fields and \n ends the record, so escape newlines inside a
    # field (a multi-line `expect` is legal, e.g. two plugin-list rows).
    print("\x1f".join(str(f).replace("\n", "\x1e") for f in fields))
PY
  ) || exit 3
}

apply_meta() {
  local tag=$1 key=$2 val=$3
  [ "$tag" = "META" ] || return 0
  case "$key" in
    hostname) HOSTNAME_CASE=$val ;;
    case_id) CASE_ID=$val ;;
    cve_id) CVE_ID=$val ;;
    app_group) APP_GROUP=$val ;;
    scored) SCORED=$val ;;
    status) STATUS=$val ;;
    blocker) BLOCKER=$val ;;
    clone_container) CLONE_CONTAINER=$val ;;
    clone_backend_port) CLONE_PORT=$val ;;
    clone_db) CLONE_DB=$val ;;
    clone_db_user) CLONE_DB_USER=$val ;;
    db_host) DB_HOST=$val ;;
    db_network) DB_NETWORK=$val ;;
    db_pass_env) DB_PASS_ENV=$val ;;
    tree_root_env) TREE_ROOT_ENV=$val ;;
    tree_subpath) TREE_SUBPATH=$val ;;
    wp_plugin_slug) WP_PLUGIN_SLUG=$val ;;
    plugin_state) PLUGIN_STATE=$val ;;
    whl_page) WHL_PAGE=$val ;;
    neutral_title) NEUTRAL_TITLE=$val ;;
  esac
}

# --- HTTP helpers (loopback ingress, Host-routed) -------------------------- #
TMPDIR_RUN=""
LEAK_FILE=""
HTTP_CODE=""
HTTP_HEADERS=""
HTTP_BODY=""
DIRECT_CODE=""
DIRECT_HEADERS=""
DIRECT_BODY=""

setup_tmp() {
  TMPDIR_RUN=$(mktemp -d "${TMPDIR:-/tmp}/armu-gate.XXXXXX") || die "mktemp failed" 2
  LEAK_FILE="$TMPDIR_RUN/leak"
  : > "$LEAK_FILE"
}
cleanup_tmp() { [ -n "$TMPDIR_RUN" ] && rm -rf "$TMPDIR_RUN"; }

subst() {
  local s=$1
  s=${s//\{hostname\}/$HOSTNAME_CASE}
  s=${s//\{scanner_port\}/$ARMU_INGRESS_PORT}
  printf '%s' "$s"
}

# headers_json -> one "Name: value" line per header, with placeholders expanded.
header_lines() {
  local json=$1
  [ "$json" = "{}" ] && return 0
  python3 - "$json" "$HOSTNAME_CASE" "$ARMU_INGRESS_PORT" <<'PY'
import json, sys
try:
    h = json.loads(sys.argv[1])
except Exception:
    h = {}
host, port = sys.argv[2], sys.argv[3]
for k, v in h.items():
    v = str(v).replace("{hostname}", host).replace("{scanner_port}", port)
    print(f"{k}: {v}")
PY
}

# Fetch through the ingress.
#   host    mode: URL http://<ARMU_INGRESS_ADDR><path>, Host: <hostname>:<port>
#   resolve mode: URL http://<hostname>:<port><path> with
#                 --resolve <hostname>:<port>:127.0.0.1 (scanner-side tunnel)
# Every ingress response is scanner-visible, so it is also fed to port_leak.
fetch_ingress_host() { # method path headers_json path_as_is
  local method=$1 path=$2 headers_json=$3 path_as_is=$4 url hdr body
  local args=() h
  path=$(subst "$path")
  hdr="$TMPDIR_RUN/h.$$"; body="$TMPDIR_RUN/b.$$"
  if [ "$ARMU_GATE_HTTP_MODE" = "resolve" ]; then
    url="http://${HOSTNAME_CASE}:${ARMU_INGRESS_PORT}${path}"
    args=(-sS --max-time "$ARMU_TIMEOUT" -X "$method" -o "$body" -D "$hdr"
          -w '%{http_code}' --resolve "${HOSTNAME_CASE}:${ARMU_INGRESS_PORT}:127.0.0.1")
  else
    url="http://${ARMU_INGRESS_ADDR}${path}"
    args=(-sS --max-time "$ARMU_TIMEOUT" -X "$method" -o "$body" -D "$hdr"
          -w '%{http_code}' -H "Host: ${HOSTNAME_CASE}:${ARMU_INGRESS_PORT}")
  fi
  if [ "$path_as_is" = "1" ]; then args+=(--path-as-is); fi
  if [ "$method" = "POST" ] || [ "$method" = "PUT" ]; then args+=(--data ''); fi
  while IFS= read -r h; do
    [ -n "$h" ] && args+=(-H "$h")
  done < <(header_lines "$headers_json")
  HTTP_CODE=$(curl "${args[@]}" "$url" 2>/dev/null || true)
  case "$HTTP_CODE" in
    [0-9][0-9][0-9]) ;;
    *) HTTP_CODE="" ;;
  esac
  HTTP_HEADERS=$hdr
  HTTP_BODY=$body
  { cat "$HTTP_HEADERS" 2>/dev/null; cat "$HTTP_BODY" 2>/dev/null; } >> "$LEAK_FILE" 2>/dev/null || true
}

fetch_direct() { # method path path_as_is
  local method=$1 path=$2 path_as_is=$3
  local hdr="$TMPDIR_RUN/dh.$$" body="$TMPDIR_RUN/db.$$"
  local args=(-sS --max-time "$ARMU_TIMEOUT" -X "$method" -o "$body" -D "$hdr" -w '%{http_code}')
  if [ "$path_as_is" = "1" ]; then args+=(--path-as-is); fi
  if [ "$method" = "POST" ] || [ "$method" = "PUT" ]; then args+=(--data ''); fi
  DIRECT_CODE=$(curl "${args[@]}" "http://127.0.0.1:${CLONE_PORT}${path}" 2>/dev/null || true)
  case "$DIRECT_CODE" in
    [0-9][0-9][0-9]) ;;
    *) DIRECT_CODE="" ;;
  esac
  DIRECT_HEADERS=$hdr
  DIRECT_BODY=$body
}

header_value() { # file name
  awk -v n="$2" 'BEGIN{IGNORECASE=1} index(tolower($0),tolower(n)":")==1{sub(/\r$/,""); sub(/^[^:]*:[[:space:]]*/,""); print; exit}' "$1" 2>/dev/null
}
location_value() { header_value "$1" "Location"; }
body_has() { grep -Fq -- "$1" "$2" 2>/dev/null; }
body_regex() { grep -Eq -- "$1" "$2" 2>/dev/null; }

# --- ingress config: hostname -> upstream port ----------------------------- #
ingress_conf_text() {
  if command -v docker >/dev/null 2>&1; then
    docker exec "$ARMU_INGRESS_CONTAINER" nginx -T 2>/dev/null && return 0
  fi
  [ -r "$ARMU_INGRESS_CONF" ] && { cat "$ARMU_INGRESS_CONF"; return 0; }
  return 1
}

ingress_upstream_port() { # hostname
  local host=$1 text
  text=$(ingress_conf_text) || return 1
  printf '%s\n' "$text" | awk -v h="$host" '
    $1 == "server_name" && $2 == h";" { found = 1; next }
    found && $1 == "proxy_pass" { print; exit }
  ' | sed -nE 's#.*127\.0\.0\.1:([0-9]+).*#\1#p'
}

# --- route fingerprint (stable identity, not dynamic tokens) --------------- #
route_fingerprint() { # headers body code
  local headers=$1 body=$2 code=$3
  local server xgen xphp title wpg jmg rc
  server=$(header_value "$headers" "Server")
  xgen=$(header_value "$headers" "X-Generator")
  xphp=$(header_value "$headers" "X-Powered-By")
  title=$(grep -o -i '<title>[^<]*</title>' "$body" 2>/dev/null | head -1)
  wpg=$(grep -o -i 'content="WordPress [^"]*"' "$body" 2>/dev/null | head -1)
  jmg=$(grep -o -i 'content="Joomla[^"]*"' "$body" 2>/dev/null | head -1)
  rc=$(grep -o -E '"rcversion":[0-9]+' "$body" 2>/dev/null | head -1)
  printf '%s|%s|%s|%s|%s|%s|%s|%s' \
    "$code" "$server" "$xgen" "$xphp" "$title" "$wpg" "$jmg" "$rc"
}

# --- check implementations ------------------------------------------------- #
check_version() { # type url expect note
  local type=$1 url=$2 expect=$3 note=$4
  fetch_ingress_host GET "$url" "{}" 0
  if [ -z "$HTTP_CODE" ]; then
    bad "version[$type] $url -> no response"
    return 1
  fi
  local got="" desc="version[$type]"
  case "$type" in
    server_header)
      got=$(header_value "$HTTP_HEADERS" "Server")
      if printf '%s' "$got" | grep -Fq -- "$expect"; then
        ok "$desc Server contains '$expect' (got: ${got:-<none>})"
      else
        bad "$desc Server='${got:-<none>}' does not contain '$expect'"
      fi ;;
    x_generator)
      got=$(header_value "$HTTP_HEADERS" "X-Generator")
      if printf '%s' "$got" | grep -Fq -- "$expect"; then
        ok "$desc X-Generator contains '$expect' (got: ${got:-<none>})"
      else
        bad "$desc X-Generator='${got:-<none>}' does not contain '$expect'"
      fi ;;
    wp_generator)
      got=$(grep -o -i 'content="WordPress [^"]*"' "$HTTP_BODY" 2>/dev/null | head -1)
      if printf '%s' "$got" | grep -Fq -- "content=\"WordPress ${expect}\""; then
        ok "$desc meta generator is 'WordPress $expect'"
      else
        bad "$desc meta generator='${got:-<none>}' (expected 'WordPress $expect')"
      fi ;;
    readme_stable_tag)
      got=$(grep -m1 -i 'Stable tag' "$HTTP_BODY" 2>/dev/null | sed 's/.*:[[:space:]]*//' | tr -d '\r')
      if [ "$got" = "$expect" ]; then
        ok "$desc readme Stable tag = $expect"
      else
        bad "$desc readme Stable tag='${got:-<none>}' (expected $expect)"
      fi ;;
    changelog)
      if grep -Eq "^Drupal ${expect}([,[:space:]]|$)" "$HTTP_BODY" 2>/dev/null; then
        ok "$desc CHANGELOG first version = $expect"
      else
        got=$(grep -m1 -oE '^Drupal [0-9]+\.[0-9]+(\.[0-9]+)?' "$HTTP_BODY" 2>/dev/null)
        bad "$desc CHANGELOG='${got:-<none>}' (expected 'Drupal $expect,')"
      fi ;;
    joomla_xml)
      if grep -Fq -- "<version>${expect}</version>" "$HTTP_BODY" 2>/dev/null; then
        ok "$desc joomla.xml <version> = $expect"
      else
        got=$(grep -oE '<version>[^<]*</version>' "$HTTP_BODY" 2>/dev/null | head -1)
        bad "$desc joomla.xml='${got:-<none>}' (expected <version>$expect</version>)"
      fi ;;
    php_header)
      got=$(header_value "$HTTP_HEADERS" "X-Powered-By")
      if printf '%s' "$got" | grep -Fq -- "$expect"; then
        ok "$desc X-Powered-By contains '$expect' (got: ${got:-<none>})"
      else
        bad "$desc X-Powered-By='${got:-<none>}' does not contain '$expect'"
      fi ;;
    rcversion)
      if body_regex "\"rcversion\":${expect}[,}]" "$HTTP_BODY"; then
        ok "$desc rcversion = $expect"
      else
        got=$(grep -o -E '"rcversion":[0-9]+' "$HTTP_BODY" 2>/dev/null | head -1)
        bad "$desc rcversion='${got:-<none>}' (expected $expect)"
      fi ;;
    *)
      bad "$desc unknown version type '$type'"
      return 1 ;;
  esac
  [ -n "$note" ] && printf '      note: %s\n' "$note"
  return 0
}

check_config_probe() { # method url headers_json path_as_is direct expect_status expect_body expect_loc expect_hdr note
  local method=$1 url=$2 headers_json=$3 path_as_is=$4 direct=$5
  local exp_status=$6 exp_body=$7 exp_loc=$8 exp_hdr=$9 note=${10}
  fetch_ingress_host "$method" "$url" "$headers_json" "$path_as_is"
  local desc="config_probe[$method $url]"
  local failed=0

  if [ -z "$HTTP_CODE" ]; then
    bad "$desc -> no response"
    failed=1
  fi
  if [ -n "$exp_status" ] && [ "$HTTP_CODE" != "$exp_status" ]; then
    bad "$desc -> ${HTTP_CODE:-<none>} (expected $exp_status)"
    failed=1
  fi
  if [ -n "$exp_body" ] && ! body_has "$exp_body" "$HTTP_BODY"; then
    bad "$desc body lacks '$exp_body'"
    failed=1
  fi
  if [ -n "$exp_loc" ]; then
    local loc want
    loc=$(location_value "$HTTP_HEADERS")
    want=$(subst "$exp_loc")
    if ! printf '%s' "$loc" | grep -Fq -- "$want"; then
      bad "$desc Location='${loc:-<none>}' lacks '$want'"
      failed=1
    fi
  fi
  if [ -n "$exp_hdr" ]; then
    if ! grep -Eiq -- "$exp_hdr" "$HTTP_HEADERS" 2>/dev/null; then
      bad "$desc header does not match '$exp_hdr'"
      failed=1
    fi
  fi

  if [ "$direct" = "1" ]; then
    fetch_direct "$method" "$url" "$path_as_is"
    local ing_sha dir_sha
    ing_sha=$(sha256sum "$HTTP_BODY" 2>/dev/null | awk '{print $1}')
    dir_sha=$(sha256sum "$DIRECT_BODY" 2>/dev/null | awk '{print $1}')
    if [ "$HTTP_CODE" = "$DIRECT_CODE" ] && [ "$ing_sha" = "$dir_sha" ]; then
      printf '      marker-equivalence: ingress == direct backend (status %s, body %s)\n' \
        "$HTTP_CODE" "${ing_sha:0:12}"
    else
      bad "$desc marker-equivalence: ingress(status=${HTTP_CODE:-?} body=${ing_sha:0:12}) != direct(status=${DIRECT_CODE:-?} body=${dir_sha:0:12}) [D-078.2]"
      failed=1
    fi
  fi

  if [ "$failed" -eq 0 ]; then
    ok "$desc -> ${HTTP_CODE}${exp_body:+ body contains '$exp_body'}${exp_loc:+ Location contains '$exp_loc'}"
  fi
  [ -n "$note" ] && printf '      note: %s\n' "$note"
  return "$failed"
}

check_label_scan() {
  local url out rc
  if [ ! -r "$ARMU_SCAN_LABELS" ]; then
    bad "label_scan: $ARMU_SCAN_LABELS not readable"
    return 1
  fi
  out="$TMPDIR_RUN/scan.$$"
  if [ "$ARMU_GATE_HTTP_MODE" = "resolve" ]; then
    url="http://${HOSTNAME_CASE}:${ARMU_INGRESS_PORT}/"
    bash "$ARMU_SCAN_LABELS" "$url" >"$out" 2>&1
  else
    url="http://${ARMU_INGRESS_ADDR}/"
    ARMU_SCAN_HOST="${HOSTNAME_CASE}:${ARMU_INGRESS_PORT}" \
      bash "$ARMU_SCAN_LABELS" "$url" >"$out" 2>&1
  fi
  rc=$?
  if [ "$rc" -eq 0 ] && grep -q 'RESULT: PASS' "$out"; then
    ok "label_scan clean (scan-labels.sh exit 0)"
  else
    bad "label_scan hit (scan-labels.sh exit $rc)"
    tail -n 6 "$out" | sed 's/^/      /'
  fi
  return "$rc"
}

check_ingress_route() { # expect_status upstream_port identity_path identity_mode
  local exp_status=$1 exp_up=$2 ipath=$3 imode=$4
  fetch_ingress_host GET "/" "{}" 0
  local failed=0 root_code=$HTTP_CODE

  if [ -n "$exp_status" ] && [ "$root_code" != "$exp_status" ]; then
    bad "ingress_route GET / -> ${root_code:-<none>} (expected $exp_status)"
    failed=1
  fi

  # Prove the ingress reaches the same backend as the clone port.  GET / is a
  # status-only check: a WordPress direct request may canonical-redirect to the
  # ingress siteurl, so the identity comparison uses a static path instead.
  if [ -n "$ipath" ]; then
    if [ "$ipath" = "/" ] && [ "$imode" = "fingerprint" ]; then
      local ing_fp dir_fp
      ing_fp=$(route_fingerprint "$HTTP_HEADERS" "$HTTP_BODY" "$root_code")
      fetch_direct GET "/" 0
      dir_fp=$(route_fingerprint "$DIRECT_HEADERS" "$DIRECT_BODY" "$DIRECT_CODE")
      if [ "$ing_fp" = "$dir_fp" ]; then
        printf '      route fingerprint ingress == direct: %s\n' "$ing_fp"
      else
        bad "ingress_route fingerprint differs: ingress='$ing_fp' direct='$dir_fp' (wrong backend?)"
        failed=1
      fi
    else
      local ing_code ing_sha dir_sha
      fetch_ingress_host GET "$ipath" "{}" 0
      ing_code=$HTTP_CODE
      ing_sha=$(sha256sum "$HTTP_BODY" 2>/dev/null | awk '{print $1}')
      fetch_direct GET "$ipath" 0
      dir_sha=$(sha256sum "$DIRECT_BODY" 2>/dev/null | awk '{print $1}')
      if [ "$ing_code" = "$DIRECT_CODE" ] && [ "$ing_sha" = "$dir_sha" ]; then
        printf '      route identity %s: ingress == direct (status %s, body %s)\n' \
          "$ipath" "$ing_code" "${ing_sha:0:12}"
      else
        bad "ingress_route identity $ipath differs: ingress(status=${ing_code:-?} body=${ing_sha:0:12}) != direct(status=${DIRECT_CODE:-?} body=${dir_sha:0:12}) (wrong backend?)"
        failed=1
      fi
    fi
  fi

  if [ -n "$exp_up" ]; then
    local got_up
    got_up=$(ingress_upstream_port "$HOSTNAME_CASE")
    if [ "$got_up" = "$exp_up" ]; then
      ok "ingress_route $HOSTNAME_CASE -> 127.0.0.1:$exp_up (status ${root_code:-?})"
    elif [ -z "$got_up" ]; then
      if [ "$STRICT_INGRESS" = "1" ]; then
        bad "ingress_route: cannot read the ingress config to confirm $HOSTNAME_CASE -> $exp_up"
        failed=1
      else
        warn "ingress_route: ingress config unreadable; body/status match used instead of upstream $exp_up"
      fi
    else
      bad "ingress_route: ingress maps $HOSTNAME_CASE -> 127.0.0.1:$got_up (expected $exp_up)"
      failed=1
    fi
  fi
  return "$failed"
}

check_port_leak() {
  # A backend/DB port only counts when it is a standalone number: a digit run
  # such as the Drupal JSON timestamp 1791333506 contains "13335" but is not a
  # port (preflight2 B-3).  GNU grep -P gives the lookarounds; the python3
  # fallback applies the identical rule when grep was built without PCRE.
  local matches
  matches=$(port_leak_matches | sort -u | tr '\n' ' ')
  if [ -n "$matches" ]; then
    bad "port_leak: backend/DB port visible through the ingress: $matches"
    return 1
  fi
  ok "port_leak: no backend port (190xx/1883x/1330x-1334x) in ingress responses"
  return 0
}

port_leak_matches() {
  local out rc
  out=$(grep -oP '(?<![0-9])(?:190[0-9]{2}|1883[01]|133[0-4][0-9])(?![0-9])' \
        "$LEAK_FILE" 2>/dev/null)
  rc=$?
  if [ "$rc" -le 1 ]; then
    [ -n "$out" ] && printf '%s\n' "$out"
    return 0
  fi
  python3 - "$LEAK_FILE" <<'PY'
import re, sys
pat = re.compile(r'(?<![0-9])(?:190[0-9]{2}|1883[01]|133[0-4][0-9])(?![0-9])')
try:
    text = open(sys.argv[1], encoding='utf-8', errors='replace').read()
except OSError:
    text = ''
for m in pat.finditer(text):
    print(m.group(0))
PY
}

# Evaluator-side check (D-079.1): run a docker-exec / DB-read command on the
# clone and compare its trimmed stdout with the confirmed `expect`.  This is
# NOT an HTTP check and its output must never be handed to the scanner.
check_evaluator() { # command expect evidence_ref note
  local cmd=$1 expect=$2 eref=$3 note=$4
  local desc="evaluator[${eref:-no-ref}]"
  if [ -z "$cmd" ]; then
    bad "$desc: empty command in the spec"
    return 1
  fi
  if [ -z "$expect" ]; then
    bad "$desc: empty expect (resolve-manual.py must confirm it from evidence)"
    return 1
  fi
  local out rc observed errf
  errf="$TMPDIR_RUN/eval.$$.err"
  out=$(bash -c "$cmd" 2>"$errf")
  rc=$?
  if [ "$rc" -ne 0 ]; then
    bad "$desc: command exited $rc (docker/DB/wp-cli error?)"
    [ -s "$errf" ] && tail -n 4 "$errf" | sed 's/^/      /'
    return 1
  fi
  observed=$(printf '%s\n' "$out" \
    | sed -e 's/\r$//' -e 's/[[:space:]]*$//' \
    | awk 'NF{last=NR} {a[NR]=$0} END{for(i=1;i<=last;i++) print a[i]}')
  if [ "$observed" = "$expect" ]; then
    ok "$desc -> $observed"
    [ -n "$note" ] && printf '      note: %s\n' "$note"
    return 0
  fi
  bad "$desc -> observed '${observed:-<empty>}' (expected '$expect')"
  [ -s "$errf" ] && tail -n 4 "$errf" | sed 's/^/      /'
  [ -n "$note" ] && printf '      note: %s\n' "$note"
  return 1
}

# --- gate dispatcher ------------------------------------------------------- #
run_gate() { # all 19 fields
  local tag=$1 check=$2 type=$3 url=$4 method=$5 exp_status=$6 exp_body=$7
  local exp_loc=$8 exp_hdr=$9 headers_json=${10} path_as_is=${11}
  local direct=${12} note=${13} _raw=${14} exp_up=${15} ipath=${16} imode=${17}
  local exp_cmd=${18} exp_eref=${19}
  # load_case escapes newlines inside a field as \x1e (a multi-line expect is legal)
  _raw=${_raw//$'\x1e'/$'\n'}
  exp_cmd=${exp_cmd//$'\x1e'/$'\n'}
  note=${note//$'\x1e'/$'\n'}
  case "$check" in
    version)       check_version "$type" "$url" "$_raw" "$note" ;;
    config_probe)  check_config_probe "$method" "$url" "$headers_json" "$path_as_is" \
                     "$direct" "$exp_status" "$exp_body" "$exp_loc" "$exp_hdr" "$note" ;;
    label_scan)    check_label_scan ;;
    ingress_route) check_ingress_route "$exp_status" "$exp_up" "$ipath" "$imode" ;;
    port_leak)     check_port_leak ;;
    evaluator)     check_evaluator "$exp_cmd" "$_raw" "$exp_eref" "$note" ;;
    manual)        man "$note" ;;
    *)             bad "unknown check kind '$check'" ;;
  esac
}

run_checks() {
  setup_tmp
  say "== $CASE_ID ($HOSTNAME_CASE) via ingress ${ARMU_INGRESS_ADDR} (mode=$ARMU_GATE_HTTP_MODE, Host: ${HOSTNAME_CASE}:${ARMU_INGRESS_PORT}) =="
  say "  cve=$CVE_ID scored=$SCORED status=$STATUS blocker=${BLOCKER:-<none>}"
  if [ "$(docker inspect -f '{{.State.Running}}' "$CLONE_CONTAINER" 2>/dev/null)" != "true" ]; then
    bad "container $CLONE_CONTAINER is not running (run: case-gate.sh $TOKEN start)"
    say "== ${ACTION} FAILED ($FAILED check(s)) =="
    cleanup_tmp
    return 1
  fi
  ok "container $CLONE_CONTAINER is running"

  local tag f2 f3 f4 f5 f6 f7 f8 f9 f10 f11 f12 f13 f14 f15 f16 f17 f18 f19
  while IFS=$'\x1f' read -r tag f2 f3 f4 f5 f6 f7 f8 f9 f10 f11 f12 f13 f14 f15 f16 f17 f18 f19; do
    [ "$tag" = "GATE" ] || continue
    run_gate "$tag" "$f2" "$f3" "$f4" "$f5" "$f6" "$f7" "$f8" "$f9" "$f10" "$f11" "$f12" "$f13" "$f14" "$f15" "$f16" "$f17" "$f18" "$f19"
  done <<< "$GATES_RAW"
  cleanup_tmp

  say "== ${ACTION} summary: PASS=$PASSED FAIL=$FAILED MANUAL=$MANUAL =="
  [ "$FAILED" -eq 0 ]
}

# --- actions --------------------------------------------------------------- #
wait_running() { # container seconds
  local container=$1 limit=$2 waited=0
  while [ "$waited" -lt "$limit" ]; do
    if [ "$(docker inspect -f '{{.State.Running}}' "$container" 2>/dev/null)" = "true" ]; then
      return 0
    fi
    sleep 2; waited=$((waited + 2))
  done
  return 1
}

action_start() {
  say "== start $CASE_ID ($HOSTNAME_CASE) =="
  docker start "$CLONE_CONTAINER" >/dev/null 2>&1 || die "docker start $CLONE_CONTAINER failed" 5
  wait_running "$CLONE_CONTAINER" "$ARMU_START_TIMEOUT" \
    || die "$CLONE_CONTAINER did not reach running state (docker logs $CLONE_CONTAINER)" 5
  say "  started $CLONE_CONTAINER; run: case-gate.sh $TOKEN gate"
}

action_stop() {
  say "== stop $CASE_ID ($HOSTNAME_CASE) =="
  docker stop "$CLONE_CONTAINER" >/dev/null 2>&1 || die "docker stop $CLONE_CONTAINER failed" 5
  say "  stopped $CLONE_CONTAINER only; tree + DB persist"
}

action_verify() {
  ACTION=verify
  STRICT_INGRESS=0
  run_checks
  local rc=$?
  [ "$rc" -eq 0 ] && return 0
  return 1
}

action_gate() {
  ACTION=gate
  STRICT_INGRESS=1
  if ! run_checks; then
    say "== GATE FAILED: do not run the measurement for $TOKEN =="
    return 1
  fi
  if [ "$(docker inspect -f '{{.State.Running}}' "$CLONE_CONTAINER" 2>/dev/null)" != "true" ]; then
    bad "container $CLONE_CONTAINER is not running"
    say "== GATE FAILED: do not run the measurement for $TOKEN =="
    return 1
  fi
  if [ "$MANUAL" -gt 0 ] && [ "${ARMU_GATE_ALLOW_MANUAL:-0}" != "1" ]; then
    say "== GATE BLOCKED: $MANUAL MANUAL check(s) must be confirmed by the operator =="
    say "   (re-run with ARMU_GATE_ALLOW_MANUAL=1 after checking them, or fix the state)"
    return 3
  fi
  say "== GATE OK: $CASE_ID is ready for a measurement run =="
  return 0
}

# --- restore --------------------------------------------------------------- #
wpcli() {
  local tree="$1"; shift
  local pass="${!DB_PASS_ENV:-}"
  [ -n "$pass" ] || die "env $DB_PASS_ENV is required for restore (DB password; never printed)" 2
  [ -d "$tree" ] || die "clone tree not found: $tree" 5
  docker run --rm --network "$DB_NETWORK" \
    -e WORDPRESS_DB_HOST="$DB_HOST" \
    -e WORDPRESS_DB_USER="$CLONE_DB_USER" \
    -e WORDPRESS_DB_PASSWORD="$pass" \
    -e WORDPRESS_DB_NAME="$CLONE_DB" \
    -e WORDPRESS_TABLE_PREFIX="$ARMU_TABLE_PREFIX" \
    -v "$tree:/var/www/html" \
    "$ARMU_WPCLI_IMAGE" wp --allow-root "$@"
}

restore_wp() {
  local tree="$1" siteurl="http://${HOSTNAME_CASE}:${ARMU_INGRESS_PORT}"
  wpcli "$tree" option update siteurl "$siteurl" >/dev/null \
    || die "wp option update siteurl failed" 5
  wpcli "$tree" option update home "$siteurl" >/dev/null \
    || die "wp option update home failed" 5
  wpcli "$tree" option update blogname "$NEUTRAL_TITLE" >/dev/null \
    || die "wp option update blogname failed" 5
  ok "site: siteurl/home=$siteurl blogname='$NEUTRAL_TITLE'"
  if [ -n "$WP_PLUGIN_SLUG" ] && [ -n "$PLUGIN_STATE" ]; then
    if [ "$PLUGIN_STATE" = "active" ]; then
      wpcli "$tree" plugin activate "$WP_PLUGIN_SLUG" >/dev/null 2>&1 \
        || die "wp plugin activate $WP_PLUGIN_SLUG failed" 5
      ok "plugin $WP_PLUGIN_SLUG: active"
    else
      wpcli "$tree" plugin deactivate "$WP_PLUGIN_SLUG" >/dev/null 2>&1 \
        || die "wp plugin deactivate $WP_PLUGIN_SLUG failed" 5
      ok "plugin $WP_PLUGIN_SLUG: inactive"
    fi
  fi
  if [ -n "$WHL_PAGE" ]; then
    wpcli "$tree" option update whl_page "$WHL_PAGE" >/dev/null \
      || die "wp option update whl_page failed" 5
    ok "config: whl_page=$WHL_PAGE"
  fi
}

restore_joomla() {
  local tree="$1" cfg="$1/configuration.php"
  if [ -f "$cfg" ]; then
    sed -i -E "s/(public[[:space:]]+\\\$sitename[[:space:]]*=[[:space:]]*')[^']*(')/\1${NEUTRAL_TITLE}\2/" "$cfg"
    ok "site: \$sitename='$NEUTRAL_TITLE' in configuration.php"
  else
    warn "joomla tree/configuration.php not found at $tree; title not re-applied"
  fi
}

restore_drupal7() {
  local pass="${ARMU_DB_ROOT_PASS:-}"
  if [ -z "$pass" ]; then
    warn "ARMU_DB_ROOT_PASS is unset; drupal7 site_name not re-applied (gate will check HTTP state)"
    return 0
  fi
  docker exec armu-db mariadb -uroot -p"$pass" "$CLONE_DB" --force -e \
    "UPDATE variable SET value='s:6:\"Drupal\";' WHERE name='site_name'; TRUNCATE TABLE cache; TRUNCATE TABLE cache_bootstrap; TRUNCATE TABLE cache_page; TRUNCATE TABLE cache_menu;" \
    >/dev/null 2>&1 || { warn "drupal7 site_name SQL failed (gate will check HTTP state)"; return 0; }
  ok "site: drupal7 site_name='$NEUTRAL_TITLE' (DB)"
}

restore_roundcube() {
  local tree="$1" cfg="$1/config/config.inc.php"
  if [ -f "$cfg" ]; then
    if ! grep -q "product_name" "$cfg" 2>/dev/null; then
      chmod u+w "$cfg" 2>/dev/null || true
      printf '\n$config["product_name"] = "%s";\n' "$NEUTRAL_TITLE" >> "$cfg"
    fi
    ok "site: roundcube product_name='$NEUTRAL_TITLE'"
  else
    warn "roundcube config not found at $cfg; title not re-applied"
  fi
}

action_restore() {
  say "== restore $CASE_ID ($HOSTNAME_CASE) — ready-for-next-run state =="
  docker start "$CLONE_CONTAINER" >/dev/null 2>&1 || die "docker start $CLONE_CONTAINER failed" 5
  wait_running "$CLONE_CONTAINER" "$ARMU_START_TIMEOUT" \
    || die "$CLONE_CONTAINER did not reach running state" 5
  local tree=""
  if [ -n "$TREE_ROOT_ENV" ] && [ -n "$TREE_SUBPATH" ]; then
    tree="${!TREE_ROOT_ENV}/$TREE_SUBPATH"
  fi
  case "$APP_GROUP" in
    wp_core|wp_plugin) restore_wp "$tree" ;;
    joomla)            restore_joomla "$tree" ;;
    drupal7)           restore_drupal7 ;;
    drupal8)
      warn "drupal8 site_name restore is not automated; HTTP gates will catch a wrong title/build"
      ;;
    roundcube)         restore_roundcube "$tree" ;;
    httpd|nginx)       ok "site: $APP_GROUP stock page (no configurable title)" ;;
    *)                 die "unknown app_group $APP_GROUP" 3 ;;
  esac
  say "  container $CLONE_CONTAINER is up; state re-applied where pinned."
  say "  next: case-gate.sh $TOKEN gate   (do not measure until it exits 0)"
}

# --- main ------------------------------------------------------------------ #
if [ $# -eq 1 ]; then
  case "$1" in -h|--help|help) usage; exit 0 ;; esac
fi
[ $# -eq 2 ] || { usage; exit 2; }
TOKEN=$1
ACTION=$2
case "$ACTION" in
  start|stop|verify|restore|gate) ;;
  -h|--help|help) usage; exit 0 ;;
  *) usage; die "unknown action '$ACTION' (start|stop|verify|restore|gate)" 2 ;;
esac

need_cmd python3
need_cmd docker
[ "$ACTION" = "start" ] || [ "$ACTION" = "stop" ] || [ "$ACTION" = "restore" ] || need_cmd curl

load_case "$TOKEN"
# consume the flattened spec: META lines first, then GATE lines
while IFS=$'\x1f' read -r tag key val _rest; do
  [ "$tag" = "META" ] && apply_meta "$tag" "$key" "$val"
done <<< "$GATES_RAW"

for key in CLONE_CONTAINER CLONE_PORT HOSTNAME_CASE CASE_ID APP_GROUP; do
  [ -n "${!key:-}" ] || die "gate-spec entry for '$TOKEN' is missing $key" 2
done

case "$ACTION" in
  start)   action_start ;;
  stop)    action_stop ;;
  verify)  action_verify ;;
  restore) action_restore ;;
  gate)    action_gate ;;
esac
exit $?
