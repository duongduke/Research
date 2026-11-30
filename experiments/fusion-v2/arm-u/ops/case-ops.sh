#!/usr/bin/env bash
# Arm U / Phase-1 — per-case start / stop / verify / restore / teardown / status.
#
#   case-ops.sh <case_token> <start|stop|verify|restore|teardown|status>
#
# Evaluator-side helper, run on the lab host (labtest). Loopback only (D-005):
# it never opens a non-loopback socket and never touches another case's state.
#
# Phase-1 resolves ONLY the two CVE-2021-24917 clone cases (tokens `s7h` = vuln,
# `scm` = fixed; see ../hostname-map-70.json). Every other case in
# ../case-table-70.csv is `pending` (blocker: "chưa clone (Phase-2, …)") and is
# deliberately NOT resolvable here.
#
# What each action does (see ./README.md for the copy-pasteable manual form):
#   start     compose up db + ingress + this case's WP service, then apply the
#             ready-state prep (siteurl/home = the ingress URL, plugin active,
#             whl_page, neutral blogname) and print every value it changed.
#   stop      stop THIS case's WP container only. The shared db and ingress and
#             the sibling case keep running (D-076: one case must not affect another).
#   verify    read-only 24917 checklist through the ingress (Host-routed):
#             plugin active @ expected version, whl_page, siteurl/home,
#             neutral blogname, home <title> + WP RSS <title> free of the
#             artificial `B2 v`/`B2 f` label, readme Stable tag,
#             /wp-login.php redirect, /wp-admin/options.php + Referer -> Location
#             origin, no backend-port leak, sibling case unchanged.
#             Non-zero exit on any FAIL.
#   restore   return THIS case to the ready-for-next-benchmark state:
#             plugin active @ expected version, whl_page=rqsecret,
#             siteurl/home = http://case-<token>.lab.test:18080, neutral
#             blogname. Idempotent; verifies the sibling case before/after and
#             fails loudly if the sibling changed. This is the ONLY restore to
#             use between benchmark runs.
#   teardown  OLD pilot-style teardown: siteurl/home -> the backend loopback URL
#             recorded in the pilot map. While the ingress is serving this can
#             expose the backend port to the scanner, so it is for TEARDOWN ONLY
#             and must NEVER be used in a benchmark run.
#   status    read-only: container state, loopback listeners, plugin/option summary.
#
# F1 / D-077.1 — neutral title: both clones get ONE fixed, generic, non-informative
# `blogname` (ARMU_NEUTRAL_BLOGNAME below), so the home page <title> and the RSS
# <title> no longer reveal `B2 v` / `B2 f`. The constant is intentionally NOT
# env-overridable: a per-run override could make the two clones differ and
# re-introduce a GT leak. Use ../ops/scan-labels.sh on every case before `ready`.
#
# F2 / D-077.2 — the ingress catch-all returns 421 for an unmapped Host; see
# ../nginx/ingress-hostname.conf.
#
# No secret is hardcoded as a *secret*: every credential is an env var with a
# default taken from the committed lab compose (loopback-only, throwaway values).
# Override anything with ARMU_* environment variables.
#
# Verified on the VM: Phase-1 (2026-11-07) — the pre-F1–F3 revision passed
# 11/11 checks on both cases (../verify/). THIS F1–F3 revision is workspace-only;
# re-run `verify` on labtest before trusting the new restore/teardown paths.

set -uo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)

# --- configuration (env override, safe lab defaults) ------------------------ #
ARMU_READY_JSON=${ARMU_READY_JSON:-$SCRIPT_DIR/cases-ready.json}
ARMU_COMPOSE_DIR=${ARMU_COMPOSE_DIR:-$HOME/armu-pilot-24917}
ARMU_COMPOSE_FILE=${ARMU_COMPOSE_FILE:-$ARMU_COMPOSE_DIR/docker-compose.yml}
ARMU_NET=${ARMU_NET:-armu-pilot24917-net}
ARMU_DB_HOST=${ARMU_DB_HOST:-db:3306}
ARMU_DB_USER=${ARMU_DB_USER:-labuser}
ARMU_DB_PASS=${ARMU_DB_PASS:-labpass}          # lab-only value, same as the pilot compose
ARMU_TABLE_PREFIX=${ARMU_TABLE_PREFIX:-wp_}
ARMU_WPCLI_IMAGE=${ARMU_WPCLI_IMAGE:-wordpress:cli-php7.4}
ARMU_INGRESS_ADDR=${ARMU_INGRESS_ADDR:-127.0.0.1:80}
ARMU_INGRESS_PORT=${ARMU_INGRESS_PORT:-18080}
ARMU_WHL_PAGE=${ARMU_WHL_PAGE:-rqsecret}
ARMU_TEARDOWN_PLUGIN=${ARMU_TEARDOWN_PLUGIN:-0}  # 1 = also deactivate the plugin (not pilot-recorded)
ARMU_TIMEOUT=${ARMU_TIMEOUT:-10}
ARMU_START_TIMEOUT=${ARMU_START_TIMEOUT:-60}

# F1 (D-077.1): ONE fixed neutral site title, identical on both clones.
# Generic + non-informative + deliberately not env-overridable.
ARMU_NEUTRAL_BLOGNAME='WordPress'

usage() {
  cat <<'EOF'
case-ops.sh <case_token> <action>

Actions:
  start      bring up db + ingress + this case's WP, then apply ready-state prep
  stop       stop THIS case's WP container only (db/ingress/sibling keep running)
  verify     read-only 24917 checklist via the ingress; non-zero exit on any FAIL
  restore    return to ready-for-next-benchmark state (idempotent, sibling-checked)
  teardown   pilot-style: siteurl/home -> backend loopback (TEARDOWN ONLY, never
             in a benchmark: may expose the backend port to the scanner)
  status     read-only container / listener / plugin / option summary

Ready-state restore target:
  plugin active @ expected version, whl_page=rqsecret,
  siteurl/home=http://case-<token>.lab.test:18080,
  blogname=<neutral value, ARMU_NEUTRAL_BLOGNAME in the script>.

Environment (defaults are safe + loopback-only):
  ARMU_COMPOSE_DIR, ARMU_COMPOSE_FILE, ARMU_READY_JSON, ARMU_NET,
  ARMU_DB_HOST/USER/PASS, ARMU_TABLE_PREFIX, ARMU_WPCLI_IMAGE,
  ARMU_INGRESS_ADDR, ARMU_INGRESS_PORT, ARMU_WHL_PAGE, ARMU_TEARDOWN_PLUGIN,
  ARMU_TIMEOUT, ARMU_START_TIMEOUT
EOF
}

die() { printf 'ERROR: %s\n' "$*" >&2; exit 2; }
say() { printf '%s\n' "$*"; }
ok()  { printf 'PASS  %s\n' "$*"; }
bad() { printf 'FAIL  %s\n' "$*"; FAILED=$((FAILED + 1)); }
FAILED=0

# Case parameters, filled by load_case() from ops/cases-ready.json. Declared
# here so `set -u` and shellcheck both see them.
case_id="" hostname="" compose_service="" container="" backend_port="" db=""
wp_bind_dir="" siteurl_ingress="" siteurl_restore="" plugin="" plugin_version=""
readme_stable_tag="" options_php_marker="" wp_login_status="" options_php_status=""
SIBLING=""

# --- case resolution ------------------------------------------------------- #
# Reads ../ops/cases-ready.json (generated by build_hostname_map.py). Only the
# `ready` cases are present there, so a pending case cannot be started by mistake.
load_case() {
  local token=$1 out key value
  [ -r "$ARMU_READY_JSON" ] || die "cannot read $ARMU_READY_JSON (generated by build_hostname_map.py)"
  out=$(python3 - "$ARMU_READY_JSON" "$token" <<'PY'
import json, sys
path, token = sys.argv[1], sys.argv[2]
doc = json.load(open(path, encoding="utf-8"))
for case in doc["cases"]:
    if case["token"] == token:
        keys = ("case_id", "hostname", "compose_service", "container", "backend_port",
                "db", "wp_bind_dir", "siteurl_ingress", "siteurl_restore",
                "plugin", "plugin_version", "readme_stable_tag", "options_php_marker")
        for key in keys:
            print(f"{key}={case[key]}")
        print(f"wp_login_status={case['expected']['wp_login_status']}")
        print(f"options_php_status={case['expected']['options_php_status']}")
        sys.exit(0)
known = ", ".join(c["token"] for c in doc["cases"])
print(f"unknown case token {token!r}; Phase-1 ready tokens: {known}", file=sys.stderr)
sys.exit(3)
PY
  ) || exit 3
  while IFS='=' read -r key value; do
    case "$key" in
      case_id|hostname|compose_service|container|backend_port|db|wp_bind_dir|\
      siteurl_ingress|siteurl_restore|plugin|plugin_version|readme_stable_tag|\
      options_php_marker|wp_login_status|options_php_status)
        printf -v "$key" '%s' "$value" ;;
    esac
  done <<< "$out"
  for key in case_id hostname compose_service container backend_port db wp_bind_dir \
             siteurl_ingress siteurl_restore plugin plugin_version readme_stable_tag \
             options_php_marker wp_login_status options_php_status; do
    [ -n "${!key:-}" ] || die "cases-ready.json entry is missing '$key'"
  done
  SIBLING=$(python3 - "$ARMU_READY_JSON" "$case_id" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
for case in doc["cases"]:
    if case["case_id"] != sys.argv[2]:
        print(f"{case['case_id']}|{case['token']}")
        break
PY
  )
}

require_compose() {
  [ -r "$ARMU_COMPOSE_FILE" ] || die "compose file not found: $ARMU_COMPOSE_FILE
  copy arm-u/{docker-compose.yml,nginx/,db-init/} to $ARMU_COMPOSE_DIR first (see ops/README.md)"
}

compose() { docker compose -f "$ARMU_COMPOSE_FILE" "$@"; }

wpcli() { # runs wp-cli for THIS case's DB + bind dir
  docker run --rm --network "$ARMU_NET" \
    -e WORDPRESS_DB_HOST="$ARMU_DB_HOST" \
    -e WORDPRESS_DB_USER="$ARMU_DB_USER" \
    -e WORDPRESS_DB_PASSWORD="$ARMU_DB_PASS" \
    -e WORDPRESS_TABLE_PREFIX="$ARMU_TABLE_PREFIX" \
    -e WORDPRESS_DB_NAME="$db" \
    -v "$ARMU_COMPOSE_DIR/wordpress/$wp_bind_dir:/var/www/html" \
    "$ARMU_WPCLI_IMAGE" wp --allow-root "$@"
}

opt() { wpcli option get "$1" 2>/dev/null; }

# --- state helpers (idempotent) -------------------------------------------- #
ensure_option() { # option-key, wanted-value
  local key=$1 want=$2 cur
  cur=$(opt "$key")
  if [ "$cur" = "$want" ]; then
    say "  $key: $want (unchanged)"
    return 0
  fi
  wpcli option update "$key" "$want" >/dev/null || die "wp option update $key failed"
  say "  $key: ${cur:-<unset>} -> $want"
}

ensure_plugin_active() {
  local status
  status=$(wpcli plugin get "$plugin" --field=status 2>/dev/null)
  if [ "$status" = "active" ]; then
    say "  plugin $plugin: active (unchanged)"
    return 0
  fi
  wpcli plugin activate "$plugin" >/dev/null 2>&1 || die "wp plugin activate $plugin failed"
  say "  plugin $plugin: ${status:-<unknown>} -> active"
}

assert_build() { # plugin active at the expected version?
  local line
  line=$(wpcli plugin list --fields=name,status,version 2>/dev/null | awk -v p="$plugin" '$1==p')
  printf '%s' "$line" | grep -Eq "^${plugin}[[:space:]]+active[[:space:]]+${plugin_version}([[:space:]]|$)"
}

# --- HTTP helpers (loopback ingress, Host-routed) --------------------------- #
ingress_url() { printf 'http://%s%s' "$ARMU_INGRESS_ADDR" "$1"; }
ingress_host() { printf '%s:%s' "$hostname" "$ARMU_INGRESS_PORT"; }

headers_of() { # path [referer]
  local path=$1 referer=${2:-} args=(-sS -o /dev/null -D - --max-time "$ARMU_TIMEOUT"
                                     -H "Host: $(ingress_host)")
  [ -n "$referer" ] && args+=(-H "Referer: $referer")
  curl "${args[@]}" "$(ingress_url "$path")" 2>/dev/null
}
status_of()   { awk 'NR==1{print $2}' ; }
location_of() { awk 'tolower($1)=="location:"{sub(/\r$/,""); print $2; exit}' ; }

# Fetch a path through the ingress and expose body + status without a subshell
# (so callers can use FETCH_CODE / FETCH_BODY).
FETCH_CODE=""
FETCH_BODY=""
fetch_ingress() { # path [referer]
  local path=$1 referer=${2:-} tmp
  tmp=$(mktemp) || die "mktemp failed"
  local args=(-sS --max-time "$ARMU_TIMEOUT" -o "$tmp" -w '%{http_code}'
              -H "Host: $(ingress_host)")
  [ -n "$referer" ] && args+=(-H "Referer: $referer")
  FETCH_CODE=$(curl "${args[@]}" "$(ingress_url "$path")" 2>/dev/null || true)
  FETCH_BODY=$(cat "$tmp" 2>/dev/null || true)
  rm -f "$tmp"
  case "$FETCH_CODE" in
    [0-9][0-9][0-9]) ;;
    *) FETCH_CODE="" ;;
  esac
}

titles_of() { grep -o -i '<title>[^<]*</title>' | sed -E 's#^<title>(.*)</title>$#\1#I'; }

wait_running() { # container, seconds
  local container=$1 limit=$2 waited=0
  while [ "$waited" -lt "$limit" ]; do
    if [ "$(docker inspect -f '{{.State.Running}}' "$container" 2>/dev/null)" = "true" ]; then
      return 0
    fi
    sleep 2; waited=$((waited + 2))
  done
  return 1
}

port_busy() { ss -tln 2>/dev/null | grep -Eq "127\.0\.0\.1:$1([[:space:]]|$)"; }

check_port() { # port, expected-owner-container
  local port=$1 owner=$2
  if port_busy "$port" && [ "$(docker inspect -f '{{.State.Running}}' "$owner" 2>/dev/null)" != "true" ]; then
    die "127.0.0.1:$port is already in use and $owner is not running.
  stop the pilot stack first:  cd ~/pilot24917-lab && docker compose stop"
  fi
}

# --- actions --------------------------------------------------------------- #
action_start() {
  require_compose
  check_port "$backend_port" "$container"
  check_port 13330 armu-pilot24917-db
  say "== start $case_id ($hostname) =="
  # db + ingress are shared; only this case's WP service is brought up.
  compose up -d db ingress "$compose_service" || die "docker compose up failed"
  wait_running "$container" "$ARMU_START_TIMEOUT" || die "$container did not reach running state"

  ensure_plugin_active
  ensure_option siteurl "$siteurl_ingress"
  ensure_option home "$siteurl_ingress"
  ensure_option whl_page "$ARMU_WHL_PAGE"
  ensure_option blogname "$ARMU_NEUTRAL_BLOGNAME"

  say "  whl_page: $(opt whl_page)"
  say "  blogname: $(opt blogname)"
  say "next: case-ops.sh $token verify"
}

action_stop() {
  require_compose
  say "== stop $case_id ($hostname) =="
  compose stop "$compose_service" || die "docker compose stop failed"
  say "  stopped $compose_service only; shared db/ingress and the sibling case are untouched."
  say "  (state on disk is unchanged; use 'restore' to return the clone to its ready state.)"
}

action_status() {
  require_compose
  say "== status $case_id ($hostname) =="
  local running
  running=$(docker inspect -f '{{.State.Running}}' "$container" 2>/dev/null || echo missing)
  say "  container   : $container running=$running"
  compose ps "$compose_service" 2>/dev/null | sed 's/^/  /'
  say "  listeners   :"
  ss -tln 2>/dev/null | grep -E ":(80|13330|${backend_port})\b" | sed 's/^/    /' || say "    (none)"
  say "  siteurl     : $(opt siteurl)"
  say "  home        : $(opt home)"
  say "  blogname    : $(opt blogname)"
  say "  whl_page    : $(opt whl_page)"
  say "  plugin      : $(wpcli plugin get "$plugin" --field=status 2>/dev/null)/$(wpcli plugin get "$plugin" --field=version 2>/dev/null)"
  local code
  code=$(headers_of /wp-login.php | status_of)
  say "  ingress GET /wp-login.php -> ${code:-<no response>}"
}

action_verify() {
  require_compose
  say "== verify $case_id ($hostname) via ingress $ARMU_INGRESS_ADDR (Host: $(ingress_host)) =="

  if [ "$(docker inspect -f '{{.State.Running}}' "$container" 2>/dev/null)" != "true" ]; then
    bad "container $container is not running (run: case-ops.sh $token start)"
    say "== verify FAILED ($FAILED) =="
    exit 1
  fi

  local sib_case sib_token sib_before sib_after
  IFS='|' read -r sib_case sib_token <<< "$SIBLING"
  sib_before=$(sibling_state "$sib_token" 2>/dev/null || true)

  # 1. plugin active at the expected version
  local plugin_line
  plugin_line=$(wpcli plugin list --fields=name,status,version 2>/dev/null | awk -v p="$plugin" '$1==p')
  if printf '%s' "$plugin_line" | grep -Eq "^${plugin}[[:space:]]+active[[:space:]]+${plugin_version}([[:space:]]|$)"; then
    ok "plugin $plugin active $plugin_version"
  else
    bad "plugin $plugin not active $plugin_version (got: ${plugin_line:-<none>})"
  fi

  # 2. whl_page
  local whl
  whl=$(opt whl_page)
  if [ "$whl" = "$ARMU_WHL_PAGE" ]; then ok "whl_page=$ARMU_WHL_PAGE"; else bad "whl_page=${whl:-<unset>} (expected $ARMU_WHL_PAGE)"; fi

  # 3. siteurl/home must be the scanner-side ingress origin (Location origin)
  local su hm
  su=$(opt siteurl); hm=$(opt home)
  if [ "$su" = "$siteurl_ingress" ] && [ "$hm" = "$siteurl_ingress" ]; then
    ok "siteurl/home = $siteurl_ingress"
  else
    bad "siteurl=${su:-<unset>} home=${hm:-<unset>} (expected $siteurl_ingress)"
  fi

  # 4. F1: neutral blogname option
  local bn
  bn=$(opt blogname)
  if [ "$bn" = "$ARMU_NEUTRAL_BLOGNAME" ]; then
    ok "blogname = neutral '$ARMU_NEUTRAL_BLOGNAME'"
  else
    bad "blogname=${bn:-<unset>} (expected neutral '$ARMU_NEUTRAL_BLOGNAME'; run: case-ops.sh $token restore)"
  fi

  # 5. F1: home <title> carries the neutral value and no B2 v/B2 f
  fetch_ingress "/"
  local home_code home_title
  home_code=$FETCH_CODE
  home_title=$(printf '%s' "$FETCH_BODY" | titles_of | head -1)
  if [ "$home_code" = "200" ]; then
    ok "GET / -> 200"
  else
    bad "GET / -> ${home_code:-<no response>} (expected 200)"
  fi
  if printf '%s' "$home_title" | grep -Fq "$ARMU_NEUTRAL_BLOGNAME"; then
    ok "home <title> carries neutral '$ARMU_NEUTRAL_BLOGNAME' (got: ${home_title:-<none>})"
  else
    bad "home <title> lacks neutral '$ARMU_NEUTRAL_BLOGNAME' (got: ${home_title:-<none>})"
  fi
  if printf '%s' "$home_title" | grep -Eiq 'B2 v|B2 f'; then
    bad "home <title> leaks artificial label 'B2 v'/'B2 f' (got: $home_title)"
  else
    ok "home <title> free of 'B2 v'/'B2 f'"
  fi

  # 6. F1: WP RSS feed <title> (fall back to plain-permalink ?feed=rss2)
  fetch_ingress "/feed/"
  local feed_code feed_body feed_path="/feed/"
  feed_code=$FETCH_CODE; feed_body=$FETCH_BODY
  if [ "$feed_code" != "200" ] || ! printf '%s' "$feed_body" | grep -qiE '<rss|<feed'; then
    fetch_ingress "/?feed=rss2"
    feed_code=$FETCH_CODE; feed_body=$FETCH_BODY; feed_path="/?feed=rss2"
  fi
  if [ "$feed_code" = "200" ] && printf '%s' "$feed_body" | grep -qiE '<rss|<feed'; then
    local feed_titles
    feed_titles=$(printf '%s' "$feed_body" | titles_of)
    if printf '%s' "$feed_titles" | grep -Fq "$ARMU_NEUTRAL_BLOGNAME"; then
      ok "RSS ($feed_path) <title> carries neutral '$ARMU_NEUTRAL_BLOGNAME'"
    else
      bad "RSS ($feed_path) <title> lacks neutral '$ARMU_NEUTRAL_BLOGNAME'"
    fi
    if printf '%s' "$feed_titles" | grep -Eiq 'B2 v|B2 f'; then
      bad "RSS ($feed_path) <title> leaks artificial label 'B2 v'/'B2 f'"
    else
      ok "RSS ($feed_path) <title> free of 'B2 v'/'B2 f'"
    fi
  else
    bad "WP RSS feed not retrievable ($feed_path -> ${feed_code:-<no response>})"
  fi

  # 7. readme Stable tag — through the ingress, with the direct backend as control
  local readme_tag direct_tag
  readme_tag=$(curl -sS --max-time "$ARMU_TIMEOUT" -H "Host: $(ingress_host)" \
    "$(ingress_url "/wp-content/plugins/${plugin}/readme.txt")" 2>/dev/null \
    | grep -m1 -i 'Stable tag' | sed 's/.*:[[:space:]]*//' | tr -d '\r')
  direct_tag=$(curl -sS --max-time "$ARMU_TIMEOUT" \
    "http://127.0.0.1:${backend_port}/wp-content/plugins/${plugin}/readme.txt" 2>/dev/null \
    | grep -m1 -i 'Stable tag' | sed 's/.*:[[:space:]]*//' | tr -d '\r')
  if [ "$readme_tag" = "$readme_stable_tag" ]; then
    ok "readme Stable tag = $readme_stable_tag (ingress)"
  else
    bad "readme Stable tag ingress=${readme_tag:-<none>} (expected $readme_stable_tag)"
  fi
  if [ "$direct_tag" = "$readme_tag" ]; then
    ok "readme body identical ingress vs direct backend ($direct_tag)"
  else
    bad "readme differs ingress=${readme_tag:-<none>} vs backend=${direct_tag:-<none>} (proxy is altering the body)"
  fi

  # 8. /wp-login.php redirect, Location must stay on the ingress origin
  local login_headers login_status login_loc
  login_headers=$(headers_of /wp-login.php)
  login_status=$(printf '%s\n' "$login_headers" | status_of)
  login_loc=$(printf '%s\n' "$login_headers" | location_of)
  if [ "$login_status" = "$wp_login_status" ]; then
    ok "/wp-login.php -> $wp_login_status"
  else
    bad "/wp-login.php -> ${login_status:-<none>} (expected $wp_login_status)"
  fi
  case "$login_loc" in
    "http://${hostname}:${ARMU_INGRESS_PORT}/"*) ok "/wp-login.php Location on ingress origin: $login_loc" ;;
    *) bad "/wp-login.php Location=${login_loc:-<none>} (expected http://${hostname}:${ARMU_INGRESS_PORT}/…)" ;;
  esac

  # 9. /wp-admin/options.php + Referer -> Location origin + version marker
  local opt_headers opt_status opt_loc marker_ok=1
  opt_headers=$(headers_of /wp-admin/options.php "http://${hostname}:${ARMU_INGRESS_PORT}/rq-c1-random-referer")
  opt_status=$(printf '%s\n' "$opt_headers" | status_of)
  opt_loc=$(printf '%s\n' "$opt_headers" | location_of)
  if [ "$opt_status" = "$options_php_status" ]; then
    ok "/wp-admin/options.php (+Referer) -> $options_php_status"
  else
    bad "/wp-admin/options.php (+Referer) -> ${opt_status:-<none>} (expected $options_php_status)"
  fi
  case "$opt_loc" in
    "http://${hostname}:${ARMU_INGRESS_PORT}/"*) ok "options.php Location on ingress origin: $opt_loc" ;;
    *) bad "options.php Location=${opt_loc:-<none>} (expected http://${hostname}:${ARMU_INGRESS_PORT}/…)" ;;
  esac
  case "$opt_loc" in
    *"$options_php_marker"*) ;;
    *) marker_ok=0 ;;
  esac
  if [ "$marker_ok" = "1" ]; then
    ok "options.php Location carries the pilot marker '$options_php_marker'"
  else
    bad "options.php Location lacks the pilot marker '$options_php_marker' (got: ${opt_loc:-<none>})"
  fi

  # 10. no backend-port leak in headers/body served through the ingress
  local hay
  hay=$(
    headers_of /wp-admin/options.php "http://${hostname}:${ARMU_INGRESS_PORT}/rq-c1-random-referer"
    curl -sS --max-time "$ARMU_TIMEOUT" -H "Host: $(ingress_host)" \
      "$(ingress_url "/wp-content/plugins/${plugin}/readme.txt")" 2>/dev/null
  )
  if printf '%s' "$hay" | grep -Eq '18830|18831'; then
    bad "backend port leaked through the ingress"
  else
    ok "no backend-port leak (18830/18831 absent)"
  fi

  # 11. sibling invariance (verify is read-only; this catches cross-case drift)
  sib_after=$(sibling_state "$sib_token" 2>/dev/null || true)
  if [ -n "$sib_before" ] && [ "$sib_before" = "$sib_after" ]; then
    ok "sibling $sib_case unchanged by verify ($sib_after)"
  else
    bad "sibling $sib_case changed during verify: before='${sib_before:-<unreadable>}' after='${sib_after:-<unreadable>}'"
  fi

  if [ "$FAILED" -eq 0 ]; then
    say "== verify OK ($case_id) =="
    return 0
  fi
  say "== verify FAILED ($FAILED check(s)) =="
  return 1
}

action_restore() {
  require_compose
  say "== restore $case_id ($hostname) — ready-for-next-benchmark state =="
  say "  target: plugin $plugin active $plugin_version; whl_page=$ARMU_WHL_PAGE;"
  say "          siteurl/home=$siteurl_ingress; blogname='$ARMU_NEUTRAL_BLOGNAME'"

  # Snapshot the sibling BEFORE, so isolation is measured, not assumed.
  local sib_case sib_token sib_before sib_after
  IFS='|' read -r sib_case sib_token <<< "$SIBLING"
  sib_before=$(sibling_state "$sib_token" 2>/dev/null || true)

  ensure_plugin_active
  ensure_option siteurl "$siteurl_ingress"
  ensure_option home "$siteurl_ingress"
  ensure_option whl_page "$ARMU_WHL_PAGE"
  ensure_option blogname "$ARMU_NEUTRAL_BLOGNAME"

  # Assert the ready state actually holds; do not claim ready otherwise.
  if assert_build; then ok "build: plugin $plugin active $plugin_version"; else bad "build: plugin $plugin is not active $plugin_version"; fi
  if [ "$(opt whl_page)" = "$ARMU_WHL_PAGE" ]; then ok "config: whl_page=$ARMU_WHL_PAGE"; else bad "config: whl_page=$(opt whl_page) (expected $ARMU_WHL_PAGE)"; fi
  if [ "$(opt blogname)" = "$ARMU_NEUTRAL_BLOGNAME" ]; then ok "title: blogname='$ARMU_NEUTRAL_BLOGNAME'"; else bad "title: blogname=$(opt blogname) (expected '$ARMU_NEUTRAL_BLOGNAME')"; fi
  if [ "$(opt siteurl)" = "$siteurl_ingress" ] && [ "$(opt home)" = "$siteurl_ingress" ]; then
    ok "ingress: siteurl/home=$siteurl_ingress"
  else
    bad "ingress: siteurl=$(opt siteurl) home=$(opt home) (expected $siteurl_ingress)"
  fi

  sib_after=$(sibling_state "$sib_token" 2>/dev/null || true)
  if [ -n "$sib_before" ] && [ "$sib_before" = "$sib_after" ]; then
    ok "sibling $sib_case unchanged by this restore ($sib_after)"
  else
    printf 'ERROR: sibling %s changed during restore (before=%s after=%s)\n' \
      "$sib_case" "${sib_before:-<unreadable>}" "${sib_after:-<unreadable>}" >&2
    bad "sibling $sib_case changed: before='${sib_before:-<unreadable>}' after='${sib_after:-<unreadable>}'"
  fi

  if [ "$FAILED" -eq 0 ]; then say "== restore OK ($case_id) =="; return 0; fi
  say "== restore FAILED ($FAILED check(s)) =="
  return 1
}

action_teardown() {
  require_compose
  say "== teardown $case_id ($hostname) =="
  say "  WARNING: pilot-style teardown only. siteurl/home -> $siteurl_restore."
  say "  While the ingress is serving, the backend may emit Location with the"
  say "  backend port, exposing it to the scanner. NEVER run this between"
  say "  benchmark runs — use 'restore' for the ready state."

  local sib_case sib_token sib_before sib_after
  IFS='|' read -r sib_case sib_token <<< "$SIBLING"
  sib_before=$(sibling_state "$sib_token" 2>/dev/null || true)

  ensure_option siteurl "$siteurl_restore"
  ensure_option home "$siteurl_restore"

  if [ "$ARMU_TEARDOWN_PLUGIN" = "1" ]; then
    wpcli plugin deactivate "$plugin" >/dev/null 2>&1 || true
    say "  plugin $plugin deactivated (ARMU_TEARDOWN_PLUGIN=1; NOT part of the pilot-recorded teardown)"
  fi

  if [ "$(opt siteurl)" = "$siteurl_restore" ] && [ "$(opt home)" = "$siteurl_restore" ]; then
    ok "teardown: siteurl/home=$siteurl_restore"
  else
    bad "teardown: siteurl=$(opt siteurl) home=$(opt home) (expected $siteurl_restore)"
  fi

  sib_after=$(sibling_state "$sib_token" 2>/dev/null || true)
  if [ -n "$sib_before" ] && [ "$sib_before" = "$sib_after" ]; then
    ok "sibling $sib_case unchanged by this teardown ($sib_after)"
  else
    printf 'ERROR: sibling %s changed during teardown (before=%s after=%s)\n' \
      "$sib_case" "${sib_before:-<unreadable>}" "${sib_after:-<unreadable>}" >&2
    bad "sibling $sib_case changed: before='${sib_before:-<unreadable>}' after='${sib_after:-<unreadable>}'"
  fi

  if [ "$FAILED" -eq 0 ]; then say "== teardown OK ($case_id) =="; return 0; fi
  say "== teardown FAILED ($FAILED check(s)) =="
  return 1
}

sibling_state() { # token -> "siteurl=… home=… blogname=… whl_page=… plugin=status/version"
  local tok=$1 out su hm bn whl ps pv
  out=$(python3 - "$ARMU_READY_JSON" "$tok" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
for case in doc["cases"]:
    if case["token"] == sys.argv[2]:
        print(f"{case['db']}\t{case['wp_bind_dir']}\t{case['plugin']}")
        break
PY
  ) || return 1
  local sib_db sib_dir sib_plugin
  IFS=$'\t' read -r sib_db sib_dir sib_plugin <<< "$out"
  [ -n "${sib_db:-}" ] && [ -n "${sib_dir:-}" ] && [ -n "${sib_plugin:-}" ] || return 1
  su=$(sibling_wpcli "$sib_db" "$sib_dir" option get siteurl 2>/dev/null)
  hm=$(sibling_wpcli "$sib_db" "$sib_dir" option get home 2>/dev/null)
  bn=$(sibling_wpcli "$sib_db" "$sib_dir" option get blogname 2>/dev/null)
  whl=$(sibling_wpcli "$sib_db" "$sib_dir" option get whl_page 2>/dev/null)
  ps=$(sibling_wpcli "$sib_db" "$sib_dir" plugin get "$sib_plugin" --field=status 2>/dev/null)
  pv=$(sibling_wpcli "$sib_db" "$sib_dir" plugin get "$sib_plugin" --field=version 2>/dev/null)
  printf 'siteurl=%s home=%s blogname=%s whl_page=%s plugin=%s/%s' \
    "${su:-<unset>}" "${hm:-<unset>}" "${bn:-<unset>}" "${whl:-<unset>}" \
    "${ps:-<unknown>}" "${pv:-<unknown>}"
}

sibling_wpcli() { # db dir args...
  local sdb=$1 sdir=$2; shift 2
  docker run --rm --network "$ARMU_NET" \
    -e WORDPRESS_DB_HOST="$ARMU_DB_HOST" \
    -e WORDPRESS_DB_USER="$ARMU_DB_USER" \
    -e WORDPRESS_DB_PASSWORD="$ARMU_DB_PASS" \
    -e WORDPRESS_TABLE_PREFIX="$ARMU_TABLE_PREFIX" \
    -e WORDPRESS_DB_NAME="$sdb" \
    -v "$ARMU_COMPOSE_DIR/wordpress/$sdir:/var/www/html" \
    "$ARMU_WPCLI_IMAGE" wp --allow-root "$@"
}

# --- main ------------------------------------------------------------------ #
if [ $# -eq 1 ]; then
  case "$1" in
    -h|--help|help) usage; exit 0 ;;
  esac
fi
[ $# -eq 2 ] || { usage; exit 2; }
token=$1
action=$2

case "$action" in
  start|stop|verify|restore|teardown|status) ;;
  -h|--help|help) usage; exit 0 ;;
  *) usage; die "unknown action '$action' (start|stop|verify|restore|teardown|status)" ;;
esac

load_case "$token"

case "$action" in
  start)    action_start ;;
  stop)     action_stop ;;
  verify)   action_verify ;;
  restore)  action_restore ;;
  teardown) action_teardown ;;
  status)   action_status ;;
esac
