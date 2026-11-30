#!/usr/bin/env bash
# Arm U / Phase-2 — per-case clone orchestrator (evaluator-side, runs on labtest).
#
#   clone-case.sh <token|hostname|case_id> [--dry-run] [--force] [--reclone]
#
# What it does for ONE case (never for another case, never for the source):
#   1. resolve the case from phase2/plan-phase2.json;
#   2. copy the SOURCE tree (bind mount, or `docker cp` for image-default
#      containers) into $ARMU_CLONE_ROOT/cases/<token>/html;
#   3. read-only `mariadb-dump` of the SOURCE database, import into the
#      per-case database + account (`armu_<token>`) of the shared `armu-db`;
#   4. repoint the clone's own config file at that per-case DB (wp-config.php /
#      Drupal settings.php / Roundcube config.inc.php / Joomla configuration.php);
#   5. set the neutral site URL + neutral title on the clone;
#   6. start ONE container `armu-<token>` bound to 127.0.0.1:<clone_backend_port>
#      on the shared network, using the source container's exact image.
#
# Hard guarantees (by construction, not by convention):
#   * the source tree is only ever READ (`cp -a` / `docker cp` / `docker inspect`);
#   * the source DB is only ever READ (`--single-transaction`, no locks, no writes);
#   * the clone container is never started until its config file references the
#     per-case DB, and a post-patch assertion refuses to start if the source DB
#     name is still present;
#   * every published port is 127.0.0.1 only (D-005 / D-076.3).
#
# NOT done here (deliberately): applying `config_state` (2FA on/off, plugin
# active/inactive, module on/off, planted fixtures). That comes from the case
# dossier and is what `runbook.md` §b/§f walks through. This script therefore
# never marks a case `ready`.
#
# Credentials: ENV VARS ONLY, no defaults, nothing written to the workspace.
#   ARMU_DB_ROOT_PASS    root password of the shared `armu-db`     (required)
#   ARMU_CLONE_DB_PASS   password for every per-case DB account    (required)
#   ARMU_SRC_DB_USER     source DB user                            (default: root)
#   ARMU_SRC_DB_PASS     source DB password                        (required for DB cases)
#   ARMU_SRC_DB_NAME     source DB name (required only when the plan says "chưa ghi")
#   ARMU_SRC_DB_SERVER   source DB container (required only when "chưa ghi")
#
# Exit codes: 0 ok · 2 usage/env · 3 unknown case or unresolvable input ·
#             4 refused (excluded / ready / fixture) · 5 step failed.

set -uo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)

# --- configuration (env override only; safe lab defaults) ------------------- #
ARMU_PLAN_JSON=${ARMU_PLAN_JSON:-$SCRIPT_DIR/plan-phase2.json}
ARMU_CLONE_ROOT=${ARMU_CLONE_ROOT:-$HOME/armu-phase2}
ARMU_NET=${ARMU_NET:-armu-phase2-net}
ARMU_DB_CONTAINER=${ARMU_DB_CONTAINER:-armu-db}
ARMU_DB_PORT=${ARMU_DB_PORT:-13340}
ARMU_DB_IMAGE=${ARMU_DB_IMAGE:-mariadb@sha256:7db29378d4fdab73f8123bbc2b48905c90d1a4b00cf848b028f1e81e623257f2}
ARMU_WPCLI_IMAGE=${ARMU_WPCLI_IMAGE:-wordpress:cli-php7.4}
ARMU_INGRESS_ADDR=${ARMU_INGRESS_ADDR:-127.0.0.1:80}
ARMU_INGRESS_PORT=${ARMU_INGRESS_PORT:-18080}
ARMU_TIMEOUT=${ARMU_TIMEOUT:-10}
ARMU_START_TIMEOUT=${ARMU_START_TIMEOUT:-90}

DRY_RUN=0
FORCE=0
RECLONE=0
FAILED=0

say()  { printf '%s\n' "$*"; }
ok()   { printf 'PASS  %s\n' "$*"; }
warn() { printf 'WARN  %s\n' "$*"; }
todo() { printf 'TODO  %s\n' "$*"; }
die()  { local msg=$1 code=${2:-2}; printf 'ERROR: %s\n' "$msg" >&2; exit "$code"; }

usage() {
  cat <<'EOF'
clone-case.sh <token|hostname|case_id> [--dry-run] [--force] [--reclone]

Build ONE per-case clone from phase2/plan-phase2.json.

  --dry-run   print every step; touch nothing (does not call docker)
  --force     re-copy the tree, drop+reimport the per-case DB, recreate the
              container (idempotent otherwise)
  --reclone   allow a case whose status is already `ready` (Phase-1 24917 pair)

Required env for DB-backed cases:
  ARMU_DB_ROOT_PASS, ARMU_CLONE_DB_PASS, ARMU_SRC_DB_PASS
Required only when the plan says "chưa ghi":
  ARMU_SRC_DB_NAME, ARMU_SRC_DB_SERVER
Optional:
  ARMU_SRC_TREE (source bind dir), ARMU_CLONE_IMAGE, ARMU_CLONE_ROOT,
  ARMU_NET, ARMU_DB_CONTAINER, ARMU_DB_PORT, ARMU_DB_IMAGE, ARMU_WPCLI_IMAGE,
  ARMU_INGRESS_ADDR, ARMU_INGRESS_PORT, ARMU_TIMEOUT, ARMU_START_TIMEOUT,
  ARMU_ALLOW_FIXTURE_REBUILD=1 (clone a "fixture cần dựng lại" case's tree only)

Exit: 0 ok · 2 usage/env · 3 unknown case / unresolvable · 4 refused · 5 failed.
EOF
}

# --- case loading ---------------------------------------------------------- #
TOKEN="" HOSTNAME_CASE="" CASE_ID="" CVE_ID="" APP_GROUP="" SOURCE_VM=""
SOURCE_CONTAINER="" SOURCE_PORT="" SOURCE_DB_SERVER="" SOURCE_DB_PORT=""
SOURCE_DB_NAME="" SOURCE_BIND="" SOURCE_DOCROOT="" DB_REQUIRED=""
CLONE_BACKEND_PORT="" CLONE_CONTAINER="" CLONE_DB="" CLONE_DB_USER=""
CLONE_DIR_REL="" NEUTRAL_TITLE="" NEUTRAL_MECH="" BUILD="" CONFIG_STATE=""
STATUS="" BLOCKER=""

load_case() {
  local needle=$1 key value out
  [ -r "$ARMU_PLAN_JSON" ] || die "cannot read $ARMU_PLAN_JSON (run build_plan_phase2.py)" 2
  out=$(python3 - "$ARMU_PLAN_JSON" "$needle" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
needle = sys.argv[2]
keys = ("token", "hostname", "case_id", "cve_id", "app_group", "source_vm",
        "source_container", "source_port", "source_db_server", "source_db_port",
        "source_db_name", "source_bind", "source_docroot", "db_required",
        "clone_backend_port", "clone_container", "clone_db", "clone_db_user",
        "clone_dir", "neutral_title", "neutral_title_mechanism", "build",
        "config_state", "status", "blocker")
for row in doc["rows"]:
    if needle in (row.get("token"), row.get("hostname"), row.get("case_id")):
        for key in keys:
            print(f"{key}\t{row.get(key, '')}")
        sys.exit(0)
print(f"unknown case {needle!r} (not a token/hostname/case_id in plan-phase2.json)",
      file=sys.stderr)
sys.exit(3)
PY
  ) || exit 3
  while IFS=$'\t' read -r key value; do
    case "$key" in
      token) TOKEN=$value ;;
      hostname) HOSTNAME_CASE=$value ;;
      case_id) CASE_ID=$value ;;
      cve_id) CVE_ID=$value ;;
      app_group) APP_GROUP=$value ;;
      source_vm) SOURCE_VM=$value ;;
      source_container) SOURCE_CONTAINER=$value ;;
      source_port) SOURCE_PORT=$value ;;
      source_db_server) SOURCE_DB_SERVER=$value ;;
      source_db_port) SOURCE_DB_PORT=$value ;;
      source_db_name) SOURCE_DB_NAME=$value ;;
      source_bind) SOURCE_BIND=$value ;;
      source_docroot) SOURCE_DOCROOT=$value ;;
      db_required) DB_REQUIRED=$value ;;
      clone_backend_port) CLONE_BACKEND_PORT=$value ;;
      clone_container) CLONE_CONTAINER=$value ;;
      clone_db) CLONE_DB=$value ;;
      clone_db_user) CLONE_DB_USER=$value ;;
      clone_dir) CLONE_DIR_REL=$value ;;
      neutral_title) NEUTRAL_TITLE=$value ;;
      neutral_title_mechanism) NEUTRAL_MECH=$value ;;
      build) BUILD=$value ;;
      config_state) CONFIG_STATE=$value ;;
      status) STATUS=$value ;;
      blocker) BLOCKER=$value ;;
      *) ;;
    esac
  done <<< "$out"
  [ -n "$TOKEN" ] && [ -n "$CASE_ID" ] || die "plan row is missing token/case_id" 3
}

# --- generic helpers ------------------------------------------------------- #
need_cmd() { command -v "$1" >/dev/null 2>&1 || die "missing command: $1" 2; }

run() {
  if [ "$DRY_RUN" -eq 1 ]; then
    printf 'would: %s\n' "$*"
    return 0
  fi
  "$@"
}

# Run a command whose stdout we need. In dry-run, print and echo a placeholder.
probe() { # placeholder, cmd...
  local placeholder=$1
  shift
  if [ "$DRY_RUN" -eq 1 ]; then
    printf 'would: %s\n' "$*" >&2
    printf '%s' "$placeholder"
    return 0
  fi
  "$@"
}

port_busy() { ss -tln 2>/dev/null | grep -Eq "127\.0\.0\.1:$1([[:space:]]|$)"; }

wait_running() { # container, seconds
  local container=$1 limit=$2 waited=0
  while [ "$waited" -lt "$limit" ]; do
    if [ "$(docker inspect -f '{{.State.Running}}' "$container" 2>/dev/null)" = "true" ]; then
      return 0
    fi
    sleep 2
    waited=$((waited + 2))
  done
  return 1
}

# --- guards ---------------------------------------------------------------- #
guard_case() {
  if [ -z "$CLONE_BACKEND_PORT" ]; then
    die "$CASE_ID is not routable: $BLOCKER — no clone is built (D-068)" 4
  fi
  if [ "$STATUS" = "ready" ] && [ "$RECLONE" -eq 0 ]; then
    die "$CASE_ID is already ready (Phase-1 clone). Use --reclone to rebuild it deliberately." 4
  fi
  case "$BLOCKER" in
    *"fixture cần dựng lại"*)
      if [ "${ARMU_ALLOW_FIXTURE_REBUILD:-0}" != "1" ]; then
        die "$CASE_ID needs its fixture rebuilt before cloning ($BLOCKER).
  Build the fixture on the clone first (runbook.md §f), or set
  ARMU_ALLOW_FIXTURE_REBUILD=1 to clone the tree only and finish by hand." 4
      fi
      warn "fixture rebuild deferred to the operator (ARMU_ALLOW_FIXTURE_REBUILD=1)" ;;
  esac
  if [ "$DB_REQUIRED" = "yes" ]; then
    if [ "$DRY_RUN" -eq 1 ]; then
      [ -n "${ARMU_DB_ROOT_PASS:-}" ] || warn "dry-run: ARMU_DB_ROOT_PASS is unset (a real run would stop here)"
      [ -n "${ARMU_CLONE_DB_PASS:-}" ] || warn "dry-run: ARMU_CLONE_DB_PASS is unset (a real run would stop here)"
      [ -n "${ARMU_SRC_DB_PASS:-}" ] || warn "dry-run: ARMU_SRC_DB_PASS is unset (a real run would stop here)"
    else
      [ -n "${ARMU_DB_ROOT_PASS:-}" ] || die "ARMU_DB_ROOT_PASS is required for a DB-backed case" 2
      [ -n "${ARMU_CLONE_DB_PASS:-}" ] || die "ARMU_CLONE_DB_PASS is required for a DB-backed case" 2
      [ -n "${ARMU_SRC_DB_PASS:-}" ] || die "ARMU_SRC_DB_PASS is required to dump the source DB" 2
      case "$ARMU_CLONE_DB_PASS" in
        *"'"*|*\\*)
          die "ARMU_CLONE_DB_PASS must not contain a single quote or backslash
  (it is interpolated into CREATE USER / ALTER USER SQL)." 2 ;;
      esac
    fi
  fi
}

# --- source resolution ----------------------------------------------------- #
SRC_MODE=""       # "tree" | "image"
SRC_TREE=""
CLONE_IMAGE=""
HOST_SHORT=$(hostname -s 2>/dev/null || hostname)

resolve_source() {
  if [ -n "${ARMU_SRC_TREE:-}" ]; then
    SRC_MODE=tree
    SRC_TREE=$ARMU_SRC_TREE
    [ -d "$SRC_TREE" ] || [ "$DRY_RUN" -eq 1 ] || die "ARMU_SRC_TREE=$SRC_TREE is not a directory" 3
    say "  source tree : $SRC_TREE (from ARMU_SRC_TREE)"
  else
    if [ "$SOURCE_VM" != "$HOST_SHORT" ] && [ "${ARMU_SOURCE_HOST_OK:-0}" != "1" ]; then
      die "source container '$SOURCE_CONTAINER' lives on '$SOURCE_VM' but this host is
  '$HOST_SHORT'. This script only inspects containers on the host it runs on.
  Stage the tree first and pass ARMU_SRC_TREE=/path/to/staged/tree (runbook.md §a/§c)." 3
    fi
    local mounts dest
    mounts=$(probe "" docker inspect \
      -f '{{range .Mounts}}{{.Type}}|{{.Source}}|{{.Destination}}{{"\n"}}{{end}}' \
      "$SOURCE_CONTAINER") || true
    dest=$SOURCE_DOCROOT
    SRC_TREE=$(printf '%s\n' "$mounts" | awk -F'|' -v d="$dest" '$1=="bind" && $3==d {print $2; exit}')
    if [ -n "$SRC_TREE" ]; then
      SRC_MODE=tree
      say "  source tree : $SRC_TREE (bind mount at $SOURCE_DOCROOT)"
    else
      SRC_MODE=image
      say "  source tree : image-default at $SOURCE_DOCROOT (docker cp, no bind mount)"
    fi
  fi

  if [ -n "${ARMU_CLONE_IMAGE:-}" ]; then
    CLONE_IMAGE=$ARMU_CLONE_IMAGE
  else
    CLONE_IMAGE=$(probe "<source-image>" docker inspect -f '{{.Config.Image}}' "$SOURCE_CONTAINER") \
      || die "cannot inspect source container '$SOURCE_CONTAINER'" 3
  fi
  say "  clone image : $CLONE_IMAGE"
}

# --- DB name / server resolution ------------------------------------------ #
resolve_db() {
  [ "$DB_REQUIRED" = "yes" ] || return 0

  if [ "$SOURCE_DB_NAME" = "chưa ghi" ]; then
    if [ -n "${ARMU_SRC_DB_NAME:-}" ]; then
      SOURCE_DB_NAME=$ARMU_SRC_DB_NAME
    else
      die "source DB name for $CASE_ID is 'chưa ghi' in the design map and no
  ARMU_SRC_DB_NAME was given. Resolve it on the VM (do NOT guess):
    docker inspect $SOURCE_CONTAINER --format '{{range .Config.Env}}{{println .}}{{end}}' \\
      | grep -Ei 'DB_NAME|DB_DATABASE|MYSQL_DATABASE|MARIADB_DATABASE'
    docker exec $SOURCE_DB_SERVER mariadb -uroot -p\"\$SRC_ROOT_PASS\" -e 'SHOW DATABASES;'
  then re-run with ARMU_SRC_DB_NAME=<name>." 3
    fi
  fi

  if [ "$SOURCE_DB_SERVER" = "chưa ghi" ] || [ -z "$SOURCE_DB_SERVER" ]; then
    if [ -n "${ARMU_SRC_DB_SERVER:-}" ]; then
      SOURCE_DB_SERVER=$ARMU_SRC_DB_SERVER
    else
      die "source DB server for $CASE_ID is 'chưa ghi' and no ARMU_SRC_DB_SERVER
  was given. Resolve it on the VM (runbook.md §a), then re-run with
  ARMU_SRC_DB_SERVER=<container-name>." 3
    fi
  fi
  if [ "$SOURCE_DB_SERVER" = "no-db" ]; then
    die "plan says this case needs a DB but the design map says 'no DB' — inconsistent plan" 3
  fi
  say "  source DB   : $SOURCE_DB_SERVER / $SOURCE_DB_NAME"
  say "  clone DB    : $CLONE_DB (account $CLONE_DB_USER in $ARMU_DB_CONTAINER)"
}

# --- tree copy ------------------------------------------------------------- #
copy_tree() {
  local html=$1
  if [ -d "$html" ] && [ "$FORCE" -eq 0 ]; then
    say "  tree        : already present, left as-is ($html)"
    return 0
  fi
  local tmp="${html}.tmp.$$"
  run rm -rf "$tmp"
  run mkdir -p "$tmp"
  if [ "$SRC_MODE" = "tree" ]; then
    run cp -a "$SRC_TREE/." "$tmp/"
  else
    run docker cp "$SOURCE_CONTAINER:$SOURCE_DOCROOT/." "$tmp/"
  fi
  if [ "$DRY_RUN" -eq 0 ]; then
    [ -n "$(ls -A "$tmp" 2>/dev/null)" ] || die "copied tree is empty ($tmp)" 5
    run rm -rf "$html"
    run mv "$tmp" "$html"
    say "  tree        : copied -> $html"
  else
    say "  tree        : would copy -> $html"
  fi
}

# --- config repointing (per app group) ------------------------------------- #
# Each patcher reads the target values from the environment of the python
# process (not argv), so a credential does not appear in `ps` on the lab host.
patch_config() { # html-dir
  local html=$1 file="" rc=0
  case "$APP_GROUP" in
    wp_core|wp_plugin) file="$html/wp-config.php" ;;
    drupal7|drupal8) file="$html/sites/default/settings.php" ;;
    roundcube)
      file="$html/config/config.inc.php"
      if [ -f "$html/config/config.docker.inc.php" ] && grep -q "db_dsnw" "$html/config/config.docker.inc.php"; then
        file="$html/config/config.docker.inc.php"
      fi ;;
    joomla) file="$html/configuration.php" ;;
    httpd|nginx)
      say "  config      : $APP_GROUP has no DB config to repoint"
      return 0 ;;
    *) die "unknown app_group $APP_GROUP" 3 ;;
  esac

  if [ ! -f "$file" ] && [ "$DRY_RUN" -eq 0 ]; then
    if [ "$APP_GROUP" = "wp_core" ] || [ "$APP_GROUP" = "wp_plugin" ]; then
      warn "no wp-config.php in the clone; the container will generate it from WORDPRESS_DB_* env"
      return 0
    fi
    die "expected config file not found: $file
  TODO($APP_GROUP): repoint the clone DB by hand, then re-run with --force.
  The container is NOT started (that would point the clone at the source DB)." 5
  fi

  if [ "$DRY_RUN" -eq 1 ]; then
    printf 'would: patch %s (%s) -> db=%s host=%s user=%s (password from env)\n' \
      "$file" "$APP_GROUP" "$CLONE_DB" "$ARMU_DB_CONTAINER" "$CLONE_DB_USER"
    return 0
  fi

  chmod u+w "$file" 2>/dev/null || true
  ARMU_PATCH_KIND=$APP_GROUP \
  ARMU_PATCH_DB=$CLONE_DB \
  ARMU_PATCH_USER=$CLONE_DB_USER \
  ARMU_PATCH_PASS=${ARMU_CLONE_DB_PASS:-} \
  ARMU_PATCH_HOST="$ARMU_DB_CONTAINER" \
  ARMU_PATCH_SRC_DB=$SOURCE_DB_NAME \
  python3 - "$file" <<'PY'
import os, re, sys, urllib.parse

kind = os.environ["ARMU_PATCH_KIND"]
path = sys.argv[1]
db = os.environ["ARMU_PATCH_DB"]
user = os.environ["ARMU_PATCH_USER"]
password = os.environ["ARMU_PATCH_PASS"]
host = os.environ["ARMU_PATCH_HOST"]
src_db = os.environ.get("ARMU_PATCH_SRC_DB", "")

with open(path, encoding="utf-8", errors="surrogateescape") as fh:
    text = fh.read()
orig = text


def sub_define(name):
    global text
    pattern = re.compile(
        r"(define\(\s*(['\"])" + re.escape(name) + r"\2\s*,\s*)(['\"])(.*?)\3(\s*\)\s*;)",
        re.S,
    )
    text, n = pattern.subn(lambda m: m.group(1) + m.group(3) + globals()["_VAL"] + m.group(3) + m.group(5), text, count=1)
    return n


def sub_php_assign(key, value):
    global text
    pattern = re.compile(r"(public\s+\$" + re.escape(key) + r"\s*=\s*')([^']*)(')")
    text, n = pattern.subn(lambda m: m.group(1) + value + m.group(3), text, count=1)
    return n


def sub_array_key(key, value, scope_start):
    """Replace 'key' => 'value' inside the first $databases block."""
    global text
    idx = text.rfind(scope_start)
    if idx < 0:
        return 0
    head, tail = text[:idx], text[idx:]
    pattern = re.compile(r"(['\"]" + re.escape(key) + r"['\"]\s*=>\s*')([^']*)(')")
    tail, n = pattern.subn(lambda m: m.group(1) + value + m.group(3), tail, count=1)
    text = head + tail
    return n


count = 0
required = 4
if kind in ("wp_core", "wp_plugin"):
    for key, value in (("DB_NAME", db), ("DB_USER", user), ("DB_PASSWORD", password), ("DB_HOST", host)):
        _VAL = value
        count += sub_define(key)
elif kind in ("drupal7", "drupal8"):
    for key, value in (("database", db), ("username", user), ("password", password), ("host", host)):
        count += sub_array_key(key, value, "$databases")
elif kind == "joomla":
    for key, value in (("host", host), ("user", user), ("password", password), ("db", db)):
        count += sub_php_assign(key, value)
elif kind == "roundcube":
    required = 1  # one DSN carries host + db + user + password
    dsn = "mysql://%s:%s@%s/%s" % (
        urllib.parse.quote(user, safe=""),
        urllib.parse.quote(password, safe=""),
        host,
        urllib.parse.quote(db, safe=""),
    )
    pattern = re.compile(r"(\$config\['db_dsnw'\]\s*=\s*')([^']*)(')")
    text, n = pattern.subn(lambda m: m.group(1) + dsn + m.group(3), text, count=1)
    count += n
else:
    sys.exit(9)

if count < required:
    if kind in ("wp_core", "wp_plugin") and "getenv_docker" in text:
        print("      DB settings are env-driven (getenv_docker); the clone env supplies the per-case DB")
        sys.exit(0)
    sys.stderr.write(
        "ERROR: patched %d/%d DB settings in %s (app_group=%s)\n" % (count, required, path, kind)
    )
    sys.exit(4)
if src_db and src_db not in ("chưa ghi", "no-db") and src_db in text:
    sys.stderr.write(
        "ERROR: %s still mentions the SOURCE database %r after patching; refusing to start\n"
        % (path, src_db)
    )
    sys.exit(5)
if text != orig:
    with open(path, "w", encoding="utf-8", errors="surrogateescape") as fh:
        fh.write(text)
    print("      patched %d/4 DB settings -> %s" % (count, db))
else:
    print("      DB settings already point at %s (unchanged)" % db)
PY
  rc=$?
  [ "$rc" -eq 0 ] || die "config patch failed (rc=$rc) for $file
  TODO($APP_GROUP): repoint the clone DB by hand. The container is NOT started." 5
}

# --- shared infra bootstrap ------------------------------------------------ #
ensure_infra() {
  say "  network     : $ARMU_NET"
  run docker network create "$ARMU_NET" >/dev/null 2>&1 || true
  [ "$DB_REQUIRED" = "yes" ] || return 0
  local exists
  exists=$(probe "false" docker inspect -f '{{.State.Running}}' "$ARMU_DB_CONTAINER" 2>/dev/null) || exists=""
  if [ "$exists" = "true" ]; then
    say "  armu-db     : running"
  else
    say "  armu-db     : creating (127.0.0.1:$ARMU_DB_PORT, image $ARMU_DB_IMAGE)"
    run docker run -d --name "$ARMU_DB_CONTAINER" \
      --network "$ARMU_NET" \
      --restart unless-stopped \
      -p "127.0.0.1:${ARMU_DB_PORT}:3306" \
      -e "MARIADB_ROOT_PASSWORD=${ARMU_DB_ROOT_PASS:-}" \
      "$ARMU_DB_IMAGE" >/dev/null
    [ "$DRY_RUN" -eq 1 ] || wait_running "$ARMU_DB_CONTAINER" "$ARMU_START_TIMEOUT" \
      || die "$ARMU_DB_CONTAINER did not start" 5
  fi
  if [ "$DRY_RUN" -eq 0 ] && port_busy "$ARMU_DB_PORT" \
     && [ "$(docker inspect -f '{{.State.Running}}' "$ARMU_DB_CONTAINER" 2>/dev/null)" != "true" ]; then
    die "127.0.0.1:$ARMU_DB_PORT is busy and $ARMU_DB_CONTAINER is not running" 5
  fi
}

# --- DB dump + import ------------------------------------------------------ #
db_has_tables() {
  local n
  n=$(docker exec "$ARMU_DB_CONTAINER" mariadb -uroot -p"${ARMU_DB_ROOT_PASS:-}" -N -B \
    -e "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='$CLONE_DB'" 2>/dev/null) \
    || return 1
  [ "${n:-0}" -gt 0 ]
}

dump_source() { # outfile
  local out=$1 dumper
  dumper=$(probe "mariadb-dump" docker exec "$SOURCE_DB_SERVER" sh -c \
    'command -v mariadb-dump || command -v mysqldump') || dumper=""
  [ -n "$dumper" ] || die "no mariadb-dump/mysqldump inside $SOURCE_DB_SERVER" 5
  say "  dump        : $SOURCE_DB_SERVER:$SOURCE_DB_NAME -> $out (read-only)"
  if [ "$DRY_RUN" -eq 1 ]; then
    printf 'would: docker exec %s %s --single-transaction --quick --skip-lock-tables -u%s -p<redacted> %s > %s\n' \
      "$SOURCE_DB_SERVER" "$dumper" "${ARMU_SRC_DB_USER:-root}" "$SOURCE_DB_NAME" "$out"
    return 0
  fi
  docker exec "$SOURCE_DB_SERVER" "$dumper" \
    --single-transaction --quick --skip-lock-tables \
    -u"${ARMU_SRC_DB_USER:-root}" -p"${ARMU_SRC_DB_PASS:-}" \
    "$SOURCE_DB_NAME" > "$out" || die "mariadb-dump of $SOURCE_DB_NAME failed" 5
  [ -s "$out" ] || die "dump file is empty: $out" 5
}

import_clone_db() { # dumpfile
  local dump=$1
  if [ "$DRY_RUN" -eq 0 ] && db_has_tables && [ "$FORCE" -eq 0 ]; then
    say "  import      : $CLONE_DB already has tables, left as-is (use --force to reimport)"
    return 0
  fi
  say "  import      : -> $CLONE_DB"
  local sql
  sql=$(printf 'DROP DATABASE IF EXISTS `%s`; CREATE DATABASE `%s` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci; CREATE USER IF NOT EXISTS %s@\x27%%\x27 IDENTIFIED BY %s; ALTER USER %s@\x27%%\x27 IDENTIFIED BY %s; GRANT ALL PRIVILEGES ON `%s`.* TO %s@\x27%%\x27; FLUSH PRIVILEGES;' \
    "$CLONE_DB" "$CLONE_DB" \
    "'$CLONE_DB_USER'" "'${ARMU_CLONE_DB_PASS:-}'" \
    "'$CLONE_DB_USER'" "'${ARMU_CLONE_DB_PASS:-}'" \
    "$CLONE_DB" "'$CLONE_DB_USER'")
  if [ "$DRY_RUN" -eq 1 ]; then
    printf 'would: docker exec -i %s mariadb -uroot -p<redacted> -e <create db/user %s> (password from env)\n' \
      "$ARMU_DB_CONTAINER" "$CLONE_DB"
    printf 'would: docker exec -i %s mariadb -uroot -p<redacted> %s < %s\n' \
      "$ARMU_DB_CONTAINER" "$CLONE_DB" "$dump"
    return 0
  fi
  docker exec -i "$ARMU_DB_CONTAINER" mariadb -uroot -p"${ARMU_DB_ROOT_PASS:-}" -e "$sql" \
    || die "creating database/account $CLONE_DB failed" 5
  docker exec -i "$ARMU_DB_CONTAINER" mariadb -uroot -p"${ARMU_DB_ROOT_PASS:-}" "$CLONE_DB" \
    < "$dump" || die "import into $CLONE_DB failed" 5
  db_has_tables || die "import produced no tables in $CLONE_DB" 5
  ok "import: $CLONE_DB has tables"
}

# --- URL / title neutralisation ------------------------------------------- #
wpcli() { # html-dir, args...
  local html=$1
  shift
  docker run --rm --network "$ARMU_NET" \
    -e WORDPRESS_DB_HOST="$ARMU_DB_CONTAINER:3306" \
    -e WORDPRESS_DB_USER="$CLONE_DB_USER" \
    -e WORDPRESS_DB_PASSWORD="${ARMU_CLONE_DB_PASS:-}" \
    -e WORDPRESS_DB_NAME="$CLONE_DB" \
    -e WORDPRESS_TABLE_PREFIX="${ARMU_TABLE_PREFIX:-wp_}" \
    -v "$html:/var/www/html" \
    "$ARMU_WPCLI_IMAGE" wp --allow-root "$@"
}

neutralise_site() { # html-dir
  local html=$1 siteurl
  siteurl="http://${HOSTNAME_CASE}:${ARMU_INGRESS_PORT}"
  case "$APP_GROUP" in
    wp_core|wp_plugin)
      say "  site        : siteurl/home=$siteurl, blogname='$NEUTRAL_TITLE'"
      if [ "$DRY_RUN" -eq 1 ]; then
        printf 'would: wp option update siteurl %s\n' "$siteurl"
        printf 'would: wp option update home %s\n' "$siteurl"
        printf 'would: wp option update blogname %s\n' "$NEUTRAL_TITLE"
        return 0
      fi
      wpcli "$html" option update siteurl "$siteurl" >/dev/null || die "wp option update siteurl failed" 5
      wpcli "$html" option update home "$siteurl" >/dev/null || die "wp option update home failed" 5
      wpcli "$html" option update blogname "$NEUTRAL_TITLE" >/dev/null || die "wp option update blogname failed" 5
      ok "site: siteurl/home=$siteurl blogname='$NEUTRAL_TITLE'" ;;
    joomla)
      local cfg="$html/configuration.php"
      say "  site        : \$sitename='$NEUTRAL_TITLE' in configuration.php"
      if [ "$DRY_RUN" -eq 1 ]; then
        printf "would: rewrite \\\$sitename in %s to %s\n" "$cfg" "$NEUTRAL_TITLE"
        return 0
      fi
      ARMU_PATCH_TITLE=$NEUTRAL_TITLE python3 - "$cfg" <<'PY' || die "joomla sitename patch failed" 5
import os, re, sys
path = sys.argv[1]
with open(path, encoding="utf-8", errors="surrogateescape") as fh:
    text = fh.read()
pattern = re.compile(r"(public\s+\$sitename\s*=\s*')([^']*)(')")
text, n = pattern.subn(lambda m: m.group(1) + os.environ["ARMU_PATCH_TITLE"] + m.group(3), text, count=1)
if n < 1:
    sys.exit(4)
with open(path, "w", encoding="utf-8", errors="surrogateescape") as fh:
    fh.write(text)
PY
      ok "site: \$sitename='$NEUTRAL_TITLE'" ;;
    drupal7|drupal8|roundcube)
      todo "$APP_GROUP: neutral title '$NEUTRAL_TITLE' is NOT applied by this script"
      say "      $NEUTRAL_MECH"
      say "      the case stays pending until scan-labels.sh is clean (runbook.md §d)" ;;
    httpd|nginx)
      say "  site        : $APP_GROUP stock default page (no site title to change)" ;;
    *) die "unknown app_group $APP_GROUP" 3 ;;
  esac
}

# --- container start ------------------------------------------------------- #
ENVFILE=""

write_envfile() { # outfile
  local out=$1 line name
  if [ "$DRY_RUN" -eq 1 ]; then
    printf 'would: write %s from `docker inspect %s` env, minus DB/password vars\n' \
      "$out" "$SOURCE_CONTAINER"
    case "$APP_GROUP" in
      wp_core|wp_plugin)
        printf 'would: append WORDPRESS_DB_HOST=%s:3306 WORDPRESS_DB_NAME=%s WORDPRESS_DB_USER=%s WORDPRESS_DB_PASSWORD=<redacted> WORDPRESS_TABLE_PREFIX=%s\n' \
          "$ARMU_DB_CONTAINER" "$CLONE_DB" "$CLONE_DB_USER" "${ARMU_TABLE_PREFIX:-wp_}" ;;
      *) : ;;
    esac
    say "  env file    : $out (dry-run, not written)"
    return 0
  fi
  : > "$out"
  chmod 600 "$out" 2>/dev/null || true
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    name=${line%%=*}
    case "$name" in
      *PASS*|*SECRET*|*TOKEN*|*KEY*|*DSN*) continue ;;
      WORDPRESS_DB_*|MYSQL_*|MARIADB_*|DB_*|ROUNDCUBEMAIL_DB_*) continue ;;
    esac
    printf '%s\n' "$line" >> "$out"
  done < <(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$SOURCE_CONTAINER" 2>/dev/null)
  case "$APP_GROUP" in
    wp_core|wp_plugin)
      {
        printf 'WORDPRESS_DB_HOST=%s:3306\n' "$ARMU_DB_CONTAINER"
        printf 'WORDPRESS_DB_NAME=%s\n' "$CLONE_DB"
        printf 'WORDPRESS_DB_USER=%s\n' "$CLONE_DB_USER"
        printf 'WORDPRESS_DB_PASSWORD=%s\n' "${ARMU_CLONE_DB_PASS:-}"
        printf 'WORDPRESS_TABLE_PREFIX=%s\n' "${ARMU_TABLE_PREFIX:-wp_}"
      } >> "$out" ;;
    roundcube)
      # 1.4.11+ entrypoint regenerates config.docker.inc.php from these on start.
      {
        printf 'ROUNDCUBEMAIL_DB_TYPE=mysql\n'
        printf 'ROUNDCUBEMAIL_DB_HOST=%s\n' "$ARMU_DB_CONTAINER"
        printf 'ROUNDCUBEMAIL_DB_PORT=3306\n'
        printf 'ROUNDCUBEMAIL_DB_NAME=%s\n' "$CLONE_DB"
        printf 'ROUNDCUBEMAIL_DB_USER=%s\n' "$CLONE_DB_USER"
        printf 'ROUNDCUBEMAIL_DB_PASSWORD=%s\n' "${ARMU_CLONE_DB_PASS:-}"
      } >> "$out" ;;
    *) : ;;
  esac
  say "  env file    : $out (source env minus DB/password vars + clone DB vars)"
}

start_container() { # html-dir
  local html=$1 running
  running=$(probe "false" docker inspect -f '{{.State.Running}}' "$CLONE_CONTAINER" 2>/dev/null) || running=""
  if [ "$running" = "true" ] && [ "$FORCE" -eq 0 ]; then
    say "  container   : $CLONE_CONTAINER already running"
    return 0
  fi
  if [ "$DRY_RUN" -eq 0 ] && port_busy "$CLONE_BACKEND_PORT"; then
    die "127.0.0.1:$CLONE_BACKEND_PORT is already in use (another case or the source stack)" 5
  fi
  if [ "$DRY_RUN" -eq 0 ] && docker inspect "$CLONE_CONTAINER" >/dev/null 2>&1; then
    run docker rm -f "$CLONE_CONTAINER" >/dev/null
  fi
  say "  container   : $CLONE_CONTAINER -> 127.0.0.1:$CLONE_BACKEND_PORT:$SOURCE_DOCROOT"
  run docker run -d --name "$CLONE_CONTAINER" \
    --network "$ARMU_NET" \
    --restart unless-stopped \
    -p "127.0.0.1:${CLONE_BACKEND_PORT}:80" \
    -v "$html:$SOURCE_DOCROOT" \
    --env-file "$ENVFILE" \
    "$CLONE_IMAGE" >/dev/null
  [ "$DRY_RUN" -eq 1 ] || wait_running "$CLONE_CONTAINER" "$ARMU_START_TIMEOUT" \
    || die "$CLONE_CONTAINER did not reach running state (docker logs $CLONE_CONTAINER)" 5
}

post_start_check() {
  [ "$DRY_RUN" -eq 0 ] || return 0
  sleep 3
  # Re-assert the config still points at the clone DB: some image entrypoints
  # regenerate their config file on first start.
  local html=$1 file="" code
  case "$APP_GROUP" in
    wp_core|wp_plugin) file="$html/wp-config.php" ;;
    drupal7|drupal8) file="$html/sites/default/settings.php" ;;
    roundcube) file="$html/config/config.inc.php" ;;
    joomla) file="$html/configuration.php" ;;
    *) file="" ;;
  esac
  if [ -n "$file" ] && [ -f "$file" ] && [ -n "$SOURCE_DB_NAME" ] \
     && [ "$SOURCE_DB_NAME" != "chưa ghi" ] && [ "$SOURCE_DB_NAME" != "no-db" ] \
     && grep -Fq "$SOURCE_DB_NAME" "$file"; then
    docker stop "$CLONE_CONTAINER" >/dev/null 2>&1 || true
    die "$file mentions the SOURCE database '$SOURCE_DB_NAME' after start; container stopped.
  TODO($APP_GROUP): pin the DB config so the entrypoint cannot regenerate it." 5
  fi
  code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time "$ARMU_TIMEOUT" \
    -H "Host: ${HOSTNAME_CASE}:${ARMU_INGRESS_PORT}" \
    "http://${ARMU_INGRESS_ADDR}/" 2>/dev/null || true)
  say "  ingress     : GET / (Host ${HOSTNAME_CASE}:${ARMU_INGRESS_PORT}) -> ${code:-<no response>}"
  case "$code" in
    2*|3*) ok "clone answers through the ingress" ;;
    "") warn "no response from the ingress (is nginx-ingress-all.conf loaded on 127.0.0.1:80?)" ;;
    *) warn "ingress returned $code (backend may still be warming up)" ;;
  esac
}

# --- main ------------------------------------------------------------------ #
args=()
for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    --force) FORCE=1 ;;
    --reclone) RECLONE=1 ;;
    -h|--help|help) usage; exit 0 ;;
    -*) usage; die "unknown option '$arg'" 2 ;;
    *) args+=("$arg") ;;
  esac
done
[ "${#args[@]}" -eq 1 ] || { usage; exit 2; }
[ "$DRY_RUN" -eq 1 ] || need_cmd docker
need_cmd python3
need_cmd curl
[ "$DRY_RUN" -eq 1 ] || need_cmd ss

load_case "${args[0]}"
guard_case

say "== clone $CASE_ID ($HOSTNAME_CASE) =="
say "  app_group   : $APP_GROUP   build=$BUILD   config_state=$CONFIG_STATE"
say "  cve         : $CVE_ID   scored row: yes/no is in the plan (not used here)"
say "  source      : $SOURCE_VM:$SOURCE_CONTAINER:$SOURCE_PORT   docroot=$SOURCE_DOCROOT"
if [ "$DB_REQUIRED" = "yes" ]; then
  say "  source DB   : $SOURCE_DB_SERVER:${SOURCE_DB_PORT:-?}   bind=${SOURCE_BIND:-<image default>}"
else
  say "  source DB   : none (this app group is DB-less)"
fi
say "  clone port  : 127.0.0.1:$CLONE_BACKEND_PORT   dir=${CLONE_DIR_REL:-<none>}"

resolve_source
resolve_db

CLONE_DIR="$ARMU_CLONE_ROOT/cases/$TOKEN"
HTML="$CLONE_DIR/html"
ENVFILE="$CLONE_DIR/env"
DUMP=""
if [ "$DB_REQUIRED" = "yes" ]; then
  DUMP="$CLONE_DIR/db/${CLONE_DB}.sql"
fi

run mkdir -p "$CLONE_DIR"
if [ "$DB_REQUIRED" = "yes" ]; then
  run mkdir -p "$CLONE_DIR/db"
fi

copy_tree "$HTML"
ensure_infra
if [ "$DB_REQUIRED" = "yes" ]; then
  dump_source "$DUMP"
  import_clone_db "$DUMP"
fi
patch_config "$HTML"
neutralise_site "$HTML"
write_envfile "$ENVFILE"
start_container "$HTML"
post_start_check "$HTML"

say ""
if [ "$DRY_RUN" -eq 1 ]; then
  say "== dry-run complete: $CASE_ID (nothing was created) =="
  exit 0
fi
say "== clone built: $CASE_ID =="
say "  NOT ready yet. Finish on the clone, then verify:"
say "    1. apply config_state=$CONFIG_STATE from the case dossier (runbook.md §b)"
say "    2. ARMU_SCAN_HOST=$HOSTNAME_CASE:$ARMU_INGRESS_PORT bash ../ops/scan-labels.sh http://127.0.0.1:80/"
say "    3. run the case verify checklist (runbook.md §d)"
say "  Only then mark it ready in a NEW plan revision (never edit plan-phase2.json by hand)."
[ "$FAILED" -eq 0 ] || exit 5
exit 0
