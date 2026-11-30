#!/usr/bin/env bash
# Arm U / Phase-2 — workspace-only smoke test for clone-case.sh.
#
#   bash tests/smoke.sh
#
# Stubs `docker`, `curl` and `ss` on PATH, then runs real (non-dry) clones into
# a temp dir for one case per app group, plus the refusal paths. Nothing leaves
# the temp dir; no container, no network, no VM.
#
# What it proves:
#   * the source tree is copied, never modified (sha256 before/after);
#   * each app group's config file is repointed at the per-case DB;
#   * the source DB name is gone from the clone config before start;
#   * DB-less groups skip the dump/import entirely;
#   * a second run is idempotent (no re-copy, no re-import, no config churn);
#   * excluded / ready / fixture / unknown / "chưa ghi" cases are refused;
#   * a config that cannot be repointed stops the run before any container start.

set -uo pipefail

HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
PHASE2=$(cd -- "$HERE/.." && pwd)
CLONE="$PHASE2/clone-case.sh"

WORK=$(mktemp -d "${TMPDIR:-/tmp}/armu-phase2-smoke.XXXXXX") || exit 2
trap 'rm -rf "$WORK"' EXIT

BIN="$WORK/bin"
SRC="$WORK/src"
CLONES="$WORK/clones"
STATE="$WORK/state"
mkdir -p "$BIN" "$SRC" "$CLONES" "$STATE"

PASS=0
FAIL=0
ok()  { printf 'PASS  %s\n' "$*"; PASS=$((PASS + 1)); }
bad() { printf 'FAIL  %s\n' "$*"; FAIL=$((FAIL + 1)); }
check() { # description, command...
  local desc=$1
  shift
  if "$@" >/dev/null 2>&1; then ok "$desc"; else bad "$desc"; fi
}
has()     { grep -Fq -- "$1" "$2"; }
not_has() { ! grep -Fq -- "$1" "$2"; }
sha()     { sha256sum "$1" | awk '{print $1}'; }

# --------------------------------------------------------------------------- #
# stub docker
# --------------------------------------------------------------------------- #
cat > "$BIN/docker" <<'EOS'
#!/usr/bin/env bash
printf '%s\n' "docker $*" >> "${STUB_LOG:?}"
cmd=${1:-}
[ $# -gt 0 ] && shift
case "$cmd" in
  inspect)
    fmt=""; target=""
    while [ $# -gt 0 ]; do
      case "$1" in
        -f|--format) fmt=${2:-}; shift 2 ;;
        *) target=$1; shift ;;
      esac
    done
    case "$fmt" in
      *State.Running*)
        case "$target" in
          armu-db|"${STUB_SRC_DB:-b2-db}"|b2-wp-v|b1-d7-732|pilot-roundcube-vuln|topup-jl427|b1-httpd-2450)
            echo true ;;
          armu-*) [ -f "$STUB_STATE/started_$target" ] && echo true || echo false ;;
          *) echo false ;;
        esac ;;
      *Config.Image*) echo "${STUB_IMAGE:-wordpress:6.7.1-apache}" ;;
      *Config.Env*)
        printf 'WORDPRESS_DB_HOST=db:3306\nWORDPRESS_DB_NAME=%s\nWORDPRESS_DB_PASSWORD=srcsecret\nKEEP_ME=1\n' \
          "${STUB_SRC_DB_NAME:-wp_b2_v}" ;;
      *Mounts*) printf '%s|%s|%s\n' "${STUB_MOUNT_TYPE:-volume}" "${STUB_MOUNT:-}" "${STUB_MOUNT_DEST:-/var/www/html}" ;;
      *) echo stub ;;
    esac ;;
  exec)
    [ "${1:-}" = "-i" ] && shift
    ctr=${1:-}; shift || true
    if [ "$ctr" != "armu-db" ]; then
      # source DB container
      case "$*" in
        *"command -v mariadb-dump"*) echo /usr/bin/mariadb-dump ;;
        *mariadb-dump*|*mysqldump*) printf -- '-- stub dump\nCREATE TABLE t (id int);\n' ;;
        *) : ;;
      esac
      exit 0
    fi
    case "$*" in
      *"SELECT COUNT(*)"*)
        db=$(printf '%s' "$*" | sed -n "s/.*table_schema='\([^']*\)'.*/\1/p")
        [ -n "$db" ] && [ -f "$STUB_STATE/db_imported_$db" ] && echo 1 || echo 0 ;;
      *" -e "*) : ;;
      *)
        last=""
        for a in "$@"; do last=$a; done
        cat >/dev/null
        [ -n "$last" ] && : > "$STUB_STATE/db_imported_$last" ;;
    esac ;;
  cp)
    dest=${2:-}; mkdir -p "$dest"; cp -a "${STUB_CP_SRC:?}/." "$dest"/ ;;
  run)
    name=""
    prev=""
    for a in "$@"; do
      [ "$prev" = "--name" ] && name=$a
      prev=$a
    done
    [ -n "$name" ] && : > "$STUB_STATE/started_$name"
    ;;
  network|rm|stop|logs|pull) : ;;
  *) : ;;
esac
exit 0
EOS

cat > "$BIN/curl" <<'EOS'
#!/usr/bin/env bash
echo 200
EOS

cat > "$BIN/ss" <<'EOS'
#!/usr/bin/env bash
exit 0
EOS

chmod +x "$BIN/docker" "$BIN/curl" "$BIN/ss"
export PATH="$BIN:$PATH"
export STUB_LOG="$WORK/docker.log"
export STUB_STATE="$STATE"

# --------------------------------------------------------------------------- #
# fixture source trees
# --------------------------------------------------------------------------- #
mk_wp() { # dir, omit-password-define
  mkdir -p "$1"
  {
    printf "<?php\n"
    printf "define( 'DB_NAME', 'wp_b2_v' );\n"
    printf "define( 'DB_USER', 'labuser' );\n"
    [ "${2:-0}" = "1" ] || printf "define( 'DB_PASSWORD', 'srcsecret' );\n"
    printf "define( 'DB_HOST', 'db:3306' );\n"
    printf "define( 'DB_CHARSET', 'utf8mb4' );\n"
  } > "$1/wp-config.php"
}

mk_drupal() {
  mkdir -p "$1/sites/default"
  cat > "$1/sites/default/settings.php" <<'EOT'
<?php
/**
 * Example (do not edit):
 * $databases['default']['default'] = array(
 *   'database' => 'databasename',
 *   'username' => 'username',
 *   'password' => 'password',
 *   'host' => 'localhost',
 *   'driver' => 'mysql',
 * );
 */
$databases = array(
  'default' => array(
    'default' => array(
      'database' => 'wp_b2_v',
      'username' => 'labuser',
      'password' => 'srcsecret',
      'host' => 'db',
      'driver' => 'mysql',
    ),
  ),
);
EOT
  # Drupal ships settings.php read-only; the clone must chmod u+w before patching.
  chmod 0444 "$1/sites/default/settings.php"
}

mk_roundcube() {
  mkdir -p "$1/config"
  cat > "$1/config/config.inc.php" <<'EOT'
<?php
$config = array();
$config['db_dsnw'] = 'mysql://labuser:srcsecret@db/roundcube_vuln';
$config['db_dsnr'] = '';
EOT
}

mk_roundcube_docker() {
  mkdir -p "$1/config"
  cat > "$1/config/config.inc.php" <<'EOT'
<?php
$config = array();
$config['db_dsnw'] = 'mysql://labuser:srcsecret@db/roundcube_src';
EOT
  cat > "$1/config/config.docker.inc.php" <<'EOT'
<?php
$config['db_dsnw'] = 'mysql://labuser:srcsecret@db/roundcube_src';
$config['db_dsnr'] = '';
EOT
}

mk_wp_env() {
  mkdir -p "$1"
  cat > "$1/wp-config.php" <<'EOT'
<?php
define( 'DB_NAME', getenv_docker('WORDPRESS_DB_NAME', 'wordpress') );
define( 'DB_USER', getenv_docker('WORDPRESS_DB_USER', 'example username') );
define( 'DB_PASSWORD', getenv_docker('WORDPRESS_DB_PASSWORD', 'example password') );
define( 'DB_HOST', getenv_docker('WORDPRESS_DB_HOST', 'mysql') );
define( 'DB_CHARSET', 'utf8mb4' );
EOT
}

mk_joomla() {
  mkdir -p "$1"
  cat > "$1/configuration.php" <<'EOT'
<?php
class JConfig {
	public $sitename = 'Topup 427';
	public $host = 'db';
	public $user = 'labuser';
	public $password = 'srcsecret';
	public $db = 'joomla427';
	public $dbprefix = 'jos_';
}
EOT
}

mk_httpd() { mkdir -p "$1"; printf 'It works!\n' > "$1/index.html"; }

mk_wp "$SRC/wp"
mk_drupal "$SRC/drupal"
mk_roundcube "$SRC/roundcube"
mk_roundcube_docker "$SRC/roundcube-docker"
mk_wp_env "$SRC/wp-env"
mk_joomla "$SRC/joomla"
mk_httpd "$SRC/httpd"

export ARMU_CLONE_ROOT="$CLONES"
export ARMU_SOURCE_HOST_OK=1
export ARMU_DB_ROOT_PASS=rootstub
export ARMU_CLONE_DB_PASS=clonestub
export ARMU_SRC_DB_PASS=srcstub
export ARMU_INGRESS_ADDR=127.0.0.1:80

clone() { # case, source-tree, [KEY=VALUE ...]
  local case_id=$1 tree=$2
  shift 2
  env ARMU_SRC_TREE="$tree" "$@" bash "$CLONE" "$case_id" >"$WORK/last.log" 2>&1
}

clone_ready() { # case (Phase-2 now `ready`), source-tree, [KEY=VALUE ...]
  local case_id=$1 tree=$2
  shift 2
  env ARMU_SRC_TREE="$tree" "$@" bash "$CLONE" --reclone "$case_id" >"$WORK/last.log" 2>&1
}

# --------------------------------------------------------------------------- #
# 1. WordPress clone
# --------------------------------------------------------------------------- #
before=$(sha "$SRC/wp/wp-config.php")
clone_ready 3sd "$SRC/wp"
check "wp: clone exits 0" test $? -eq 0
check "wp: source wp-config.php unchanged" test "$before" = "$(sha "$SRC/wp/wp-config.php")"
check "wp: tree copied" test -f "$CLONES/cases/3sd/html/wp-config.php"
check "wp: config points at armu_3sd" has "armu_3sd" "$CLONES/cases/3sd/html/wp-config.php"
check "wp: config points at armu-db" has "'armu-db'" "$CLONES/cases/3sd/html/wp-config.php"
check "wp: config no longer names the source DB" not_has "wp_b2_v" "$CLONES/cases/3sd/html/wp-config.php"
check "wp: clone DB password applied" has "clonestub" "$CLONES/cases/3sd/html/wp-config.php"
check "wp: dump written" test -s "$CLONES/cases/3sd/db/armu_3sd.sql"
check "wp: env file drops the source DB name" not_has "WORDPRESS_DB_NAME=wp_b2_v" "$CLONES/cases/3sd/env"
check "wp: env file keeps non-secret source env" has "KEEP_ME=1" "$CLONES/cases/3sd/env"
check "wp: env file drops source passwords" not_has "srcsecret" "$CLONES/cases/3sd/env"
check "wp: container started with the clone name" has "docker run -d --name armu-3sd" "$STUB_LOG"
check "wp: published on 127.0.0.1:19050 only" has "-p 127.0.0.1:19050:80" "$STUB_LOG"
check "wp: no 0.0.0.0 publish anywhere" not_has "-p 0.0.0.0" "$STUB_LOG"
check "wp: source tree never passed to a write command" not_has "cp -a $SRC/wp/wp-config.php" "$STUB_LOG"
check "wp: CREATE USER quotes the host as '%'" has "CREATE USER IF NOT EXISTS 'armu_3sd'@'%'" "$STUB_LOG"

# idempotent second run
cp_before=$(sha "$CLONES/cases/3sd/html/wp-config.php")
clone_ready 3sd "$SRC/wp"
check "wp: second run exits 0" test $? -eq 0
check "wp: second run leaves the config byte-identical" test "$cp_before" = "$(sha "$CLONES/cases/3sd/html/wp-config.php")"
check "wp: second run says the tree already exists" has "already present" "$WORK/last.log"
check "wp: second run says the DB already has tables" has "already has tables" "$WORK/last.log"

# 1b. env-driven wp-config (getenv_docker) is accepted, 0/4 literal patches (fix 5)
clone_ready m3s "$SRC/wp-env"
check "wp-env: clone exits 0 (getenv_docker accepted)" test $? -eq 0
check "wp-env: message explains env-driven DB settings" has "env-driven (getenv_docker)" "$WORK/last.log"
check "wp-env: env file carries the clone DB" has "WORDPRESS_DB_NAME=armu_m3s" "$CLONES/cases/m3s/env"

# --------------------------------------------------------------------------- #
# 2. Drupal 7 clone (DB name supplied by env, because the plan says 'chưa ghi')
# --------------------------------------------------------------------------- #
clone_ready bth "$SRC/drupal" ARMU_SRC_DB_NAME=drupal732
check "drupal7: clone exits 0" test $? -eq 0
check "drupal7: settings.php points at armu_bth" has "'armu_bth'" "$CLONES/cases/bth/html/sites/default/settings.php"
check "drupal7: settings.php no longer names the source DB" not_has "wp_b2_v" "$CLONES/cases/bth/html/sites/default/settings.php"
check "drupal7: host repointed" has "'armu-db'" "$CLONES/cases/bth/html/sites/default/settings.php"
check "drupal7: neutral title reported as TODO" has "TODO" "$WORK/last.log"
check "drupal7: read-only settings.php patched (chmod u+w)" test "$(stat -c '%a' "$CLONES/cases/bth/html/sites/default/settings.php")" = "644"

# --------------------------------------------------------------------------- #
# 3. Roundcube clone (DSN)
# --------------------------------------------------------------------------- #
clone_ready 8a9 "$SRC/roundcube"
check "roundcube: clone exits 0" test $? -eq 0
check "roundcube: DSN points at armu_8a9" has "mysql://armu_8a9:clonestub@armu-db/armu_8a9" \
  "$CLONES/cases/8a9/html/config/config.inc.php"
check "roundcube: DSN no longer names the source DB" not_has "roundcube_vuln" \
  "$CLONES/cases/8a9/html/config/config.inc.php"

# 3b. Roundcube 1.4.11+ regenerates config.docker.inc.php from ROUNDCUBEMAIL_DB_* env
clone_ready e5d "$SRC/roundcube-docker"
check "roundcube-docker: clone exits 0" test $? -eq 0
check "roundcube-docker: config.docker.inc.php is the patched target" \
  has "mysql://armu_e5d:clonestub@armu-db/armu_e5d" \
  "$CLONES/cases/e5d/html/config/config.docker.inc.php"
check "roundcube-docker: env file emits ROUNDCUBEMAIL_DB_NAME" \
  has "ROUNDCUBEMAIL_DB_NAME=armu_e5d" "$CLONES/cases/e5d/env"
check "roundcube-docker: env file emits ROUNDCUBEMAIL_DB_HOST" \
  has "ROUNDCUBEMAIL_DB_HOST=armu-db" "$CLONES/cases/e5d/env"

# --------------------------------------------------------------------------- #
# 4. Joomla clone (configuration.php + neutral sitename)
# --------------------------------------------------------------------------- #
clone_ready jt4 "$SRC/joomla" ARMU_SRC_DB_NAME=joomla427
check "joomla: clone exits 0" test $? -eq 0
check "joomla: configuration.php db=armu_jt4" has "public \$db = 'armu_jt4';" "$CLONES/cases/jt4/html/configuration.php"
check "joomla: host=armu-db" has "public \$host = 'armu-db';" "$CLONES/cases/jt4/html/configuration.php"
check "joomla: neutral sitename" has "public \$sitename = 'Joomla';" "$CLONES/cases/jt4/html/configuration.php"

# --------------------------------------------------------------------------- #
# 5. httpd clone (DB-less, image-default -> docker cp)
# --------------------------------------------------------------------------- #
STUB_CP_SRC="$SRC/httpd" STUB_IMAGE=httpd:2.4.49 \
  env -u ARMU_SRC_TREE bash "$CLONE" 5tm >"$WORK/last.log" 2>&1
check "httpd: clone exits 0 (image-default path)" test $? -eq 0
check "httpd: tree copied via docker cp" test -f "$CLONES/cases/5tm/html/index.html"
check "httpd: no DB dump attempted" not_has "mariadb-dump" "$WORK/last.log"
check "httpd: no site title change" has "no site title to change" "$WORK/last.log"

# 5b. a bind mount at the docroot is a source tree (not `docker cp`)
: > "$STUB_LOG"
env -u ARMU_SRC_TREE ARMU_CLONE_ROOT="$WORK/clones-bind" \
  STUB_MOUNT_TYPE=bind STUB_MOUNT="$SRC/httpd" STUB_MOUNT_DEST=/usr/local/apache2/htdocs \
  bash "$CLONE" 5tm >"$WORK/last.log" 2>&1
check "httpd: bind mount detected as a source tree" has "bind mount at /usr/local/apache2/htdocs" "$WORK/last.log"
check "httpd: bind mount copied without docker cp" not_has "docker cp" "$STUB_LOG"

# --------------------------------------------------------------------------- #
# 6. refusal paths
# --------------------------------------------------------------------------- #
env ARMU_SRC_TREE="$SRC/wp" bash "$CLONE" 5ag >/dev/null 2>&1
check "refuse: D-068 excluded case -> rc 4" test $? -eq 4
env ARMU_SRC_TREE="$SRC/wp" bash "$CLONE" s7h >/dev/null 2>&1
check "refuse: ready case without --reclone -> rc 4" test $? -eq 4
env ARMU_SRC_TREE="$SRC/wp" bash "$CLONE" amh >/dev/null 2>&1
check "refuse: now-ready fixture case without --reclone -> rc 4" test $? -eq 4
env ARMU_SRC_TREE="$SRC/wp" bash "$CLONE" zzz >/dev/null 2>&1
check "refuse: unknown case -> rc 3" test $? -eq 3
env ARMU_SRC_TREE="$SRC/drupal" bash "$CLONE" --reclone bth >"$WORK/last.log" 2>&1
check "refuse: 'chưa ghi' DB name -> rc 3" test $? -eq 3
check "refuse: 'chưa ghi' message shows the discovery commands" has "docker inspect b1-d7-732" "$WORK/last.log"

# --------------------------------------------------------------------------- #
# 7. unpatchable config must stop BEFORE any container start
# --------------------------------------------------------------------------- #
mk_wp "$SRC/broken" 1   # DB_PASSWORD define deliberately missing
: > "$STUB_LOG"
rm -rf "$CLONES/cases/3sd"
clone_ready 3sd "$SRC/broken"
check "guard: unpatchable wp-config -> non-zero" test $? -ne 0
check "guard: unpatchable config never starts a container" not_has "docker run -d --name armu-3sd" "$STUB_LOG"
check "guard: message says the container was NOT started" has "NOT started" "$WORK/last.log"

# --------------------------------------------------------------------------- #
printf '\n== smoke: %d passed, %d failed ==\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
