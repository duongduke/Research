#!/usr/bin/env bash
# Test stub for `docker` used by ops/tests/smoke.sh. NOT a deliverable runtime
# tool: it only emulates the few docker/wp-cli calls made by ops/case-ops.sh.
#
# State lives in files under $STATE_DIR, one group per DB name:
#   <db>.siteurl .home .blogname .whl_page .plugin_status .plugin_version
#
# STUB_MUTATE_SIBLING_ON_UPDATE=1 makes an option update on wp_pilot24917_v also
# change the sibling's blogname, to exercise the restore sibling-invariance check.
set -u
STATE_DIR=${STATE_DIR:?}
cmd=${1:-}
shift || true

if [ "$cmd" = "inspect" ]; then
  echo true
  exit 0
fi
if [ "$cmd" = "compose" ]; then
  exit 0
fi
if [ "$cmd" != "run" ]; then
  exit 0
fi

db=""
args=("$@")
i=0
while [ $i -lt ${#args[@]} ]; do
  a=${args[$i]}
  case "$a" in
    -e)
      env=${args[$((i+1))]}
      case "$env" in WORDPRESS_DB_NAME=*) db=${env#WORDPRESS_DB_NAME=} ;; esac
      i=$((i+2)) ;;
    -v) i=$((i+2)) ;;
    --rm|--network) i=$((i+2)) ;;
    wp) i=$((i+1)); break ;;
    *) i=$((i+1)) ;;
  esac
done
[ -n "$db" ] || { echo "stub-docker: no db" >&2; exit 9; }

cmdargs=("${args[@]:$i}")
if [ "${cmdargs[0]:-}" = "--allow-root" ]; then
  cmdargs=("${cmdargs[@]:1}")
fi

state() { printf '%s/%s.%s' "$STATE_DIR" "$db" "$1"; }

case "${cmdargs[0]:-}" in
  option)
    sub=${cmdargs[1]:-}; key=${cmdargs[2]:-}
    f=$(state "$key")
    case "$sub" in
      get)
        [ -f "$f" ] || exit 1
        cat "$f"
        ;;
      update)
        printf '%s' "${cmdargs[3]:-}" > "$f"
        if [ "${STUB_MUTATE_SIBLING_ON_UPDATE:-0}" = "1" ] && [ "$db" = "wp_pilot24917_v" ]; then
          printf 'CHANGED' > "$STATE_DIR/wp_pilot24917_f.blogname"
        fi
        printf "Success: Updated '%s' option.\n" "$key"
        ;;
    esac
    ;;
  plugin)
    sub=${cmdargs[1]:-}; plug=${cmdargs[2]:-}
    case "$sub" in
      get)
        field=""
        for a in "${cmdargs[@]}"; do case "$a" in --field=*) field=${a#--field=} ;; esac; done
        f=$(state "plugin_${field}")
        [ -f "$f" ] || exit 1
        cat "$f"
        ;;
      activate)
        printf 'active' > "$(state plugin_status)"
        printf "Plugin '%s' activated.\n" "$plug"
        ;;
      deactivate)
        printf 'inactive' > "$(state plugin_status)"
        printf "Plugin '%s' deactivated.\n" "$plug"
        ;;
      list)
        printf 'name status version\n'
        printf '%s %s %s\n' "${STUB_PLUGIN:-wps-hide-login}" \
          "$(cat "$(state plugin_status)")" "$(cat "$(state plugin_version)")"
        ;;
    esac
    ;;
esac
