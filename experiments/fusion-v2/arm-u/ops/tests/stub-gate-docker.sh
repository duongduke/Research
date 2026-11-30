#!/usr/bin/env bash
# Test-only stub for `docker` used by ops/tests/smoke-gate.sh.
# NOT a runtime tool.  Emulates the few docker calls case-gate.sh makes:
#   inspect (State.Running), start, stop, exec armu-ingress nginx -T,
#   exec armu-db mariadb ..., run ... wp --allow-root ...
#
# State lives under $STATE_DIR:
#   running_<container>        present = running
#   <db>.<option>              wp option value
#   <db>.plugin_<slug>         plugin status (active/inactive)
set -u
STATE_DIR=${STATE_DIR:?}
ARMU_GATE_SPEC=${ARMU_GATE_SPEC:?}
cmd=${1:-}
shift || true

case "$cmd" in
  inspect)
    fmt=""; target=""
    while [ $# -gt 0 ]; do
      case "$1" in
        -f|--format) fmt=${2:-}; shift 2 ;;
        *) target=$1; shift ;;
      esac
    done
    if [ "${STUB_NOT_RUNNING:-0}" = "1" ]; then
      echo false
      exit 0
    fi
    case "$fmt" in
      *State.Running*)
        case "$target" in
          armu-ingress|armu-db) echo true ;;
          *) [ -f "$STATE_DIR/running_$target" ] && echo true || echo false ;;
        esac ;;
      *) echo stub ;;
    esac
    exit 0 ;;
  start)
    for c in "$@"; do : > "$STATE_DIR/running_$c"; done
    exit 0 ;;
  stop)
    for c in "$@"; do rm -f "$STATE_DIR/running_$c"; done
    exit 0 ;;
  exec)
    [ "${1:-}" = "-i" ] && shift
    ctr=${1:-}; shift || true
    if [ "$ctr" = "armu-ingress" ]; then
      # Emit a minimal nginx config: server_name and proxy_pass on separate
      # lines so case-gate.sh's awk parser works.
      python3 - "$ARMU_GATE_SPEC" <<'PY'
import json, os, sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
override = os.environ.get("STUB_INGRESS_PORT_OVERRIDE", "")
for c in doc["cases"]:
    port = override or c["clone_backend_port"]
    print(f"server {{")
    print(f"  listen 127.0.0.1:80;")
    print(f"  server_name {c['hostname']};")
    print(f"  location / {{")
    print(f"    proxy_pass http://127.0.0.1:{port};")
    print(f"  }}")
    print(f"}}")
PY
      exit 0
    fi
    if [ "$ctr" = "armu-db" ]; then
      exit 0
    fi
    exit 0 ;;
  run)
    # Parse: -e KEY=VAL, -v host:container, --network X, image, wp --allow-root ARGS...
    db=""
    while [ $# -gt 0 ]; do
      case "$1" in
        -e)
          kv=${2:-}
          case "$kv" in WORDPRESS_DB_NAME=*) db=${kv#WORDPRESS_DB_NAME=} ;; esac
          shift 2 ;;
        -v|--network|--rm) shift 2 ;;
        wp) shift; break ;;
        *) shift ;;
      esac
    done
    [ "${1:-}" = "--allow-root" ] && shift
    [ -n "$db" ] || exit 0
    sub=${1:-}; shift || true
    case "$sub" in
      option)
        action=${1:-}; key=${2:-}; shift 2 || true
        case "$action" in
          update)
            printf '%s' "${1:-}" > "$STATE_DIR/$db.$key" ;;
          get)
            [ -f "$STATE_DIR/$db.$key" ] && cat "$STATE_DIR/$db.$key" ;;
        esac ;;
      plugin)
        action=${1:-}; slug=${2:-}
        case "$action" in
          activate) printf 'active' > "$STATE_DIR/$db.plugin_$slug" ;;
          deactivate) printf 'inactive' > "$STATE_DIR/$db.plugin_$slug" ;;
        esac ;;
    esac
    exit 0 ;;
  network|rm|logs|pull|cp) exit 0 ;;
  *) exit 0 ;;
esac
